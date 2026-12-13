//! One agent dial: TCP (or HTTP CONNECT), optional outer TLS and WebSocket
//! upgrade, pinned inner TLS, auth, then relay.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use zeroize::Zeroizing;

use crate::auth::{
    read_server_hello, read_server_hello_v2, write_client_hello, write_client_hello_v2,
};
use crate::devtools::DiscoverSource;
use crate::mux::{
    AgentCore, agent_core, agent_core_discovering, serve_agent, serve_agent_discovering,
};
use crate::proxy::http_connect;
use crate::tls::{TlsVersions, connect_pinned_stream, is_pin_mismatch};
use crate::ws::{WsByteStream, ws_config};
use crate::{
    AUTH_OK, AUTH_UNAUTHORIZED, ClientError, GRACE_WINDOW, OuterTlsClass, WIRE_VERSION,
    WIRE_VERSION_V2, WS_SUBPROTOCOL,
};

/// How the agent reaches the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// Raw pinned TLS to a broker address (the `:8789` listener). `host` is
    /// the configured broker host name: an HTTP CONNECT proxy is asked for
    /// it (never for the inner `server_name`, which may differ). `None`
    /// names the `broker` address itself.
    Tls {
        broker: SocketAddr,
        host: Option<String>,
    },
    /// The same inner stack inside a WebSocket at `path` on `host:port`.
    Ws {
        host: String,
        port: u16,
        path: String,
        /// Outer TLS (`wss://`). It is `true` in every production config
        /// and the binary always sets it. `false` is for in-process tests
        /// that dial kharond's plain-loopback `[public_ingress]` directly.
        outer_tls: bool,
    },
}

/// A leg of the dial, in order. [`check_once`] reports one result per leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leg {
    Dns,
    Tcp,
    Proxy,
    OuterTls,
    Upgrade,
    InnerTls,
    Auth,
}

/// What one agent connection needs. `token` is zeroized on drop.
///
/// `server_name` is the inner TLS name (a DNS name or an IP literal).
/// `transport` says where to dial. `proxy`, when set, is an HTTP CONNECT
/// proxy with no userinfo. `proxy_creds`, when set with `proxy`, is the raw
/// `user:password` line sent only as `Proxy-Authorization` on that
/// CONNECT. It is not sent to the broker. `outer_roots` are the roots for
/// the outer TLS of a `ws` transport; `None` means the system roots. It is
/// meant for tests and ops only.
#[derive(Clone)]
pub struct AgentParams {
    pub transport: Transport,
    pub server_name: String,
    pub pin: crate::CertSha256,
    pub agent_id: String,
    pub token: Zeroizing<String>,
    pub cdp: SocketAddr,
    /// When set, every CDP dial re-reads this source and does not dial
    /// [`Self::cdp`]. The connector binary sets it only when no explicit
    /// `cdp` / `cdp_url` was configured. `cdp` is still checked for
    /// loopback before auth when this is `None`.
    pub devtools: Option<DiscoverSource>,
    pub proxy: Option<SocketAddr>,
    pub proxy_creds: Option<Zeroizing<Vec<u8>>>,
    pub outer_roots: Option<Arc<rustls::RootCertStore>>,
}

trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

type DynStream = Box<dyn AsyncStream>;

/// An authenticated inner stream, ready for [`serve_agent`].
pub struct AuthedSession {
    stream: DynStream,
    cdp: SocketAddr,
    devtools: Option<DiscoverSource>,
    /// The wire version the broker selected (the offer, unless the
    /// broker is v1-only and this session is the downgrade retry).
    wire_version: u8,
    /// v2: the fresh session token from the server hello, to present
    /// on the next redial. Zeroized on drop.
    session_token: Option<Zeroizing<Vec<u8>>>,
    /// v2: the broker resumed the parked session this hello answers.
    resumed: bool,
}

impl AuthedSession {
    /// The wire version the broker selected for this session.
    pub fn wire_version(&self) -> u8 {
        self.wire_version
    }

    /// Relay until the session ends, and say why it ended (#430). A
    /// discovery source is read again on every CDP dial.
    pub async fn serve(self) -> Result<crate::SessionEnd, ClientError> {
        match self.devtools {
            Some(source) => serve_agent_discovering(self.stream, source).await,
            None => serve_agent(self.stream, self.cdp).await,
        }
    }
}

type Legs = Vec<(Leg, Result<(), ClientError>)>;

const LEG_TIMEOUT: Duration = Duration::from_secs(10);

/// Dial the broker once and relay until the session ends.
///
/// [`Ok`] means the session was authenticated and then ended (the caller
/// reconnects); it carries why (#430). [`ClientError::Unauthorized`] and [`ClientError::BadCert`]
/// mean the broker refused the credential or the pin did not match; no
/// CDP dial is made in either case.
pub async fn run_agent_once(params: &AgentParams) -> Result<crate::SessionEnd, ClientError> {
    connect_and_auth(params).await?.serve().await
}

/// Dial and authenticate, without relaying. Speaks wire v1, as it
/// always has; [`run_agent_v2`] is the v2 entry point.
pub async fn connect_and_auth(params: &AgentParams) -> Result<AuthedSession, ClientError> {
    match dial(params, &mut Vec::new(), &AuthMode::V1).await {
        Ok(session) => Ok(session),
        Err(FinishError::Client(e)) => Err(e),
        Err(FinishError::Downgrade) => Err(ClientError::Protocol),
    }
}

/// Walk the legs up to `AUTH_OK`, then close without opening CDP. The
/// list ends at the first failing leg. The probe speaks v1 on purpose:
/// a v1 attach is a non-resuming attach, so a successful check replaces
/// the agent's live or parked session exactly as it always has
/// (REQ-ARCH-006 keeps the #281 rule for probes).
pub async fn check_once(params: &AgentParams) -> Vec<(Leg, Result<(), ClientError>)> {
    let mut legs = Vec::new();
    let _ = dial(params, &mut legs, &AuthMode::V1).await;
    legs
}

/// Which auth record a dial writes.
enum AuthMode {
    V1,
    V2 { resume: Option<Vec<u8>> },
}

/// How a dial can fail: a client error, or the discovery that the
/// broker is v1-only (it answered a v2 hello with a v1-shaped
/// `AUTH_PROTOCOL` refusal), which is the v2 caller's cue to retry
/// as v1.
enum FinishError {
    Client(ClientError),
    Downgrade,
}

impl From<ClientError> for FinishError {
    fn from(e: ClientError) -> Self {
        Self::Client(e)
    }
}

/// The agent's v2 state, held across redials by the caller (the
/// connector binary's reconnect loop). The session core and the
/// current session token live here, not in any one dial.
pub struct AgentV2State {
    /// The version to offer next: v2 until a v1-only broker is met,
    /// then v1 for the life of the process.
    version: u8,
    core: Option<AgentCore>,
    token: Option<Zeroizing<Vec<u8>>>,
    parked_since: Option<std::time::Instant>,
    /// The parked core's grace timer: fires at [`GRACE_WINDOW`] from
    /// the park and shuts the core down, whether or not another dial
    /// happens first. Cancelled (flag + abort) when the core resumes
    /// or is discarded.
    park_timer: Option<tokio::task::JoinHandle<()>>,
    park_timer_cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Why the latest transport ended, for the reconnect log (#430).
    last_end: Option<crate::SessionEnd>,
}

impl Default for AgentV2State {
    fn default() -> Self {
        Self {
            version: WIRE_VERSION_V2,
            core: None,
            token: None,
            parked_since: None,
            park_timer: None,
            park_timer_cancel: None,
            last_end: None,
        }
    }
}

impl AgentV2State {
    /// The wire version the next dial will offer.
    pub fn offered_version(&self) -> u8 {
        self.version
    }

    /// Why the transport of the latest [`run_agent_v2`] call ended,
    /// when it got as far as serving (#430).
    pub fn last_end(&self) -> Option<crate::SessionEnd> {
        self.last_end
    }

    /// Whether a session core is parked, waiting out its grace window.
    pub fn has_parked_core(&self) -> bool {
        self.core.is_some() && self.parked_since.is_some()
    }

    /// Start the grace timer for the just-parked core: at `window`
    /// from now the core is shut down in place — its loopback CDP
    /// connections and retained bytes do not outlive the window just
    /// because no redial happened to notice (REQ-ARCH-006: the agent
    /// keeps its core for [`GRACE_WINDOW`] from *its* detection).
    fn start_park_timer(&mut self, window: Duration) {
        self.cancel_park_timer();
        let Some(core) = self.core.clone() else {
            return;
        };
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        self.park_timer = Some(tokio::spawn(async move {
            tokio::time::sleep(window).await;
            if !flag.load(std::sync::atomic::Ordering::SeqCst) {
                core.shutdown();
            }
        }));
        self.park_timer_cancel = Some(cancel);
    }

    /// Cancel the grace timer (the core resumed or was discarded).
    fn cancel_park_timer(&mut self) {
        if let Some(flag) = self.park_timer_cancel.take() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(timer) = self.park_timer.take() {
            timer.abort();
        }
    }

    /// Discard the parked core and token (grace ran out, the core
    /// died, or a downgrade made them useless).
    fn discard_core(&mut self) {
        self.cancel_park_timer();
        if let Some(core) = self.core.take() {
            core.shutdown();
        }
        self.token = None;
        self.parked_since = None;
    }
}

/// Dial, authenticate (offering v2, resuming when state allows) and
/// serve until the transport ends — the v2 counterpart of
/// [`run_agent_once`], driven by a persistent [`AgentV2State`].
///
/// A transport drop is not the session's end: the core parks, this
/// returns [`ClientError::Disconnected`], and the caller's next call
/// presents the session token and resumes — unless the agent-side
/// grace window ([`GRACE_WINDOW`] from the drop) has already run out,
/// in which case the core and token are discarded first and the dial
/// starts a fresh session. A v1-only broker downgrades the state to
/// v1 permanently; the downgrade loses resumability only (the pin and
/// the credential check are version-independent). `on_auth` runs once
/// per successful authentication, with the wire version the broker
/// selected for that session — the negotiated version after any
/// downgrade (#436), never the version that was offered.
pub async fn run_agent_v2(
    params: &AgentParams,
    state: &mut AgentV2State,
    on_auth: &mut (dyn FnMut(u8) + Send),
) -> Result<(), ClientError> {
    state.last_end = None;
    if state.version == WIRE_VERSION {
        let session = connect_and_auth(params).await?;
        on_auth(session.wire_version());
        state.last_end = Some(session.serve().await?);
        return Ok(());
    }
    // Agent-side grace, lazy half: a core parked longer than the
    // window is dead weight — the broker has torn its side down by
    // now. (The eager half is the park timer: it shuts the core down
    // at the window even when no dial happens first.)
    if let (Some(core), Some(since)) = (&state.core, state.parked_since)
        && (since.elapsed() > GRACE_WINDOW || core.is_dead())
    {
        state.discard_core();
    }
    let resume = match (&state.core, &state.token) {
        (Some(_), Some(token)) => Some(token.as_slice().to_vec()),
        _ => None,
    };
    if resume.is_some() {
        // Cancel the grace timer before the token is presented: the
        // dial's legs can take tens of seconds, and a timer firing
        // mid-dial would shut the core down under a hello that then
        // answers `resumed=true` — this side would build a fresh core
        // under the broker's resumed one, and the two cores' stream
        // ids would collide. The window is already enforced at dial
        // time by the lazy check above; if this dial fails, the error
        // path below restarts the timer for the remainder of the
        // window (and the next dial re-checks it before presenting
        // anything).
        state.cancel_park_timer();
    }
    let session = match dial(params, &mut Vec::new(), &AuthMode::V2 { resume }).await {
        Ok(session) => session,
        Err(FinishError::Downgrade) => {
            // A v1-shaped `AUTH_PROTOCOL` from inside the pinned TLS:
            // a genuinely v1-only broker. Fresh v1 session,
            // resumability gone for the life of the process. (An EOF
            // or I/O error never lands here — it is a `Client` error
            // below and keeps the parked core and token.)
            state.version = WIRE_VERSION;
            state.discard_core();
            let session = connect_and_auth(params).await?;
            on_auth(session.wire_version());
            state.last_end = Some(session.serve().await?);
            return Ok(());
        }
        Err(FinishError::Client(e)) => {
            // The dial failed (an outage redial, a refused leg, …):
            // the grace timer cancelled above must not stay off, or
            // the parked core and its Chromium connections would live
            // until the next dial's lazy check — one backoff interval
            // past the window, and forever if the caller's loop stops
            // (e.g. on `Unauthorized`). Restart it for what is left
            // of the window from the original park; if nothing is
            // left, the core is shut down now (REQ-ARCH-006, Duet
            // review on PR #432).
            if state.has_parked_core() {
                let remaining = state
                    .parked_since
                    .map(|since| GRACE_WINDOW.saturating_sub(since.elapsed()))
                    .unwrap_or_default();
                if remaining.is_zero() {
                    state.discard_core();
                } else {
                    state.start_park_timer(remaining);
                }
            }
            return Err(e);
        }
    };
    on_auth(session.wire_version());
    let AuthedSession {
        stream,
        session_token,
        resumed,
        ..
    } = session;
    state.token = session_token;
    if resumed && state.core.as_ref().is_some_and(|core| core.is_dead()) {
        // The broker resumed a session whose local core is dead
        // anyway (a shutdown that raced the dial from outside the
        // park timer — the timer itself is cancelled before the dial
        // above). Attaching a fresh core here, as the ordinary
        // `!keep` path below would, collides this side's fresh
        // stream ids with the broker's resumed core. Drop the
        // transport instead (returning drops the stream) and let the
        // caller's redial start over: `discard_core` also drops the
        // token this hello just issued for the broker's core, so the
        // redial presents no token and the new session is not resumed
        // on either side.
        state.discard_core();
        return Err(ClientError::Disconnected);
    }
    let keep = resumed && state.core.as_ref().is_some_and(|core| !core.is_dead());
    if !keep {
        // Core only — NOT `discard_core`: the token above was just
        // stored from this hello and belongs to the fresh core that
        // replaces the old one. Discarding it here would make every
        // fresh session unresumable.
        state.cancel_park_timer();
        if let Some(old) = state.core.take() {
            old.shutdown();
        }
        let core = match &params.devtools {
            Some(source) => agent_core_discovering(source.clone()),
            None => agent_core(params.cdp)?,
        };
        state.core = Some(core);
    }
    let core = state.core.as_ref().expect("core just ensured").clone();
    state.cancel_park_timer();
    state.parked_since = None;
    core.attach(stream).await;
    core.detached_or_dead().await;
    state.last_end = core.end_reason();
    if core.is_dead() {
        state.discard_core();
    } else {
        state.parked_since = Some(std::time::Instant::now());
        state.start_park_timer(GRACE_WINDOW);
    }
    Err(ClientError::Disconnected)
}

fn note(legs: &mut Legs, leg: Leg, r: Result<(), ClientError>) {
    legs.push((leg, r));
}

async fn dial(
    params: &AgentParams,
    legs: &mut Legs,
    mode: &AuthMode,
) -> Result<AuthedSession, FinishError> {
    if params.devtools.is_none() && (!params.cdp.ip().is_loopback() || params.cdp.port() == 0) {
        return Err(ClientError::CdpNotLoopback.into());
    }
    match &params.transport {
        Transport::Tls { broker, host } => {
            let tcp = tcp_leg(params, legs, Target::Addr(*broker, host.as_deref())).await?;
            finish(params, tcp, TlsVersions::Default, legs, mode).await
        }
        Transport::Ws {
            host,
            port,
            path,
            outer_tls,
        } => {
            let tcp = tcp_leg(params, legs, Target::Host(host, *port)).await?;
            if *outer_tls {
                let outer = outer_tls_leg(params, host, tcp, legs).await?;
                let ws = upgrade_leg(host, *port, path, true, outer, legs).await?;
                finish(params, ws, TlsVersions::Tls13Only, legs, mode).await
            } else {
                let ws = upgrade_leg(host, *port, path, false, tcp, legs).await?;
                finish(params, ws, TlsVersions::Tls13Only, legs, mode).await
            }
        }
    }
}

enum Target<'a> {
    /// A resolved address and the configured broker host name, if any.
    Addr(SocketAddr, Option<&'a str>),
    Host(&'a str, u16),
}

/// Resolve (when dialing directly), then TCP or an HTTP CONNECT.
///
/// Through a proxy the broker host is the proxy's to resolve, so there is
/// no local DNS leg: that is the case where local DNS often cannot work.
async fn tcp_leg(
    params: &AgentParams,
    legs: &mut Legs,
    target: Target<'_>,
) -> Result<TcpStream, ClientError> {
    if let Some(proxy) = params.proxy {
        let (name, port) = match target {
            Target::Addr(a, Some(host)) => (connect_name(host), a.port()),
            Target::Addr(a, None) => (connect_host(a), a.port()),
            Target::Host(h, p) => (connect_name(h), p),
        };
        return proxy_leg(params, legs, proxy, &name, port).await;
    }
    let addrs: Vec<SocketAddr> = match target {
        Target::Addr(a, _) => vec![a],
        Target::Host(host, port) => {
            let found =
                tokio::time::timeout(LEG_TIMEOUT, tokio::net::lookup_host((host, port))).await;
            match found {
                Ok(Ok(it)) => {
                    let v: Vec<SocketAddr> = it.collect();
                    if v.is_empty() {
                        note(legs, Leg::Dns, Err(ClientError::Dns));
                        return Err(ClientError::Dns);
                    }
                    note(legs, Leg::Dns, Ok(()));
                    v
                }
                _ => {
                    note(legs, Leg::Dns, Err(ClientError::Dns));
                    return Err(ClientError::Dns);
                }
            }
        }
    };
    let mut last = std::io::ErrorKind::Other;
    for addr in addrs {
        match tokio::time::timeout(LEG_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                note(legs, Leg::Tcp, Ok(()));
                return Ok(s);
            }
            Ok(Err(e)) => last = e.kind(),
            Err(_) => last = std::io::ErrorKind::TimedOut,
        }
    }
    let e = ClientError::Tcp { kind: last };
    note(legs, Leg::Tcp, Err(e));
    Err(e)
}

/// The CONNECT host for a configured host name: an IPv6 literal (the config
/// parser strips its brackets) is bracketed again; anything else is as is.
fn connect_name(host: &str) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// The CONNECT host for a bare address: an IPv6 literal is bracketed.
fn connect_host(addr: SocketAddr) -> String {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

/// TCP to the proxy (the `tcp` leg), then the CONNECT exchange (the
/// `proxy` leg), each with its own timeout.
async fn proxy_leg(
    params: &AgentParams,
    legs: &mut Legs,
    proxy: SocketAddr,
    name: &str,
    port: u16,
) -> Result<TcpStream, ClientError> {
    let mut stream = match tokio::time::timeout(LEG_TIMEOUT, TcpStream::connect(proxy)).await {
        Ok(Ok(s)) => s,
        other => {
            let kind = match other {
                Ok(Err(e)) => e.kind(),
                _ => std::io::ErrorKind::TimedOut,
            };
            let e = ClientError::Tcp { kind };
            note(legs, Leg::Tcp, Err(e));
            return Err(e);
        }
    };
    let _ = stream.set_nodelay(true);
    note(legs, Leg::Tcp, Ok(()));
    let exchange = http_connect(
        &mut stream,
        name,
        port,
        params.proxy_creds.as_deref().map(Vec::as_slice),
    );
    let result = tokio::time::timeout(LEG_TIMEOUT, exchange)
        .await
        .unwrap_or(Err(ClientError::ProxyStatus { code: 0 }));
    note(legs, Leg::Proxy, result);
    result?;
    Ok(stream)
}

fn outer_config(roots: Option<&Arc<rustls::RootCertStore>>) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let store = match roots {
        Some(r) => Arc::clone(r),
        None => {
            let mut store = rustls::RootCertStore::empty();
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = store.add(cert);
            }
            Arc::new(store)
        }
    };
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .expect("aws-lc-rs supports the default versions")
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

async fn outer_tls_leg(
    params: &AgentParams,
    host: &str,
    tcp: TcpStream,
    legs: &mut Legs,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ClientError> {
    let fail = |legs: &mut Legs, class: OuterTlsClass| {
        let e = ClientError::OuterTls(class);
        note(legs, Leg::OuterTls, Err(e));
        e
    };
    let Ok(name) = rustls::pki_types::ServerName::try_from(host.to_owned()) else {
        return Err(fail(legs, OuterTlsClass::HandshakeFailed));
    };
    let connector =
        tokio_rustls::TlsConnector::from(Arc::new(outer_config(params.outer_roots.as_ref())));
    match tokio::time::timeout(LEG_TIMEOUT, connector.connect(name, tcp)).await {
        Ok(Ok(tls)) => {
            note(legs, Leg::OuterTls, Ok(()));
            Ok(tls)
        }
        Ok(Err(e)) => Err(fail(legs, OuterTlsClass::of_io(&e))),
        Err(_) => Err(fail(legs, OuterTlsClass::HandshakeFailed)),
    }
}

async fn upgrade_leg<S>(
    host: &str,
    port: u16,
    path: &str,
    secure: bool,
    stream: S,
    legs: &mut Legs,
) -> Result<WsByteStream<S>, ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let result = upgrade(host, port, path, secure, stream).await;
    note(
        legs,
        Leg::Upgrade,
        result.as_ref().map(|_| ()).map_err(|e| *e),
    );
    result
}

async fn upgrade<S>(
    host: &str,
    port: u16,
    path: &str,
    secure: bool,
    stream: S,
) -> Result<WsByteStream<S>, ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let none = ClientError::Upgrade { status: 0 };
    let scheme = if secure { "wss" } else { "ws" };
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mut request = format!("{scheme}://{host_part}:{port}{path}")
        .into_client_request()
        .map_err(|_| none)?;
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(WS_SUBPROTOCOL),
    );
    let handshake = tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config()));
    let (ws, response) = match tokio::time::timeout(LEG_TIMEOUT, handshake).await {
        Ok(Ok(ok)) => ok,
        Ok(Err(WsError::Http(resp))) => {
            return Err(ClientError::Upgrade {
                status: resp.status().as_u16(),
            });
        }
        Ok(Err(WsError::Protocol(ProtocolError::SecWebSocketSubProtocolError(_)))) => {
            return Err(ClientError::Upgrade { status: 101 });
        }
        _ => return Err(none),
    };
    let echoed = response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok());
    if echoed != Some(WS_SUBPROTOCOL) {
        return Err(ClientError::Upgrade { status: 101 });
    }
    Ok(WsByteStream::new(ws))
}

/// Inner pinned TLS, then the auth record.
async fn finish<S>(
    params: &AgentParams,
    stream: S,
    versions: TlsVersions,
    legs: &mut Legs,
    mode: &AuthMode,
) -> Result<AuthedSession, FinishError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let hs = tokio::time::timeout(
        LEG_TIMEOUT,
        connect_pinned_stream(&params.server_name, params.pin, stream, versions),
    )
    .await;
    let mut tls = match hs {
        Ok(Ok(tls)) => {
            note(legs, Leg::InnerTls, Ok(()));
            tls
        }
        Ok(Err(e)) if is_pin_mismatch(&e) => {
            note(legs, Leg::InnerTls, Err(ClientError::BadCert));
            return Err(ClientError::BadCert.into());
        }
        _ => {
            note(legs, Leg::InnerTls, Err(ClientError::InnerTls));
            return Err(ClientError::InnerTls.into());
        }
    };
    let result = auth(params, &mut tls, mode).await;
    note(
        legs,
        Leg::Auth,
        result.as_ref().map(|_| ()).map_err(|e| match e {
            FinishError::Client(e) => *e,
            FinishError::Downgrade => ClientError::Protocol,
        }),
    );
    let info = result?;
    Ok(AuthedSession {
        stream: Box::new(tls),
        cdp: params.cdp,
        devtools: params.devtools.clone(),
        wire_version: info.wire_version,
        session_token: info.session_token,
        resumed: info.resumed,
    })
}

/// What a successful auth established beyond `AUTH_OK`.
struct AuthInfo {
    wire_version: u8,
    session_token: Option<Zeroizing<Vec<u8>>>,
    resumed: bool,
}

async fn auth<S>(
    params: &AgentParams,
    tls: &mut S,
    mode: &AuthMode,
) -> Result<AuthInfo, FinishError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match mode {
        AuthMode::V1 => {
            let exchange = async {
                write_client_hello(tls, &params.agent_id, params.token.as_str())
                    .await
                    .map_err(|_| ClientError::Protocol)?;
                match read_server_hello(tls).await {
                    Ok(status) => Ok(status),
                    Err(_) => Err(ClientError::Protocol),
                }
            };
            let status = match tokio::time::timeout(LEG_TIMEOUT, exchange).await {
                Ok(Ok(status)) => status,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => return Err(ClientError::Protocol.into()),
            };
            match status {
                AUTH_OK => Ok(AuthInfo {
                    wire_version: WIRE_VERSION,
                    session_token: None,
                    resumed: false,
                }),
                AUTH_UNAUTHORIZED => Err(ClientError::Unauthorized.into()),
                _ => Err(ClientError::Protocol.into()),
            }
        }
        AuthMode::V2 { resume } => {
            let exchange = async {
                write_client_hello_v2(
                    tls,
                    &params.agent_id,
                    params.token.as_str(),
                    resume.as_deref(),
                )
                .await
                .map_err(|_| ClientError::Protocol)?;
                read_server_hello_v2(tls).await.map_err(|e| match e {
                    // The peer closed without a hello. That is an
                    // ordinary failed dial, NOT the downgrade signal:
                    // one network flap during the resume hello must
                    // not stick the process to v1 or evict the parked
                    // core this dial was trying to resume. Only a
                    // v1-shaped `AUTH_PROTOCOL` (handled below, from
                    // the parsed hello) downgrades.
                    crate::auth::AuthError::Eof => ClientError::Disconnected,
                    crate::auth::AuthError::Protocol => ClientError::Protocol,
                })
            };
            let hello = match tokio::time::timeout(LEG_TIMEOUT, exchange).await {
                Ok(Ok(hello)) => hello,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => return Err(ClientError::Protocol.into()),
            };
            if hello.peer_version == WIRE_VERSION {
                // A v1-shaped answer to a v2 offer: a v1-only broker.
                // A refusal is a refusal in either version, though —
                // only the `AUTH_PROTOCOL` answer means "I don't
                // speak v2", and only it downgrades.
                if hello.status == AUTH_UNAUTHORIZED {
                    return Err(ClientError::Unauthorized.into());
                }
                if hello.status == crate::AUTH_PROTOCOL {
                    return Err(FinishError::Downgrade);
                }
                return Err(ClientError::Protocol.into());
            }
            match hello.status {
                AUTH_OK => Ok(AuthInfo {
                    wire_version: WIRE_VERSION_V2,
                    session_token: hello.session_token,
                    resumed: hello.resumed,
                }),
                AUTH_UNAUTHORIZED => Err(ClientError::Unauthorized.into()),
                _ => Err(ClientError::Protocol.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A loopback echo server for the resume tests below.
    async fn echo_server() -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    /// A minimal v2 broker for the park-timer race test: real TLS,
    /// the real hello codecs, a fixed issued token, one reusable
    /// session core — and a deliberate pause between reading the
    /// hello and answering it, so a dial is observably in flight for
    /// a window the test controls.
    async fn slow_hello_broker(
        hello_delay: Duration,
    ) -> (
        SocketAddr,
        [u8; 32],
        Arc<std::sync::Mutex<Vec<crate::BrokerSession>>>,
        Arc<std::sync::Mutex<Vec<bool>>>,
    ) {
        use crate::{
            AUTH_OK, SESSION_TOKEN_BYTES, read_client_hello_any, server_config_from_pem,
            spawn_broker_v2, write_server_hello_v2,
        };
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let pin = crate::pin_of_der(certified.cert.der());
        let config = server_config_from_pem(
            certified.cert.pem().as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sessions: Arc<std::sync::Mutex<Vec<crate::BrokerSession>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let resumed_flags = Arc::new(std::sync::Mutex::new(Vec::new()));
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        tokio::spawn({
            let sessions = Arc::clone(&sessions);
            let resumed_flags = Arc::clone(&resumed_flags);
            async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let sessions = Arc::clone(&sessions);
                    let resumed_flags = Arc::clone(&resumed_flags);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let Ok(hello) = read_client_hello_any(&mut tls).await else {
                            return;
                        };
                        // The dial is in flight for this long: a
                        // park timer expiring inside the window is
                        // the race under test.
                        tokio::time::sleep(hello_delay).await;
                        let issued = [7u8; SESSION_TOKEN_BYTES];
                        let resumed = hello.resume() == Some(&issued[..])
                            && !sessions.lock().unwrap().is_empty();
                        resumed_flags.lock().unwrap().push(resumed);
                        if write_server_hello_v2(&mut tls, AUTH_OK, Some(&issued), resumed)
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if resumed {
                            let session = sessions.lock().unwrap()[0].clone();
                            session.attach(tls).await;
                            session.closed().await;
                        } else {
                            let session = spawn_broker_v2(tls);
                            sessions.lock().unwrap().push(session.clone());
                            session.closed().await;
                        }
                    });
                }
            }
        });
        (addr, pin, sessions, resumed_flags)
    }

    async fn wait_for_client_test(what: &str, mut f: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !f() {
            assert!(std::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// REQ-ARCH-006 (Duet review, PR #432): the park/grace timer must
    /// not fire while a resume dial is in flight. If it did, the
    /// broker's `resumed=true` would land on an agent whose core the
    /// timer just shut down, and `run_agent_v2` would build a fresh
    /// core under the broker's resumed one — the two cores allocate
    /// the same stream ids and collide. The timer is cancelled
    /// before the token is presented; the lazy check at dial time is
    /// what enforces the window.
    #[tokio::test]
    async fn park_timer_cannot_fire_mid_resume_dial_and_kill_the_core() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cdp = echo_server().await;
        let (broker, pin, sessions, resumed_flags) =
            slow_hello_broker(Duration::from_millis(1500)).await;
        let params = AgentParams {
            transport: Transport::Tls { broker, host: None },
            server_name: "127.0.0.1".into(),
            pin,
            agent_id: "assistant".into(),
            token: Zeroizing::new("test-token".to_owned()),
            cdp,
            devtools: None,
            proxy: None,
            proxy_creds: None,
            outer_roots: None,
        };
        // A normal v2 session, then a transport drop: the core parks.
        let first = tokio::spawn({
            let params = params.clone();
            async move {
                let mut state = AgentV2State::default();
                let r = run_agent_v2(&params, &mut state, &mut |_| {}).await;
                (state, r)
            }
        });
        wait_for_client_test("broker session up", || {
            sessions
                .lock()
                .unwrap()
                .first()
                .is_some_and(|s| s.transport_up())
        })
        .await;
        let session = sessions.lock().unwrap()[0].clone();
        let mut io = session.open_stream().await.unwrap();
        io.write_all(b"one").await.unwrap();
        let mut buf = [0u8; 3];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"one");
        session.detach_transport();
        let (mut state, _) = tokio::time::timeout(Duration::from_secs(15), first)
            .await
            .expect("the agent noticed the drop")
            .unwrap();
        assert!(state.has_parked_core(), "the drop parked the agent core");
        let core = state.core.clone().expect("the parked core");

        // Shorten the grace timer drastically (the park started the
        // real 30 s one; `start_park_timer` replaces it). It expires
        // 250 ms into the redial, whose hello the broker holds for
        // 1.5 s — squarely mid-dial.
        state.start_park_timer(Duration::from_millis(250));
        let second = tokio::spawn(async move {
            let r = run_agent_v2(&params, &mut state, &mut |_| {}).await;
            (state, r)
        });
        wait_for_client_test("the resume landed", || {
            resumed_flags.lock().unwrap().contains(&true) && core.transport_up()
        })
        .await;
        assert!(
            !core.is_dead(),
            "the park timer shut the resumed core down mid-dial"
        );
        // The pre-drop stream still works, on the same pair of cores.
        io.write_all(b"two").await.unwrap();
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"two");

        session.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(15), second).await;
    }

    #[test]
    fn connect_name_brackets_an_ipv6_literal_only() {
        assert_eq!(connect_name("::1"), "[::1]");
        assert_eq!(connect_name("[::1]"), "[::1]");
        assert_eq!(connect_name("2001:db8::7"), "[2001:db8::7]");
        assert_eq!(connect_name("192.0.2.7"), "192.0.2.7");
        assert_eq!(connect_name("broker.example.net"), "broker.example.net");
    }

    /// REQ-ARCH-006 item: the agent-side grace is enforced by a timer
    /// started at the park, not lazily at the next dial: the parked
    /// core is shut down at the window even if nothing redials.
    #[tokio::test]
    async fn park_timer_shuts_the_core_down_at_the_window() {
        let cdp: SocketAddr = "127.0.0.1:9222".parse().unwrap();
        let core = agent_core(cdp).unwrap();
        let mut state = AgentV2State {
            core: Some(core.clone()),
            parked_since: Some(std::time::Instant::now()),
            ..AgentV2State::default()
        };
        state.start_park_timer(Duration::from_millis(50));
        assert!(!core.is_dead(), "the core lives inside its window");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            core.is_dead(),
            "the timer shut the parked core down at the window"
        );
    }

    /// REQ-ARCH-006 (Duet review, PR #432): a failed resume dial must
    /// restart the grace timer for the remainder of the window. The
    /// timer is cancelled before the token is presented (it must not
    /// fire mid-dial); if the dial then fails and nothing restarts
    /// it, the parked core outlives its window until some later
    /// dial's lazy check — forever if the caller's loop stops.
    #[tokio::test]
    async fn failed_resume_dial_restarts_the_grace_timer() {
        // A broker address nothing listens on: every dial is refused.
        let dead_broker = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            addr
        };
        let params = AgentParams {
            transport: Transport::Tls {
                broker: dead_broker,
                host: None,
            },
            server_name: "127.0.0.1".into(),
            pin: [0; 32],
            agent_id: "assistant".into(),
            token: Zeroizing::new("test-token".to_owned()),
            cdp: "127.0.0.1:9222".parse().unwrap(),
            devtools: None,
            proxy: None,
            proxy_creds: None,
            outer_roots: None,
        };
        let core = agent_core(params.cdp).unwrap();
        // Parked 800 ms short of the window expiring: the lazy check
        // at dial time still passes, so the dial is attempted — and
        // fails. The restarted timer then has ~800 ms to run.
        let mut state = AgentV2State {
            core: Some(core.clone()),
            token: Some(Zeroizing::new(vec![7u8; 32])),
            parked_since: Some(
                std::time::Instant::now() - (GRACE_WINDOW - Duration::from_millis(800)),
            ),
            ..AgentV2State::default()
        };
        let r = run_agent_v2(&params, &mut state, &mut |_| {}).await;
        assert!(r.is_err(), "the dial to a dead broker fails");
        assert!(
            !core.is_dead(),
            "the failed dial did not itself kill the core: the window has not run out"
        );
        // No further dial happens. The restarted timer must still
        // shut the core down at the window.
        tokio::time::sleep(Duration::from_millis(1400)).await;
        assert!(
            core.is_dead(),
            "the restarted grace timer shut the parked core down at the window"
        );
    }

    /// A resumed core's timer is cancelled: the window of an old park
    /// must not kill a live session.
    #[tokio::test]
    async fn park_timer_is_cancelled_on_resume() {
        let cdp: SocketAddr = "127.0.0.1:9222".parse().unwrap();
        let core = agent_core(cdp).unwrap();
        let mut state = AgentV2State {
            core: Some(core.clone()),
            parked_since: Some(std::time::Instant::now()),
            ..AgentV2State::default()
        };
        state.start_park_timer(Duration::from_millis(50));
        state.cancel_park_timer();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!core.is_dead(), "a cancelled timer never fires");
    }

    #[tokio::test]
    async fn direct_tcp_leg_sets_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker = listener.local_addr().unwrap();
        let params = AgentParams {
            transport: Transport::Tls { broker, host: None },
            server_name: "127.0.0.1".into(),
            pin: [0; 32],
            agent_id: "a".into(),
            token: Zeroizing::new(String::new()),
            cdp: "127.0.0.1:9".parse().unwrap(),
            devtools: None,
            proxy: None,
            proxy_creds: None,
            outer_roots: None,
        };
        let tcp = tcp_leg(&params, &mut Vec::new(), Target::Addr(broker, None))
            .await
            .unwrap();
        assert!(tcp.nodelay().unwrap());
    }
}
