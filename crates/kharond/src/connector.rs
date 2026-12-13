//! Broker accept loop for the agent connector (path B, REQ-ARCH-002).
//!
//! Agents dial `[connector].listen` over TLS, present a tunnel credential
//! (`kh_tunnel_...`, not an agent API token), and then the broker opens
//! CDP streams on that session. A failed credential never reaches the
//! mux. A new session for the same agent replaces the previous one.
//!
//! A Connect (#235) presents its connector access token (`kh_at_`)
//! instead, under its `c-…` id. The hello is dispatched on the token's
//! prefix before any Argon2id permit: `kh_at_` is a hash lookup through
//! [`ConnectTokens`], `kh_rt_` is refused outright. Such a session ends
//! when its token expires.
//!
//! At most [`ARGON2_CONCURRENCY`] Argon2id evaluations run at once, counted
//! across both transports, and each socket has one absolute pre-auth
//! deadline (#219): [`WS_PREAUTH_DEADLINE`] from its slot on the WebSocket
//! path, [`RAW_PREAUTH_DEADLINE`] from accept on the raw one.
//!
//! Framing, the pin, and reconnect live in `kharon-connector` so a review
//! of OQ-14 can change them in one place.
//!
//! Each accepted session is logged on attach (after `AUTH_OK`) and on
//! detach, with the agent id, peer address and the negotiated wire
//! version (`wire=v1|v2`, #436) and never the credential
//! (#150). These are log lines, not audit entries: the audit chain records
//! requests, grants, fills and owner actions (SPEC §7, REQ-AUD-003), and a
//! transport attach changes none of them. Two connector events are audit
//! entries (#199), best effort and rate-limited per agent: a refused
//! credential for a configured agent (`connector_auth_fail`) and a session
//! that evicts a live one (`connector_replaced`).

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use kharon_connector::{
    AUTH_OK, AUTH_PROTOCOL, AUTH_UNAUTHORIZED, AnyClientHello, BrokerSession, GRACE_WINDOW, MuxIo,
    SESSION_TOKEN_BYTES, SessionEnd, WIRE_VERSION_V2, WS_PREAUTH_SLOTS,
    read_client_hello_any_reporting, spawn_broker, spawn_broker_v2, write_server_hello,
    write_server_hello_v2,
};
pub use kharon_connector::{
    AgentParams, ClientError, connect_pinned, pin_of_der, run_agent_once, server_config_from_pem,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::api::token::TokenStore;
use crate::audit::{Entry, Event};

mod ws;
pub use crate::audit::SessionTransport;
pub use ws::WsEntry;

/// A connector session event, reported once per occurrence (#150).
///
/// None of the variants carries credential material. `Display` renders the
/// log line without the `kharond: ` prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorEvent {
    /// The tunnel credential was accepted and `AUTH_OK` was sent. `peer` is
    /// the TCP peer, which is the proxy when the agent dials through one.
    Attached {
        agent_id: String,
        transport: SessionTransport,
        peer: SocketAddr,
        /// The wire version the session negotiated — the version the
        /// broker selected for the hello's offer, after any downgrade
        /// to v1 (#436, REQ-ARCH-006). Never the offered/max version.
        wire_version: u8,
    },
    /// An attached session ended. `replaced` is true when a newer session
    /// for the same agent superseded it.
    Detached {
        agent_id: String,
        transport: SessionTransport,
        peer: SocketAddr,
        secs: u64,
        replaced: bool,
        /// Why it ended (#430): `replaced`, `credential_expired`,
        /// `broker_stopping`, `grace_expired after <why>` (a v2 session
        /// parked by a drop and never resumed), or the mux's own reason
        /// (`idle timeout`, `read error`, `closed by peer`, ...). A
        /// fixed word, never peer data.
        end: &'static str,
    },
    /// The tunnel credential was refused. The claimed agent id is not
    /// reported: it is unauthenticated input.
    Refused { peer: SocketAddr },
    /// The Argon2id check did not start before the pre-auth deadline. No
    /// credential was refused.
    Busy { peer: SocketAddr },
}

impl fmt::Display for ConnectorEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Attached {
                agent_id,
                transport,
                peer,
                wire_version,
            } => {
                write!(
                    f,
                    "agent connector attached: agent={agent_id} transport={transport} peer={peer} wire=v{wire_version}"
                )
            }
            Self::Detached {
                agent_id,
                transport,
                peer,
                secs,
                replaced,
                end,
            } => {
                write!(
                    f,
                    "agent connector detached: agent={agent_id} transport={transport} peer={peer} after={secs}s end={end}"
                )?;
                if *replaced {
                    f.write_str(" (replaced by a new session)")?;
                }
                Ok(())
            }
            Self::Refused { .. } => f.write_str("agent connector refused a credential"),
            Self::Busy { .. } => {
                f.write_str("agent connector busy: credential check did not start in time")
            }
        }
    }
}

/// Where connector events go. The default prints them to stderr.
pub type EventSink = Arc<dyn Fn(&ConnectorEvent) + Send + Sync>;

fn stderr_sink() -> EventSink {
    Arc::new(|event| eprintln!("kharond: {event}"))
}

/// Where the connector's audit entries go (#199): the broker's audit
/// append. Best effort: an `Err` is logged and changes nothing else.
pub type ConnectorAudit = Arc<dyn Fn(Entry) -> Result<(), ()> + Send + Sync>;

/// The hello prefix of a Connect access token (#235 D2).
pub const ACCESS_PREFIX: &str = "kh_at_";
/// The hello prefix of a Connect refresh token, refused with no lookup.
pub const REFRESH_PREFIX: &str = "kh_rt_";

/// What the OAuth store says about a `kh_at_` value presented in a hello
/// (#235 D4). Facts only; the hub applies D4's check order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectAccess {
    /// No live access token for the value: unknown, not an access token,
    /// expired, revoked, or its Connect has ended.
    Unknown,
    /// A live access token.
    Live {
        /// The Connect identity (`c-…`) the token belongs to.
        identity: String,
        /// The token's audience is `connector` (not `/mcp`).
        connector_audience: bool,
        /// The token carries `kharon:connector`.
        connector_scope: bool,
        /// The record's expiry, Unix seconds. The session ends then.
        expires_at: u64,
        /// SHA-256 hex of the presented value: the record's key at
        /// rest. A session the hello admits is bound to this record
        /// (#235 D5) — it is live only while the record is.
        token_hash: String,
    },
}

/// The Connect side of the hello (#235 slice 5): looks up `kh_at_`
/// values by hash. Never an Argon2id permit. The OAuth store implements
/// it; tests can inject their own.
pub trait ConnectTokens: Send + Sync {
    /// Check `presented` at `now` (Unix seconds).
    fn access(&self, presented: &str, now: u64) -> ConnectAccess;
    /// Whether the record `token_hash` names (SHA-256 hex of the
    /// presented value) is still a live connector access token at
    /// `now`: not revoked, not expired, its Connect not ended. A
    /// session bound to that record is live only while this holds
    /// (#235 D5: a grace retry revoking the superseded access token,
    /// or an `/oauth/revoke` of it, ends the session at once, not at
    /// the record's `expires_at`).
    fn access_live(&self, token_hash: &str, now: u64) -> bool;
    /// Whether `agent_id` is a Connect identity the store knows, ended
    /// ones included (the audit's "auditable id" rule).
    fn is_connect(&self, agent_id: &str) -> bool;
}

/// Live connector sessions, read by the broker (#235 slice 6): the
/// `require_browser` check (REQ-OAU-007) and the Connections page.
/// The hub implements it; without a hub the broker is built without
/// one and every Connect answers `no_browser`, as in phase 1.
pub trait ConnectorSessions: Send + Sync {
    /// When `agent_id`'s live, unexpired connector session attached
    /// (Unix seconds), or `None` when there is none. A session past
    /// its token's expiry, or bound to a token record that has since
    /// been revoked, is not live.
    fn session_since(&self, agent_id: &str) -> Option<u64>;

    /// The wire version `agent_id`'s live, unexpired connector
    /// session negotiated (#436), or `None` when there is none.
    /// Default: unknown (test doubles predate the report).
    fn session_wire_version(&self, agent_id: &str) -> Option<u8> {
        let _ = agent_id;
        None
    }
}

/// Why a hello was refused: the `detail_code` of its
/// `connector_auth_fail` entry, in D4's check order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailDetail {
    /// No live credential for the presented value. Every tunnel refusal.
    Unauthorized,
    /// A live access token whose audience is not `connector`.
    Audience,
    /// A connector token presented under another agent id.
    Identity,
    /// A connector token without `kharon:connector`.
    Scope,
}

impl AuthFailDetail {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Audience => "audience",
            Self::Identity => "identity",
            Self::Scope => "scope",
        }
    }
}

/// Unix seconds now.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Argon2id evaluations allowed at once, across both transports (#219).
pub const ARGON2_CONCURRENCY: usize = 2;
/// Pre-auth time of a WebSocket socket, from its slot to the start of the
/// Argon2id check. A hash already running is bounded by its parameters.
pub const WS_PREAUTH_DEADLINE: Duration = Duration::from_secs(10);
/// Pre-auth time of a raw socket, from accept to the start of the Argon2id
/// check: the old 10 s TLS plus 5 s hello maximum.
pub const RAW_PREAUTH_DEADLINE: Duration = Duration::from_secs(15);

/// The bound on a server-hello write that only tells a refused or
/// malformed peer why it is being closed. A refusal's closing answer gets
/// at most this long after the slot is freed. The `AUTH_PROTOCOL` write
/// happens while the pre-auth slot is still held, so it also stops at the
/// socket's deadline (whichever is earlier); the `AUTH_UNAUTHORIZED` write
/// comes after the slot is released and has this bound alone (#220).
const TRAILING_HELLO_WRITE: Duration = Duration::from_secs(1);

/// Accepted connector sessions, keyed by agent id.
pub struct Hub {
    tokens: TokenStore,
    sessions: std::sync::Mutex<HashMap<String, Live>>,
    changed: Notify,
    auth: Arc<Semaphore>,
    /// Pre-auth budget of the WebSocket path, separate from `auth` (#199).
    ws_auth: Arc<Semaphore>,
    /// Argon2id evaluations at once, shared by both transports (#219). A
    /// permit moves into the blocking task, so it is held for as long as
    /// the hash runs, whatever happens to the connection.
    argon: Arc<Semaphore>,
    /// WebSocket connections refused after the ClientHello gate, since the
    /// last per-minute line: the inner TLS handshake failed or timed out
    /// (`tls`), and the hello was malformed, timed out, carried a refused
    /// credential, or waited out the deadline for an Argon2id permit
    /// (`auth`). Counted, never reported per event (#199).
    ws_refused_tls: AtomicU64,
    ws_refused_auth: AtomicU64,
    next: AtomicU64,
    events: EventSink,
    /// Audit sink; unset means the connector writes no audit entries.
    audit: OnceLock<ConnectorAudit>,
    /// The Connect token lookup (`[oauth]`); unset means every `kh_at_`
    /// hello is refused, still without an Argon2id permit.
    connect: OnceLock<Arc<dyn ConnectTokens>>,
    /// Per-agent rate-limit windows for the two audit events.
    limits: std::sync::Mutex<Limits>,
}

/// Length of one audit rate-limit window.
const AUDIT_WINDOW: Duration = Duration::from_secs(60);

/// One (event kind, agent) window: when it opened and how many events it
/// has swallowed since its entry was written.
struct Window {
    start: Instant,
    pending: u64,
}

/// Rate-limit state of the two connector audit events. Keyed by configured
/// agent id only, so a peer cannot grow it.
#[derive(Default)]
struct Limits {
    auth_fail: HashMap<String, Window>,
    replaced: HashMap<String, Window>,
}

/// `Some(suppressed)` when an entry is due for `agent` at `now`: the
/// first event ever, or the first after the window expired. Otherwise the
/// event is only counted.
fn admit(windows: &mut HashMap<String, Window>, agent: &str, now: Instant) -> Option<u64> {
    match windows.get_mut(agent) {
        None => {
            windows.insert(
                agent.to_owned(),
                Window {
                    start: now,
                    pending: 0,
                },
            );
            Some(0)
        }
        Some(w) if now.duration_since(w.start) >= AUDIT_WINDOW => {
            let suppressed = std::mem::take(&mut w.pending);
            w.start = now;
            Some(suppressed)
        }
        Some(w) => {
            w.pending = w.pending.saturating_add(1);
            None
        }
    }
}

/// Remove every window `expired` selects from `windows`, pushing a summary
/// entry onto `out` for each one that has a pending count.
fn drain_windows(
    windows: &mut HashMap<String, Window>,
    event: Event,
    out: &mut Vec<Entry>,
    expired: impl Fn(&Window) -> bool,
) {
    windows.retain(|agent, w| {
        if !expired(w) {
            return true;
        }
        if w.pending > 0 {
            out.push(
                Entry::new(event.clone())
                    .agent_id(agent.as_str())
                    .suppressed(w.pending)
                    .result("suppressed_only"),
            );
        }
        false
    });
}

struct Live {
    id: u64,
    session: BrokerSession,
    /// Set when a newer session for the same agent evicts this one.
    replaced: Arc<AtomicBool>,
    /// When this session was registered.
    since: Instant,
    /// [`Self::since`] as Unix seconds, for the Connections page.
    since_unix: u64,
    /// Unix seconds the authenticating token expires (#235 D5); `None`
    /// for a tunnel credential, which does not expire.
    expires_at: Option<u64>,
    /// The record a Connect session is bound to (#235 D5): SHA-256
    /// hex of the access token that authenticated the hello. `None`
    /// for a tunnel credential, which no record revocation can end.
    token_hash: Option<String>,
    /// The wire version the session speaks (REQ-ARCH-006).
    wire_version: u8,
    /// v2 only: SHA-256 hex of the session (resume) token the current
    /// server hello issued. Rotated on every attach; the plaintext is
    /// never stored. `None` on a v1 session.
    resume_hash: Option<String>,
    /// v2 only: while the core is parked, when its grace window ends.
    /// `None` while a transport is attached.
    parked_deadline: Option<Instant>,
    /// The carrier the current attach arrived on. Updated on every
    /// attach — a resume can arrive on the other carrier (WS↔TLS) —
    /// so a later detach is reported for the transport the session is
    /// actually on, not the one it first attached with.
    transport: SessionTransport,
}

/// A resume claimed under the Hub lock (see [`Hub::claim_resume`]):
/// the reserved session plus the state [`Hub::unclaim_resume`]
/// restores if the server hello carrying the claim's `resumed` flag
/// never reaches the agent.
pub struct ResumeClaim {
    session: BrokerSession,
    id: u64,
    since: Instant,
    replaced: Arc<AtomicBool>,
    /// The resume-token hash the claim consumed (the presented one).
    prev_hash: Option<String>,
    /// The parked deadline the claim cleared (`None`: the claim was a
    /// takeover of a still-attached session).
    prev_deadline: Option<Instant>,
    /// The resume-token hash the claim rotated to.
    new_hash: Option<String>,
}

/// SHA-256 of `bytes`, lowercase hex — the shape token records use.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

impl Live {
    /// Unexpired at `now` (Unix seconds): a session past its token's
    /// expiry is absent even before its timer runs. No grace.
    fn current(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|exp| now < exp)
    }
}

impl Hub {
    /// `tokens` holds only connector hashes (`kh_tunnel_` prefix). Session
    /// events are logged to stderr.
    pub fn new(tokens: TokenStore) -> Self {
        Self::with_events(tokens, stderr_sink())
    }

    /// Like [`Hub::new`], with session events sent to `events`.
    pub fn with_events(tokens: TokenStore, events: EventSink) -> Self {
        Self {
            tokens,
            sessions: std::sync::Mutex::new(HashMap::new()),
            changed: Notify::new(),
            auth: Arc::new(Semaphore::new(4)),
            ws_auth: Arc::new(Semaphore::new(WS_PREAUTH_SLOTS)),
            argon: Arc::new(Semaphore::new(ARGON2_CONCURRENCY)),
            ws_refused_tls: AtomicU64::new(0),
            ws_refused_auth: AtomicU64::new(0),
            next: AtomicU64::new(1),
            events,
            audit: OnceLock::new(),
            connect: OnceLock::new(),
            limits: std::sync::Mutex::new(Limits::default()),
        }
    }

    /// Accept Connect access tokens in the hello, checked by `tokens`
    /// (#235 slice 5). Set once; a later call is ignored.
    pub fn set_connect_tokens(&self, tokens: Arc<dyn ConnectTokens>) {
        let _ = self.connect.set(tokens);
    }

    /// Whether `agent_id` may hold a session: a configured agent, or a
    /// Connect identity the store knows.
    fn is_known_agent(&self, agent_id: &str) -> bool {
        self.tokens.agents().any(|id| id == agent_id)
            || self.connect.get().is_some_and(|c| c.is_connect(agent_id))
    }

    /// Send the connector's audit entries to `sink` (the broker's audit
    /// append). Set once; a later call is ignored.
    pub fn set_audit(&self, sink: ConnectorAudit) {
        let _ = self.audit.set(sink);
    }

    /// Append `entry` through the sink, if one is set. The sink runs
    /// synchronously on the calling connection task; the per-agent
    /// per-minute limiter bounds how often. Best effort: a
    /// failure prints a fixed line (no detail) and changes nothing. Never
    /// call this with a `Hub` lock held.
    fn emit(&self, entry: Entry) {
        if let Some(sink) = self.audit.get()
            && sink(entry).is_err()
        {
            eprintln!("kharond: connector audit append failed");
        }
    }

    /// Audit a refused hello that claimed `claimed` (#199), with detail
    /// `unauthorized`. See [`Hub::audit_auth_fail_with`].
    pub fn audit_auth_fail(&self, claimed: &str, transport: SessionTransport) {
        self.audit_auth_fail_with(claimed, transport, AuthFailDetail::Unauthorized);
    }

    /// Audit a refused hello that claimed `claimed` (#199, #235). Written
    /// only when `claimed` is a configured agent or a Connect identity in
    /// the store (ended ones included), at most one entry per id per 60 s
    /// whatever the detail; unknown ids and junk are not audited. A
    /// malformed hello carries no attributable agent id and never gets
    /// here. The token is never part of the entry.
    pub fn audit_auth_fail_with(
        &self,
        claimed: &str,
        transport: SessionTransport,
        detail: AuthFailDetail,
    ) {
        if !self.is_known_agent(claimed) {
            return;
        }
        let due = {
            let mut limits = self.limits.lock().unwrap_or_else(|p| p.into_inner());
            admit(&mut limits.auth_fail, claimed, Instant::now())
        };
        if let Some(suppressed) = due {
            self.emit(
                Entry::new(Event::ConnectorAuthFail)
                    .agent_id(claimed)
                    .transport(transport)
                    .detail_code(detail.as_str())
                    .suppressed(suppressed),
            );
        }
    }

    /// Write the counts the rate limiter swallowed (#219). For every window
    /// older than [`AUDIT_WINDOW`] at `now`, a summary entry when anything
    /// is pending; the window is then dropped, so the agent's next event
    /// writes at once. Without this a burst followed by silence would never
    /// reach the log. The sink runs after the `limits` lock is released.
    pub fn flush_audit(&self, now: Instant) {
        self.flush_where(|w| now.saturating_duration_since(w.start) >= AUDIT_WINDOW);
    }

    /// Shutdown: a summary entry for every window with a pending count,
    /// open or not, then forget all windows (#219).
    pub fn flush_audit_all(&self) {
        self.flush_where(|_| true);
    }

    /// Drain the windows `expired` selects under the lock, then write the
    /// summaries with it released.
    fn flush_where(&self, expired: impl Fn(&Window) -> bool) {
        let mut out = Vec::new();
        {
            let mut limits = self.limits.lock().unwrap_or_else(|p| p.into_inner());
            let Limits {
                auth_fail,
                replaced,
            } = &mut *limits;
            drain_windows(auth_fail, Event::ConnectorAuthFail, &mut out, &expired);
            drain_windows(replaced, Event::ConnectorReplaced, &mut out, &expired);
        }
        for entry in out {
            self.emit(entry);
        }
    }

    /// WebSocket sockets that are past the upgrade but have not finished
    /// the Argon2id check. At most [`WS_PREAUTH_SLOTS`].
    pub fn ws_preauth_in_flight(&self) -> usize {
        WS_PREAUTH_SLOTS.saturating_sub(self.ws_auth.available_permits())
    }

    /// Argon2id evaluations running now, across both transports. At most
    /// [`ARGON2_CONCURRENCY`].
    pub fn argon_in_flight(&self) -> usize {
        ARGON2_CONCURRENCY.saturating_sub(self.argon.available_permits())
    }

    fn report(&self, event: ConnectorEvent) {
        (self.events)(&event);
    }

    /// Whether `live` is a live session at `now` (Unix seconds):
    /// unexpired, and — for a Connect session — its token record is
    /// still live in the store (#235 D5). The record half is what
    /// ends a session whose access token was revoked out from under
    /// it (a refresh grace retry, `/oauth/revoke`) while its socket
    /// is still open.
    fn live_now(&self, live: &Live, now: u64) -> bool {
        if !live.current(now) {
            return false;
        }
        match &live.token_hash {
            None => true,
            Some(hash) => self
                .connect
                .get()
                .is_some_and(|connect| connect.access_live(hash, now)),
        }
    }

    /// Whether `agent_id` has a live authenticated session with a
    /// transport attached. A session past its token's expiry is not
    /// one, even before its timer runs; a parked v2 session (REQ-ARCH-006)
    /// reads as absent here — it exists, but nothing can use it until
    /// it resumes.
    pub fn is_connected(&self, agent_id: &str) -> bool {
        let now = unix_now();
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent_id)
            .is_some_and(|live| self.live_now(live, now) && live.session.transport_up())
    }

    /// When `agent_id`'s live session attached (Unix seconds), or
    /// `None` when it has none. The Connections page's "since when"
    /// (#235 slice 6); the same liveness as [`Self::is_connected`].
    pub fn session_since(&self, agent_id: &str) -> Option<u64> {
        let now = unix_now();
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent_id)
            .filter(|live| self.live_now(live, now))
            .map(|live| live.since_unix)
    }

    /// The wire version `agent_id`'s live session negotiated (#436),
    /// or `None` when it has none. The same liveness as
    /// [`Self::session_since`].
    pub fn session_wire_version(&self, agent_id: &str) -> Option<u8> {
        let now = unix_now();
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent_id)
            .filter(|live| self.live_now(live, now))
            .map(|live| live.wire_version)
    }

    /// Drop `agent_id`'s session, if any. The agent is expected to redial.
    pub fn disconnect(&self, agent_id: &str) {
        if let Some(live) = self
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(agent_id)
        {
            live.session.shutdown();
            self.changed.notify_waiters();
        }
    }

    /// Open one CDP stream for `agent_id`, waiting until a session exists.
    /// Dial failures are returned; a missing session waits (the caller's
    /// connect budget is the timeout).
    pub async fn open_stream(&self, agent_id: &str) -> Result<MuxIo, kharon_connector::OpenError> {
        if !self.is_known_agent(agent_id) {
            return Err(kharon_connector::OpenError::Closed);
        }
        loop {
            let notified = self.changed.notified();
            if let Some(session) = self.session(agent_id) {
                match session.open_stream().await {
                    Ok(io) => return Ok(io),
                    Err(e @ kharon_connector::OpenError::DialFailed)
                    | Err(e @ kharon_connector::OpenError::TooManyStreams) => return Err(e),
                    Err(kharon_connector::OpenError::Closed) => {}
                }
            }
            notified.await;
        }
    }

    fn session(&self, agent_id: &str) -> Option<BrokerSession> {
        let now = unix_now();
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent_id)
            .filter(|live| self.live_now(live, now) && live.session.transport_up())
            .map(|live| live.session.clone())
    }

    /// The checks a resume must pass against a parked (or, for a
    /// takeover, still-attached) v2 session, in order: it is a v2
    /// session, the presenting attach authenticated with the *same*
    /// credential binding (same Connect record / expiry; tunnel
    /// credentials bind by agent id alone), the session core is not
    /// dead (a claim must never promise a core whose serve task is
    /// already on its way out), the session is still live
    /// under the [`Hub::live_now`] rule, its grace window has not run
    /// out, and the presented token's hash is the current one.
    fn resume_ok(
        &self,
        live: &Live,
        presented_hash: &str,
        expires_at: Option<u64>,
        cred_token_hash: Option<&str>,
        now_unix: u64,
        now: Instant,
    ) -> bool {
        live.wire_version == WIRE_VERSION_V2
            && !live.session.is_dead()
            && live.expires_at == expires_at
            && live.token_hash.as_deref() == cred_token_hash
            && self.live_now(live, now_unix)
            && live.parked_deadline.is_none_or(|d| now < d)
            && live.resume_hash.as_deref().is_some_and(|current| {
                // Constant-time on the digest bytes, like the rest of
                // the codebase's token handling. (The values compared
                // are SHA-256 hex of the tokens, never the tokens.)
                bool::from(presented_hash.as_bytes().ct_eq(current.as_bytes()))
            })
    }

    /// Whether a v2 attach presenting `presented_hash` would resume
    /// `agent`'s session. Read-only probe (tests, diagnostics); the
    /// hello's `resumed` flag is NOT set from this — it is set from
    /// the authoritative claim, [`Hub::claim_resume`], taken under
    /// the Hub lock before the hello is written.
    pub fn resume_check(
        &self,
        agent: &str,
        presented_hash: &str,
        expires_at: Option<u64>,
        cred_token_hash: Option<&str>,
    ) -> bool {
        let map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        match map.get(agent) {
            Some(live) => self.resume_ok(
                live,
                presented_hash,
                expires_at,
                cred_token_hash,
                unix_now(),
                Instant::now(),
            ),
            None => false,
        }
    }

    /// Claim `agent`'s parked v2 session for a resume, under the Hub
    /// lock, *before* the server hello is written: the presented token
    /// is consumed (its hash rotated to `new_hash`), the parked mark
    /// is cleared (the core is reserved), and the carrier is recorded.
    /// The hello's `resumed` flag is set from this claim's success, so
    /// it can never promise a resume the serve path then refuses —
    /// there is no second, later check to race grace expiry or
    /// another attach. Returns the session, its `Live` id, its
    /// original attach time and its replaced flag — the session's
    /// identity and "session since" survive a resume (REQ-ARCH-006) —
    /// plus what [`Hub::unclaim_resume`] needs to re-park the claim
    /// if the hello write fails. `None` when any check in
    /// [`Hub::resume_ok`] fails; the caller then starts a normal new
    /// session, whose insert destroys the parked state.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_resume(
        &self,
        agent: &str,
        presented_hash: &str,
        expires_at: Option<u64>,
        cred_token_hash: Option<&str>,
        new_hash: Option<String>,
        transport: SessionTransport,
    ) -> Option<ResumeClaim> {
        let out = {
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let live = map.get_mut(agent)?;
            if !self.resume_ok(
                live,
                presented_hash,
                expires_at,
                cred_token_hash,
                unix_now(),
                Instant::now(),
            ) {
                return None;
            }
            let prev_deadline = live.parked_deadline;
            live.resume_hash = new_hash.clone();
            live.parked_deadline = None;
            live.transport = transport;
            ResumeClaim {
                session: live.session.clone(),
                id: live.id,
                since: live.since,
                replaced: Arc::clone(&live.replaced),
                prev_hash: Some(presented_hash.to_owned()),
                prev_deadline,
                new_hash,
            }
        };
        self.changed.notify_waiters();
        Some(out)
    }

    /// Undo a [`Hub::claim_resume`] whose server hello never reached
    /// the agent: restore the presented token's hash (the agent still
    /// holds only that token, so its retry must be able to resume)
    /// and the parked deadline the claim cleared. A no-op when the
    /// entry has moved on (a newer attach rotated the hash again, or
    /// the session was replaced).
    pub fn unclaim_resume(&self, agent: &str, claim: &ResumeClaim) {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(live) = map.get_mut(agent)
            && live.id == claim.id
            && live.resume_hash == claim.new_hash
        {
            live.resume_hash = claim.prev_hash.clone();
            live.parked_deadline = claim.prev_deadline;
        }
        drop(map);
        self.changed.notify_waiters();
    }

    /// [`Hub::claim_resume`] without the re-park bookkeeping (the
    /// shape the Hub's own tests use).
    #[allow(clippy::too_many_arguments)]
    pub fn resume_attach(
        &self,
        agent: &str,
        presented_hash: &str,
        expires_at: Option<u64>,
        cred_token_hash: Option<&str>,
        new_hash: Option<String>,
        transport: SessionTransport,
    ) -> Option<(BrokerSession, u64, Instant, Arc<AtomicBool>)> {
        self.claim_resume(
            agent,
            presented_hash,
            expires_at,
            cred_token_hash,
            new_hash,
            transport,
        )
        .map(|c| (c.session, c.id, c.since, c.replaced))
    }

    /// The parked deadline currently recorded for `agent`'s session
    /// `id`, if it is parked. Serve tasks sync their local grace state
    /// from this: a claim (or a re-park after a failed hello) changes
    /// the Hub's record under them.
    pub fn parked_deadline_of(&self, agent: &str, id: u64) -> Option<Instant> {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent)
            .filter(|live| live.id == id)
            .and_then(|live| live.parked_deadline)
    }

    /// Whether session `id` is *still* parked with deadline `deadline`
    /// and that deadline has passed — re-checked under the lock at
    /// grace expiry, so a resume claimed at `deadline − ε` (which
    /// clears or replaces the parked mark) is never torn down by the
    /// old serve task's stale timer.
    pub fn parked_still_expired(&self, agent: &str, id: u64, deadline: Instant) -> bool {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent)
            .is_some_and(|live| {
                live.id == id
                    && live.parked_deadline == Some(deadline)
                    && Instant::now() >= deadline
            })
    }

    /// The carrier session `id` currently records (see
    /// [`Live::transport`]).
    pub fn transport_of(&self, agent: &str, id: u64) -> Option<SessionTransport> {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(agent)
            .filter(|live| live.id == id)
            .map(|live| live.transport)
    }

    /// Mark `agent`'s session `id` parked until `deadline` (the serve
    /// task observed its transport detach). Parked sessions are absent
    /// to [`Hub::session`] and [`Hub::is_connected`].
    pub fn mark_parked(&self, agent: &str, id: u64, deadline: Instant) {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(live) = map.get_mut(agent)
            && live.id == id
        {
            live.parked_deadline = Some(deadline);
        }
        drop(map);
        self.changed.notify_waiters();
    }

    /// Clear `agent`'s parked mark (a transport attached again).
    pub fn mark_attached(&self, agent: &str, id: u64) {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(live) = map.get_mut(agent)
            && live.id == id
        {
            live.parked_deadline = None;
        }
        drop(map);
        self.changed.notify_waiters();
    }

    /// Register `session` for `agent`, evicting (and flagging as replaced)
    /// any older session. Returns the new session's id and its flag.
    /// `transport` is the new session's; an eviction is audited with it
    /// (`connector_replaced`, #199) after the sessions lock is released.
    #[allow(clippy::too_many_arguments)]
    fn insert(
        &self,
        agent: String,
        session: BrokerSession,
        transport: SessionTransport,
        expires_at: Option<u64>,
        token_hash: Option<String>,
        wire_version: u8,
        resume_hash: Option<String>,
    ) -> (u64, Arc<AtomicBool>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let replaced = Arc::new(AtomicBool::new(false));
        let now = Instant::now();
        let live = Live {
            id,
            session,
            replaced: Arc::clone(&replaced),
            since: now,
            since_unix: unix_now(),
            expires_at,
            token_hash,
            wire_version,
            resume_hash,
            parked_deadline: None,
            transport,
        };
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let old_age = map.insert(agent.clone(), live).map(|old| {
            old.replaced.store(true, Ordering::SeqCst);
            old.session.shutdown();
            now.duration_since(old.since).as_secs()
        });
        drop(map);
        self.changed.notify_waiters();
        if let Some(old_secs) = old_age {
            let due = {
                let mut limits = self.limits.lock().unwrap_or_else(|p| p.into_inner());
                admit(&mut limits.replaced, &agent, now)
            };
            if let Some(suppressed) = due {
                self.emit(
                    Entry::new(Event::ConnectorReplaced)
                        .agent_id(agent)
                        .transport(transport)
                        .old_session_secs(old_secs)
                        .suppressed(suppressed),
                );
            }
        }
        (id, replaced)
    }

    /// The Connect half of the hello's prefix dispatch (#235 D2, D4).
    /// `None`: not a Connect token, so the tunnel path (Argon2id) decides.
    /// Otherwise the token's expiry and record hash on success, or why
    /// it was refused, in D4's order. Never touches the sessions map,
    /// so a refusal evicts nobody.
    pub(crate) fn check_connect(
        &self,
        claimed: &str,
        token: &str,
        now: u64,
    ) -> Option<Result<(u64, String), AuthFailDetail>> {
        if token.starts_with(REFRESH_PREFIX) {
            return Some(Err(AuthFailDetail::Unauthorized));
        }
        if !token.starts_with(ACCESS_PREFIX) {
            return None;
        }
        let Some(connect) = self.connect.get() else {
            return Some(Err(AuthFailDetail::Unauthorized));
        };
        Some(match connect.access(token, now) {
            ConnectAccess::Unknown => Err(AuthFailDetail::Unauthorized),
            ConnectAccess::Live {
                connector_audience: false,
                ..
            } => Err(AuthFailDetail::Audience),
            ConnectAccess::Live { identity, .. } if identity != claimed => {
                Err(AuthFailDetail::Identity)
            }
            ConnectAccess::Live {
                connector_scope: false,
                ..
            } => Err(AuthFailDetail::Scope),
            ConnectAccess::Live {
                expires_at,
                token_hash,
                ..
            } => Ok((expires_at, token_hash)),
        })
    }

    /// Remove `agent`'s session when it is still the one registered
    /// under `id`. Returns whether it removed anything — a serve task
    /// reports the detach only when its own removal landed, so a
    /// superseded task (takeover) stays silent.
    fn remove_if(&self, agent: &str, id: u64) -> bool {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if map.get(agent).is_some_and(|live| live.id == id) {
            map.remove(agent);
            drop(map);
            self.changed.notify_waiters();
            true
        } else {
            false
        }
    }
}

impl ConnectorSessions for Hub {
    fn session_since(&self, agent_id: &str) -> Option<u64> {
        self.session_since(agent_id)
    }

    fn session_wire_version(&self, agent_id: &str) -> Option<u8> {
        self.session_wire_version(agent_id)
    }
}

/// Accept connector dials until `listener` fails.
pub async fn accept(listener: TcpListener, tls: Arc<rustls::ServerConfig>, hub: Arc<Hub>) {
    let acceptor = TlsAcceptor::from(tls);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let hub = Arc::clone(&hub);
        tokio::spawn(async move {
            let Ok(permit) = hub.auth.clone().try_acquire_owned() else {
                return;
            };
            let deadline = Instant::now() + RAW_PREAUTH_DEADLINE;
            authenticate_and_serve(
                tcp,
                peer,
                SessionTransport::Tls,
                acceptor,
                hub,
                deadline,
                permit,
                None,
            )
            .await;
        });
    }
}

/// Resolves when `stop` flips to true. Never resolves without a `stop`
/// (or once its sender is gone).
async fn stopped(stop: &mut Option<watch::Receiver<bool>>) {
    if let Some(rx) = stop
        && rx.wait_for(|v| *v).await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
}

/// A successfully authenticated socket, ready to serve. The credential
/// check ran in full, whatever the version (REQ-ARCH-006: a resume
/// token never authenticates by itself).
struct Authed<S> {
    tls: tokio_rustls::server::TlsStream<S>,
    agent_id: String,
    /// Connect expiry of the credential (tunnel credentials: `None`).
    expires_at: Option<u64>,
    /// Connect record hash of the credential (tunnel: `None`).
    token_hash: Option<String>,
    /// The wire version the hello offered and the broker selected.
    version: u8,
    /// SHA-256 hex of the resume token the hello presented (v2 only).
    resume_presented: Option<String>,
    /// The session token this attach issues (v2 only): plaintext, for
    /// the server hello. The Hub stores only its hash. Zeroized on
    /// drop, like every other session-token copy.
    issued_token: Option<Zeroizing<Vec<u8>>>,
    /// The resume claimed under the Hub lock before the server hello
    /// was written (v2 only, when the presented token resumed). The
    /// serve path attaches to exactly this core — it does not
    /// re-check, so the hello's `resumed` flag cannot be a promise
    /// the serve path then breaks.
    claim: Option<ResumeClaim>,
}

/// What a written `AUTH_OK` established: see [`Authed`].
struct OkInfo {
    resume_presented: Option<String>,
    issued_token: Option<Zeroizing<Vec<u8>>>,
    claim: Option<ResumeClaim>,
}

/// Answer `AUTH_OK` for the hello's version. On v2 that means issuing
/// a fresh session token and — first, under the Hub lock — claiming
/// the resume the presented token asks for, so the `resumed` flag in
/// the hello is set from the claim itself. If the hello write fails
/// after a claim, the claim is undone (re-parked) before returning.
async fn write_ok<S>(
    tls: &mut tokio_rustls::server::TlsStream<S>,
    hub: &Hub,
    hello: &AnyClientHello,
    expires_at: Option<u64>,
    token_hash: Option<String>,
    transport: SessionTransport,
) -> Option<OkInfo>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if hello.version() != WIRE_VERSION_V2 {
        if write_server_hello(tls, AUTH_OK).await.is_err() {
            return None;
        }
        return Some(OkInfo {
            resume_presented: None,
            issued_token: None,
            claim: None,
        });
    }
    let mut issued = Zeroizing::new(vec![0u8; SESSION_TOKEN_BYTES]);
    rand::thread_rng().fill_bytes(&mut issued);
    let presented = hello.resume().map(sha256_hex);
    let claim = presented.as_ref().and_then(|ph| {
        hub.claim_resume(
            hello.agent_id(),
            ph,
            expires_at,
            token_hash.as_deref(),
            Some(sha256_hex(&issued)),
            transport,
        )
    });
    let resumed = claim.is_some();
    if write_server_hello_v2(tls, AUTH_OK, Some(&issued), resumed)
        .await
        .is_err()
    {
        if let Some(claim) = &claim {
            hub.unclaim_resume(hello.agent_id(), claim);
        }
        return None;
    }
    Some(OkInfo {
        resume_presented: presented,
        issued_token: Some(issued),
        claim,
    })
}

/// The pre-auth half: inner TLS, hello, Argon2id. All of it, up to the
/// start of the hash, must finish by `deadline`. `permit` (the pre-auth
/// slot) is dropped as soon as the Argon2id result is known.
async fn authenticate<S>(
    stream: S,
    peer: SocketAddr,
    transport: SessionTransport,
    acceptor: TlsAcceptor,
    hub: &Arc<Hub>,
    deadline: Instant,
    permit: OwnedSemaphorePermit,
) -> Option<Authed<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(Ok(mut tls)) = timeout_at(deadline, acceptor.accept(stream)).await else {
        if transport == SessionTransport::Ws {
            hub.ws_refused_tls.fetch_add(1, Ordering::Relaxed);
        }
        return None;
    };
    // REQ-ARCH-006: the version byte is the offer. Dispatch on it
    // before the body parse, so v1 and v2 hellos are both accepted.
    let hello = match timeout_at(deadline, read_client_hello_any_reporting(&mut tls)).await {
        Ok(Ok(hello)) => hello,
        failed => {
            // `Ok(Err(failure))`: the hello could not be read, and the
            // failure reports the offered version when knowable (a
            // truncated hello included). `Err(_)`: the deadline ran
            // out mid-hello — the version byte that may already have
            // arrived is lost with the timed-out future, so the
            // version is unknowable here.
            let offered = match &failed {
                Ok(Err(failure)) => failure.version,
                _ => None,
            };
            if transport == SessionTransport::Ws {
                hub.ws_refused_auth.fetch_add(1, Ordering::Relaxed);
            }
            if failed.is_err() {
                // Deadline mid-hello (Nyx review, PR #432): write NO
                // refusal. Shaping one from `offered = None` would
                // send the v1-shaped `AUTH_PROTOCOL` — the authentic
                // downgrade signal — to a peer whose v2 hello merely
                // stalled past the deadline (its own leg timeout is
                // longer; the clock here started before the TLS
                // handshake). Dropping the connection gives the agent
                // EOF: an ordinary failed dial, retried the same way
                // by v1 and v2 agents alike, with no downgrade and no
                // discarded parked core.
                return None;
            }
            // The slot is still held here, so this write may not outlive
            // the socket's deadline either. Best effort: a write that is
            // ready at once still goes out, and it adds no hold time.
            // The refusal is shaped for the version the peer offered:
            // a v1-shaped `AUTH_PROTOCOL` is a v2 agent's downgrade
            // signal, so a peer known to have offered v2 gets a
            // v2-shaped refusal; the v1 shape is kept for a v1 offer
            // and for a completed read whose version byte never
            // arrived (EOF before byte 5). The deadline case above
            // is the only no-write path.
            let bound = deadline.min(Instant::now() + TRAILING_HELLO_WRITE);
            if offered == Some(WIRE_VERSION_V2) {
                let _ = timeout_at(
                    bound,
                    write_server_hello_v2(&mut tls, AUTH_PROTOCOL, None, false),
                )
                .await;
            } else {
                let _ = timeout_at(bound, write_server_hello(&mut tls, AUTH_PROTOCOL)).await;
            }
            return None;
        }
    };
    let version = hello.version();
    // #235 D2: dispatch on the token's prefix after the hello parses and
    // before any Argon2id permit. A Connect access token is a hash lookup;
    // a refresh token is refused outright. Neither may spend a permit.
    if let Some(verdict) = hub.check_connect(hello.agent_id(), hello.token(), unix_now()) {
        drop(permit);
        return match verdict {
            Ok((expires_at, token_hash)) => {
                let OkInfo {
                    resume_presented,
                    issued_token,
                    claim,
                } = write_ok(
                    &mut tls,
                    hub,
                    &hello,
                    Some(expires_at),
                    Some(token_hash.clone()),
                    transport,
                )
                .await?;
                Some(Authed {
                    tls,
                    agent_id: hello.agent_id().to_owned(),
                    expires_at: Some(expires_at),
                    token_hash: Some(token_hash),
                    version,
                    resume_presented,
                    issued_token,
                    claim,
                })
            }
            Err(detail) => {
                refuse(
                    &mut tls,
                    peer,
                    transport,
                    hub,
                    hello.agent_id(),
                    detail,
                    version,
                )
                .await;
                None
            }
        };
    }
    // At most `ARGON2_CONCURRENCY` evaluations run at once, across both
    // transports. The wait is bounded by the socket's deadline; running out
    // of time here writes no server hello, so a legitimate client sees a
    // disconnect and retries with jitter instead of the 60 s refusal wait.
    let Ok(Ok(argon)) = timeout_at(deadline, hub.argon.clone().acquire_owned()).await else {
        if transport == SessionTransport::Ws {
            hub.ws_refused_auth.fetch_add(1, Ordering::Relaxed);
        } else {
            hub.report(ConnectorEvent::Busy { peer });
        }
        return None;
    };
    let agent_id = hello.agent_id().to_owned();
    let token = hello.token().to_owned();
    let tokens_hub = Arc::clone(hub);
    // The Argon2id permit moves into the blocking task: it is released when
    // the hash returns, even if this future was dropped meanwhile. A hash
    // that has started is not bounded by the deadline; the Argon2 params are.
    let authed = tokio::task::spawn_blocking(move || {
        let _argon = argon;
        tokens_hub
            .tokens
            .authenticate_for(&agent_id, token.as_str())
    })
    .await;
    drop(permit);
    if matches!(authed, Ok(Ok(()))) {
        let OkInfo {
            resume_presented,
            issued_token,
            claim,
        } = write_ok(&mut tls, hub, &hello, None, None, transport).await?;
        Some(Authed {
            tls,
            agent_id: hello.agent_id().to_owned(),
            expires_at: None,
            token_hash: None,
            version,
            resume_presented,
            issued_token,
            claim,
        })
    } else {
        refuse(
            &mut tls,
            peer,
            transport,
            hub,
            hello.agent_id(),
            AuthFailDetail::Unauthorized,
            version,
        )
        .await;
        None
    }
}

/// The refusal tail shared by both credential paths: count or log it,
/// audit it for an auditable id, and answer `AUTH_UNAUTHORIZED` within
/// [`TRAILING_HELLO_WRITE`]. The pre-auth slot is already released.
#[allow(clippy::too_many_arguments)]
async fn refuse<S>(
    tls: &mut tokio_rustls::server::TlsStream<S>,
    peer: SocketAddr,
    transport: SessionTransport,
    hub: &Hub,
    claimed: &str,
    detail: AuthFailDetail,
    version: u8,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // The raw listener logs each refusal (#150). On the public path any
    // stranger can reach this, so a refusal is only counted.
    if transport == SessionTransport::Ws {
        hub.ws_refused_auth.fetch_add(1, Ordering::Relaxed);
    } else {
        hub.report(ConnectorEvent::Refused { peer });
    }
    hub.audit_auth_fail_with(claimed, transport, detail);
    // The refusal is written in the version the peer offered, so a v2
    // agent reads a refusal, not a downgrade signal.
    if version == WIRE_VERSION_V2 {
        let _ = timeout(
            TRAILING_HELLO_WRITE,
            write_server_hello_v2(tls, AUTH_UNAUTHORIZED, None, false),
        )
        .await;
    } else {
        let _ = timeout(
            TRAILING_HELLO_WRITE,
            write_server_hello(tls, AUTH_UNAUTHORIZED),
        )
        .await;
    }
}

/// Run one connector socket from inner TLS to detach. `stop` ends the
/// session early (the WebSocket path's shutdown); the raw path passes
/// `None`.
#[allow(clippy::too_many_arguments)]
async fn authenticate_and_serve<S>(
    stream: S,
    peer: SocketAddr,
    transport: SessionTransport,
    acceptor: TlsAcceptor,
    hub: Arc<Hub>,
    deadline: Instant,
    permit: OwnedSemaphorePermit,
    mut stop: Option<watch::Receiver<bool>>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let authed = tokio::select! {
        a = authenticate(stream, peer, transport, acceptor, &hub, deadline, permit) => a,
        () = stopped(&mut stop) => return,
    };
    let Some(authed) = authed else {
        return;
    };
    let Authed {
        tls,
        agent_id,
        expires_at,
        token_hash,
        version,
        resume_presented,
        issued_token,
        claim,
    } = authed;
    if version == WIRE_VERSION_V2 {
        serve_v2(
            tls,
            peer,
            transport,
            hub,
            agent_id,
            expires_at,
            token_hash,
            resume_presented,
            issued_token,
            claim,
            stop,
        )
        .await;
        return;
    }
    let session = spawn_broker(tls);
    let since = Instant::now();
    // Report before the session is visible, so anyone who sees
    // `is_connected` also sees the attach.
    hub.report(ConnectorEvent::Attached {
        agent_id: agent_id.clone(),
        transport,
        peer,
        wire_version: version,
    });
    let (id, replaced) = hub.insert(
        agent_id.clone(),
        session.clone(),
        transport,
        expires_at,
        token_hash,
        kharon_connector::WIRE_VERSION,
        None,
    );
    // #235 D5: a Connect session ends when its access token expires, with
    // no grace. The drop is the ordinary detach line, not an audit entry.
    let expiry = async {
        match expires_at {
            Some(exp) => {
                let left = exp.saturating_sub(unix_now());
                tokio::time::sleep(Duration::from_secs(left)).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let local = tokio::select! {
        () = session.closed() => None,
        () = stopped(&mut stop) => {
            session.shutdown();
            Some("broker_stopping")
        }
        () = expiry => {
            session.shutdown();
            Some("credential_expired")
        }
    };
    hub.remove_if(&agent_id, id);
    let replaced = replaced.load(Ordering::SeqCst);
    let end = end_word(replaced, local, &session);
    hub.report(ConnectorEvent::Detached {
        agent_id,
        transport,
        peer,
        secs: since.elapsed().as_secs(),
        replaced,
        end,
    });
}

/// The detach line's `end=` word (#430): an edge stall (idle timeout)
/// reads differently from a clean close, a replacement or a teardown
/// this side chose. A fixed word, never peer data.
fn end_word(replaced: bool, local: Option<&'static str>, session: &BrokerSession) -> &'static str {
    match (replaced, local) {
        (true, _) => "replaced",
        (false, Some(why)) => why,
        (false, None) => session
            .end_reason()
            .map_or("closed by peer", SessionEnd::as_str),
    }
}

/// The `end=` word for a v2 session torn down at grace expiry (#430):
/// it names why the parked transport had dropped, which is what an
/// operator chasing drops needs.
fn grace_expired_word(dropped: Option<SessionEnd>) -> &'static str {
    match dropped {
        Some(SessionEnd::IdleTimeout) => "grace_expired after idle timeout",
        Some(SessionEnd::ReadError) => "grace_expired after read error",
        Some(SessionEnd::WriteError) => "grace_expired after write error",
        Some(SessionEnd::Closed) => "grace_expired after closed by peer",
        Some(SessionEnd::ProtocolError) => "grace_expired after protocol error",
        Some(SessionEnd::StreamError) => "grace_expired after stream error",
        Some(SessionEnd::Shutdown) | None => "grace_expired",
    }
}

/// Serve one v2 attach (REQ-ARCH-006). A resume reattaches this
/// transport to the parked session core — no `Attached` report, no
/// insert, no replacement: the session's identity and its `Live`
/// entry survive. Anything else is a normal new session whose insert
/// evicts whatever came before, parked state included (#281).
///
/// The owning task watches the core until it dies, the credential
/// expires, the daemon stops it, or the parked grace window runs out
/// — grace expiry runs the ordinary v1 teardown against the parked
/// state (core shutdown, ordinary `Detached`). A task superseded by a
/// takeover leaves silently: the newer attach owns the core now.
#[allow(clippy::too_many_arguments)]
async fn serve_v2<S>(
    tls: tokio_rustls::server::TlsStream<S>,
    peer: SocketAddr,
    transport: SessionTransport,
    hub: Arc<Hub>,
    agent_id: String,
    expires_at: Option<u64>,
    token_hash: Option<String>,
    resume_presented: Option<String>,
    issued_token: Option<Zeroizing<Vec<u8>>>,
    claim: Option<ResumeClaim>,
    mut stop: Option<watch::Receiver<bool>>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let issued_hash = issued_token.as_ref().map(|t| sha256_hex(t));
    let _ = resume_presented;
    // The resume, if any, was already claimed under the Hub lock
    // before the server hello was written (see `write_ok`): attach to
    // the claimed core. A core that died in between refuses the
    // attach and hands the transport back — and then this attach must
    // NOT fall through to a fresh session on the same transport: the
    // agent was already told `resumed=true`, so it kept its old core,
    // and a fresh broker core under it would allocate the same stream
    // ids against the agent's live ones. Close the transport instead
    // (dropping it here does exactly that): the agent redials, and
    // that dial — the claimed core being dead and its entry torn down
    // by its own serve task — starts a session that is not resumed,
    // with both sides' cores fresh together.
    let mut tls = Some(tls);
    let claimed = match claim {
        Some(claim) => {
            let ResumeClaim {
                session,
                id,
                since,
                replaced,
                ..
            } = claim;
            match session.try_attach(tls.take().expect("tls present")).await {
                Ok(epoch) => Some((session, id, since, replaced, epoch)),
                Err(_returned) => return,
            }
        }
        None => None,
    };
    let (session, id, since, replaced, my_epoch) = match claimed {
        Some(parts) => parts,
        None => {
            let session = spawn_broker_v2(tls.take().expect("tls present"));
            let since = Instant::now();
            // Report before the session is visible, as on the v1 path.
            hub.report(ConnectorEvent::Attached {
                agent_id: agent_id.clone(),
                transport,
                peer,
                wire_version: WIRE_VERSION_V2,
            });
            let (id, replaced) = hub.insert(
                agent_id.clone(),
                session.clone(),
                transport,
                expires_at,
                token_hash,
                WIRE_VERSION_V2,
                issued_hash,
            );
            let epoch = session.epoch();
            (session, id, since, replaced, epoch)
        }
    };
    // #235 D5, unchanged by v2: the session dies at its credential's
    // expiry. Parking never extends past it — the effective grace is
    // min(GRACE_WINDOW, time to expiry), enforced by both this timer
    // and the deadline computed below.
    let expiry = async {
        match expires_at {
            Some(exp) => {
                let left = exp.saturating_sub(unix_now());
                tokio::time::sleep(Duration::from_secs(left)).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(expiry);
    let mut parked_deadline: Option<Instant> = None;
    // Why this side tore the session down, when it did (#430).
    let mut local: Option<&'static str> = None;
    let teardown = loop {
        // The state subscription is taken BEFORE the state is
        // evaluated (REQ-ARCH-006, Nyx review on PR #432): a detach
        // landing between the checks below and the `select!` wait
        // must still wake it. A bare `session.changed()` here cloned
        // receivers that never mark values seen, so after the first
        // attach it resolved at once on every pass — this loop spun
        // for the session's whole life.
        let mut state_change = session.subscribe_changed();
        // State is evaluated at the top of every pass, not only on a
        // `changed()` wake: a transport that detached before this task
        // first waited has already changed, and no second change is
        // coming to wake it.
        if session.epoch() != my_epoch {
            // A takeover attached a newer transport. It owns the core;
            // this task leaves without a report.
            break false;
        }
        if session.is_dead() {
            break true;
        }
        if session.transport_up() {
            if parked_deadline.take().is_some() {
                hub.mark_attached(&agent_id, id);
            }
        } else {
            // Sync the local grace state from the Hub's record: a
            // resume claimed under the lock cleared the parked mark
            // (the new attach's task owns the grace state now), and a
            // re-park after a failed hello restored the original
            // deadline. Only a park nobody has recorded yet — this
            // task just observed the detach — is computed here.
            match hub.parked_deadline_of(&agent_id, id) {
                Some(recorded) => parked_deadline = Some(recorded),
                None if parked_deadline.is_some() => {
                    // The Hub's mark was cleared under this task: a
                    // claim landed. Its attach owns the core now.
                    parked_deadline = None;
                }
                None => {
                    let now = Instant::now();
                    let mut deadline = now + GRACE_WINDOW;
                    if let Some(exp) = expires_at {
                        let left = Duration::from_secs(exp.saturating_sub(unix_now()));
                        deadline = deadline.min(now + left);
                    }
                    parked_deadline = Some(deadline);
                    hub.mark_parked(&agent_id, id, deadline);
                }
            }
        }
        let grace = async {
            match parked_deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = session.closed() => break true,
            () = stopped(&mut stop) => {
                local = Some("broker_stopping");
                session.shutdown();
                break true;
            }
            () = &mut expiry => {
                local = Some("credential_expired");
                session.shutdown();
                break true;
            }
            () = grace => {
                // Grace expired — but re-check before tearing down: a
                // resume claimed at deadline−ε cleared (or a re-park
                // replaced) the Hub's parked mark, and a newer epoch
                // owns the core. Tearing down on this task's stale
                // deadline would kill the resumed session.
                if session.epoch() != my_epoch {
                    break false;
                }
                let Some(deadline) = parked_deadline else {
                    continue;
                };
                if !hub.parked_still_expired(&agent_id, id, deadline) {
                    // Not this park's expiry any more: loop and sync
                    // the local state from the Hub's record.
                    continue;
                }
                // Grace expired: today's teardown, verbatim, against
                // the parked state. Unacknowledged bytes are discarded
                // with the core, never delivered late.
                local = Some(grace_expired_word(session.end_reason()));
                session.shutdown();
                break true;
            }
            () = state_change.changed() => {}
        }
    };
    // The carrier the session is actually on: a resume may have
    // arrived on the other one since this task started. Read it
    // before `remove_if` takes the entry out.
    let current_transport = hub.transport_of(&agent_id, id).unwrap_or(transport);
    if teardown && hub.remove_if(&agent_id, id) {
        let replaced = replaced.load(Ordering::SeqCst);
        let end = end_word(replaced, local, &session);
        hub.report(ConnectorEvent::Detached {
            agent_id,
            transport: current_transport,
            peer,
            secs: since.elapsed().as_secs(),
            replaced,
            end,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::token::{ParamFloor, TUNNEL_PREFIX, TokenStore, generate_tunnel_with};
    use std::sync::Mutex;

    fn hub() -> (Hub, Arc<Mutex<Vec<Entry>>>) {
        let floor = ParamFloor {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let argon = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(8, 1, 1, None).unwrap(),
        );
        let (_, a) = generate_tunnel_with(&argon, "assistant");
        let (_, b) = generate_tunnel_with(&argon, "other");
        let store = TokenStore::with_floor_and_prefix(
            [("assistant", a.as_str()), ("other", b.as_str())],
            &floor,
            TUNNEL_PREFIX,
        )
        .unwrap();
        let hub = Hub::with_events(store, Arc::new(|_| {}));
        let entries = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&entries);
        hub.set_audit(Arc::new(move |e| {
            sink.lock().unwrap().push(e);
            Ok(())
        }));
        (hub, entries)
    }

    const CID: &str = "c-abcdefghij";

    /// A Connect token lookup with fixed answers per token.
    struct FakeConnect(HashMap<&'static str, ConnectAccess>);

    impl ConnectTokens for FakeConnect {
        fn access(&self, presented: &str, _now: u64) -> ConnectAccess {
            // The fake's record hash is the token itself; the hub
            // only ever hands it back to `access_live`.
            match self.0.get(presented).cloned() {
                Some(ConnectAccess::Live {
                    identity,
                    connector_audience,
                    connector_scope,
                    expires_at,
                    ..
                }) => ConnectAccess::Live {
                    identity,
                    connector_audience,
                    connector_scope,
                    expires_at,
                    token_hash: presented.to_owned(),
                },
                _ => ConnectAccess::Unknown,
            }
        }
        fn access_live(&self, token_hash: &str, now: u64) -> bool {
            matches!(
                self.0.get(token_hash),
                Some(ConnectAccess::Live { expires_at, .. }) if now < *expires_at
            )
        }
        fn is_connect(&self, agent_id: &str) -> bool {
            agent_id == CID
        }
    }

    fn live(identity: &str, audience: bool, scope: bool) -> ConnectAccess {
        ConnectAccess::Live {
            identity: identity.into(),
            connector_audience: audience,
            connector_scope: scope,
            expires_at: 4_000_000_000,
            token_hash: String::new(),
        }
    }

    fn connect_hub() -> (Hub, Arc<Mutex<Vec<Entry>>>) {
        let (hub, entries) = hub();
        hub.set_connect_tokens(Arc::new(FakeConnect(HashMap::from([
            ("kh_at_good", live(CID, true, true)),
            ("kh_at_mcp", live(CID, false, true)),
            ("kh_at_other", live("c-otherother", true, true)),
            ("kh_at_noscope", live(CID, true, false)),
        ]))));
        (hub, entries)
    }

    /// D2/D4: prefix dispatch and the check order. A tunnel token is not a
    /// Connect token; a refresh token never reaches the lookup.
    #[test]
    fn connect_checks_run_in_d4_order() {
        let (hub, _) = connect_hub();
        let check = |claimed: &str, token: &str| hub.check_connect(claimed, token, 0);
        assert_eq!(
            check(CID, "kh_at_good"),
            Some(Ok((4_000_000_000, "kh_at_good".to_owned())))
        );
        assert_eq!(check(CID, "kh_at_mcp"), Some(Err(AuthFailDetail::Audience)));
        // Audience is checked before identity.
        assert_eq!(
            check("c-otherother", "kh_at_mcp"),
            Some(Err(AuthFailDetail::Audience))
        );
        assert_eq!(
            check(CID, "kh_at_other"),
            Some(Err(AuthFailDetail::Identity))
        );
        assert_eq!(
            check(CID, "kh_at_noscope"),
            Some(Err(AuthFailDetail::Scope))
        );
        assert_eq!(
            check(CID, "kh_at_unknown"),
            Some(Err(AuthFailDetail::Unauthorized))
        );
        assert_eq!(
            check(CID, "kh_rt_good"),
            Some(Err(AuthFailDetail::Unauthorized))
        );
        assert_eq!(check("assistant", "kh_tunnel_assistant_00"), None);
        assert_eq!(check("assistant", "junk"), None);
        // Without `[oauth]` a Connect token is refused, still with no permit.
        let (bare, _) = super::tests::hub();
        assert_eq!(
            bare.check_connect(CID, "kh_at_good", 0),
            Some(Err(AuthFailDetail::Unauthorized))
        );
    }

    /// The `connector_auth_fail` detail codes share one window per id; a
    /// known Connect id is auditable, an unknown `c-…` id writes nothing.
    #[tokio::test(start_paused = true)]
    async fn connect_auth_fail_details_share_one_window() {
        let (hub, entries) = connect_hub();
        hub.audit_auth_fail_with(CID, SessionTransport::Ws, AuthFailDetail::Audience);
        hub.audit_auth_fail_with(CID, SessionTransport::Ws, AuthFailDetail::Identity);
        hub.audit_auth_fail_with(CID, SessionTransport::Tls, AuthFailDetail::Unauthorized);
        hub.audit_auth_fail_with(
            "c-zzzzzzzzzz",
            SessionTransport::Ws,
            AuthFailDetail::Audience,
        );
        {
            let all = entries.lock().unwrap();
            assert_eq!(all.len(), 1, "one entry per id per minute: {all:?}");
            assert_eq!(all[0].event, Event::ConnectorAuthFail);
            assert_eq!(all[0].agent_id.as_deref(), Some(CID));
            assert_eq!(all[0].detail_code.as_deref(), Some("audience"));
            assert_eq!(all[0].suppressed, Some(0));
        }
        tokio::time::advance(AUDIT_WINDOW).await;
        hub.audit_auth_fail_with(CID, SessionTransport::Ws, AuthFailDetail::Identity);
        let all = entries.lock().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].detail_code.as_deref(), Some("identity"));
        assert_eq!(all[1].suppressed, Some(2));
    }

    /// A4: a session past its token's `expires_at` is absent before any
    /// timer runs: not connected, and no stream lookup finds it.
    #[tokio::test]
    async fn expired_session_is_absent_before_its_timer() {
        let (hub, _) = connect_hub();
        let (a, _b) = tokio::io::duplex(1024);
        let session = spawn_broker(a);
        let now = unix_now();
        hub.insert(
            CID.into(),
            session.clone(),
            SessionTransport::Ws,
            Some(now + 3600),
            None,
            kharon_connector::WIRE_VERSION,
            None,
        );
        assert!(hub.is_connected(CID));
        assert!(hub.session(CID).is_some());
        // Same session, expiry already passed: still in the map, not live.
        hub.insert(
            CID.into(),
            session,
            SessionTransport::Ws,
            Some(now.saturating_sub(1)),
            None,
            kharon_connector::WIRE_VERSION,
            None,
        );
        assert!(hub.sessions.lock().unwrap().contains_key(CID));
        assert!(!hub.is_connected(CID));
        assert!(hub.session(CID).is_none());
    }

    /// Count one `replaced` event for `agent` the way `insert` does.
    fn replaced_event(hub: &Hub, agent: &str, now: Instant) {
        let due = {
            let mut limits = hub.limits.lock().unwrap();
            admit(&mut limits.replaced, agent, now)
        };
        if let Some(suppressed) = due {
            hub.emit(
                Entry::new(Event::ConnectorReplaced)
                    .agent_id(agent)
                    .suppressed(suppressed),
            );
        }
    }

    fn summaries(entries: &Mutex<Vec<Entry>>, event: Event, agent: &str) -> Vec<Entry> {
        entries
            .lock()
            .unwrap()
            .iter()
            .filter(|e| {
                e.event == event
                    && e.agent_id.as_deref() == Some(agent)
                    && e.result.as_deref() == Some("suppressed_only")
            })
            .cloned()
            .collect()
    }

    /// Both windows of one agent and one window of another flush on their
    /// own: one summary each where something is pending, none elsewhere.
    #[tokio::test(start_paused = true)]
    async fn flush_is_per_agent_and_event() {
        let (hub, entries) = hub();
        let t0 = Instant::now();
        // assistant: auth_fail pending 2, replaced pending 1.
        for _ in 0..3 {
            hub.audit_auth_fail("assistant", SessionTransport::Tls);
        }
        replaced_event(&hub, "assistant", t0);
        replaced_event(&hub, "assistant", t0);
        // other: auth_fail pending 0, replaced pending 4.
        hub.audit_auth_fail("other", SessionTransport::Tls);
        for _ in 0..5 {
            replaced_event(&hub, "other", t0);
        }
        hub.flush_audit(t0 + AUDIT_WINDOW);
        let a = summaries(&entries, Event::ConnectorAuthFail, "assistant");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].suppressed, Some(2));
        let r = summaries(&entries, Event::ConnectorReplaced, "assistant");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].suppressed, Some(1));
        assert!(summaries(&entries, Event::ConnectorAuthFail, "other").is_empty());
        let r = summaries(&entries, Event::ConnectorReplaced, "other");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].suppressed, Some(4));
        assert!(r[0].transport.is_none() && r[0].old_session_secs.is_none());
    }

    /// A window that expires with nothing pending writes nothing and is
    /// dropped, so the next event is a fresh first event.
    #[tokio::test(start_paused = true)]
    async fn expired_empty_window_writes_nothing() {
        let (hub, entries) = hub();
        let t0 = Instant::now();
        replaced_event(&hub, "assistant", t0);
        assert_eq!(entries.lock().unwrap().len(), 1);
        hub.flush_audit(t0 + AUDIT_WINDOW);
        assert_eq!(entries.lock().unwrap().len(), 1, "nothing was pending");
        assert!(
            hub.limits.lock().unwrap().replaced.is_empty(),
            "the expired window was dropped"
        );
        replaced_event(
            &hub,
            "assistant",
            t0 + AUDIT_WINDOW + Duration::from_secs(1),
        );
        let all = entries.lock().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].suppressed, Some(0));
    }

    /// Open windows with pending counts are written by `flush_audit_all`
    /// and both maps are cleared.
    #[tokio::test(start_paused = true)]
    async fn flush_all_covers_replaced_and_clears() {
        let (hub, entries) = hub();
        let t0 = Instant::now();
        replaced_event(&hub, "assistant", t0);
        replaced_event(&hub, "assistant", t0);
        replaced_event(&hub, "assistant", t0);
        hub.flush_audit_all();
        let r = summaries(&entries, Event::ConnectorReplaced, "assistant");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].suppressed, Some(2));
        let limits = hub.limits.lock().unwrap();
        assert!(limits.auth_fail.is_empty() && limits.replaced.is_empty());
    }

    /// A server-side stream that passes everything through until armed, then
    /// never completes a write or flush: a peer that has stopped reading.
    struct Stall<S> {
        inner: S,
        armed: Arc<AtomicBool>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Stall<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Stall<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.armed.load(Ordering::SeqCst) {
                return std::task::Poll::Pending;
            }
            std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.armed.load(Ordering::SeqCst) {
                return std::task::Poll::Pending;
            }
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Drive `authenticate` over an in-memory stream whose server side stops
    /// accepting writes right after the TLS handshake, send `hello_record`
    /// (a whole length-prefixed record) and never read. Returns how long
    /// `authenticate` took after the hello was sent; asserts it returned
    /// `None`, released the slot, and never took the TLS-failure branch.
    /// `hello_record` of `None` sends nothing at all. The socket's deadline
    /// is `deadline_in` after the call.
    async fn stalled_refusal(hello_record: Option<Vec<u8>>, deadline_in: Duration) -> Run {
        use kharon_connector::{TlsVersions, connect_pinned_stream, server_config_from_pem_with};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = kharon_connector::pin_of_der(certified.cert.der());
        let server_cfg = server_config_from_pem_with(
            certified.cert.pem().as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
            TlsVersions::Tls13Only,
        )
        .unwrap();
        let (hub, entries) = hub();
        let hub = Arc::new(hub);
        let permit = hub.ws_auth.clone().try_acquire_owned().unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = Stall {
            inner: server_io,
            armed: Arc::clone(&armed),
        };
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let deadline_std = std::time::Instant::now() + deadline_in;
        let deadline = Instant::now() + deadline_in;
        let task = tokio::spawn({
            let hub = Arc::clone(&hub);
            async move {
                authenticate(
                    server,
                    peer,
                    SessionTransport::Ws,
                    TlsAcceptor::from(server_cfg),
                    &hub,
                    deadline,
                    permit,
                )
                .await
                .is_none()
            }
        });
        let mut client = connect_pinned_stream("localhost", pin, client_io, TlsVersions::Tls13Only)
            .await
            .unwrap();
        // A TLS 1.3 server sends session tickets after the client's
        // Finished, possibly after `connect` returned. rustls consumes
        // ticket records inside `read` without returning data for them, so
        // this loop is a fixed 300 ms wait. What makes arming afterwards
        // safe is the current_thread test runtime: the server task, woken
        // by the client's Finished, runs `accept` to completion (tickets
        // flushed) before the timer driver can fire this timeout. Do not
        // switch these tests to a multi_thread runtime: that turns the
        // guarantee into a timing assumption.
        let mut sink = [0u8; 1024];
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(300), client.read(&mut sink)).await
        {
            assert!(n > 0, "server closed during the handshake");
        }
        armed.store(true, Ordering::SeqCst);
        let sent = std::time::Instant::now();
        if let Some(record) = &hello_record {
            client.write_all(record).await.unwrap();
            client.flush().await.unwrap();
        }
        let none = tokio::time::timeout(Duration::from_secs(5) + deadline_in, task)
            .await
            .expect(
                "authenticate did not return: the trailing write is unbounded \
                 (or the stall landed in the TLS accept)",
            )
            .unwrap();
        let done = std::time::Instant::now();
        let took = done - sent;
        assert!(none, "authenticate refused the peer");
        assert_eq!(
            hub.ws_auth.available_permits(),
            WS_PREAUTH_SLOTS,
            "the pre-auth slot was released"
        );
        assert_eq!(
            hub.ws_refused_tls.load(Ordering::Relaxed),
            0,
            "the stall landed in the TLS handshake, not the trailing write"
        );
        let auth_fail = entries
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event == Event::ConnectorAuthFail)
            .count();
        drop(client);
        Run {
            took,
            past_deadline: done.checked_duration_since(deadline_std),
            auth_fail,
        }
    }

    struct Run {
        /// From the hello being sent (or the stall being armed) to the return.
        took: Duration,
        /// How long after the socket's deadline it returned; `None` if before.
        past_deadline: Option<Duration>,
        /// `connector_auth_fail` audit entries: 1 only on the refusal branch.
        auth_fail: usize,
    }

    fn assert_bounded(took: Duration) {
        assert!(
            took >= Duration::from_millis(900),
            "returned in {took:?}: the write was never stalled"
        );
        assert!(took < Duration::from_secs(3), "took {took:?}");
    }

    /// A malformed hello is answered with `AUTH_PROTOCOL`; a peer that never
    /// reads cannot hold the slot past the 1 s write bound.
    #[tokio::test]
    async fn trailing_protocol_hello_write_is_bounded() {
        // Length 0 is a protocol error.
        let run = stalled_refusal(Some(vec![0, 0, 0, 0]), Duration::from_secs(30)).await;
        assert_bounded(run.took);
        assert_eq!(run.auth_fail, 0, "a protocol error is not a refusal");
    }

    /// A well-formed hello with a wrong token is answered with
    /// `AUTH_UNAUTHORIZED`; the same bound applies.
    #[tokio::test]
    async fn trailing_unauthorized_hello_write_is_bounded() {
        let token = "kh_tunnel_assistant_00";
        let mut body = Vec::new();
        body.extend_from_slice(kharon_connector::MAGIC);
        body.push(kharon_connector::WIRE_VERSION);
        body.extend_from_slice(&(9u16).to_be_bytes());
        body.extend_from_slice(b"assistant");
        body.extend_from_slice(&(token.len() as u16).to_be_bytes());
        body.extend_from_slice(token.as_bytes());
        let mut record = (body.len() as u32).to_be_bytes().to_vec();
        record.extend_from_slice(&body);
        let run = stalled_refusal(Some(record), Duration::from_secs(30)).await;
        assert_bounded(run.took);
        assert_eq!(run.auth_fail, 1, "the refusal branch ran");
    }

    /// A peer that never sends a hello and never reads: the `AUTH_PROTOCOL`
    /// write starts at the deadline with the slot still held, so it must
    /// stop at the deadline, not 1 s after it (REQ-DEP-006: frees its slot
    /// by its deadline).
    #[tokio::test]
    async fn protocol_hello_write_stops_at_the_deadline() {
        let run = stalled_refusal(None, Duration::from_secs(2)).await;
        let past = run.past_deadline.expect("returned before the deadline");
        assert!(
            past < Duration::from_millis(500),
            "returned {past:?} after the deadline"
        );
        assert_eq!(run.auth_fail, 0);
    }

    /// Drive `authenticate` with a raw hello record and read back the
    /// refusal record's body. `record` is sent as-is (length prefix
    /// included); with `shutdown_after`, the client's write side is
    /// shut down after sending, so a truncated record reads as EOF.
    async fn hello_failure_body(record: Vec<u8>, shutdown_after: bool) -> Vec<u8> {
        use kharon_connector::{TlsVersions, connect_pinned_stream, server_config_from_pem_with};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = kharon_connector::pin_of_der(certified.cert.der());
        let server_cfg = server_config_from_pem_with(
            certified.cert.pem().as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
            TlsVersions::Tls13Only,
        )
        .unwrap();
        let (hub, _) = hub();
        let hub = Arc::new(hub);
        let permit = hub.auth.clone().try_acquire_owned().unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let task = tokio::spawn({
            let hub = Arc::clone(&hub);
            async move {
                authenticate(
                    server_io,
                    peer,
                    SessionTransport::Tls,
                    TlsAcceptor::from(server_cfg),
                    &hub,
                    deadline,
                    permit,
                )
                .await
                .is_none()
            }
        });
        let mut client = connect_pinned_stream("localhost", pin, client_io, TlsVersions::Tls13Only)
            .await
            .unwrap();
        // Drain TLS 1.3 session tickets (see `stalled_refusal`).
        let mut sink = [0u8; 1024];
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(300), client.read(&mut sink)).await
        {
            assert!(n > 0, "server closed during the handshake");
        }
        client.write_all(&record).await.unwrap();
        client.flush().await.unwrap();
        if shutdown_after {
            client.shutdown().await.unwrap();
        }
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut len_buf))
            .await
            .expect("no refusal record")
            .unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        client.read_exact(&mut body).await.unwrap();
        assert!(task.await.unwrap(), "authenticate refused the peer");
        body
    }

    fn hello_record(body: &[u8]) -> Vec<u8> {
        let mut record = (body.len() as u32).to_be_bytes().to_vec();
        record.extend_from_slice(body);
        record
    }

    /// REQ-ARCH-006: a hello the broker cannot finish is refused in
    /// the offered version's shape. A v2 offer (even a malformed or
    /// truncated one) gets a v2-shaped `AUTH_PROTOCOL` — a v1 shape
    /// would be read by the agent as its downgrade signal. An unknown
    /// version byte keeps the v1 shape.
    #[tokio::test]
    async fn hello_failure_is_answered_in_the_offered_versions_shape() {
        // Malformed v2: magic + version, too short to parse.
        let mut body = kharon_connector::MAGIC.to_vec();
        body.push(kharon_connector::WIRE_VERSION_V2);
        let refusal = hello_failure_body(hello_record(&body), false).await;
        assert_eq!(refusal.len(), 6);
        assert_eq!(refusal[4], kharon_connector::WIRE_VERSION_V2);
        assert_eq!(refusal[5], AUTH_PROTOCOL);

        // Truncated v2: the record promises 64 bytes, 12 arrive, then
        // EOF. The version byte that did arrive decides the shape.
        let mut full = kharon_connector::MAGIC.to_vec();
        full.push(kharon_connector::WIRE_VERSION_V2);
        full.extend_from_slice(b"assistant-tunnel-token-and-resume-padding");
        let mut record = 64u32.to_be_bytes().to_vec();
        record.extend_from_slice(&full[..12]);
        let refusal = hello_failure_body(record, true).await;
        assert_eq!(refusal[4], kharon_connector::WIRE_VERSION_V2);
        assert_eq!(refusal[5], AUTH_PROTOCOL);

        // Unknown version byte: the v1 shape.
        let mut body = kharon_connector::MAGIC.to_vec();
        body.push(9);
        body.extend_from_slice(b"whatever");
        let refusal = hello_failure_body(hello_record(&body), false).await;
        assert_eq!(refusal.len(), 6);
        assert_eq!(refusal[4], kharon_connector::WIRE_VERSION);
        assert_eq!(refusal[5], AUTH_PROTOCOL);
    }

    /// REQ-ARCH-006 (Nyx review R4, PR #432): a v2 hello truncated
    /// after the version byte, with the connection held open past
    /// the pre-auth deadline, gets NO refusal at all. The deadline
    /// branch used to shape a v1 `AUTH_PROTOCOL` from the lost
    /// version byte — the authentic downgrade signal — so a v2
    /// agent whose hello merely stalled would downgrade for the
    /// life of its process and discard its parked core. Now the
    /// deadline drops the connection: the agent reads EOF, an
    /// ordinary failed dial.
    #[tokio::test]
    async fn hello_deadline_mid_v2_hello_writes_no_refusal() {
        use kharon_connector::{TlsVersions, connect_pinned_stream, server_config_from_pem_with};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = kharon_connector::pin_of_der(certified.cert.der());
        let server_cfg = server_config_from_pem_with(
            certified.cert.pem().as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
            TlsVersions::Tls13Only,
        )
        .unwrap();
        let (hub, _) = hub();
        let hub = Arc::new(hub);
        let permit = hub.auth.clone().try_acquire_owned().unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let task = tokio::spawn({
            let hub = Arc::clone(&hub);
            async move {
                authenticate(
                    server_io,
                    peer,
                    SessionTransport::Tls,
                    TlsAcceptor::from(server_cfg),
                    &hub,
                    deadline,
                    permit,
                )
                .await
                .is_none()
            }
        });
        let mut client = connect_pinned_stream("localhost", pin, client_io, TlsVersions::Tls13Only)
            .await
            .unwrap();
        let mut sink = [0u8; 1024];
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(300), client.read(&mut sink)).await
        {
            assert!(n > 0, "server closed during the handshake");
        }
        // A v2 hello record promising 64 bytes; 12 arrive (magic +
        // version byte among them), then the client stalls with the
        // connection open, past the deadline.
        let mut full = kharon_connector::MAGIC.to_vec();
        full.push(kharon_connector::WIRE_VERSION_V2);
        full.extend_from_slice(b"assistant-tunnel-token-and-resume-padding");
        let mut record = 64u32.to_be_bytes().to_vec();
        record.extend_from_slice(&full[..12]);
        client.write_all(&record).await.unwrap();
        client.flush().await.unwrap();
        // No refusal record may arrive: the read runs into the
        // server dropping the connection at the deadline (EOF or a
        // TLS close error), never a 4-byte length prefix.
        let mut len_buf = [0u8; 4];
        let read = tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut len_buf))
            .await
            .expect("the server must close the connection at the deadline");
        assert!(
            read.is_err(),
            "a deadline mid-v2-hello must write no refusal, got bytes {len_buf:?}"
        );
        assert!(
            task.await.unwrap(),
            "authenticate refused the peer (by dropping it)"
        );
    }

    /// A parked v2 session for "assistant", resume hash `hash1`. The
    /// duplex peer is returned so the transport stays up until the
    /// test parks it.
    fn parked_v2(hub: &Hub) -> (BrokerSession, u64, tokio::io::DuplexStream) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let session = spawn_broker_v2(a);
        let (id, _) = hub.insert(
            "assistant".into(),
            session.clone(),
            SessionTransport::Tls,
            None,
            None,
            WIRE_VERSION_V2,
            Some("hash1".into()),
        );
        session.detach_transport();
        hub.mark_parked("assistant", id, Instant::now() + GRACE_WINDOW);
        (session, id, b)
    }

    /// REQ-ARCH-006: a parked session is absent to stream lookups and
    /// to `is_connected`, but its identity and "session since" survive,
    /// and the right token resumes it — once, with rotation.
    #[tokio::test]
    async fn parked_v2_is_absent_but_resumable_and_rotates() {
        let (hub, _) = hub();
        let (session, id, _peer) = parked_v2(&hub);
        assert!(!hub.is_connected("assistant"), "parked reads as absent");
        assert!(hub.session("assistant").is_none());
        let since = hub.session_since("assistant");
        assert!(since.is_some(), "session since survives parking");

        // Wrong token: refused, and the parked state is untouched
        // (the *caller's* follow-up insert is what destroys it).
        assert!(
            hub.resume_attach(
                "assistant",
                "wrong",
                None,
                None,
                Some("hashX".into()),
                SessionTransport::Tls
            )
            .is_none()
        );
        assert!(hub.resume_check("assistant", "hash1", None, None));

        let (resumed, rid, rsince, _) = hub
            .resume_attach(
                "assistant",
                "hash1",
                None,
                None,
                Some("hash2".into()),
                SessionTransport::Tls,
            )
            .expect("the current token resumes");
        assert_eq!(rid, id, "the Live id survives a resume");
        assert_eq!(resumed.id(), session.id(), "the same core resumes");
        assert_eq!(rsince, {
            let map = hub.sessions.lock().unwrap();
            map.get("assistant").unwrap().since
        });
        assert_eq!(hub.session_since("assistant"), since);
        // Single-use: the presented token is consumed; its replacement
        // is the current one now.
        assert!(
            hub.resume_attach(
                "assistant",
                "hash1",
                None,
                None,
                Some("hash3".into()),
                SessionTransport::Tls
            )
            .is_none()
        );
        assert!(hub.resume_check("assistant", "hash2", None, None));
    }

    /// REQ-ARCH-006: the resume is claimed under the Hub lock before
    /// the hello is written — the claim consumes the token, clears
    /// the parked mark and records the carrier — and a failed hello
    /// write un-claims it: the presented token and the original
    /// parked deadline are restored, so the agent's retry can still
    /// resume and grace still ends when it was going to.
    #[tokio::test]
    async fn claim_resume_consumes_and_unclaim_reparks() {
        let (hub, _) = hub();
        let (_session, id, _peer) = parked_v2(&hub);
        let deadline = hub.parked_deadline_of("assistant", id).expect("parked");

        // A claim on the other carrier updates `Live.transport`.
        let claim = hub
            .claim_resume(
                "assistant",
                "hash1",
                None,
                None,
                Some("hash2".into()),
                SessionTransport::Ws,
            )
            .expect("the current token claims");
        assert_eq!(claim.id, id);
        assert!(
            hub.parked_deadline_of("assistant", id).is_none(),
            "the claim cleared the parked mark"
        );
        assert_eq!(
            hub.transport_of("assistant", id),
            Some(SessionTransport::Ws),
            "a cross-carrier resume updates the recorded transport"
        );
        assert!(
            !hub.resume_check("assistant", "hash1", None, None),
            "the presented token is consumed by the claim"
        );
        assert!(hub.resume_check("assistant", "hash2", None, None));

        // The grace re-check agrees: this park no longer exists, so
        // the old serve task's deadline cannot tear the session down.
        assert!(!hub.parked_still_expired("assistant", id, deadline));

        // The hello write failed: un-claiming re-parks exactly.
        hub.unclaim_resume("assistant", &claim);
        assert!(hub.resume_check("assistant", "hash1", None, None));
        assert_eq!(hub.parked_deadline_of("assistant", id), Some(deadline));
    }

    /// REQ-ARCH-006 (Duet review, PR #432): a resume was claimed and
    /// the hello said `resumed=true`, but the claimed core died
    /// before `serve_v2` could attach to it. Serving a FRESH core on
    /// that transport would collide with the agent's kept core (the
    /// agent was told the session resumed, so it kept its stream
    /// state), so `serve_v2` closes the transport instead: no new
    /// session is inserted, and the agent redials into a session that
    /// is not resumed.
    #[tokio::test]
    async fn serve_v2_claimed_core_dead_before_attach_closes_the_transport() {
        use kharon_connector::{TlsVersions, connect_pinned_stream, server_config_from_pem_with};
        let (hub, _) = hub();
        let hub = Arc::new(hub);
        let (session, id, _peer) = parked_v2(&hub);
        let claim = hub
            .claim_resume(
                "assistant",
                "hash1",
                None,
                None,
                Some("hash2".into()),
                SessionTransport::Tls,
            )
            .expect("the parked session claims");
        // The claimed core dies after the claim — a non-resuming
        // attach or an owner disconnect landing in between.
        session.shutdown();
        assert!(session.is_dead());

        // A real TLS pair over a duplex: `serve_v2` gets the server
        // half, the test holds the agent half.
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = kharon_connector::pin_of_der(certified.cert.der());
        let server_cfg = server_config_from_pem_with(
            certified.cert.pem().as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
            TlsVersions::Tls13Only,
        )
        .unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let serve = tokio::spawn({
            let hub = Arc::clone(&hub);
            async move {
                let tls = TlsAcceptor::from(server_cfg)
                    .accept(server_io)
                    .await
                    .unwrap();
                serve_v2(
                    tls,
                    peer,
                    SessionTransport::Tls,
                    hub,
                    "assistant".into(),
                    None,
                    None,
                    None,
                    None,
                    Some(claim),
                    None,
                )
                .await;
            }
        });
        let mut client = connect_pinned_stream("localhost", pin, client_io, TlsVersions::Tls13Only)
            .await
            .unwrap();

        // `serve_v2` returns promptly: it closed the transport rather
        // than serving a fresh session on it (a fresh session would
        // be served until it closed, so this would time out).
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .expect("serve_v2 must close the transport, not serve a fresh core")
            .unwrap();
        // The peer sees the close.
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("the close reaches the peer");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "the transport is closed, got {read:?}"
        );
        // No fresh session was inserted: the Hub's only entry is
        // still the claimed (dead) one — its own serve task tears it
        // down — and nothing is connected.
        assert!(!hub.is_connected("assistant"));
        {
            let map = hub.sessions.lock().unwrap();
            let live = map
                .get("assistant")
                .expect("the claimed entry remains for its own serve task");
            assert_eq!(live.id, id);
            assert!(live.session.is_dead());
        }
    }

    /// REQ-ARCH-006 / #281: a non-resuming attach (here a v1 session,
    /// which is what a `--check` probe makes) destroys parked state.
    #[tokio::test]
    async fn non_resuming_attach_destroys_parked_v2() {
        let (hub, _) = hub();
        let (session, _id, _peer) = parked_v2(&hub);
        let (a, _b) = tokio::io::duplex(1024);
        let probe = spawn_broker(a);
        hub.insert(
            "assistant".into(),
            probe,
            SessionTransport::Tls,
            None,
            None,
            kharon_connector::WIRE_VERSION,
            None,
        );
        assert!(session.is_dead(), "the parked core was shut down");
        assert!(
            hub.resume_attach(
                "assistant",
                "hash1",
                None,
                None,
                Some("hash2".into()),
                SessionTransport::Tls
            )
            .is_none(),
            "nothing parked remains to resume"
        );
    }

    /// REQ-ARCH-006: grace is bounded by the credential. A parked
    /// Connect session past its `expires_at`, or parked past its grace
    /// deadline, cannot be resurrected.
    #[tokio::test]
    async fn parked_v2_resume_is_bounded_by_credential_and_grace() {
        let (hub, _) = connect_hub();
        let now = unix_now();
        let (a, _b) = tokio::io::duplex(64 * 1024);
        let session = spawn_broker_v2(a);
        let (id, _) = hub.insert(
            CID.into(),
            session.clone(),
            SessionTransport::Ws,
            Some(now + 3600),
            Some("kh_at_good".into()),
            WIRE_VERSION_V2,
            Some("hash1".into()),
        );
        session.detach_transport();
        // Parked past its grace deadline.
        hub.mark_parked(CID, id, Instant::now() - Duration::from_secs(1));
        assert!(
            hub.resume_attach(
                CID,
                "hash1",
                Some(now + 3600),
                Some("kh_at_good"),
                Some("hash2".into()),
                SessionTransport::Ws
            )
            .is_none(),
            "grace ran out"
        );
        // Within grace, but the credential binding has moved on
        // (a different record): no resume.
        hub.mark_parked(CID, id, Instant::now() + GRACE_WINDOW);
        assert!(
            hub.resume_attach(
                CID,
                "hash1",
                Some(now + 3600),
                Some("kh_at_other"),
                Some("hash2".into()),
                SessionTransport::Ws
            )
            .is_none(),
            "the binding must be the same record"
        );
        // The same binding resumes.
        assert!(
            hub.resume_attach(
                CID,
                "hash1",
                Some(now + 3600),
                Some("kh_at_good"),
                Some("hash2".into()),
                SessionTransport::Ws
            )
            .is_some()
        );
        // And an already-expired credential never resumes, parked or not.
        let (hub, _) = connect_hub();
        let (a, _b) = tokio::io::duplex(64 * 1024);
        let session = spawn_broker_v2(a);
        let (id, _) = hub.insert(
            CID.into(),
            session,
            SessionTransport::Ws,
            Some(now.saturating_sub(1)),
            Some("kh_at_good".into()),
            WIRE_VERSION_V2,
            Some("hash1".into()),
        );
        hub.mark_parked(CID, id, Instant::now() + GRACE_WINDOW);
        assert!(
            hub.resume_attach(
                CID,
                "hash1",
                Some(now.saturating_sub(1)),
                Some("kh_at_good"),
                Some("hash2".into()),
                SessionTransport::Ws
            )
            .is_none(),
            "expiry is a hard bound (REQ-OAU-009)"
        );
    }

    /// REQ-ARCH-006: `Hub::disconnect` reaches parked state too.
    #[tokio::test]
    async fn disconnect_destroys_parked_v2() {
        let (hub, _) = hub();
        let (session, _id, _peer) = parked_v2(&hub);
        hub.disconnect("assistant");
        assert!(session.is_dead());
        assert!(
            hub.resume_attach(
                "assistant",
                "hash1",
                None,
                None,
                Some("hash2".into()),
                SessionTransport::Tls
            )
            .is_none()
        );
    }

    // ---- REQ-ARCH-006 end to end: real TLS, real Hub, agent core ----

    use kharon_connector::{
        AgentCore, FRAME_ACK, FRAME_CLOSE, FRAME_DATA, FRAME_OPEN, FRAME_PING, FRAME_PONG, Frame,
        ServerHelloV2, TlsVersions, agent_core, connect_pinned_stream, encode_frame_v2,
        read_server_hello_v2, write_client_hello_v2,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct V2Rig {
        hub: Arc<Hub>,
        events: Arc<Mutex<Vec<String>>>,
        addr: SocketAddr,
        pin: [u8; 32],
        plain: String,
    }

    async fn v2_rig() -> V2Rig {
        let floor = ParamFloor {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let argon = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(8, 1, 1, None).unwrap(),
        );
        let (secret, hash) = generate_tunnel_with(&argon, "assistant");
        let plain = secret.expose_secret().clone();
        let store = TokenStore::with_floor_and_prefix(
            [("assistant", hash.as_str())],
            &floor,
            TUNNEL_PREFIX,
        )
        .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let hub = Arc::new(Hub::with_events(
            store,
            Arc::new(move |e| sink.lock().unwrap().push(format!("{e}"))),
        ));
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = kharon_connector::pin_of_der(certified.cert.der());
        let server_cfg = kharon_connector::server_config_from_pem_with(
            certified.cert.pem().as_bytes(),
            certified.key_pair.serialize_pem().as_bytes(),
            TlsVersions::Tls13Only,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(accept(listener, server_cfg, Arc::clone(&hub)));
        V2Rig {
            hub,
            events,
            addr,
            pin,
            plain,
        }
    }

    fn event_count(events: &Mutex<Vec<String>>, needle: &str) -> usize {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.contains(needle))
            .count()
    }

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

    /// One v2 dial + auth against the rig's listener.
    async fn dial_v2(
        rig: &V2Rig,
        resume: Option<&[u8]>,
    ) -> (tokio_rustls::client::TlsStream<TcpStream>, ServerHelloV2) {
        let tcp = TcpStream::connect(rig.addr).await.unwrap();
        let mut tls = connect_pinned_stream("localhost", rig.pin, tcp, TlsVersions::Tls13Only)
            .await
            .unwrap();
        write_client_hello_v2(&mut tls, "assistant", &rig.plain, resume)
            .await
            .unwrap();
        let hello = read_server_hello_v2(&mut tls).await.unwrap();
        assert_eq!(hello.status, AUTH_OK, "the v2 hello was refused");
        (tls, hello)
    }

    /// Yield until `cond` holds (task-driven state only; the paused
    /// clock must not be advanced by the waiting itself).
    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..100_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("wait_until gave up: {what}");
    }

    async fn attach_agent(rig: &V2Rig, cdp: SocketAddr) -> (AgentCore, Vec<u8>) {
        let (tls, hello) = dial_v2(rig, None).await;
        let core = agent_core(cdp).unwrap();
        core.attach(tls).await;
        wait_until("hub connected", || rig.hub.is_connected("assistant")).await;
        (
            core,
            hello
                .session_token
                .expect("v2 issues a session token")
                .as_slice()
                .to_vec(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn v2_drop_and_resume_end_to_end() {
        let rig = v2_rig().await;
        let cdp = echo_server().await;
        let (core, token1) = attach_agent(&rig, cdp).await;
        let since1 = rig.hub.session_since("assistant");

        let mut io = rig.hub.open_stream("assistant").await.unwrap();
        io.write_all(b"before").await.unwrap();
        let mut buf = [0u8; 6];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"before");

        // The drop: both cores park, no detach is reported.
        core.detach_transport();
        wait_until("broker parked", || !rig.hub.is_connected("assistant")).await;
        assert_eq!(event_count(&rig.events, "attached:"), 1);
        assert_eq!(event_count(&rig.events, "detached:"), 0);

        // Broker-side bytes written while parked are retained.
        io.write_all(b"parked-bytes").await.unwrap();

        // Inside the grace window, the agent redials with its token.
        tokio::time::advance(Duration::from_secs(10)).await;
        let (tls2, hello2) = dial_v2(&rig, Some(&token1)).await;
        assert!(hello2.resumed, "the parked session resumed");
        let token2 = hello2
            .session_token
            .expect("rotation issues a token")
            .as_slice()
            .to_vec();
        assert_ne!(token1, token2, "the session token rotates on resume");
        core.attach(tls2).await;
        wait_until("hub reconnected", || rig.hub.is_connected("assistant")).await;

        let mut buf = [0u8; 12];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"parked-bytes");
        io.write_all(b"after").await.unwrap();
        let mut buf = [0u8; 5];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after");

        // A resume is neither an attach nor a detach, and the session
        // identity/"since" survived it.
        assert_eq!(event_count(&rig.events, "attached:"), 1);
        assert_eq!(event_count(&rig.events, "detached:"), 0);
        assert_eq!(rig.hub.session_since("assistant"), since1);
    }

    #[tokio::test(start_paused = true)]
    async fn v2_grace_expiry_tears_down_the_parked_session() {
        let rig = v2_rig().await;
        let cdp = echo_server().await;
        let (core, token1) = attach_agent(&rig, cdp).await;
        let mut io = rig.hub.open_stream("assistant").await.unwrap();
        io.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        io.read_exact(&mut buf).await.unwrap();

        core.detach_transport();
        wait_until("broker parked", || !rig.hub.is_connected("assistant")).await;

        // Past GRACE_WINDOW (tests are driven by the constant, never a
        // literal) the parked core gets today's teardown.
        tokio::time::advance(GRACE_WINDOW + Duration::from_secs(5)).await;
        wait_until("detach reported", || {
            event_count(&rig.events, "detached:") == 1
        })
        .await;
        assert!(rig.hub.session_since("assistant").is_none());
        let mut buf = [0u8; 1];
        assert_eq!(
            io.read(&mut buf).await.unwrap(),
            0,
            "the stream is at EOF after grace expiry"
        );

        // The old token is worthless now: a redial is a new session.
        let (tls2, hello2) = dial_v2(&rig, Some(&token1)).await;
        assert!(!hello2.resumed);
        let core2 = agent_core(cdp).unwrap();
        core2.attach(tls2).await;
        wait_until("new session connected", || {
            rig.hub.is_connected("assistant")
        })
        .await;
        assert_eq!(event_count(&rig.events, "attached:"), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn v2_wrong_resume_token_starts_a_new_session() {
        let rig = v2_rig().await;
        let cdp = echo_server().await;
        let (core, _token1) = attach_agent(&rig, cdp).await;
        let mut io = rig.hub.open_stream("assistant").await.unwrap();
        io.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        io.read_exact(&mut buf).await.unwrap();

        core.detach_transport();
        wait_until("broker parked", || !rig.hub.is_connected("assistant")).await;

        let junk = [0xEEu8; SESSION_TOKEN_BYTES];
        let (tls2, hello2) = dial_v2(&rig, Some(&junk)).await;
        assert!(!hello2.resumed, "a wrong token does not resume");
        let core2 = agent_core(cdp).unwrap();
        core2.attach(tls2).await;
        wait_until("new session connected", || {
            rig.hub.is_connected("assistant")
        })
        .await;
        // The non-resuming attach evicted the parked core (#281): the
        // old stream is dead and an attach was reported for the new one.
        let mut buf = [0u8; 1];
        assert_eq!(io.read(&mut buf).await.unwrap(), 0);
        assert_eq!(event_count(&rig.events, "attached:"), 2);
    }

    /// A canary built at runtime: a literal would sit in `.rodata`
    /// (a readable mapping) and the scan would count it forever.
    fn runtime_canary(tag: &str) -> String {
        format!(
            "CANARY-431-{}-{}",
            std::hint::black_box(tag),
            std::hint::black_box("9f2c")
        )
    }

    /// Count `needle` in this process's memory with the memscan
    /// helper (REQ-MEM-003), excluding the needle's own buffer — the
    /// one copy the test itself must hold.
    fn scan_hits(needle: &str) -> usize {
        let range = (needle.as_ptr() as usize)..(needle.as_ptr() as usize + needle.len());
        crate::memscan::count_occurrences(needle.as_bytes(), &[range])
            .expect("the canary scan must be able to read this process")
    }

    /// Hold fresh zeroed allocations across the size classes the
    /// protocol's transit buffers use, so freed copies of a canary
    /// are overwritten by zeros before a scan: a dropped plain `Vec`
    /// keeps its bytes in the allocator's bins until the chunk is
    /// reused, and the scan honestly counts them until then. The
    /// retained copies that matter are `Zeroizing` — wiped at drop,
    /// not merely freed — and the scan after a scrub is what shows
    /// no copy *survives* in live or freed-but-intact form.
    fn scrub_heap() -> Vec<Vec<u8>> {
        let mut held = Vec::new();
        // Large classes first: a big free chunk (a pump buffer, a
        // previous scan's read buffer) must be consumed whole and
        // zeroed before a smaller request can split it and leave a
        // canary-bearing remainder behind.
        for size in [262144usize, 65536, 32768, 16384, 8192] {
            for _ in 0..48 {
                held.push(vec![0u8; size]);
            }
        }
        // Then every small size class (payload and frame copies live
        // there; the allocator's per-class caches hold a few chunks
        // each, so churn well past them).
        for size in (16..=4096).step_by(16) {
            for _ in 0..32 {
                held.push(vec![0u8; size]);
            }
        }
        held
    }

    /// Yield until the tasks a teardown aborted have actually
    /// dropped, then scan (with a scrub held) until `needle` is gone
    /// or the attempts run out; returns the final count.
    async fn scan_until_zero(needle: &str) -> usize {
        let mut hits = usize::MAX;
        for _ in 0..10 {
            for _ in 0..200 {
                tokio::task::yield_now().await;
            }
            let _scrub = scrub_heap();
            hits = scan_hits(needle);
            if hits == 0 {
                break;
            }
        }
        hits
    }

    /// REQ-ARCH-006 canary posture, as a scan (not just a grep of the
    /// event log): bytes parked in a replay buffer are live protocol
    /// state. While parked, the scan finds them — the expected
    /// nonzero count is the retained `Zeroizing` copy plus the plain
    /// transit copies the payload passed through (the pump's read
    /// buffer, the `send_data` payload, the frame encoder) — they
    /// appear in no connector event, and after grace-expiry teardown
    /// the scan finds zero: every drop path out of the per-stream
    /// buffer wipes, and nothing is delivered late to a later session.
    #[tokio::test(start_paused = true)]
    async fn v2_parked_canary_is_never_reported_or_delivered_late() {
        let canary = runtime_canary("PARKED");
        let rig = v2_rig().await;
        let cdp = echo_server().await;
        let (core, _token1) = attach_agent(&rig, cdp).await;
        let mut io = rig.hub.open_stream("assistant").await.unwrap();

        core.detach_transport();
        wait_until("broker parked", || !rig.hub.is_connected("assistant")).await;
        io.write_all(canary.as_bytes()).await.unwrap();
        // Let the pump move the bytes into the replay buffer.
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }

        for line in rig.events.lock().unwrap().iter() {
            assert!(
                !line.contains("CANARY-431"),
                "the canary reached a connector event: {line}"
            );
        }
        let parked_hits = scan_hits(&canary);
        assert!(
            parked_hits >= 1,
            "the parked canary must be present in live retained state"
        );

        // Grace expires with the canary still unacknowledged: it is
        // discarded with the core.
        tokio::time::advance(GRACE_WINDOW + Duration::from_secs(5)).await;
        wait_until("detach reported", || {
            event_count(&rig.events, "detached:") == 1
        })
        .await;
        drop(io);
        assert_eq!(
            scan_until_zero(&canary).await,
            0,
            "after grace-expiry teardown no canary copy may survive"
        );

        // A fresh session's stream carries none of it.
        let (core2, _token2) = attach_agent(&rig, cdp).await;
        let _ = core2;
        let mut io2 = rig.hub.open_stream("assistant").await.unwrap();
        io2.write_all(b"clean").await.unwrap();
        let mut buf = [0u8; 5];
        io2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"clean");
        for line in rig.events.lock().unwrap().iter() {
            assert!(!line.contains("CANARY-431"));
        }
    }

    /// Scan (synchronously, after a phase's runtime is dropped)
    /// until `needle` is gone or the attempts run out; returns the
    /// final count. The runtime drop matters: the pumps' and tasks'
    /// allocations are only freed — and the scrub only able to
    /// overwrite them — once the runtime that owned them is gone.
    fn scan_after_scrub_sync(needle: &str) -> usize {
        let mut hits = usize::MAX;
        for _ in 0..20 {
            let _scrub = scrub_heap();
            hits = scan_hits(needle);
            if hits == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        hits
    }

    /// Read one v2 frame for the ACK-phase relay below. The wire
    /// codec is private to kharon-connector, so the relay decodes
    /// the documented v2 layout by hand (9-byte header; DATA carries
    /// an extra `u64be` offset) and re-encodes with the public
    /// [`encode_frame_v2`]. Returns `None` at EOF or on any frame
    /// the relay does not model — either ends the relay.
    async fn relay_read_frame(rd: &mut (impl AsyncRead + Unpin)) -> Option<Frame> {
        let mut hdr = [0u8; 9];
        rd.read_exact(&mut hdr).await.ok()?;
        let typ = hdr[0];
        let id = u32::from_be_bytes(hdr[1..5].try_into().unwrap());
        let len = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) as usize;
        let offset = if typ == FRAME_DATA {
            let mut off = [0u8; 8];
            rd.read_exact(&mut off).await.ok()?;
            Some(u64::from_be_bytes(off))
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        if len > 0 {
            rd.read_exact(&mut payload).await.ok()?;
        }
        match typ {
            FRAME_OPEN => Some(Frame::Open { id }),
            FRAME_DATA => Some(Frame::Data2 {
                id,
                offset: offset?,
                payload,
            }),
            FRAME_ACK => Some(Frame::Ack {
                id,
                upto: u64::from_be_bytes(payload[..8].try_into().ok()?),
            }),
            FRAME_CLOSE => Some(Frame::Close {
                id,
                reason: *payload.first()?,
            }),
            FRAME_PING => Some(Frame::Ping),
            FRAME_PONG => Some(Frame::Pong),
            _ => None,
        }
    }

    async fn relay_write_frame(wr: &mut (impl AsyncWrite + Unpin), frame: &Frame) -> bool {
        let Some(bytes) = encode_frame_v2(frame) else {
            return false;
        };
        wr.write_all(&bytes).await.is_ok() && wr.flush().await.is_ok()
    }

    /// The other two wipe paths of the same posture, at pair level:
    /// after an ACK the retained copy is gone, and after an overflow
    /// close the parked buffer is gone. The two phases measure
    /// differently, on purpose (Nyx review on PR #432):
    /// - The ACK phase scans LIVE — before and after one ACK,
    ///   before any shutdown, with no heap scrub, and with nothing
    ///   but that ACK processed between the two scans (a gated
    ///   relay between the pair holds the ACK for the first scan;
    ///   Nyx review R6 on PR #432). What this catches is a copy
    ///   that SURVIVES the ACK (still retained, e.g. under a
    ///   `mem::forget` mutation of the ACK handler, the count does
    ///   not drop). What it does NOT catch is a copy that is freed
    ///   without being wiped: Nyx verified (review R6, PR #432)
    ///   that a plain `drop(raw)` mutation of the retained payload
    ///   passes this scan in her runs, so no claim is made here
    ///   that the freed chunk was wiped before the free — the wipe
    ///   rests on the payload's `Zeroizing` type, not on this test.
    /// - The overflow phase stays teardown-based (scan after the
    ///   runtime drops, scrubbed, residual bound): the overflow
    ///   close's claim is that no copy SURVIVES the close, which is
    ///   what a post-teardown scan measures.
    #[test]
    fn v2_canary_scan_after_ack_and_after_overflow_close() {
        use kharon_connector::{REPLAY_BUFFER_BYTES, spawn_broker_v2};
        // ---- after an ACK ----
        // The CDP peer is a sink that counts what it received and
        // zeroes its read buffer: a delivered copy in the *peer's*
        // hands is delivery, not leakage, so the peer here keeps
        // nothing — what the scan then measures is kharon's copies.
        //
        // Nyx review R6 (PR #432): the two scans must differ ONLY by
        // the ACK. The previous A/B re-parked and re-wrote the
        // canary between scans, so the second write's own copies
        // made `reparked > after_ack` hold even when the first
        // retained copy was never wiped — a stale copy counted in
        // both scans and cancelled out. Here a frame relay sits
        // between the pair with the agent->broker direction gated:
        // the canary is delivered (the sink has it, the agent has
        // ACKed), the relay holds the ACK frame, scan A runs; the
        // gate opens, the ACK — and nothing else — is processed,
        // scan B runs. B must sit below A by at least the retained
        // copy the ACK handler drops (and wipes).
        let canary = runtime_canary("SCANACK");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cdp = listener.local_addr().unwrap();
            tokio::spawn({
                let received = Arc::clone(&received);
                async move {
                    loop {
                        let Ok((mut sock, _)) = listener.accept().await else {
                            break;
                        };
                        let received = Arc::clone(&received);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 8192];
                            loop {
                                match sock.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        received.fetch_add(n, Ordering::SeqCst);
                                        buf[..n].fill(0);
                                    }
                                }
                            }
                        });
                    }
                }
            });
            // The relay: two duplex hops with a frame forwarder on
            // each direction. The agent->broker forwarder reads a
            // frame first and only then waits for the gate, so an
            // ACK produced while the gate is closed is provably held
            // in the relay (counted in `held_acks`), never delivered.
            let (broker_io, relay_b) = tokio::io::duplex(256 * 1024);
            let (relay_a, agent_io) = tokio::io::duplex(256 * 1024);
            let (mut b_rd, mut b_wr) = tokio::io::split(relay_b);
            let (mut a_rd, mut a_wr) = tokio::io::split(relay_a);
            tokio::spawn(async move {
                loop {
                    let Some(frame) = relay_read_frame(&mut b_rd).await else {
                        break;
                    };
                    if !relay_write_frame(&mut a_wr, &frame).await {
                        break;
                    }
                }
            });
            let (gate_tx, gate_rx) = watch::channel(true);
            let held_acks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            tokio::spawn({
                let held_acks = Arc::clone(&held_acks);
                async move {
                    let mut gate = gate_rx;
                    loop {
                        let Some(frame) = relay_read_frame(&mut a_rd).await else {
                            break;
                        };
                        let is_ack = matches!(frame, Frame::Ack { .. });
                        if is_ack {
                            held_acks.fetch_add(1, Ordering::SeqCst);
                        }
                        while !*gate.borrow_and_update() {
                            if gate.changed().await.is_err() {
                                return;
                            }
                        }
                        if !relay_write_frame(&mut b_wr, &frame).await {
                            break;
                        }
                        if is_ack {
                            held_acks.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                }
            });
            let broker = spawn_broker_v2(broker_io);
            let core = agent_core(cdp).unwrap();
            core.attach(agent_io).await;
            let mut io = broker.open_stream().await.unwrap();
            // Close the gate before the canary moves: the delivery
            // (broker->agent) is ungated, the ACK cannot come back.
            gate_tx.send(false).unwrap();
            // The canary rides at the head of a 4 KiB payload: every
            // copy of the payload — retained, pump, transit — holds
            // the needle exactly once, and the payload's size class
            // keeps the small ACK-path allocations between the scans
            // from reusing (and silently overwriting) a freed copy.
            let mut chunk = canary.as_bytes().to_vec();
            chunk.resize(4096, 0);
            io.write_all(&chunk).await.unwrap();
            wait_until("the sink received the canary chunk", || {
                received.load(Ordering::SeqCst) >= 4096
            })
            .await;
            wait_until("the relay is holding the ACK", || {
                held_acks.load(Ordering::SeqCst) >= 1
            })
            .await;
            for _ in 0..200 {
                tokio::task::yield_now().await;
            }
            let before_ack = scan_hits(&canary);
            assert!(
                before_ack >= 1,
                "with the ACK held, the broker's retained copy must be present"
            );
            // The only event between the two scans: the gate opens
            // and the held ACK is processed — the broker pops the
            // retained frame and its Zeroizing payload wipes.
            gate_tx.send(true).unwrap();
            wait_until("the relay released the ACK", || {
                held_acks.load(Ordering::SeqCst) == 0
            })
            .await;
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let after_ack = scan_hits(&canary);
            assert!(
                // B <= A - 1, spelled as a strict inequality.
                after_ack < before_ack,
                "the ACK must drop the count by at least the retained copy: \
                 before ACK {before_ack}, after ACK {after_ack}"
            );
            chunk.fill(0);
            drop(io);
            broker.shutdown();
            core.shutdown();
        });
        drop(rt);

        // ---- after an overflow close ----
        let canary = runtime_canary("SCANOVF");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cdp = echo_server().await;
            let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
            let broker = spawn_broker_v2(broker_io);
            let core = agent_core(cdp).unwrap();
            core.attach(agent_io).await;
            let mut victim = broker.open_stream().await.unwrap();
            victim.write_all(b"warm").await.unwrap();
            let mut buf = [0u8; 4];
            victim.read_exact(&mut buf).await.unwrap();
            broker.detach_transport();
            core.detach_transport();
            // Flood the parked victim with canary-bearing chunks past
            // the replay cap: the overflow close drops the whole
            // buffer. Each write is timeout-wrapped: while the pump
            // lives it consumes as fast as the test writes, but once
            // the overflow close kills the pump the duplex fills and
            // a write stalls — that stall, after more bytes than the
            // cap itself, is the proof the pump retained past the
            // cap and the close fired.
            let mut chunk = canary.as_bytes().to_vec();
            chunk.resize(16 * 1024, 0);
            let mut sent = 0usize;
            loop {
                match tokio::time::timeout(Duration::from_secs(2), victim.write_all(&chunk)).await {
                    Ok(Ok(())) => sent += chunk.len(),
                    Ok(Err(_)) => break,
                    Err(_) => break,
                }
            }
            assert!(
                sent > REPLAY_BUFFER_BYTES,
                "the flood must pass the replay cap before the close: sent {sent}"
            );
            chunk.fill(0);
            let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
            broker.attach(broker_io).await;
            core.attach(agent_io).await;
            let mut buf = [0u8; 16];
            let read = tokio::time::timeout(Duration::from_secs(10), victim.read(&mut buf)).await;
            assert!(
                matches!(read, Ok(Ok(0)) | Ok(Err(_))),
                "the overflowed stream is closed, got {read:?}"
            );
            drop(victim);
            broker.shutdown();
            core.shutdown();
        });
        drop(rt);
        // The same residual bound as the ACK phase above: the
        // parked buffer's retained copies (a scan while parked finds
        // them by the dozen) are wiped by the overflow close; what
        // remains is the test arena's unattributable residual.
        let hits = scan_after_scrub_sync(&canary);
        assert!(
            hits <= 2,
            "after an overflow close only the test arena's residual copies may remain, got {hits}"
        );
    }
}
