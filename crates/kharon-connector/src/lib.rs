//! Agent-initiated connector wire (SPEC OQ-14, path B).
//!
//! v1 is a raw TLS reverse tunnel. The agent dials the broker, pins the
//! broker certificate, presents a tunnel credential, and then relays the
//! broker's CDP bytes to a loopback address on the agent host. The broker
//! stays the CDP client. This crate is the framing both sides share; the
//! Argon2id check and the CDP WebSocket stay in `kharond`.
//!
//! # Wire version 1
//!
//! Everything after the TLS handshake is versioned by [`WIRE_VERSION`].
//! Bump it rather than overloading a field: the peer closes on a mismatch.
//!
//! 1. **Auth record**, each direction, `u32be` length then body (max
//!    [`AUTH_MAX`] bytes).
//!    - Client body: magic `KHCN`, version, `u16be` agent id, `u16be` token.
//!    - Server body: magic `KHCN`, version, status ([`AUTH_OK`],
//!      [`AUTH_UNAUTHORIZED`], [`AUTH_PROTOCOL`]).
//!    - Any status other than [`AUTH_OK`] ends the connection. No CDP
//!      dial happens before [`AUTH_OK`].
//! 2. **Frames**, both directions: `u8` type, `u32be` stream id, `u32be`
//!    length, payload (max [`MAX_PAYLOAD`]).
//!    - [`FRAME_OPEN`] broker → agent, **empty payload**. The agent dials
//!      only the loopback address in its own config. A non-empty payload
//!      is a protocol error (the broker cannot aim the dial). With
//!      DevToolsActivePort discovery that address is read from the file
//!      on every open (`127.0.0.1` plus the file's port); a missing or
//!      stale file fails the dial and leaves the session up.
//!    - The agent replies [`FRAME_OPEN`] with an empty payload once the
//!      TCP connect succeeded, or [`FRAME_CLOSE`] with
//!      [`CLOSE_DIAL_FAILED`].
//!    - [`FRAME_DATA`] is bytes. [`FRAME_CLOSE`] ends one stream.
//!      [`FRAME_PING`] / [`FRAME_PONG`] are empty keepalives.
//!
//! Stream ids are allocated by the broker, starting at 1. The agent opens
//! none. v1 backpressure is head-of-line: a stream that does not read
//! stalls the connection's reader (the per-stream queue is
//! [`STREAM_QUEUE`] frames). CDP does not need a credit window; one can
//! be added under a new version without changing the CDP client.
//!
//! Reconnect is not a frame. The agent drops the TLS session and dials
//! again. A new authenticated session for the same agent replaces the
//! previous one; streams on the old session fail.
//!
//! # Wire version 2 (REQ-ARCH-006)
//!
//! v2 makes a session resumable across a transport drop. The session
//! core — stream ids, per-stream byte counters, replay buffers, and on
//! the agent its loopback connections — is split from the transport
//! (reader/writer/ping tasks), which detaches on a drop and can
//! reattach.
//!
//! - **Negotiation.** The client hello's version byte is the offer;
//!   the broker dispatches on it before parsing the body
//!   ([`read_client_hello_any`]) and selects v1 or v2. Both are
//!   accepted concurrently until v1 is formally dropped. A v2 agent
//!   answered by a v1-only broker with a v1-shaped `AUTH_PROTOCOL`
//!   refusal retries as v1: that refusal, inside the pinned inner
//!   TLS, is the only downgrade signal — an EOF, timeout or reset
//!   before the hello is an ordinary failed dial that keeps the
//!   parked core and token. The downgrade loses
//!   resumability only — the pin and the credential check are
//!   version-independent. The WebSocket subprotocol stays
//!   [`WS_SUBPROTOCOL`]: it versions the outer binding, not the wire.
//! - **Auth.** The v2 client hello is the v1 record plus `u16be`
//!   resume length and an opaque resume token (0 = none). The v2
//!   server hello on [`AUTH_OK`] is `KHCN`, version, status, flags
//!   (bit 0: this attach resumed a parked session), `u16be` token
//!   length, and a fresh session token of [`SESSION_TOKEN_BYTES`]
//!   bytes. The token is single-use and rotates on every resume; the
//!   broker stores only its hash. It never authenticates by itself:
//!   the full credential check runs first on every attach, and a
//!   wrong or expired token starts a normal new session.
//! - **Frames.** DATA carries a `u64be` cumulative byte offset after
//!   the length (a 17-byte header), so a gap or overlap at a
//!   drop boundary is detectable instead of silently corrupting the
//!   stream. [`FRAME_ACK`] (payload `u64be`) acknowledges the highest
//!   contiguous byte received on a stream; a receiver ACKs when its
//!   inbound queue drains or every [`ACK_COALESCE_BYTES`] arrive.
//!   Each side retains unacknowledged frames per stream in a
//!   byte-denominated, zeroizing buffer capped at
//!   [`REPLAY_BUFFER_BYTES`]. While a transport is attached the
//!   sender waits for ACK credit rather than closing; overflow
//!   closes that stream only, with [`CLOSE_REPLAY_OVERFLOW`], in the
//!   parked case. On a
//!   resume both sides replay their unacknowledged suffix; duplicates
//!   (whose ACK was lost) are dropped by offset.
//! - **Close idempotence.** A stream's CLOSE is replay state, re-sent
//!   on every attach until the peer's answering CLOSE lands — but the
//!   answer itself is not: a side removes its slot once its answering
//!   CLOSE has been handed to a sender, and a dying transport can
//!   lose exactly that write. So on v2 a CLOSE for an unknown stream
//!   id is answered statelessly with [`CLOSE_GONE`], which is itself
//!   never answered: the closer's replayed CLOSE gets its answer on
//!   the next attach, its `local_closed` slot is removed by the
//!   `CLOSE_GONE`, and no slot leaks however many drops lose the
//!   answer (Nyx review R7, PR #432).
//! - **Parking and grace.** A drop parks the core for
//!   [`GRACE_WINDOW`] (30 s) from the broker's detection of the drop.
//!   Detection is bounded by [`IDLE_TIMEOUT`], so the real stall bound
//!   is detection + grace — about 20 s + 30 s (#430). Request and fill
//!   deadlines are **not** paused by parking. On expiry the parked
//!   session is torn down exactly as a v1 session is on transport
//!   death, and its unacknowledged bytes are discarded, never
//!   delivered late: a command already delivered whose reply was
//!   stranded stays an unknown outcome (that is #430 layer 2's job,
//!   and the safety argument for this layer). A parked session reads
//!   as absent to new streams. A non-resuming attach (a `--check`
//!   probe included), an owner disconnect, or the session
//!   credential's own expiry destroys parked state at once — the
//!   effective grace is `min(GRACE_WINDOW, time to expiry)`
//!   (REQ-OAU-009). A resume against a still-live session is a
//!   takeover of its core; a resume is not a replacement and emits
//!   neither a detach nor a `connector_replaced` record, and the
//!   session's identity and "session since" survive it.
//!
//! # Transport: WebSocket
//!
//! The same inner stack (pinned TLS, auth record, frames) can run inside a
//! WebSocket at `wss://<host>/connector`, so it can pass through a
//! Cloudflare Tunnel. The edge terminates the outer TLS and sees only
//! WebSocket messages that carry the inner TLS records: neither the tunnel
//! credential nor CDP bytes are visible to it.
//!
//! - Subprotocol [`WS_SUBPROTOCOL`], exact. No compression is negotiated.
//! - [`WsByteStream`] turns the WebSocket into a byte stream: binary
//!   messages in order, one message per write of at most [`MAX_WS_WRITE`]
//!   bytes, and a limit of [`WS_MAX_MESSAGE`] per inbound message
//!   ([`ws_config`]). A text message is an error.
//! - The inner TLS is **TLS 1.3 only** with no early data
//!   ([`TlsVersions::Tls13Only`]). The raw `:8789` path keeps
//!   [`TlsVersions::Default`].
//! - The broker admits at most [`WS_PREAUTH_SLOTS`] sockets that have not
//!   yet authenticated.
//!
//! # Adjusting this
//!
//! The constants and the codecs in [`frame`] and [`auth`] are the whole
//! v1 contract. `kharond` and `kharon-agent-connector` should not grow a
//! second copy.

#![forbid(unsafe_code)]

mod auth;
mod client;
mod devtools;
mod frame;
mod mux;
mod proxy;
mod tls;
mod ws;

pub use auth::{
    AnyClientHello, ClientHelloV2, HelloFailure, ServerHelloV2, read_client_hello,
    read_client_hello_any, read_client_hello_any_reporting, read_server_hello,
    read_server_hello_v2, write_client_hello, write_client_hello_v2, write_server_hello,
    write_server_hello_v2,
};
pub use client::{
    AgentParams, AgentV2State, AuthedSession, Leg, Transport, check_once, connect_and_auth,
    run_agent_once, run_agent_v2,
};
pub use devtools::{
    DevToolsEndpoint, DiscoverError, DiscoverSource, default_hermes_home, hermes_ephemeral_root,
    parse_devtools_active_port, read_devtools_active_port, resolve_devtools,
};
pub use frame::{Frame, encode_frame, encode_frame_v2};
pub use mux::{
    AgentCore, BrokerSession, MuxIo, OpenError, SessionEnd, StateChange, agent_core,
    agent_core_discovering, serve_agent, spawn_broker, spawn_broker_v2,
};
pub use proxy::{connect_http_proxy, proxy_creds_line};
pub use tls::{
    CertSha256, TlsMaterialError, TlsVersions, connect_pinned, connect_pinned_stream, pin_of_der,
    server_config_from_pem, server_config_from_pem_with,
};
pub use ws::{WsByteStream, ws_config};

/// Why [`run_agent_once`] stopped. Display text is fixed: it never includes
/// the tunnel token, the proxy credential, the certificate, or a peer's
/// response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    /// The broker certificate was not the pinned one (REQ-ARCH-002).
    #[error("broker TLS certificate did not match the pin")]
    BadCert,
    /// The broker refused the tunnel credential (REQ-ARCH-002).
    #[error("tunnel credentials were refused")]
    Unauthorized,
    /// The HTTP proxy returned 407. The credential and the proxy's
    /// response are not part of this error.
    #[error("proxy authentication was refused")]
    ProxyAuth,
    /// The peer did not speak version 1.
    #[error("connector protocol error")]
    Protocol,
    /// The TLS session ended after a successful auth.
    #[error("connector connection ended")]
    Disconnected,
    /// `cdp` is not a loopback socket. The connector will not dial it.
    #[error("cdp address is not a loopback socket")]
    CdpNotLoopback,
    /// The broker host did not resolve.
    #[error("cannot resolve the broker host")]
    Dns,
    /// The TCP connect failed.
    #[error("tcp connect failed ({kind})")]
    Tcp {
        /// The OS error kind, never the peer's text.
        kind: std::io::ErrorKind,
    },
    /// The proxy answered CONNECT with this status (0: no HTTP response).
    #[error("{}", proxy_status_text(*code))]
    ProxyStatus { code: u16 },
    /// The outer TLS (to the edge) failed, with a WebPKI error class.
    #[error("outer TLS to the broker host failed: {0}")]
    OuterTls(OuterTlsClass),
    /// The WebSocket upgrade was answered with this status as received
    /// (0: no HTTP response; 101: the subprotocol was not echoed).
    #[error("{}", upgrade_text(*status))]
    Upgrade { status: u16 },
    /// The inner TLS handshake failed for a reason other than the pin.
    #[error("inner TLS handshake failed")]
    InnerTls,
}

/// Why the outer TLS failed, as fixed text. It is mapped from rustls's
/// certificate error and never carries the peer's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OuterTlsClass {
    /// The certificate chain does not end in a trusted root.
    #[error("untrusted issuer")]
    UntrustedIssuer,
    /// The certificate is not valid for the host name dialed.
    #[error("name mismatch")]
    NameMismatch,
    /// The certificate is expired or not yet valid.
    #[error("expired or not yet valid")]
    Expired,
    /// Any other certificate error.
    #[error("other certificate error")]
    OtherCertificate,
    /// The handshake failed for a reason that is not a certificate error
    /// (or timed out).
    #[error("handshake failed")]
    HandshakeFailed,
}

impl OuterTlsClass {
    /// Classify a failed outer handshake.
    pub fn of_io(e: &std::io::Error) -> Self {
        use rustls::CertificateError as C;
        let Some(rustls::Error::InvalidCertificate(cert)) = e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        else {
            return Self::HandshakeFailed;
        };
        match cert {
            C::UnknownIssuer => Self::UntrustedIssuer,
            C::NotValidForName | C::NotValidForNameContext { .. } => Self::NameMismatch,
            C::Expired
            | C::ExpiredContext { .. }
            | C::NotValidYet
            | C::NotValidYetContext { .. } => Self::Expired,
            _ => Self::OtherCertificate,
        }
    }
}

fn proxy_status_text(code: u16) -> String {
    match code {
        0 => "proxy CONNECT got no answer".to_owned(),
        c => format!("proxy CONNECT answered {c}"),
    }
}

fn upgrade_text(status: u16) -> String {
    match status {
        0 => "websocket upgrade got no HTTP response".to_owned(),
        101 => {
            "websocket upgrade answered 101 without the kharon-connector.v1 subprotocol".to_owned()
        }
        s => format!("websocket upgrade answered {s}"),
    }
}

/// ASCII magic at the start of both auth bodies.
pub const MAGIC: &[u8; 4] = b"KHCN";
/// Bump when an auth body or frame stops being readable as v1.
pub const WIRE_VERSION: u8 = 1;
/// Wire v2 (REQ-ARCH-006): resumable sessions. The client hello's version
/// byte is the offer; the broker dispatches on it before parsing the body
/// and selects v1 or v2. v1 remains accepted until formally dropped.
pub const WIRE_VERSION_V2: u8 = 2;

/// Largest auth body (length prefix not included).
pub const AUTH_MAX: usize = 1024;
/// Largest frame payload. Larger lengths are a protocol error.
pub const MAX_PAYLOAD: usize = 16 * 1024;
/// Broker-side cap on streams open at once (discovery + WebSocket, with room).
pub const MAX_STREAMS: usize = 32;
/// Inbound frames buffered per stream before the connection reader waits.
pub const STREAM_QUEUE: usize = 8;
/// Outbound frames buffered per connection before a writer waits.
pub const OUTBOX_QUEUE: usize = 32;

/// How often each side sends [`FRAME_PING`] (#430: 5 s, was 20 s). Each
/// side also answers every PING with a PONG, so a side's idle timer is
/// fed by the replies to its own pings even when the peer pings less
/// often (a peer built before #430 pings every 20 s).
pub const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// Drop the connection if no frame arrives for this long (#430: 20 s,
/// was 90 s). Bounds how long a drop the edge does not report (no close,
/// no reset) goes unnoticed.
pub const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
// The idle timeout covers at least four ping round trips, so one or two
// lost or late PONGs never end a healthy session.
const _: () = assert!(IDLE_TIMEOUT.as_secs() >= 4 * PING_INTERVAL.as_secs());
/// How long the agent waits for its loopback CDP dial.
pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub const AUTH_OK: u8 = 0;
pub const AUTH_UNAUTHORIZED: u8 = 1;
pub const AUTH_PROTOCOL: u8 = 2;

pub const FRAME_OPEN: u8 = 1;
pub const FRAME_DATA: u8 = 2;
pub const FRAME_CLOSE: u8 = 3;
pub const FRAME_PING: u8 = 4;
pub const FRAME_PONG: u8 = 5;
/// v2 only: payload is a `u64be`, the highest contiguous byte the sender
/// of the ACK has received on that stream (REQ-ARCH-006).
pub const FRAME_ACK: u8 = 6;

pub const CLOSE_NORMAL: u8 = 0;
pub const CLOSE_DIAL_FAILED: u8 = 1;
pub const CLOSE_RESET: u8 = 2;
/// v2 only: the stream's replay buffer overflowed; that stream alone
/// closes (REQ-ARCH-006).
pub const CLOSE_REPLAY_OVERFLOW: u8 = 3;
/// v2 only: the sender has no stream slot for the id a CLOSE named —
/// the stateless answer to a CLOSE whose own answering CLOSE was lost
/// in a transport drop (REQ-ARCH-006, Nyx review R7 on PR #432). It is
/// itself never answered: a `CLOSE_GONE` for an unknown id is ignored,
/// a slot that already closed its side is removed by it, and an open
/// slot treats it as a first CLOSE.
pub const CLOSE_GONE: u8 = 4;

/// How long a dropped v2 session core is parked for a resume, from the
/// broker's detection of the drop (REQ-ARCH-006). The real stall bound
/// is detection + grace: detection is bounded by [`IDLE_TIMEOUT`], so
/// it is ~20 s + 30 s (#430). Request
/// and fill deadlines are *not* paused by parking.
pub const GRACE_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);
/// Per-stream cap on retained, unacknowledged bytes in a v2 replay
/// buffer (REQ-ARCH-006). Byte-denominated, not frame-counted.
pub const REPLAY_BUFFER_BYTES: usize = 256 * 1024;
/// A receiver ACKs a v2 stream when its inbound queue drains or this
/// many bytes have arrived since the last ACK, whichever comes first.
pub const ACK_COALESCE_BYTES: u64 = 64 * 1024;
/// Length of the opaque session token a v2 server hello issues.
pub const SESSION_TOKEN_BYTES: usize = 32;
/// Largest resume token a v2 client hello may present.
pub const RESUME_TOKEN_MAX: usize = 64;

/// Duplex buffer between a CDP byte stream and the frame pump.
///
/// One in-page fill carries the isolated-world script (tens of KiB) plus
/// the WebSocket framing, so the buffer is well above [`MAX_PAYLOAD`].
pub const DUPLEX_BYTES: usize = 256 * 1024;

/// The WebSocket subprotocol, exact. The server answers with this or refuses.
pub const WS_SUBPROTOCOL: &str = "kharon-connector.v1";
/// Largest inbound WebSocket message and frame.
pub const WS_MAX_MESSAGE: usize = 64 * 1024;
/// Largest payload of one outbound WebSocket message: one frame plus the
/// TLS record overhead.
pub const MAX_WS_WRITE: usize = 16 * 1024 + 256;
/// Broker-side cap on WebSocket sockets that have not authenticated yet,
/// separate from the raw listener's budget.
pub const WS_PREAUTH_SLOTS: usize = 8;
