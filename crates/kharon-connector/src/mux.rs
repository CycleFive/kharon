//! Multiplex loopback TCP streams over one authenticated connection.
//!
//! v1 backpressure is head-of-line on purpose: the reader does not pull
//! the next frame until the current [`FRAME_DATA`] has been queued for
//! its stream, and a full per-stream queue waits. A credit window would
//! be a new [`crate::WIRE_VERSION`].
//!
//! Wire v2 (REQ-ARCH-006) splits the session from its transport. A
//! session core ([`Inner`]) owns the stream ids, the per-stream byte
//! counters, the replay buffers and — on the agent — the loopback
//! connections. Reader/writer/ping tasks belong to one transport
//! attach; when the transport dies they detach and the core parks.
//! A later attach replays the unacknowledged suffix of every stream
//! from the core's retained frames. On v1 a transport death is the
//! session's death, exactly as before.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::devtools::CdpTarget;
use crate::frame::{Frame, FrameError, read_frame, read_frame_v2, write_frame, write_frame_v2};
use crate::{
    ACK_COALESCE_BYTES, CLOSE_DIAL_FAILED, CLOSE_GONE, CLOSE_NORMAL, CLOSE_REPLAY_OVERFLOW,
    CLOSE_RESET, DIAL_TIMEOUT, DUPLEX_BYTES, MAX_STREAMS, OUTBOX_QUEUE, PING_INTERVAL,
    REPLAY_BUFFER_BYTES, STREAM_QUEUE, WIRE_VERSION, WIRE_VERSION_V2,
};

/// The byte stream the broker's CDP client reads and writes.
///
/// Dropping it closes the stream (the peer sees [`FRAME_CLOSE`]).
pub struct MuxIo {
    io: tokio::io::DuplexStream,
}

impl AsyncRead for MuxIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Why a transport ended (#430). Reasons only: no peer data, no counts
/// of anything but time. The first cause wins; the teardown that follows
/// does not overwrite it. On v2 each attach starts with no reason: the
/// reason is that of the latest transport, which a parked core keeps
/// until its next attach or its teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// No frame arrived for [`crate::IDLE_TIMEOUT`]: the path went quiet
    /// without a close or a reset (an edge stall, a dead NAT mapping).
    IdleTimeout,
    /// Reading failed: a reset, or a TLS or WebSocket error.
    ReadError,
    /// Writing failed.
    WriteError,
    /// The peer, or an edge in front of it, closed the connection
    /// cleanly. On the agent this includes the broker ending the session
    /// because a newer one replaced it: the wire carries no reason, and
    /// the broker's detach line names it.
    Closed,
    /// The peer sent a frame the wire version does not allow.
    ProtocolError,
    /// A local stream could not take its bytes (its pump had ended).
    StreamError,
    /// This side ended the session ([`BrokerSession::shutdown`],
    /// [`AgentCore::shutdown`]) or detached the transport.
    Shutdown,
}

impl SessionEnd {
    /// The fixed log word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdleTimeout => "idle timeout",
            Self::ReadError => "read error",
            Self::WriteError => "write error",
            Self::Closed => "closed by peer",
            Self::ProtocolError => "protocol error",
            Self::StreamError => "stream error",
            Self::Shutdown => "shutdown",
        }
    }

    fn of_read(e: FrameError) -> Self {
        match e {
            FrameError::Idle => Self::IdleTimeout,
            FrameError::Eof => Self::Closed,
            FrameError::Io => Self::ReadError,
            FrameError::Write => Self::WriteError,
            FrameError::Protocol => Self::ProtocolError,
        }
    }
}

impl std::fmt::Display for SessionEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// The connection is gone.
    #[error("connector connection closed")]
    Closed,
    /// The agent could not dial its loopback CDP address.
    #[error("connector dial failed")]
    DialFailed,
    /// [`MAX_STREAMS`] is already in use.
    #[error("too many connector streams")]
    TooManyStreams,
}

/// The current transport's outbox, plus the v2 replay gate.
/// Detached (v2 parking) is a state, not a closed channel: sends fail
/// fast and the caller retains the frame in the replay buffer instead.
///
/// The sender and the `replaying` flag live under ONE lock, and the
/// live path ([`Inner::send_data`]) captures its sender in the same
/// read that checks the gate. That is load-bearing: with the gate and
/// the sender read separately, a pump could pass the gate on the old
/// transport, an attach could install the new transport underneath
/// it, and the pump's frame would land on the new transport ahead of
/// that attach's replay — the peer then sees an offset above its
/// `recv_next` and fails the transport with a protocol error. With
/// one lock, a sender captured before an attach points at the old
/// (detached) channel, whose send simply fails (the frame is already
/// retained), and a sender asked for during a replay is refused
/// until the replay has been queued.
#[derive(Clone)]
struct Outbox {
    state: Arc<Mutex<OutboxState>>,
}

struct OutboxState {
    tx: Option<mpsc::Sender<Frame>>,
    /// A replay is being queued onto a freshly attached transport.
    /// While set, the live path does not take a sender: a live frame
    /// must never overtake the older retained frames the replay is
    /// flushing.
    replaying: bool,
}

/// What the live path sees when it asks [`Outbox`] for a sender.
enum LiveSender {
    /// Not replaying, attached: send on exactly this sender.
    Sender(mpsc::Sender<Frame>),
    /// A replay is being queued: wait, then ask again.
    Replaying,
    /// No transport: the frame stays in the replay buffer.
    Detached,
}

impl Outbox {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(OutboxState {
                tx: None,
                replaying: false,
            })),
        }
    }

    /// Install a transport's sender and its replay gate together:
    /// a v2 attach gates live sends until its replay is queued, a
    /// v1 attach never gates.
    fn attach(&self, tx: mpsc::Sender<Frame>, replaying: bool) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.tx = Some(tx);
        state.replaying = replaying;
    }

    fn detach(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.tx = None;
        // No transport means no replay can still be flushing onto
        // one: a gate waiter re-checks as detached (its frame is
        // retained) instead of waiting for a replay that is gone.
        // The replay owner still calls `finish_replay` on its way
        // out; clearing twice is harmless.
        state.replaying = false;
    }

    fn is_attached(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .tx
            .is_some()
    }

    /// The live path's gate and sender as a single read (see the
    /// type comment): the returned sender is the transport that was
    /// current *while the gate was open*, never a later attach's.
    fn live_sender(&self) -> LiveSender {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.replaying {
            return LiveSender::Replaying;
        }
        match &state.tx {
            Some(tx) => LiveSender::Sender(tx.clone()),
            None => LiveSender::Detached,
        }
    }

    /// End a replay: live sends may take the transport's sender
    /// again. The caller bumps the credit generation so gate waiters
    /// re-check.
    fn finish_replay(&self) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replaying = false;
    }

    async fn send(&self, frame: Frame) -> Result<(), ()> {
        let tx = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .tx
            .clone()
            .ok_or(())?;
        tx.send(frame).await.map_err(|_| ())
    }

    fn try_send(&self, frame: Frame) -> Result<(), ()> {
        let tx = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .tx
            .clone()
            .ok_or(())?;
        tx.try_send(frame).map_err(|_| ())
    }
}

/// One retained, unacknowledged DATA frame in a v2 replay buffer. The
/// payload is zeroizing: replay buffers hold fill secrets (REQ-CRY-006),
/// so every drop path — ack, overflow, expiry, eviction — wipes them.
struct Retained {
    offset: u64,
    payload: Zeroizing<Vec<u8>>,
}

/// Per-stream v2 counters and retention, one direction each way.
#[derive(Default)]
struct StreamState {
    /// Offset the next byte this side sends on the stream gets.
    send_next: u64,
    /// Unacknowledged sent frames, oldest first.
    unacked: VecDeque<Retained>,
    /// Sum of `unacked` payload lengths; the replay cap is denominated
    /// in these bytes ([`REPLAY_BUFFER_BYTES`]), not in frames.
    unacked_bytes: usize,
    /// Highest contiguous byte received from the peer (exclusive).
    recv_next: u64,
    /// Bytes received since the last ACK sent.
    recv_since_ack: u64,
    /// This side has ended the stream (a CLOSE is sent or queued).
    local_closed: bool,
    /// The peer has ended the stream (its CLOSE arrived). The slot
    /// is removed only once it is closed from both sides: the first
    /// CLOSE does not remove it, it closes the inbound queue so the
    /// pump drains, ends, and answers with this side's own CLOSE
    /// behind its tail (REQ-ARCH-006, Nyx review R5 on PR #432 —
    /// removing the slot on the first CLOSE stranded the closing
    /// side's `local_closed` slot forever, and `alloc_id` counted
    /// the leak until `open_stream` hit [`MAX_STREAMS`]).
    peer_closed: bool,
    /// A CLOSE this side owes the peer, held until the stream's
    /// retained frames have been replayed on the next attach: a CLOSE
    /// that went out first would make the peer drop the slot, and the
    /// replayed tail behind it would be reset and lost. Recorded even
    /// when the CLOSE also goes out immediately, so a send that lands
    /// on a stale pre-attach channel is still replayed. The replay
    /// does NOT take it: while the slot is `local_closed`, every
    /// attach's replay re-sends the CLOSE behind the stream's data —
    /// a CLOSE queued onto a transport that dies before the peer
    /// reads it is owed again on the next attach, exactly like the
    /// retained data (Duet review, PR #432). The slot's removal (the
    /// peer's own CLOSE, its stateless `CLOSE_GONE` answer to a
    /// replayed CLOSE for a slot it no longer has, or teardown) is
    /// what ends the obligation; ids are never reused, so a replayed
    /// CLOSE can never name a different stream (Nyx review R7,
    /// PR #432).
    pending_close: Option<u8>,
}

struct Slot {
    inbound: mpsc::Sender<Vec<u8>>,
    /// Broker only: waiting for the agent's OPEN ack or CLOSE.
    ack: Option<oneshot::Sender<Result<(), u8>>>,
    state: StreamState,
}

/// A subscription to a core's transport/death state, taken *before*
/// the caller checks that state (REQ-ARCH-006, Nyx review on
/// PR #432). The receivers are marked as having seen the current
/// values at subscription time, so [`Self::changed`] waits for the
/// NEXT change only — it neither resolves at once for a change that
/// predates the subscription (the busy-spin a bare clone of the
/// stored receivers produces: they never mark values seen) nor loses
/// a change that lands between the caller's check and its wait (the
/// lost wakeup a subscription taken at wait time would produce).
pub struct StateChange {
    dead: watch::Receiver<bool>,
    up: watch::Receiver<bool>,
}

impl StateChange {
    /// Resolves when the transport state changes (attach, detach)
    /// or the core dies, at any point after this subscription was
    /// taken.
    pub async fn changed(&mut self) {
        tokio::select! {
            _ = self.dead.changed() => {}
            _ = self.up.changed() => {}
        }
    }
}

/// A v2 agent session core, held across redials by the agent binary.
/// The core owns the loopback connections; transports attach to it.
#[derive(Clone)]
pub struct AgentCore {
    inner: Arc<Inner>,
}

impl AgentCore {
    /// Whether a transport is currently attached.
    pub fn transport_up(&self) -> bool {
        self.inner.transport_up()
    }

    /// Whether the core has been shut down (grace expiry decided by the
    /// caller, eviction by a peer CLOSE storm, or [`Self::shutdown`]).
    pub fn is_dead(&self) -> bool {
        *self.inner.dead.borrow()
    }

    /// Attach a freshly authenticated transport. Any previous transport
    /// is detached first (a takeover). Resolves once the replay state
    /// has been flushed onto the new transport.
    pub async fn attach<S>(&self, stream: S)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let _ = self.inner.attach_transport(stream);
        self.inner.replay_on_attach().await;
    }

    /// Like [`Self::attach`], but a dead core refuses the attach and
    /// hands the transport back unused instead of spawning tasks on a
    /// shut-down core.
    pub async fn try_attach<S>(&self, stream: S) -> Result<(), S>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.inner.attach_transport(stream)?;
        self.inner.replay_on_attach().await;
        Ok(())
    }

    /// End the core: every stream fails, loopback connections drop.
    pub fn shutdown(&self) {
        self.inner.record_end(SessionEnd::Shutdown);
        self.inner.fail_all();
    }

    /// Why the latest transport ended, once it has (#430). A new
    /// attach clears it.
    pub fn end_reason(&self) -> Option<SessionEnd> {
        self.inner.end_reason()
    }

    /// Detach the current transport without ending the core: the
    /// streams park in the replay buffers until the next attach.
    pub fn detach_transport(&self) {
        self.inner.detach_transport();
    }

    /// Take a state subscription BEFORE checking the core's state;
    /// see [`StateChange`]. Loop callers must use this (not
    /// [`Self::changed`]) so a detach landing between their check
    /// and their wait is not lost.
    pub fn subscribe_changed(&self) -> StateChange {
        self.inner.subscribe()
    }

    /// Resolves at the next transport-state change (attach, detach)
    /// or death after this call.
    ///
    /// Hidden (Nyx review nit N2, PR #432): subscribing at call time
    /// makes this shape lost-wakeup-prone for check-then-wait loops.
    /// Kept for compatibility; loop callers must use
    /// [`Self::subscribe_changed`], taken *before* the check.
    #[doc(hidden)]
    pub async fn changed(&self) {
        self.inner.changed().await;
    }

    /// Resolves when the current transport detaches or the core dies.
    pub async fn detached_or_dead(&self) {
        loop {
            let mut sub = self.inner.subscribe();
            if self.is_dead() || !self.transport_up() {
                return;
            }
            sub.changed().await;
        }
    }
}

/// A v2 agent core dialing a fixed loopback CDP address.
pub fn agent_core(cdp: std::net::SocketAddr) -> Result<AgentCore, crate::ClientError> {
    if !cdp.ip().is_loopback() || cdp.port() == 0 {
        return Err(crate::ClientError::CdpNotLoopback);
    }
    Ok(AgentCore {
        inner: make_inner_v(
            Role::Agent {
                cdp: CdpTarget::Fixed(cdp),
            },
            WIRE_VERSION_V2,
        ),
    })
}

/// A v2 agent core whose CDP dial re-reads `source` on every open.
pub fn agent_core_discovering(source: crate::DiscoverSource) -> AgentCore {
    AgentCore {
        inner: make_inner_v(
            Role::Agent {
                cdp: CdpTarget::Discover(source),
            },
            WIRE_VERSION_V2,
        ),
    }
}

/// Broker half of one authenticated connection.
#[derive(Clone)]
pub struct BrokerSession {
    inner: Arc<Inner>,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl BrokerSession {
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// The wire version this session speaks.
    pub fn version(&self) -> u8 {
        self.inner.version
    }

    /// Whether a transport is currently attached. A v2 session whose
    /// transport dropped is parked: alive, but not usable for streams.
    pub fn transport_up(&self) -> bool {
        self.inner.transport_up()
    }

    /// Whether the session core has been shut down for good.
    pub fn is_dead(&self) -> bool {
        *self.inner.dead.borrow()
    }

    /// The current attach epoch. Each attach (first, resume, takeover)
    /// bumps it; a serve task that sees a newer epoch than its own has
    /// been superseded and must leave without a detach report.
    pub fn epoch(&self) -> u64 {
        self.inner.epoch.load(Ordering::SeqCst)
    }

    /// Attach a freshly authenticated transport to a v2 session core,
    /// detaching any previous transport first (a resume against a
    /// still-live session is a takeover of the same core). Resolves
    /// once the replay state has been flushed. Returns the new epoch.
    pub async fn attach<S>(&self, stream: S) -> u64
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let epoch = self.inner.attach_transport(stream).unwrap_or_else(|_| {
            // A dead core refused the attach; no epoch was minted.
            self.inner.epoch.load(Ordering::SeqCst)
        });
        self.inner.replay_on_attach().await;
        epoch
    }

    /// Like [`Self::attach`], but a dead core refuses the attach and
    /// hands the transport back unused (the caller may still serve a
    /// fresh session on it) instead of spawning tasks on a shut-down
    /// core. On success, resolves to the new epoch once the replay
    /// state has been flushed.
    pub async fn try_attach<S>(&self, stream: S) -> Result<u64, S>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let epoch = self.inner.attach_transport(stream)?;
        self.inner.replay_on_attach().await;
        Ok(epoch)
    }

    /// Detach the current transport without ending the core (v2). The
    /// streams park; nothing is replayed or closed.
    pub fn detach_transport(&self) {
        self.inner.detach_transport();
    }

    /// Take a state subscription BEFORE checking the session's
    /// state; see [`StateChange`]. Loop callers must use this (not
    /// [`Self::changed`]) so a detach landing between their check
    /// and their wait is not lost.
    pub fn subscribe_changed(&self) -> StateChange {
        self.inner.subscribe()
    }

    /// Resolves at the next transport-state change (attach, detach)
    /// or death after this call.
    ///
    /// Hidden (Nyx review nit N2, PR #432): subscribing at call time
    /// makes this shape lost-wakeup-prone for check-then-wait loops.
    /// Kept for compatibility; loop callers must use
    /// [`Self::subscribe_changed`], taken *before* the check.
    #[doc(hidden)]
    pub async fn changed(&self) {
        self.inner.changed().await;
    }

    /// Open one stream. Resolves when the agent has dialed loopback CDP,
    /// or when the dial fails.
    pub async fn open_stream(&self) -> Result<MuxIo, OpenError> {
        if *self.inner.dead.borrow() || !self.inner.transport_up() {
            return Err(OpenError::Closed);
        }
        let id = self.inner.alloc_id()?;
        let (local, remote) = tokio::io::duplex(DUPLEX_BYTES);
        let (inbound_tx, inbound_rx) = mpsc::channel(STREAM_QUEUE);
        let (ack_tx, ack_rx) = oneshot::channel();
        {
            let mut streams = self.inner.streams.lock().unwrap_or_else(|p| p.into_inner());
            streams.insert(
                id,
                Slot {
                    inbound: inbound_tx,
                    ack: Some(ack_tx),
                    state: StreamState::default(),
                },
            );
        }
        let pump = tokio::spawn(pump(Arc::clone(&self.inner), remote, id, inbound_rx));
        self.inner.track_task(pump);
        if self.inner.out.send(Frame::Open { id }).await.is_err() {
            self.inner.remove_stream(id);
            return Err(OpenError::Closed);
        }
        match tokio::time::timeout(DIAL_TIMEOUT, ack_rx).await {
            Ok(Ok(Ok(()))) => Ok(MuxIo { io: local }),
            Ok(Ok(Err(_))) => {
                self.inner.remove_stream(id);
                Err(OpenError::DialFailed)
            }
            _ => {
                let _ = self.inner.out.try_send(Frame::Close {
                    id,
                    reason: CLOSE_RESET,
                });
                self.inner.remove_stream(id);
                Err(OpenError::DialFailed)
            }
        }
    }

    /// End the session. In-flight streams fail; a parked v2 core is
    /// torn down (this is the grace-expiry and eviction path).
    pub fn shutdown(&self) {
        self.inner.record_end(SessionEnd::Shutdown);
        self.inner.fail_all();
        if let Some(task) = self.task.lock().unwrap_or_else(|p| p.into_inner()).take() {
            task.abort();
        }
    }

    /// Why the session's latest transport ended, once it has (#430).
    /// On v2 a new attach clears it; a parked core keeps the reason
    /// its transport dropped until it resumes or is torn down.
    pub fn end_reason(&self) -> Option<SessionEnd> {
        self.inner.end_reason()
    }

    /// Resolves when the session ends for good. A v2 transport detach
    /// does *not* resolve this: the core is parked, not ended.
    pub async fn closed(&self) {
        let mut rx = self.inner.dead.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

/// Run the agent half until the connection ends, and say why it ended
/// (#430). `cdp` must be loopback; every [`FRAME_OPEN`] dials that
/// address and no other.
pub async fn serve_agent<S>(
    stream: S,
    cdp: std::net::SocketAddr,
) -> Result<SessionEnd, crate::ClientError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    serve_cdp(stream, CdpTarget::Fixed(cdp)).await
}

/// [`serve_agent`], but each [`FRAME_OPEN`] re-reads `source`. A missing
/// or stale file fails that dial ([`CLOSE_DIAL_FAILED`]) and does not
/// end the session.
pub(crate) async fn serve_agent_discovering<S>(
    stream: S,
    source: crate::DiscoverSource,
) -> Result<SessionEnd, crate::ClientError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    serve_cdp(stream, CdpTarget::Discover(source)).await
}

async fn serve_cdp<S>(stream: S, cdp: CdpTarget) -> Result<SessionEnd, crate::ClientError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    if let CdpTarget::Fixed(addr) = &cdp
        && (!addr.ip().is_loopback() || addr.port() == 0)
    {
        return Err(crate::ClientError::CdpNotLoopback);
    }
    let (inner, task) = start(stream, Role::Agent { cdp }, WIRE_VERSION);
    let _ = task.await;
    inner.record_end(SessionEnd::Shutdown);
    inner.fail_all();
    Ok(inner.end_reason().unwrap_or(SessionEnd::Shutdown))
}

/// Broker half. The returned session can [`BrokerSession::open_stream`]
/// until the peer leaves or [`BrokerSession::shutdown`] is called.
pub fn spawn_broker<S>(stream: S) -> BrokerSession
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (inner, drive) = start(stream, Role::Broker, WIRE_VERSION);
    BrokerSession {
        inner,
        task: Arc::new(Mutex::new(Some(drive))),
    }
}

/// Broker half speaking wire v2 (REQ-ARCH-006). The session core
/// survives a transport drop; see [`BrokerSession::attach`].
pub fn spawn_broker_v2<S>(stream: S) -> BrokerSession
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (inner, drive) = start(stream, Role::Broker, WIRE_VERSION_V2);
    BrokerSession {
        inner,
        task: Arc::new(Mutex::new(Some(drive))),
    }
}

enum Role {
    Broker,
    Agent { cdp: CdpTarget },
}

struct Inner {
    id: u64,
    version: u8,
    out: Outbox,
    streams: Mutex<HashMap<u32, Slot>>,
    next_stream: AtomicU32,
    dead_flag: AtomicBool,
    dead: watch::Receiver<bool>,
    dead_tx: watch::Sender<bool>,
    /// Transport attached right now (always tracks `dead` inversely
    /// while a session is young; a parked v2 core has this false and
    /// `dead` false at once).
    up: watch::Receiver<bool>,
    up_tx: watch::Sender<bool>,
    /// Bumped on every transport attach.
    epoch: AtomicU64,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Reader/writer/ping of the current attach only. Aborted on
    /// detach; the stream tasks in `tasks` are not.
    transport_tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Streams this side closed outright (slot removed) while no
    /// transport was attached; the CLOSE frames go out on the next
    /// attach, after the replayed data (a retained stream's own CLOSE
    /// rides in its [`StreamState::pending_close`] instead, behind its
    /// own replay).
    detached_closes: Mutex<Vec<(u32, u8)>>,
    role_cdp: Option<CdpTarget>,
    /// Generation counter bumped when a `send_data` waiter should
    /// re-check its stream: ACK credit arrived, the replay finished,
    /// the transport detached, or the core died. A `watch` (not a
    /// bare `Notify`) so a bump that lands between a waiter's check
    /// and its wait is not lost: the waiter compares generations.
    credit_tx: watch::Sender<u64>,
    credit_rx: watch::Receiver<u64>,
    /// A weak handle on the `Arc` this `Inner` lives in, stashed at
    /// creation so tasks spawned from `&self` (the transport drive
    /// task) can own a handle. Weak on purpose: a strong self-reference
    /// would cycle forever and leak every session's `Inner`.
    arc: Mutex<Option<Weak<Inner>>>,
    /// Why the latest transport ended (#430): the first reason wins,
    /// and each attach clears it.
    end: Mutex<Option<SessionEnd>>,
}

impl Inner {
    fn alloc_id(&self) -> Result<u32, OpenError> {
        let streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
        if streams.len() >= MAX_STREAMS {
            return Err(OpenError::TooManyStreams);
        }
        let id = self.next_stream.fetch_add(1, Ordering::Relaxed);
        if id == 0 || id == u32::MAX {
            return Err(OpenError::TooManyStreams);
        }
        Ok(id)
    }

    fn remove_stream(&self, id: u32) {
        self.streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }

    fn track_task(&self, task: JoinHandle<()>) {
        self.tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(task);
    }

    fn transport_up(&self) -> bool {
        *self.up.borrow()
    }

    /// Wake every `send_data` waiter to re-check its stream.
    fn bump_credit(&self) {
        self.credit_tx.send_modify(|g| *g += 1);
    }

    /// The current credit generation, captured *before* a waiter's
    /// condition check so a bump during the check is not lost.
    fn credit_gen(&self) -> u64 {
        *self.credit_rx.borrow()
    }

    /// Wait until the credit generation moves past `seen`.
    async fn wait_credit_change(&self, seen: u64) {
        let mut rx = self.credit_rx.clone();
        // `borrow_and_update`, not `borrow`: the stored receiver
        // never marks values seen, so a clone's `changed()` would
        // resolve at once for any *past* bump and the caller's wait
        // loop would spin without ever yielding — starving the very
        // reader task that delivers the ACKs it waits for. Marking
        // the current generation seen first makes `changed()` wait
        // for the next bump only.
        if *rx.borrow_and_update() != seen {
            return;
        }
        let _ = rx.changed().await;
    }

    /// A subscription to the transport/death state, marked as
    /// having seen the current values NOW: see [`StateChange`] for
    /// why both halves of that sentence matter.
    fn subscribe(&self) -> StateChange {
        let mut dead = self.dead.clone();
        let mut up = self.up.clone();
        let _ = dead.borrow_and_update();
        let _ = up.borrow_and_update();
        StateChange { dead, up }
    }

    async fn changed(&self) {
        self.subscribe().changed().await;
    }

    /// Record why the connection ended unless a reason is already
    /// recorded (the first cause wins).
    fn record_end(&self, reason: SessionEnd) {
        let mut end = self.end.lock().unwrap_or_else(|p| p.into_inner());
        if end.is_none() {
            *end = Some(reason);
        }
    }

    /// [`Self::record_end`] for the transport of attach `epoch` only:
    /// a superseded transport's late reason never lands on a newer
    /// attach.
    fn record_end_at(&self, epoch: u64, reason: SessionEnd) {
        let mut end = self.end.lock().unwrap_or_else(|p| p.into_inner());
        if self.epoch.load(Ordering::SeqCst) == epoch && end.is_none() {
            *end = Some(reason);
        }
    }

    fn end_reason(&self) -> Option<SessionEnd> {
        *self.end.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn fail_all(&self) {
        if self
            .dead_flag
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _ = self.dead_tx.send(true);
        let _ = self.up_tx.send(false);
        self.out.detach();
        self.bump_credit();
        let mut streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
        for (_, slot) in streams.drain() {
            if let Some(ack) = slot.ack {
                let _ = ack.send(Err(CLOSE_RESET));
            }
            // `slot.state.unacked` drops here: Zeroizing payloads wipe.
        }
        drop(streams);
        self.detached_closes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        for task in self
            .transport_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
        {
            task.abort();
        }
        for task in self
            .tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
        {
            task.abort();
        }
    }

    /// Attach a transport: fresh outbox, ping and drive tasks. Any
    /// previous transport is detached first. Returns the new epoch.
    /// A dead core refuses: the transport is handed back unused, so a
    /// resume granted an instant before teardown cannot land on a
    /// shut-down core.
    fn attach_transport<S>(&self, stream: S) -> Result<u64, S>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        if self.dead_flag.load(Ordering::Acquire) {
            return Err(stream);
        }
        self.detach_transport();
        let epoch = {
            // Under the reason's lock, so a superseded transport's
            // `record_end_at` sees either the old epoch with the old
            // reason slot, or the new epoch (#430).
            let mut end = self.end.lock().unwrap_or_else(|p| p.into_inner());
            *end = None;
            self.epoch.fetch_add(1, Ordering::SeqCst) + 1
        };
        let (out_tx, out_rx) = mpsc::channel(OUTBOX_QUEUE);
        // The new sender and (on v2) its replay gate are installed
        // together, under the outbox's one lock: until
        // `replay_on_attach` has queued the retained suffix, pumps
        // retain but take no sender (see `Outbox`).
        self.out.attach(out_tx, self.version == WIRE_VERSION_V2);
        let ping_tx = self.out.clone();
        let ping = tokio::spawn(async move {
            let mut tick = tokio::time::interval(PING_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                if ping_tx.send(Frame::Ping).await.is_err() {
                    break;
                }
            }
        });
        let (reader, writer) = tokio::io::split(stream);
        // The drive task needs an `Inner` handle; use the global slot
        // installed by `make_inner` before any attach can happen.
        let inner = self.self_ref();
        let drive = tokio::spawn(async move {
            drive_transport(inner, epoch, reader, writer, out_rx).await;
        });
        {
            let mut tt = self
                .transport_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            tt.push(ping);
            tt.push(drive);
        }
        let _ = self.up_tx.send(true);
        Ok(epoch)
    }

    /// Detach the current transport: outbox closed, transport tasks
    /// aborted, stream state untouched. On v1 this is only ever called
    /// as part of `fail_all`.
    fn detach_transport(&self) {
        self.out.detach();
        let _ = self.up_tx.send(false);
        // A sender waiting for ACK credit re-checks now: parked, its
        // frame is retained (or the stream overflow-closes), not held
        // against a transport that is gone.
        self.bump_credit();
        for task in self
            .transport_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
        {
            task.abort();
        }
    }

    /// The transport ended (a loop finished). v1: the session ends.
    /// v2: the core parks — detach and wait for a resume or a teardown.
    fn on_transport_end(&self, epoch: u64) {
        if self.epoch.load(Ordering::SeqCst) != epoch {
            return; // Superseded by a newer attach; it owns the state.
        }
        if self.version == WIRE_VERSION_V2 && !*self.dead.borrow() {
            self.detach_transport();
        } else {
            self.fail_all();
        }
    }

    /// End a replay: live sends may use the transport again, and
    /// credit waiters re-check.
    fn finish_replay(&self) {
        self.out.finish_replay();
        self.bump_credit();
    }

    /// After an attach: per-stream ACKs of what this side holds, then
    /// the unacknowledged suffix of every stream, oldest frame first,
    /// then the CLOSEs — each stream's CLOSE behind its own replayed
    /// data (REQ-ARCH-006). Live sends stay gated (`replaying`) until
    /// all of it is queued, so no new frame overtakes the replay.
    async fn replay_on_attach(&self) {
        if self.version != WIRE_VERSION_V2 {
            return;
        }
        // Snapshot under the lock; send without it (a full outbox must
        // not block the stream map).
        let (acks, replays): (Vec<Frame>, Vec<Frame>) = {
            let streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
            let mut acks = Vec::new();
            let mut replays = Vec::new();
            for (id, slot) in streams.iter() {
                if slot.state.recv_next > 0 {
                    acks.push(Frame::Ack {
                        id: *id,
                        upto: slot.state.recv_next,
                    });
                }
                for retained in &slot.state.unacked {
                    replays.push(Frame::Data2 {
                        id: *id,
                        offset: retained.offset,
                        payload: retained.payload.as_slice().to_vec(),
                    });
                }
            }
            (acks, replays)
        };
        for frame in acks.into_iter().chain(replays) {
            if self.out.send(frame).await.is_err() {
                self.finish_replay();
                return;
            }
        }
        // CLOSEs last, per stream behind its replay. Loop: a stream
        // can end (and owe a CLOSE) while the replay is flushing.
        //
        // A slot's `pending_close` is NOT taken (Duet review,
        // PR #432): it is owed on every attach while the slot is
        // locally closed, so a CLOSE queued onto a transport that
        // dies before the peer reads it is re-sent on the next
        // attach, behind the data again — the retained data survives
        // any number of drops, and the CLOSE now does too. The
        // per-attach `sent` set is what keeps this loop terminating:
        // each slot's CLOSE goes out at most once per attach, and a
        // CLOSE recorded mid-flush (not yet in `sent`) is picked up
        // by the next pass.
        let mut sent: std::collections::HashSet<u32> = std::collections::HashSet::new();
        loop {
            // `detached` marks the frames sourced from
            // `detached_closes` (taken, so a failed send must requeue
            // them); slot closes stay in their slots and need none.
            // `both_closed` marks a slot whose CLOSE is the answer to
            // the peer's (Nyx review R5, PR #432): once the replay has
            // queued it, the slot is closed from both sides and is
            // removed — no later frame will remove it (see
            // `end_stream` for the live-sender half of the same rule).
            let closes: Vec<(Frame, bool, bool)> = {
                let mut frames: Vec<(Frame, bool, bool)> = Vec::new();
                {
                    let mut q = self
                        .detached_closes
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    for (id, reason) in std::mem::take(&mut *q) {
                        frames.push((Frame::Close { id, reason }, true, false));
                    }
                }
                let streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
                for (id, slot) in streams.iter() {
                    if let Some(reason) = slot.state.pending_close
                        && sent.insert(*id)
                    {
                        frames.push((
                            Frame::Close { id: *id, reason },
                            false,
                            slot.state.peer_closed,
                        ));
                    }
                }
                frames
            };
            if closes.is_empty() {
                // Final pass — and the R3 fix (Nyx review, PR #432):
                // the replay gate is cleared while STILL holding the
                // streams lock, after one last check under that same
                // lock. An `end_stream` therefore cannot land in a
                // gap between "no closes owed" and "gate open": it
                // either records its CLOSE before this check (and the
                // loop sends it) or it blocks on the lock until the
                // gate is open (and then takes the live sender and
                // sends at once). Lock order streams → outbox, the
                // same order `end_stream` itself uses.
                let streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
                let owes = {
                    let q = self
                        .detached_closes
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    !q.is_empty()
                } || streams
                    .iter()
                    .any(|(id, slot)| slot.state.pending_close.is_some() && !sent.contains(id));
                if owes {
                    drop(streams);
                    continue;
                }
                self.out.finish_replay();
                self.bump_credit();
                return;
            }
            for (i, (frame, _detached, both_closed)) in closes.iter().enumerate() {
                if self.out.send(frame.clone()).await.is_err() {
                    // The transport died mid-flush: requeue the
                    // detached-sourced CLOSEs that did not go out
                    // for the next attach. Slot closes are still in
                    // their slots and are owed again regardless.
                    let mut q = self
                        .detached_closes
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    for (frame, detached, _) in &closes[i..] {
                        if *detached && let Frame::Close { id, reason } = frame {
                            q.push((*id, *reason));
                        }
                    }
                    drop(q);
                    self.finish_replay();
                    return;
                }
                if *both_closed {
                    // The answering CLOSE is queued on a live
                    // transport: the slot is closed from both sides
                    // and comes out now (its unacked copies are moot
                    // — the CLOSE rides behind them, as in
                    // `end_stream`).
                    self.remove_stream(frame.id());
                }
            }
        }
    }

    /// Send one chunk of stream bytes from the pump. v1: straight to
    /// the outbox. v2: retain first (offset assigned), then hand to
    /// the transport if one is attached; a detached transport means
    /// the frame waits in the replay buffer.
    ///
    /// The replay cap is a *parked* bound. While a transport is
    /// attached the sender waits for ACK credit instead of closing:
    /// the outbox, kernel/TLS buffers and one-ACK-per-64-KiB latency
    /// legitimately hold more than the cap in flight on a healthy
    /// stream, and v1 had no such limit. Overflow-close applies only
    /// while parked — including when a credit wait ends in a detach.
    async fn send_data(&self, id: u32, payload: Vec<u8>) -> Result<(), ()> {
        if self.version == WIRE_VERSION {
            return self.out.send(Frame::Data { id, payload }).await;
        }
        enum Outcome {
            Retained(u64),
            WaitCredit,
            Gone,
            Overflow,
        }
        let offset = loop {
            let seen = self.credit_gen();
            let outcome = {
                let mut streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
                match streams.get_mut(&id) {
                    None => Outcome::Gone,
                    Some(slot) if slot.state.local_closed => Outcome::Gone,
                    Some(slot)
                        if slot.state.unacked_bytes + payload.len() > REPLAY_BUFFER_BYTES =>
                    {
                        if self.out.is_attached() {
                            Outcome::WaitCredit
                        } else {
                            Outcome::Overflow
                        }
                    }
                    Some(slot) => {
                        let offset = slot.state.send_next;
                        slot.state.send_next += payload.len() as u64;
                        slot.state.unacked_bytes += payload.len();
                        slot.state.unacked.push_back(Retained {
                            offset,
                            payload: Zeroizing::new(payload.clone()),
                        });
                        Outcome::Retained(offset)
                    }
                }
            };
            match outcome {
                Outcome::Gone => return Err(()),
                Outcome::Overflow => {
                    // Parked overflow closes this stream only.
                    self.close_stream(id, CLOSE_REPLAY_OVERFLOW).await;
                    return Err(());
                }
                Outcome::WaitCredit => {
                    if self.dead_flag.load(Ordering::Acquire) {
                        return Err(());
                    }
                    // Woken by the ACK handler, a detach, the end of
                    // a replay, or teardown; the loop re-checks.
                    self.wait_credit_change(seen).await;
                }
                Outcome::Retained(offset) => break offset,
            }
        };
        // Take the sender and check the replay gate as ONE read
        // (`Outbox::live_sender`): while a replay is being queued
        // onto a fresh transport this frame must not overtake it, so
        // it waits for the replay to finish; a sender captured before
        // an attach belongs to the old transport, and its send fails
        // once that transport is detached. The frame is retained
        // either way; if it was part of the replay snapshot the peer
        // drops the second copy by offset, and if the transport died
        // meanwhile it replays next attach. Detached, there is
        // nothing to send on: the retained frame waits for the next
        // attach's replay.
        loop {
            let seen = self.credit_gen();
            match self.out.live_sender() {
                LiveSender::Sender(tx) => {
                    // Backpressure like v1 while attached. A detach
                    // racing this send fails it; the frame is
                    // retained and replays later.
                    let _ = tx
                        .send(Frame::Data2 {
                            id,
                            offset,
                            payload,
                        })
                        .await;
                    return Ok(());
                }
                LiveSender::Detached => return Ok(()),
                LiveSender::Replaying => {
                    if self.dead_flag.load(Ordering::Acquire) {
                        return Err(());
                    }
                    // Woken by the end of the replay, a detach, an
                    // ACK, or teardown; the loop re-checks.
                    self.wait_credit_change(seen).await;
                }
            }
        }
    }

    /// This side ends a stream from the pump (local EOF). The slot
    /// stays until the peer's CLOSE (or teardown) so late inbound data
    /// is still accounted; the CLOSE goes out now, or on the next
    /// attach when parked.
    async fn end_stream(&self, id: u32, reason: u8) {
        if self.version == WIRE_VERSION {
            let _ = self.out.send(Frame::Close { id, reason }).await;
            return;
        }
        // The CLOSE goes out at once only when nothing of this stream
        // can still be replayed ahead of it: attached and not mid-
        // replay, decided by the same single sender capture the live
        // data path uses (a CLOSE that took a later attach's sender
        // could overtake that attach's replayed tail exactly like a
        // data frame).
        //
        // Either way the CLOSE is recorded in `pending_close`, behind
        // the stream's retained frames, so the next attach's replay
        // re-sends it (REQ-ARCH-006, Duet review on PR #432): a sender
        // captured just before an attach can still accept the frame
        // (`detach_transport` aborts the drive task, which drops the
        // old receiver only when the task actually ends), so an
        // apparently successful immediate send may have gone to the
        // dead transport and nowhere else. Unlike a data frame, which
        // is retained and so replays anyway, an unrecorded CLOSE would
        // be lost outright and the peer's slot would hang open until
        // the session ends. A duplicate CLOSE is harmless: stream ids
        // are never reused, and a CLOSE for an id the peer no longer
        // has is answered with `CLOSE_GONE`, which removes this slot
        // if the duplicate was this side's own replayed CLOSE (R7).
        //
        // The one exception is a stream the peer has already closed
        // (Nyx review R5, PR #432): this CLOSE is the *answer* to the
        // peer's, the peer removes its slot when it lands, and no
        // third frame will ever arrive to remove this side's. So
        // once the answer has actually been handed to a live sender,
        // the slot is removed here: it is closed from both sides and
        // its unacked copies are moot — the CLOSE rides behind them
        // on the same ordered transport, so the peer has every byte
        // it will ever ack before it acts on the close, and the
        // copies drop (and wipe) with the slot. If no live sender
        // took the answer (parked, or a replay is still gated), the
        // slot stays: the next attach's replay queues the CLOSE from
        // `pending_close` and removes the slot then (see
        // `replay_on_attach`). And if the handed-to-a-sender answer
        // below is the one a dying transport loses, the peer's
        // replayed CLOSE on the next attach finds no slot here and
        // is answered with `CLOSE_GONE` instead, which removes the
        // peer's slot then (Nyx review R7, PR #432).
        let (immediate, both_closed) = {
            let mut streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
            match streams.get_mut(&id) {
                Some(slot) => {
                    if slot.state.local_closed {
                        return;
                    }
                    slot.state.local_closed = true;
                    slot.state.pending_close = Some(reason);
                    let tx = match self.out.live_sender() {
                        LiveSender::Sender(tx) => Some(tx),
                        _ => None,
                    };
                    (tx, slot.state.peer_closed)
                }
                None => return,
            }
        };
        let mut sent = false;
        if let Some(tx) = immediate {
            // Best-effort first delivery; `pending_close` above stays
            // set either way, so a send that landed on a stale channel
            // (or failed outright) is replayed on the next attach.
            sent = tx.send(Frame::Close { id, reason }).await.is_ok();
        }
        if both_closed && sent {
            self.remove_stream(id);
        }
    }

    /// Remove a stream outright and notify the peer (dial teardown).
    async fn close_stream(&self, id: u32, reason: u8) {
        self.remove_stream(id);
        self.send_close(id, reason).await;
    }

    async fn send_close(&self, id: u32, reason: u8) {
        if self.out.is_attached() {
            let _ = self.out.send(Frame::Close { id, reason }).await;
        } else if self.version == WIRE_VERSION_V2 {
            self.detached_closes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((id, reason));
        }
    }

    /// Hand an ACK to a spawned task that awaits the outbox for it:
    /// reliable like a blocking send, but the caller (the transport
    /// reader or a pump) never stalls on it — see [`Inner::maybe_ack`].
    fn queue_ack(&self, id: u32, upto: u64) {
        let out = self.out.clone();
        tokio::spawn(async move {
            let _ = out.send(Frame::Ack { id, upto }).await;
        });
    }

    /// Answer a CLOSE for an unknown stream id with a stateless
    /// `CLOSE_GONE` (REQ-ARCH-006, Nyx review R7 on PR #432), queued
    /// reliably like an ACK: the transport reader must not stall on
    /// the outbox, and a `try_send` drop would re-strand the peer's
    /// `local_closed` slot until its next replayed CLOSE — which is
    /// exactly the leak this answer exists to end, just deferred one
    /// attach. If the transport dies before the queued send lands,
    /// the peer's replay on the next attach is answered again.
    fn queue_close_gone(&self, id: u32) {
        let out = self.out.clone();
        tokio::spawn(async move {
            let _ = out
                .send(Frame::Close {
                    id,
                    reason: CLOSE_GONE,
                })
                .await;
        });
    }

    /// ACK a stream if anything is unacknowledged at the peer: on the
    /// coalescing threshold, or forced when the inbound queue drains.
    /// The send must not `try_send`: the watermark was already
    /// advanced, so a silently dropped ACK would strand the peer's
    /// retained bytes (and its credit waiters) until the next resume.
    /// It must not block the caller either: the caller is the
    /// transport reader (or a pump), and a reader stalled on a full
    /// outbox stops processing the peer's own ACKs — with both
    /// directions saturated that is a circular wait (the sender waits
    /// for credit, the credit is behind the blocked reader). So the
    /// ACK is handed to a spawned task that awaits the outbox: the
    /// send is still reliable, it just never head-of-line blocks the
    /// reader. A dead transport fails the send and the watermark is
    /// re-sent by the next attach's replay.
    fn maybe_ack(&self, id: u32, force: bool) {
        let upto = {
            let mut streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
            let Some(slot) = streams.get_mut(&id) else {
                return;
            };
            if slot.state.recv_since_ack == 0 {
                return;
            }
            if !force && slot.state.recv_since_ack < ACK_COALESCE_BYTES {
                return;
            }
            slot.state.recv_since_ack = 0;
            slot.state.recv_next
        };
        self.queue_ack(id, upto);
    }

    /// This `Inner` as an `Arc`, for tasks spawned from `&self`. Every
    /// `Inner` is created inside an `Arc` by `make_inner` via
    /// `Arc::new_cyclic`; the weak handle stashed there is upgraded
    /// here. (A strong self-handle would keep every `Inner` alive
    /// forever: the cycle has no other owner to break it.)
    fn self_ref(&self) -> Arc<Inner> {
        self.arc
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
            .expect("Inner is always Arc-created")
    }
}

fn make_inner_v(role: Role, version: u8) -> Arc<Inner> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let (dead_tx, dead) = watch::channel(false);
    let (up_tx, up) = watch::channel(false);
    let (credit_tx, credit_rx) = watch::channel(0u64);
    let cdp = match role {
        Role::Agent { cdp } => Some(cdp),
        Role::Broker => None,
    };
    Arc::new_cyclic(|weak| Inner {
        id: NEXT.fetch_add(1, Ordering::Relaxed),
        version,
        out: Outbox::new(),
        streams: Mutex::new(HashMap::new()),
        next_stream: AtomicU32::new(1),
        dead_flag: AtomicBool::new(false),
        dead,
        dead_tx,
        up,
        up_tx,
        epoch: AtomicU64::new(0),
        tasks: Mutex::new(Vec::new()),
        transport_tasks: Mutex::new(Vec::new()),
        detached_closes: Mutex::new(Vec::new()),
        role_cdp: cdp,
        credit_tx,
        credit_rx,
        arc: Mutex::new(Some(weak.clone())),
        end: Mutex::new(None),
    })
}

fn start<S>(stream: S, role: Role, version: u8) -> (Arc<Inner>, JoinHandle<()>)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let inner = make_inner_v(role, version);
    // A fresh core cannot be dead, so the attach cannot refuse; and
    // there is nothing to replay, so the replay gate starts open.
    let _ = inner.attach_transport(stream);
    inner.finish_replay();
    // The v1 lifecycle awaits/aborts this handle. The drive task is the
    // last transport task pushed by `attach_transport`.
    let drive = {
        let mut tt = inner
            .transport_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        tt.pop().expect("attach spawns a drive task")
    };
    (inner, drive)
}

/// One transport attach: writer and reader loops over one stream. The
/// first loop to end ends the transport (`Inner::on_transport_end`).
async fn drive_transport<R, W>(
    inner: Arc<Inner>,
    epoch: u64,
    mut reader: R,
    mut writer: W,
    out_rx: mpsc::Receiver<Frame>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let read_inner = Arc::clone(&inner);
    let write = write_loop(&mut writer, out_rx, inner.version);
    let read = read_loop(read_inner, &mut reader);
    tokio::pin!(write);
    tokio::pin!(read);
    let reason = tokio::select! {
        r = &mut write => r,
        r = &mut read => r,
    };
    inner.record_end_at(epoch, reason);
    inner.on_transport_end(epoch);
}

/// Returns why it stopped: a failed write, or the outbox closed under
/// it (this side detached or shut down).
async fn write_loop<W>(writer: &mut W, mut rx: mpsc::Receiver<Frame>, version: u8) -> SessionEnd
where
    W: AsyncWrite + Unpin,
{
    // One frame at a time, never `select`ed with another write: `write_all`
    // is not cancellation-safe. Pings arrive on `rx` from a side task.
    while let Some(frame) = rx.recv().await {
        let written = if version == WIRE_VERSION_V2 {
            write_frame_v2(writer, &frame).await
        } else {
            write_frame(writer, &frame).await
        };
        if written.is_err() {
            return SessionEnd::WriteError;
        }
    }
    SessionEnd::Shutdown
}

/// Returns why it stopped (#430).
async fn read_loop<R>(inner: Arc<Inner>, reader: &mut R) -> SessionEnd
where
    R: AsyncRead + Unpin,
{
    loop {
        let frame = if inner.version == WIRE_VERSION_V2 {
            read_frame_v2(reader).await
        } else {
            read_frame(reader).await
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => return SessionEnd::of_read(e),
        };
        match handle_frame(&inner, frame).await {
            Ok(()) => {}
            Err(FrameError::Protocol) => return SessionEnd::ProtocolError,
            Err(_) => return SessionEnd::StreamError,
        }
    }
}

async fn handle_frame(inner: &Arc<Inner>, frame: Frame) -> Result<(), FrameError> {
    match frame {
        Frame::Ping => {
            let _ = inner.out.try_send(Frame::Pong);
            Ok(())
        }
        Frame::Pong => Ok(()),
        Frame::Open { id } => on_open(inner, id).await,
        Frame::Data { id, payload } => deliver(inner, id, payload).await,
        Frame::Data2 {
            id,
            offset,
            payload,
        } => deliver_v2(inner, id, offset, payload).await,
        Frame::Ack { id, upto } => {
            {
                let mut streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
                let Some(slot) = streams.get_mut(&id) else {
                    return Ok(());
                };
                if upto > slot.state.send_next {
                    return Err(FrameError::Protocol);
                }
                while let Some(front) = slot.state.unacked.front() {
                    let end = front.offset + front.payload.len() as u64;
                    if end > upto {
                        break;
                    }
                    let done = slot.state.unacked.pop_front().expect("front checked");
                    slot.state.unacked_bytes -= done.payload.len();
                    // `done` drops here: its Zeroizing payload wipes.
                }
            }
            // Freed replay space is credit for a waiting sender.
            inner.bump_credit();
            Ok(())
        }
        Frame::Close { id, reason } => {
            if inner.version == WIRE_VERSION {
                if let Some(slot) = inner
                    .streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id)
                    && let Some(ack) = slot.ack
                {
                    let _ = ack.send(Err(reason));
                }
                return Ok(());
            }
            // v2 (REQ-ARCH-006, Nyx review R5 on PR #432): a CLOSE
            // removes the slot outright only when this side has
            // already closed the stream itself — this CLOSE is then
            // the answer to ours and nothing remains. A FIRST close
            // must not remove the slot: the receiver's pump would
            // find no slot in `end_stream`, no answering CLOSE would
            // ever go back, and the side that closed first would
            // keep its `local_closed` slot (and its stream id, via
            // `alloc_id`) until teardown. Instead the first CLOSE
            // marks the slot peer-closed and closes its inbound
            // queue — replacing the sender drops the old one, so the
            // pump drains the bytes already queued (the tail ahead
            // of the CLOSE), sees EOF, and `end_stream` records and
            // sends this side's own CLOSE behind its tail. The slot
            // is removed once it is closed from both sides (in
            // `end_stream` or in the replay that queues the answer).
            //
            // R7 (Nyx review, PR #432): that removal-on-answer is
            // itself lossy — handed to a sender is not delivered, and
            // a transport drop can lose exactly the answering CLOSE.
            // The closer still holds its `local_closed` slot and
            // replays its CLOSE on every attach (above), but the
            // answerer has no slot left to answer *from*. So a CLOSE
            // for an unknown id is now answered statelessly with
            // `CLOSE_GONE`: a `local_closed` slot receiving it is
            // removed (the `Remove` arm — any reason, `CLOSE_GONE`
            // included), an open slot treats it as a first CLOSE
            // (the `Answer` arm), and an unknown id ignores it, so
            // the answer is never itself answered and cannot
            // ping-pong. The answer is idempotent across any number
            // of drops, the same way the replayed CLOSE is.
            enum CloseAct {
                /// A duplicate CLOSE for a slot whose pump is already
                /// ending it, or a `CLOSE_GONE` for an unknown id:
                /// nothing to do.
                Ignore,
                /// Both sides closed: take the slot out.
                Remove,
                /// First CLOSE: peer-closed is marked and the
                /// inbound queue is closed; the pump answers.
                Answer,
                /// Unknown id, and not itself a `CLOSE_GONE`: answer
                /// statelessly with `CLOSE_GONE`.
                Gone,
            }
            let act = {
                let mut streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
                match streams.get_mut(&id) {
                    None => {
                        if reason == CLOSE_GONE {
                            CloseAct::Ignore
                        } else {
                            CloseAct::Gone
                        }
                    }
                    Some(slot) => {
                        if let Some(ack) = slot.ack.take() {
                            let _ = ack.send(Err(reason));
                        }
                        if slot.state.local_closed {
                            CloseAct::Remove
                        } else if slot.state.peer_closed {
                            CloseAct::Ignore
                        } else {
                            slot.state.peer_closed = true;
                            let (dead_tx, dead_rx) = mpsc::channel(1);
                            drop(dead_rx);
                            slot.inbound = dead_tx;
                            CloseAct::Answer
                        }
                    }
                }
            };
            if matches!(act, CloseAct::Remove) {
                inner.remove_stream(id);
            }
            if matches!(act, CloseAct::Gone) {
                inner.queue_close_gone(id);
            }
            Ok(())
        }
    }
}

async fn deliver(inner: &Arc<Inner>, id: u32, payload: Vec<u8>) -> Result<(), FrameError> {
    let tx = {
        let streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        streams.get(&id).map(|s| s.inbound.clone())
    };
    match tx {
        Some(tx) => {
            // Head-of-line: wait until this stream accepts the bytes.
            tx.send(payload).await.map_err(|_| FrameError::Eof)?;
            Ok(())
        }
        None => {
            let _ = inner.out.try_send(Frame::Close {
                id,
                reason: CLOSE_RESET,
            });
            Ok(())
        }
    }
}

/// v2 DATA: offsets make a drop boundary checkable. A frame at or below
/// the watermark is a replay duplicate (its ACK was lost): drop it and
/// re-ACK. A frame above it is a gap — with an ordered transport that
/// is corruption, and the connection ends.
async fn deliver_v2(
    inner: &Arc<Inner>,
    id: u32,
    offset: u64,
    payload: Vec<u8>,
) -> Result<(), FrameError> {
    enum Act {
        /// At or below the watermark: a replay duplicate, re-ACK it.
        Duplicate(u64),
        Deliver(mpsc::Sender<Vec<u8>>),
        Reset,
    }
    let act = {
        let streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        match streams.get(&id) {
            Some(slot) => {
                // Checked: a wrapping offset must fail the transport,
                // not wrap in release or panic in debug.
                let Some(end) = offset.checked_add(payload.len() as u64) else {
                    return Err(FrameError::Protocol);
                };
                if end <= slot.state.recv_next {
                    Act::Duplicate(slot.state.recv_next)
                } else if offset != slot.state.recv_next {
                    return Err(FrameError::Protocol);
                } else {
                    Act::Deliver(slot.inbound.clone())
                }
            }
            None => Act::Reset,
        }
    };
    let tx = match act {
        Act::Duplicate(upto) => {
            // Queued send, like `maybe_ack`: this re-ACK is the
            // peer's only way to free the retained copy, and it must
            // not head-of-line block the reader either.
            inner.queue_ack(id, upto);
            return Ok(());
        }
        Act::Deliver(tx) => tx,
        Act::Reset => {
            // `try_send`, not a queued send: dropping this
            // CLOSE_RESET is acceptable here. The stream is already
            // gone on this side, so nothing is stranded by the drop —
            // any further frame for the id re-enters this reset path
            // and tries again, and if the outbox is full or detached
            // the transport is dying anyway, which closes the peer's
            // slot with it. (Unlike an ACK, whose watermark has
            // already advanced — those are queued reliably, above.)
            let _ = inner.out.try_send(Frame::Close {
                id,
                reason: CLOSE_RESET,
            });
            return Ok(());
        }
    };
    let len = payload.len() as u64;
    // Head-of-line: wait until this stream accepts the bytes.
    tx.send(payload).await.map_err(|_| FrameError::Eof)?;
    {
        let mut streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(slot) = streams.get_mut(&id) {
            slot.state.recv_next += len;
            slot.state.recv_since_ack += len;
        }
    }
    inner.maybe_ack(id, false);
    Ok(())
}

async fn on_open(inner: &Arc<Inner>, id: u32) -> Result<(), FrameError> {
    if let Some(cdp) = inner.role_cdp.clone() {
        // Agent: an OPEN is a dial request. A second OPEN for a live id is a bug.
        let exists = inner
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&id);
        if exists {
            return Err(FrameError::Protocol);
        }
        let dial_inner = Arc::clone(inner);
        let task = tokio::spawn(async move {
            dial(&dial_inner, id, cdp).await;
        });
        inner.track_task(task);
        return Ok(());
    }
    // Broker: an OPEN is the agent's ack.
    let ack = {
        let mut streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        streams.get_mut(&id).and_then(|s| s.ack.take())
    };
    match ack {
        Some(ack) => {
            let _ = ack.send(Ok(()));
            Ok(())
        }
        None => Err(FrameError::Protocol),
    }
}

/// At most one line a minute. A missing or unreadable profile otherwise
/// leaves the connector journal empty while fills return `cdp_error`.
fn note_discover_failed() {
    use std::sync::atomic::{AtomicU64, Ordering};
    const INTERVAL_MS: u64 = 60_000;
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut prev = LAST.load(Ordering::Relaxed);
    loop {
        if now.saturating_sub(prev) < INTERVAL_MS {
            return;
        }
        match LAST.compare_exchange_weak(prev, now, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => {
                eprintln!("kharon-agent-connector: cdp: discover failed");
                return;
            }
            Err(seen) => prev = seen,
        }
    }
}

async fn dial(inner: &Arc<Inner>, id: u32, cdp: CdpTarget) {
    let connect = async {
        let addr = match &cdp {
            CdpTarget::Fixed(addr) => *addr,
            CdpTarget::Discover(source) => match crate::devtools::resolve_devtools(source).await {
                Ok(ep) => ep.addr(),
                Err(_) => {
                    note_discover_failed();
                    return None;
                }
            },
        };
        // Discovery always builds 127.0.0.1. Refuse anything else rather
        // than dial it: the broker cannot aim this socket.
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return None;
        }
        TcpStream::connect(addr).await.ok()
    };
    let stream = match tokio::time::timeout(DIAL_TIMEOUT, connect).await {
        Ok(Some(stream)) => stream,
        _ => {
            let _ = inner
                .out
                .send(Frame::Close {
                    id,
                    reason: CLOSE_DIAL_FAILED,
                })
                .await;
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    let (local, remote) = tokio::io::duplex(DUPLEX_BYTES);
    let (inbound_tx, inbound_rx) = mpsc::channel(STREAM_QUEUE);
    {
        let mut streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        streams.insert(
            id,
            Slot {
                inbound: inbound_tx,
                ack: None,
                state: StreamState::default(),
            },
        );
    }
    let pump = tokio::spawn(pump(Arc::clone(inner), remote, id, inbound_rx));
    if inner.out.send(Frame::Open { id }).await.is_err() {
        pump.abort();
        inner.remove_stream(id);
        return;
    }
    let mut tcp = stream;
    let mut local = local;
    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut local).await;
    if inner.version == WIRE_VERSION_V2 {
        // v2 (Nyx review, PR #432): do NOT remove the slot here.
        // `close_stream` drops the slot's retained, unacknowledged
        // tail, so a CDP-initiated close while parked — or on a
        // transport that dies before the ACK — would deliver a clean
        // EOF with the tail silently truncated. The pump owns this
        // close: dropping `local` gives it EOF on its read side, it
        // breaks and `end_stream` records the CLOSE behind the
        // retained frames (replayed on the next attach, behind the
        // tail). Await the pump so that has happened before `dial`
        // returns. The slot itself goes away when the peer's CLOSE
        // arrives, or at teardown.
        drop(local);
        let _ = pump.await;
        return;
    }
    pump.abort();
    inner.close_stream(id, CLOSE_NORMAL).await;
}

/// Move bytes between one duplex half and the frame connection.
///
/// `read` (not `read_exact`) is cancellation-safe, so `select!` does not
/// drop a partial frame. Frames themselves are read only on the connection
/// reader task.
async fn pump(
    inner: Arc<Inner>,
    mut io: tokio::io::DuplexStream,
    id: u32,
    mut inbound: mpsc::Receiver<Vec<u8>>,
) {
    let mut buf = vec![0u8; crate::MAX_PAYLOAD];
    loop {
        tokio::select! {
            read = io.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if inner.send_data(id, buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            msg = inbound.recv() => {
                match msg {
                    Some(bytes) => {
                        if io.write_all(&bytes).await.is_err() || io.flush().await.is_err() {
                            break;
                        }
                        // ACK coalescing: an empty inbound queue is a
                        // drain; acknowledge everything held (v2 only —
                        // `maybe_ack` is a no-op without v2 state).
                        if inner.version == WIRE_VERSION_V2 && inbound.is_empty() {
                            inner.maybe_ack(id, true);
                        }
                    }
                    None => break,
                }
            }
        }
    }
    inner.end_stream(id, CLOSE_NORMAL).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// REQ-ARCH-006 (Duet review, PR #432): the replay gate and the
    /// sender are a single read. A pump held between the gate and the
    /// send — it captured its sender, then an attach landed — sends
    /// on the OLD transport only: nothing of its frame reaches the
    /// new transport, where the replay must go first, and a live ask
    /// during the replay is refused a sender until the replay has
    /// been queued.
    #[tokio::test]
    async fn outbox_sender_captured_before_an_attach_never_lands_on_the_new_transport() {
        let out = Outbox::new();
        let (old_tx, mut old_rx) = mpsc::channel(8);
        out.attach(old_tx, false);
        // The pump passes the gate and captures its sender.
        let LiveSender::Sender(pump_tx) = out.live_sender() else {
            panic!("attached and not replaying: a sender");
        };
        // An attach lands across the held gate: new sender and the
        // replay gate installed together.
        let (new_tx, mut new_rx) = mpsc::channel(8);
        out.attach(new_tx, true);
        // The held pump now sends: it can only reach the old channel
        // (in production that channel's receiver is dropped by the
        // detach and the send fails; the frame is already retained).
        pump_tx.send(Frame::Ping).await.unwrap();
        assert_eq!(old_rx.recv().await, Some(Frame::Ping));
        assert!(
            new_rx.try_recv().is_err(),
            "no live frame may land on the new transport during its replay"
        );
        // During the replay the live path is refused a sender...
        assert!(matches!(out.live_sender(), LiveSender::Replaying));
        // ...while the replay itself uses the ungated send path and
        // queues onto the new transport first.
        out.send(Frame::Pong).await.unwrap();
        out.finish_replay();
        let LiveSender::Sender(live_tx) = out.live_sender() else {
            panic!("the replay finished: a sender");
        };
        live_tx.send(Frame::Ping).await.unwrap();
        // Byte order on the new transport: the replayed frame, then
        // the live one — never the other way round.
        assert_eq!(new_rx.recv().await, Some(Frame::Pong));
        assert_eq!(new_rx.recv().await, Some(Frame::Ping));
    }

    /// REQ-ARCH-006 (Duet review, PR #432): end to end through
    /// `send_data` and `replay_on_attach` — a pump producing while an
    /// attach's replay is still gated waits, and its frame lands on
    /// the new transport strictly behind the replayed frame, offsets
    /// in order (the peer's stream is byte-exact).
    #[tokio::test]
    async fn live_send_data_waits_out_a_replay_and_lands_behind_it() {
        let inner = make_inner_v(Role::Broker, WIRE_VERSION_V2);
        let (inbound_tx, _inbound_rx) = mpsc::channel(STREAM_QUEUE);
        inner
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                7,
                Slot {
                    inbound: inbound_tx,
                    ack: None,
                    state: StreamState::default(),
                },
            );
        // Retained while parked: this is what the replay will flush.
        inner.send_data(7, b"old-".to_vec()).await.unwrap();

        // Attach a fresh transport; its replay gate is closed until
        // `replay_on_attach` has queued the retained suffix.
        let (transport, mut peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(transport).unwrap();
        // The pump: a live frame produced across the attach.
        let pump = tokio::spawn({
            let inner = inner.self_ref();
            async move { inner.send_data(7, b"live".to_vec()).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !pump.is_finished(),
            "a live frame must wait out the replay gate, not overtake it"
        );
        inner.replay_on_attach().await;
        pump.await.unwrap().unwrap();

        // The new transport's frames, in order: the replayed retained
        // frame at offset 0, then the live frame at offset 4.
        assert_eq!(
            read_frame_v2(&mut peer).await.unwrap(),
            Frame::Data2 {
                id: 7,
                offset: 0,
                payload: b"old-".to_vec(),
            }
        );
        assert_eq!(
            read_frame_v2(&mut peer).await.unwrap(),
            Frame::Data2 {
                id: 7,
                offset: 4,
                payload: b"live".to_vec(),
            }
        );
        inner.fail_all();
    }

    /// REQ-ARCH-006 (Duet review, PR #432): a CLOSE is replayable
    /// state. `end_stream` on an attached transport sends it at once
    /// AND records it in `pending_close`; the next attach's replay
    /// re-sends it behind the stream's replayed data. Without the
    /// record, a CLOSE whose captured sender belonged to the pre-
    /// attach transport could report `Ok` into a channel whose
    /// receiver only drops when the aborted drive task ends — the
    /// CLOSE would never reach any live transport and the peer's
    /// slot would hang open until the session ends. The duplicate
    /// here is the proof: the first transport got its copy, and the
    /// replay still delivers one to the second.
    #[tokio::test]
    async fn close_sent_on_a_live_transport_is_replayed_on_the_next_attach() {
        let inner = make_inner_v(Role::Broker, WIRE_VERSION_V2);
        let (inbound_tx, _inbound_rx) = mpsc::channel(STREAM_QUEUE);
        inner
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                7,
                Slot {
                    inbound: inbound_tx,
                    ack: None,
                    state: StreamState::default(),
                },
            );
        inner.send_data(7, b"tail".to_vec()).await.unwrap();

        // First attach: the data goes out, then the stream ends.
        let (old_transport, mut old_peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(old_transport).unwrap();
        inner.replay_on_attach().await;
        assert_eq!(
            read_frame_v2(&mut old_peer).await.unwrap(),
            Frame::Data2 {
                id: 7,
                offset: 0,
                payload: b"tail".to_vec(),
            }
        );
        inner.end_stream(7, CLOSE_NORMAL).await;
        assert_eq!(
            read_frame_v2(&mut old_peer).await.unwrap(),
            Frame::Close {
                id: 7,
                reason: CLOSE_NORMAL,
            },
            "the CLOSE went out on the live transport"
        );

        // The transport drops and a new one attaches: the replay
        // re-sends the CLOSE even though it was already delivered
        // once — the case where the first send went to a stale
        // channel instead is indistinguishable from here, and a
        // duplicate CLOSE for an unknown or already-closed id is
        // ignored by the peer.
        inner.detach_transport();
        let (new_transport, mut new_peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(new_transport).unwrap();
        inner.replay_on_attach().await;
        // The retained data replays first (it was never ACKed), and
        // the CLOSE lands behind it — never ahead of the tail it
        // closes.
        assert_eq!(
            read_frame_v2(&mut new_peer).await.unwrap(),
            Frame::Data2 {
                id: 7,
                offset: 0,
                payload: b"tail".to_vec(),
            }
        );
        assert_eq!(
            read_frame_v2(&mut new_peer).await.unwrap(),
            Frame::Close {
                id: 7,
                reason: CLOSE_NORMAL,
            },
            "the replay re-sent the CLOSE on the new transport"
        );

        // Duet review, PR #432: a replayed CLOSE survives TWO drops,
        // not one. The slot's CLOSE is not taken by a replay: a
        // third attach — after a second detach on which the peer
        // read nothing at all — replays the data and the CLOSE
        // behind it again. (The second attach below queues both
        // onto a transport that dies unread, the flapping link of
        // #429; the obligation ends only with the slot's removal.)
        inner.detach_transport();
        let (second_transport, _unread_peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(second_transport).unwrap();
        inner.replay_on_attach().await;
        inner.detach_transport();
        let (third_transport, mut third_peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(third_transport).unwrap();
        inner.replay_on_attach().await;
        assert_eq!(
            read_frame_v2(&mut third_peer).await.unwrap(),
            Frame::Data2 {
                id: 7,
                offset: 0,
                payload: b"tail".to_vec(),
            }
        );
        assert_eq!(
            read_frame_v2(&mut third_peer).await.unwrap(),
            Frame::Close {
                id: 7,
                reason: CLOSE_NORMAL,
            },
            "the CLOSE replayed again on the third attach, behind the data"
        );
        inner.fail_all();
    }

    /// REQ-ARCH-006 (Nyx review R1, PR #432): a state subscription
    /// taken before the caller's check neither spins nor loses a
    /// wakeup. While nothing changes, `changed()` on it stays
    /// pending; a detach that lands between the check and the wait
    /// still resolves it.
    #[tokio::test]
    async fn state_subscription_waits_for_the_next_change_only() {
        let inner = make_inner_v(Role::Broker, WIRE_VERSION_V2);
        let (transport, _peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(transport).unwrap();
        inner.finish_replay();

        // Subscription first, then the check, then the wait — the
        // loop-caller pattern.
        let mut sub = inner.subscribe();
        assert!(inner.transport_up());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sub.changed())
                .await
                .is_err(),
            "changed() must stay pending while nothing changes (no busy-spin)"
        );
        // A change landing after the check wakes the same
        // subscription: no lost wakeup.
        let mut sub = inner.subscribe();
        assert!(inner.transport_up());
        inner.detach_transport();
        tokio::time::timeout(Duration::from_secs(2), sub.changed())
            .await
            .expect("a detach after the check must wake the subscription");
        inner.fail_all();
    }

    /// REQ-ARCH-006 (Nyx review R3, PR #432): a CLOSE recorded once
    /// a replay has fully finished takes the live sender at once —
    /// the replay gate is already open, so nothing waits for a next
    /// attach that may never come.
    #[tokio::test]
    async fn close_after_a_completed_replay_goes_out_on_the_live_transport() {
        let inner = make_inner_v(Role::Broker, WIRE_VERSION_V2);
        let (inbound_tx, _inbound_rx) = mpsc::channel(STREAM_QUEUE);
        inner
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                7,
                Slot {
                    inbound: inbound_tx,
                    ack: None,
                    state: StreamState::default(),
                },
            );
        let (transport, mut peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(transport).unwrap();
        inner.replay_on_attach().await;
        inner.end_stream(7, CLOSE_NORMAL).await;
        assert_eq!(
            read_frame_v2(&mut peer).await.unwrap(),
            Frame::Close {
                id: 7,
                reason: CLOSE_NORMAL,
            },
            "a CLOSE after the replay must go out on the live transport"
        );
        inner.fail_all();
    }

    // ---- R5 (Nyx review, PR #432): a stream closed from one side
    // must free its slot on BOTH sides ----

    async fn echo_listener() -> std::net::SocketAddr {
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

    /// A CDP peer that echoes the first chunk it reads, then hangs
    /// up: every accepted connection is one CDP-initiated close.
    async fn close_after_echo_listener() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let _ = sock.write_all(&buf[..n]).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        addr
    }

    struct InternalPair {
        broker: BrokerSession,
        core: AgentCore,
        broker_inner: Arc<Inner>,
        agent_inner: Arc<Inner>,
    }

    async fn internal_pair(cdp: std::net::SocketAddr) -> InternalPair {
        let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
        let broker = spawn_broker_v2(broker_io);
        let core = agent_core(cdp).unwrap();
        let broker_inner = Arc::clone(&broker.inner);
        let agent_inner = Arc::clone(&core.inner);
        core.attach(agent_io).await;
        InternalPair {
            broker,
            core,
            broker_inner,
            agent_inner,
        }
    }

    fn streams_len(inner: &Inner) -> usize {
        inner
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Both sides' stream maps must drain to empty: a slot left on
    /// either side is the R5 leak, whatever the close mode was.
    async fn wait_both_maps_empty(pair: &InternalPair, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let b = streams_len(&pair.broker_inner);
            let a = streams_len(&pair.agent_inner);
            if b == 0 && a == 0 {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "stream maps not empty after {what}: broker {b}, agent {a}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// REQ-ARCH-006 (Nyx review R5, PR #432): broker-initiated
    /// closes — the normal case, kharond dropping a `MuxIo` when a
    /// CDP client disconnects. Before the fix the broker's
    /// `local_closed` slot was never removed (the agent removed its
    /// slot on the first CLOSE, so no answering CLOSE ever came
    /// back), `alloc_id` counted the leak, and the 33rd sequential
    /// `open_stream` on the session failed `TooManyStreams`.
    #[tokio::test]
    async fn req_arch_006_sequential_broker_closes_do_not_leak_stream_slots() {
        let cdp = echo_listener().await;
        let pair = internal_pair(cdp).await;
        for i in 0..MAX_STREAMS + 8 {
            let mut io = pair
                .broker
                .open_stream()
                .await
                .unwrap_or_else(|e| panic!("open #{i} failed: {e}"));
            io.write_all(b"x").await.unwrap();
            let mut buf = [0u8; 1];
            io.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"x");
            drop(io);
            wait_both_maps_empty(&pair, "a broker-initiated close").await;
        }
        pair.broker.shutdown();
        pair.core.shutdown();
    }

    /// REQ-ARCH-006 (Nyx review R5, PR #432): CDP-initiated closes —
    /// the agent's slot was the one that leaked (unbounded growth,
    /// no cap on that side). The broker must answer the agent's
    /// CLOSE with its own, and both maps must end empty.
    #[tokio::test]
    async fn req_arch_006_sequential_cdp_closes_do_not_leak_stream_slots() {
        let cdp = close_after_echo_listener().await;
        let pair = internal_pair(cdp).await;
        for i in 0..MAX_STREAMS + 8 {
            let mut io = pair
                .broker
                .open_stream()
                .await
                .unwrap_or_else(|e| panic!("open #{i} failed: {e}"));
            io.write_all(b"bye").await.unwrap();
            let mut buf = [0u8; 3];
            io.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"bye");
            // The CDP side hung up after the echo: the broker's
            // MuxIo reads EOF once the tail has drained.
            let mut byte = [0u8; 1];
            let n = tokio::time::timeout(Duration::from_secs(10), io.read(&mut byte))
                .await
                .expect("the CDP close must reach the broker as EOF")
                .unwrap();
            assert_eq!(n, 0, "stream {i} must be at EOF after the CDP close");
            drop(io);
            wait_both_maps_empty(&pair, "a CDP-initiated close").await;
        }
        pair.broker.shutdown();
        pair.core.shutdown();
    }

    /// REQ-ARCH-006 (Nyx review R5, PR #432): a broker close that
    /// lands while parked. The slot is retained while parked (its
    /// CLOSE is replay state), the resume replays the CLOSE, the
    /// agent answers, and both maps end empty.
    #[tokio::test]
    async fn req_arch_006_broker_close_while_parked_empties_both_stream_maps() {
        let cdp = echo_listener().await;
        let pair = internal_pair(cdp).await;
        let mut io = pair.broker.open_stream().await.unwrap();
        io.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        io.read_exact(&mut buf).await.unwrap();

        pair.broker.detach_transport();
        pair.core.detach_transport();
        drop(io);
        // The parked close is recorded, not lost: poll until the
        // broker pump's `end_stream` has marked the slot.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let parked_close = {
                let streams = pair
                    .broker_inner
                    .streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                streams
                    .values()
                    .any(|s| s.state.local_closed && s.state.pending_close.is_some())
            };
            if parked_close {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the parked close was never recorded"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(streams_len(&pair.broker_inner), 1);
        assert_eq!(streams_len(&pair.agent_inner), 1);

        let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
        pair.broker.attach(broker_io).await;
        pair.core.attach(agent_io).await;
        wait_both_maps_empty(&pair, "a broker close that landed while parked").await;
        pair.broker.shutdown();
        pair.core.shutdown();
    }

    /// REQ-ARCH-006 (Nyx review R5, PR #432): a CDP close that lands
    /// while parked (the R2 tail scenario, checked at the map
    /// level): the agent records the close against its retained
    /// tail, the resume delivers the tail then the CLOSE, the
    /// broker answers, and both maps end empty.
    #[tokio::test]
    async fn req_arch_006_cdp_close_while_parked_empties_both_stream_maps() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cdp = listener.local_addr().unwrap();
        let go = Arc::new(tokio::sync::Notify::new());
        tokio::spawn({
            let go = Arc::clone(&go);
            async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let go = Arc::clone(&go);
                    tokio::spawn(async move {
                        go.notified().await;
                        let _ = sock.write_all(b"tail-from-chromium").await;
                        let _ = sock.shutdown().await;
                    });
                }
            }
        });
        let pair = internal_pair(cdp).await;
        let mut io = pair.broker.open_stream().await.unwrap();
        pair.broker.detach_transport();
        pair.core.detach_transport();
        go.notify_one();
        // Let the agent's copy/pump move the tail into the retained
        // buffer and record the close while parked.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
        pair.broker.attach(broker_io).await;
        pair.core.attach(agent_io).await;
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), io.read_to_end(&mut got))
            .await
            .expect("read_to_end timed out")
            .expect("the stream must end with EOF, not an error");
        assert_eq!(got, b"tail-from-chromium");
        drop(io);
        wait_both_maps_empty(&pair, "a CDP close that landed while parked").await;
        pair.broker.shutdown();
        pair.core.shutdown();
    }

    // ---- R7 (Nyx review, PR #432): an answering CLOSE lost in a
    // transport drop must not strand the closer's slot ----

    /// One direction of a frame-aware relay: forwards v2 frames,
    /// swallowing the first CLOSE if `drop_first_close` is set. That
    /// is exactly a transport drop that loses the answering CLOSE —
    /// the answer was handed to a live sender (so the answerer
    /// removed its slot), and it never arrived.
    async fn relay_direction<R, W>(mut from: R, mut to: W, drop_first_close: bool)
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut dropped = !drop_first_close;
        loop {
            let frame = match read_frame_v2(&mut from).await {
                Ok(frame) => frame,
                Err(_) => break,
            };
            if !dropped && matches!(frame, Frame::Close { .. }) {
                dropped = true;
                continue;
            }
            if write_frame_v2(&mut to, &frame).await.is_err() {
                break;
            }
        }
    }

    /// A relay pair (broker end, agent end, relay tasks) that drops
    /// the first CLOSE in each direction as flagged.
    fn close_dropping_relay(
        drop_broker_to_agent: bool,
        drop_agent_to_broker: bool,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        Vec<JoinHandle<()>>,
    ) {
        let (broker_io, relay_b) = tokio::io::duplex(256 * 1024);
        let (relay_a, agent_io) = tokio::io::duplex(256 * 1024);
        let (rb_r, rb_w) = tokio::io::split(relay_b);
        let (ra_r, ra_w) = tokio::io::split(relay_a);
        let t1 = tokio::spawn(relay_direction(rb_r, ra_w, drop_broker_to_agent));
        let t2 = tokio::spawn(relay_direction(ra_r, rb_w, drop_agent_to_broker));
        (broker_io, agent_io, vec![t1, t2])
    }

    async fn wait_map_len(inner: &Inner, n: usize, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let len = streams_len(inner);
            if len == n {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "stream map never reached {n} waiting for {what}: at {len}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Both sides' replay buffers drained: nothing unacknowledged is
    /// left to save a stranded slot via the data-reset path on the
    /// resume (Nyx's R7 precondition — the ACKed case is the leak).
    async fn wait_unacked_empty(broker: &Inner, agent: &Inner) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let empty = |inner: &Inner| {
                inner
                    .streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .values()
                    .all(|s| s.state.unacked.is_empty())
            };
            if empty(broker) && empty(agent) {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "unacked frames never settled on both sides"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// REQ-ARCH-006 (Nyx review R7, PR #432): a CLOSE for an unknown
    /// id is answered statelessly with `CLOSE_GONE`, and a
    /// `CLOSE_GONE` for an unknown id is itself never answered — no
    /// ping-pong.
    #[tokio::test]
    async fn req_arch_006_close_for_unknown_id_answered_close_gone_never_answered() {
        let inner = make_inner_v(Role::Broker, WIRE_VERSION_V2);
        let (transport, mut peer) = tokio::io::duplex(64 * 1024);
        inner.attach_transport(transport).unwrap();
        inner.replay_on_attach().await;
        write_frame_v2(
            &mut peer,
            &Frame::Close {
                id: 9,
                reason: CLOSE_NORMAL,
            },
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(10), read_frame_v2(&mut peer))
            .await
            .expect("the CLOSE_GONE answer timed out")
            .unwrap();
        assert_eq!(
            answer,
            Frame::Close {
                id: 9,
                reason: CLOSE_GONE
            },
            "a CLOSE for an unknown id is answered with CLOSE_GONE"
        );
        write_frame_v2(
            &mut peer,
            &Frame::Close {
                id: 10,
                reason: CLOSE_GONE,
            },
        )
        .await
        .unwrap();
        let unanswered =
            tokio::time::timeout(Duration::from_millis(300), read_frame_v2(&mut peer)).await;
        assert!(
            unanswered.is_err(),
            "a CLOSE_GONE for an unknown id must never be answered"
        );
        inner.fail_all();
    }

    /// REQ-ARCH-006 (Nyx review R7, PR #432): broker-initiated
    /// closes whose answering CLOSE is lost in a drop, repeated
    /// `MAX_STREAMS + 1` times. Before the fix each one stranded the
    /// broker's `local_closed` slot for good — the agent had removed
    /// its slot when it handed the answer to the (dying) transport
    /// and ignored the replayed CLOSE for the unknown id — and the
    /// loop's last opens failed `TooManyStreams`. Now the resume
    /// replays the CLOSE, the agent answers `CLOSE_GONE` statelessly,
    /// and both maps end empty after every iteration.
    #[tokio::test]
    async fn req_arch_006_broker_close_answer_lost_in_drop_recovers_after_resume() {
        let cdp = echo_listener().await;
        let (b_io, a_io, mut relay) = close_dropping_relay(false, true);
        let broker = spawn_broker_v2(b_io);
        let core = agent_core(cdp).unwrap();
        let pair = InternalPair {
            broker_inner: Arc::clone(&broker.inner),
            agent_inner: Arc::clone(&core.inner),
            broker,
            core,
        };
        pair.core.attach(a_io).await;
        for i in 0..MAX_STREAMS + 1 {
            if i > 0 {
                let (b_io, a_io, r) = close_dropping_relay(false, true);
                relay = r;
                pair.broker.attach(b_io).await;
                pair.core.attach(a_io).await;
            }
            let mut io = pair
                .broker
                .open_stream()
                .await
                .unwrap_or_else(|e| panic!("open #{i} failed: {e}"));
            io.write_all(b"x").await.unwrap();
            let mut buf = [0u8; 1];
            io.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"x");
            wait_unacked_empty(&pair.broker_inner, &pair.agent_inner).await;
            drop(io);
            // The agent answers and removes its slot; the relay
            // swallows the answer, so the broker's slot is stranded
            // until the resume — the R7 leak, reproduced.
            wait_map_len(&pair.agent_inner, 0, "the agent to answer its close").await;
            assert_eq!(
                streams_len(&pair.broker_inner),
                1,
                "the broker slot must be stranded before the resume"
            );
            for task in relay.drain(..) {
                task.abort();
            }
            pair.broker.detach_transport();
            pair.core.detach_transport();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (b2, a2) = tokio::io::duplex(256 * 1024);
            pair.broker.attach(b2).await;
            pair.core.attach(a2).await;
            wait_both_maps_empty(&pair, "a broker close whose answer was lost").await;
        }
        pair.broker.shutdown();
        pair.core.shutdown();
    }

    /// REQ-ARCH-006 (Nyx review R7, PR #432): the same lost answer in
    /// the other direction — a CDP-initiated close, the broker's
    /// answering CLOSE swallowed by the relay. The agent's slot is
    /// the stranded one (unbounded on that side); the resume's
    /// replayed CLOSE draws the broker's stateless `CLOSE_GONE` and
    /// both maps end empty.
    #[tokio::test]
    async fn req_arch_006_cdp_close_answer_lost_in_drop_recovers_after_resume() {
        let cdp = close_after_echo_listener().await;
        let (b_io, a_io, relay) = close_dropping_relay(true, false);
        let broker = spawn_broker_v2(b_io);
        let core = agent_core(cdp).unwrap();
        let pair = InternalPair {
            broker_inner: Arc::clone(&broker.inner),
            agent_inner: Arc::clone(&core.inner),
            broker,
            core,
        };
        pair.core.attach(a_io).await;
        let mut io = pair.broker.open_stream().await.unwrap();
        io.write_all(b"bye").await.unwrap();
        let mut buf = [0u8; 3];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"bye");
        wait_unacked_empty(&pair.broker_inner, &pair.agent_inner).await;
        // The CDP side hung up after the echo: the agent closes, the
        // broker answers and removes its slot, and the relay
        // swallows the broker's answer.
        wait_map_len(&pair.broker_inner, 0, "the broker to answer its close").await;
        assert_eq!(
            streams_len(&pair.agent_inner),
            1,
            "the agent slot must be stranded before the resume"
        );
        drop(io);
        for task in relay {
            task.abort();
        }
        pair.broker.detach_transport();
        pair.core.detach_transport();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (b2, a2) = tokio::io::duplex(256 * 1024);
        pair.broker.attach(b2).await;
        pair.core.attach(a2).await;
        wait_both_maps_empty(&pair, "a CDP close whose answer was lost").await;
        pair.broker.shutdown();
        pair.core.shutdown();
    }
}
