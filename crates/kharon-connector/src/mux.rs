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
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::devtools::CdpTarget;
use crate::frame::{Frame, FrameError, read_frame, read_frame_v2, write_frame, write_frame_v2};
use crate::{
    ACK_COALESCE_BYTES, CLOSE_DIAL_FAILED, CLOSE_NORMAL, CLOSE_REPLAY_OVERFLOW, CLOSE_RESET,
    DIAL_TIMEOUT, DUPLEX_BYTES, MAX_STREAMS, OUTBOX_QUEUE, PING_INTERVAL, REPLAY_BUFFER_BYTES,
    STREAM_QUEUE, WIRE_VERSION, WIRE_VERSION_V2,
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

/// The current transport's outbox. Detached (v2 parking) is a state,
/// not a closed channel: sends fail fast and the caller retains the
/// frame in the replay buffer instead.
#[derive(Clone)]
struct Outbox {
    tx: Arc<Mutex<Option<mpsc::Sender<Frame>>>>,
}

impl Outbox {
    fn new() -> Self {
        Self {
            tx: Arc::new(Mutex::new(None)),
        }
    }

    fn attach(&self, tx: mpsc::Sender<Frame>) {
        *self.tx.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
    }

    fn detach(&self) {
        *self.tx.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    fn is_attached(&self) -> bool {
        self.tx.lock().unwrap_or_else(|p| p.into_inner()).is_some()
    }

    async fn send(&self, frame: Frame) -> Result<(), ()> {
        let tx = self
            .tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .ok_or(())?;
        tx.send(frame).await.map_err(|_| ())
    }

    fn try_send(&self, frame: Frame) -> Result<(), ()> {
        let tx = self
            .tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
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
}

struct Slot {
    inbound: mpsc::Sender<Vec<u8>>,
    /// Broker only: waiting for the agent's OPEN ack or CLOSE.
    ack: Option<oneshot::Sender<Result<(), u8>>>,
    state: StreamState,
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
        self.inner.attach_transport(stream);
        self.inner.replay_on_attach().await;
    }

    /// End the core: every stream fails, loopback connections drop.
    pub fn shutdown(&self) {
        self.inner.fail_all();
    }

    /// Detach the current transport without ending the core: the
    /// streams park in the replay buffers until the next attach.
    pub fn detach_transport(&self) {
        self.inner.detach_transport();
    }

    /// Resolves when the transport state changes (attach, detach) or
    /// the core dies.
    pub async fn changed(&self) {
        self.inner.changed().await;
    }

    /// Resolves when the current transport detaches or the core dies.
    pub async fn detached_or_dead(&self) {
        loop {
            if self.is_dead() || !self.transport_up() {
                return;
            }
            self.changed().await;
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
        let epoch = self.inner.attach_transport(stream);
        self.inner.replay_on_attach().await;
        epoch
    }

    /// Detach the current transport without ending the core (v2). The
    /// streams park; nothing is replayed or closed.
    pub fn detach_transport(&self) {
        self.inner.detach_transport();
    }

    /// Resolves when the transport state changes (attach, detach) or
    /// the session dies.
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
        self.inner.fail_all();
        if let Some(task) = self.task.lock().unwrap_or_else(|p| p.into_inner()).take() {
            task.abort();
        }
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

/// Run the agent half until the connection ends. `cdp` must be loopback;
/// every [`FRAME_OPEN`] dials that address and no other.
pub async fn serve_agent<S>(stream: S, cdp: std::net::SocketAddr) -> Result<(), crate::ClientError>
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
) -> Result<(), crate::ClientError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    serve_cdp(stream, CdpTarget::Discover(source)).await
}

async fn serve_cdp<S>(stream: S, cdp: CdpTarget) -> Result<(), crate::ClientError>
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
    inner.fail_all();
    Ok(())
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
    /// Streams this side closed while no transport was attached; the
    /// CLOSE frames go out on the next attach, before any replay.
    detached_closes: Mutex<Vec<(u32, u8)>>,
    role_cdp: Option<CdpTarget>,
    /// The `Arc` this `Inner` lives in, stashed at creation so tasks
    /// spawned from `&self` (the transport drive task) can own a handle.
    arc: Mutex<Option<Arc<Inner>>>,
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

    async fn changed(&self) {
        let mut dead = self.dead.clone();
        let mut up = self.up.clone();
        tokio::select! {
            _ = dead.changed() => {}
            _ = up.changed() => {}
        }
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
    fn attach_transport<S>(&self, stream: S) -> u64
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.detach_transport();
        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let (out_tx, out_rx) = mpsc::channel(OUTBOX_QUEUE);
        self.out.attach(out_tx);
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
        epoch
    }

    /// Detach the current transport: outbox closed, transport tasks
    /// aborted, stream state untouched. On v1 this is only ever called
    /// as part of `fail_all`.
    fn detach_transport(&self) {
        self.out.detach();
        let _ = self.up_tx.send(false);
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

    /// After an attach: queued CLOSEs first, then per-stream ACKs of
    /// what this side holds, then the unacknowledged suffix of every
    /// stream, oldest frame first (REQ-ARCH-006).
    async fn replay_on_attach(&self) {
        if self.version != WIRE_VERSION_V2 {
            return;
        }
        let closes = {
            let mut q = self
                .detached_closes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *q)
        };
        for (id, reason) in closes {
            if self.out.send(Frame::Close { id, reason }).await.is_err() {
                return;
            }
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
                return;
            }
        }
    }

    /// Send one chunk of stream bytes from the pump. v1: straight to
    /// the outbox. v2: retain first (offset assigned, cap enforced),
    /// then hand to the transport if one is attached; a detached
    /// transport means the frame waits in the replay buffer.
    async fn send_data(&self, id: u32, payload: Vec<u8>) -> Result<(), ()> {
        if self.version == WIRE_VERSION {
            return self.out.send(Frame::Data { id, payload }).await;
        }
        enum Outcome {
            Retained(u64),
            Gone,
            Overflow,
        }
        let outcome = {
            let mut streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
            match streams.get_mut(&id) {
                None => Outcome::Gone,
                Some(slot) if slot.state.local_closed => Outcome::Gone,
                Some(slot) if slot.state.unacked_bytes + payload.len() > REPLAY_BUFFER_BYTES => {
                    Outcome::Overflow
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
        let offset = match outcome {
            Outcome::Gone => return Err(()),
            Outcome::Overflow => {
                // Overflow closes this stream only, attached or parked.
                self.close_stream(id, CLOSE_REPLAY_OVERFLOW).await;
                return Err(());
            }
            Outcome::Retained(offset) => offset,
        };
        if self.out.is_attached() {
            // Backpressure like v1 while attached. A detach racing this
            // send fails it; the frame is retained and replays later.
            let _ = self
                .out
                .send(Frame::Data2 {
                    id,
                    offset,
                    payload,
                })
                .await;
        }
        Ok(())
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
        {
            let mut streams = self.streams.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = streams.get_mut(&id) {
                if slot.state.local_closed {
                    return;
                }
                slot.state.local_closed = true;
            } else {
                return;
            }
        }
        self.send_close(id, reason).await;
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

    /// ACK a stream if anything is unacknowledged at the peer: on the
    /// coalescing threshold, or forced when the inbound queue drains.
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
        let _ = self.out.try_send(Frame::Ack { id, upto });
    }

    /// This `Inner` as an `Arc`, for tasks spawned from `&self`. Every
    /// `Inner` is created inside an `Arc` by `make_inner`; the pointer
    /// is stashed there and recovered here.
    fn self_ref(&self) -> Arc<Inner> {
        self.arc
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .expect("Inner is always Arc-created")
    }
}

fn make_inner_v(role: Role, version: u8) -> Arc<Inner> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let (dead_tx, dead) = watch::channel(false);
    let (up_tx, up) = watch::channel(false);
    let cdp = match role {
        Role::Agent { cdp } => Some(cdp),
        Role::Broker => None,
    };
    let inner = Arc::new(Inner {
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
        arc: Mutex::new(None),
    });
    *inner.arc.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&inner));
    inner
}

fn start<S>(stream: S, role: Role, version: u8) -> (Arc<Inner>, JoinHandle<()>)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let inner = make_inner_v(role, version);
    inner.attach_transport(stream);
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
    tokio::select! {
        _ = &mut write => {}
        _ = &mut read => {}
    }
    inner.on_transport_end(epoch);
}

async fn write_loop<W>(writer: &mut W, mut rx: mpsc::Receiver<Frame>, version: u8)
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
            break;
        }
    }
}

async fn read_loop<R>(inner: Arc<Inner>, reader: &mut R)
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
            Err(_) => break,
        };
        if handle_frame(&inner, frame).await.is_err() {
            break;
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
            Ok(())
        }
        Frame::Close { id, reason } => {
            if let Some(slot) = inner
                .streams
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id)
                && let Some(ack) = slot.ack
            {
                let _ = ack.send(Err(reason));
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
    let tx = {
        let streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        match streams.get(&id) {
            Some(slot) => {
                let end = offset + payload.len() as u64;
                if end <= slot.state.recv_next {
                    let upto = slot.state.recv_next;
                    drop(streams);
                    let _ = inner.out.try_send(Frame::Ack { id, upto });
                    return Ok(());
                }
                if offset != slot.state.recv_next {
                    return Err(FrameError::Protocol);
                }
                slot.inbound.clone()
            }
            None => {
                drop(streams);
                let _ = inner.out.try_send(Frame::Close {
                    id,
                    reason: CLOSE_RESET,
                });
                return Ok(());
            }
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
