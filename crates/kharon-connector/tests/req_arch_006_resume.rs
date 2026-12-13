//! REQ-ARCH-006: a v2 session core survives a transport drop. Bytes
//! written while parked are retained (bounded, per stream) and replay
//! delivers every byte exactly once, in order, in both directions.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kharon_connector::{BrokerSession, agent_core, spawn_broker_v2};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A loopback echo server: every accepted connection echoes until EOF.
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

/// A loopback server that pushes `push` on accept, then echoes.
async fn push_echo_server(push: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                if sock.write_all(push).await.is_err() {
                    return;
                }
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

/// A loopback server that echoes the first chunk it reads, then
/// hangs up: every accepted connection is one CDP-initiated close.
async fn close_after_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

struct Pair {
    broker: BrokerSession,
    core: kharon_connector::AgentCore,
}

async fn attached_pair(cdp: SocketAddr) -> Pair {
    let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
    let broker = spawn_broker_v2(broker_io);
    let core = agent_core(cdp).unwrap();
    core.attach(agent_io).await;
    Pair { broker, core }
}

impl Pair {
    /// Kill the transport the way a tunnel drop looks from the broker:
    /// its tasks die, both cores park.
    async fn drop_transport(&self) {
        self.broker.detach_transport();
        let core = self.core.clone();
        wait_for("agent core parks", move || !core.transport_up()).await;
    }

    async fn reattach(&self) {
        let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
        self.broker.attach(broker_io).await;
        self.core.attach(agent_io).await;
    }
}

async fn read_n(io: &mut kharon_connector::MuxIo, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut out))
        .await
        .expect("read timed out")
        .expect("stream closed early");
    out
}

#[tokio::test]
async fn req_arch_006_drop_mid_stream_resumes_byte_exact_both_directions() {
    let cdp = echo_server().await;
    let pair = attached_pair(cdp).await;
    let mut io = pair.broker.open_stream().await.unwrap();

    // Live round trip first (broker -> agent -> broker).
    io.write_all(b"before-drop").await.unwrap();
    assert_eq!(read_n(&mut io, 11).await, b"before-drop");

    pair.drop_transport().await;
    assert!(!pair.broker.transport_up());
    assert!(
        !pair.broker.is_dead(),
        "a drop parks the core, not kills it"
    );

    // Written while parked: retained in the replay buffer, delivered
    // on resume, exactly once.
    io.write_all(b"while-parked").await.unwrap();

    pair.reattach().await;
    assert_eq!(read_n(&mut io, 12).await, b"while-parked");

    // And the stream simply continues afterwards.
    io.write_all(b"after-resume").await.unwrap();
    assert_eq!(read_n(&mut io, 12).await, b"after-resume");
}

#[tokio::test]
async fn req_arch_006_agent_to_broker_bytes_survive_the_drop() {
    // The server pushes on accept; that push is in flight (agent ->
    // broker) across the drop and must arrive exactly once.
    let cdp = push_echo_server(b"push-hello").await;
    let pair = attached_pair(cdp).await;
    let mut io = pair.broker.open_stream().await.unwrap();
    assert_eq!(read_n(&mut io, 10).await, b"push-hello");

    pair.drop_transport().await;
    io.write_all(b"request").await.unwrap();
    pair.reattach().await;
    // The echo of the parked request is the agent -> broker direction
    // crossing the resume.
    assert_eq!(read_n(&mut io, 7).await, b"request");
}

#[tokio::test]
async fn req_arch_006_shutdown_of_parked_core_closes_streams_as_today() {
    let cdp = echo_server().await;
    let pair = attached_pair(cdp).await;
    let mut io = pair.broker.open_stream().await.unwrap();
    io.write_all(b"x").await.unwrap();
    assert_eq!(read_n(&mut io, 1).await, b"x");

    pair.drop_transport().await;
    // Grace expiry (driven by the Hub in kharond) is this call: today's
    // teardown against the parked state.
    pair.broker.shutdown();
    let mut buf = [0u8; 4];
    let n = tokio::time::timeout(Duration::from_secs(10), io.read(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();
    assert_eq!(n, 0, "the stream is at EOF after parked teardown");
    assert!(pair.broker.is_dead());
}

#[tokio::test]
async fn req_arch_006_overflow_while_parked_closes_that_stream_only() {
    let cdp = echo_server().await;
    let pair = attached_pair(cdp).await;
    let mut victim = pair.broker.open_stream().await.unwrap();
    let mut survivor = pair.broker.open_stream().await.unwrap();
    survivor.write_all(b"ping").await.unwrap();
    assert_eq!(read_n(&mut survivor, 4).await, b"ping");

    pair.drop_transport().await;

    // Flood the victim past REPLAY_BUFFER_BYTES while parked. The
    // pump drains the stream's duplex (256 KiB) into the parked
    // replay buffer, so the written total has to outrun both: keep
    // writing until a write fails. A write can only fail once the
    // pump is gone, and parked, the pump only goes away when the
    // overflow close kills it — so the failure itself, after more
    // than the cap has been written, is the proof the parked buffer
    // overflowed. (A fixed write bound of cap + a little silently
    // under-floods: the duplex absorbs the difference and the stream
    // is still under the cap at reattach.)
    let chunk = vec![0xABu8; 16 * 1024];
    let mut sent = 0usize;
    while let Ok(()) = victim.write_all(&chunk).await {
        sent += chunk.len();
        assert!(
            sent <= kharon_connector::REPLAY_BUFFER_BYTES
                + kharon_connector::DUPLEX_BYTES
                + 64 * 1024,
            "wrote {sent} bytes into a parked stream with no overflow close"
        );
    }
    assert!(
        sent > kharon_connector::REPLAY_BUFFER_BYTES,
        "the flood must pass the replay cap before the close: sent {sent}"
    );

    pair.reattach().await;

    // The victim is closed (EOF); the session and the other stream
    // are untouched.
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(10), victim.read(&mut buf)).await;
    match read {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("victim stream should be closed, got {other:?}"),
    }
    assert!(!pair.broker.is_dead(), "overflow must not kill the session");
    survivor.write_all(b"still-here").await.unwrap();
    assert_eq!(read_n(&mut survivor, 10).await, b"still-here");
}

/// A v1-only broker: it parses hellos as v1, answers a v2 offer with
/// a v1-shaped `AUTH_PROTOCOL` and closes, and serves v1 sessions.
async fn v1_only_broker() -> (
    SocketAddr,
    [u8; 32],
    Arc<std::sync::Mutex<Vec<BrokerSession>>>,
) {
    use kharon_connector::{
        AUTH_OK, AUTH_PROTOCOL, read_client_hello, server_config_from_pem, spawn_broker,
        write_server_hello,
    };
    use rcgen::generate_simple_self_signed;
    let certified = generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let pin = kharon_connector::pin_of_der(certified.cert.der());
    let config = server_config_from_pem(
        certified.cert.pem().as_bytes(),
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sessions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = Arc::clone(&sessions);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let slot = Arc::clone(&slot);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(_hello) = read_client_hello(&mut tls).await else {
                    // Not a v1 hello: a v1-shaped refusal, then close.
                    let _ = write_server_hello(&mut tls, AUTH_PROTOCOL).await;
                    return;
                };
                if write_server_hello(&mut tls, AUTH_OK).await.is_err() {
                    return;
                }
                let session = spawn_broker(tls);
                slot.lock().unwrap().push(session.clone());
                session.closed().await;
            });
        }
    });
    (addr, pin, sessions)
}

#[tokio::test]
async fn req_arch_006_v2_agent_downgrades_against_a_v1_only_broker() {
    use kharon_connector::{AgentParams, AgentV2State, Transport, run_agent_v2};
    use zeroize::Zeroizing;
    let cdp = echo_server().await;
    let (broker, pin, sessions) = v1_only_broker().await;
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
    assert_eq!(
        AgentV2State::default().offered_version(),
        kharon_connector::WIRE_VERSION_V2
    );
    let agent = tokio::spawn(async move {
        let mut state = AgentV2State::default();
        let mut authed_wire: Option<u8> = None;
        let result = run_agent_v2(&params, &mut state, &mut |wire| authed_wire = Some(wire)).await;
        (state, authed_wire, result)
    });

    // The session that lands is a v1 session (the broker only speaks
    // v1), and it relays bytes.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let session = loop {
        if let Some(s) = sessions.lock().unwrap().first().cloned() {
            break s;
        }
        assert!(std::time::Instant::now() < deadline, "no session landed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(session.version(), kharon_connector::WIRE_VERSION);
    let mut io = session.open_stream().await.unwrap();
    io.write_all(b"v1-bytes").await.unwrap();
    assert_eq!(read_n(&mut io, 8).await, b"v1-bytes");

    session.shutdown();
    let (state, authed_wire, _) = tokio::time::timeout(Duration::from_secs(10), agent)
        .await
        .expect("the agent did not notice the shutdown")
        .unwrap();
    // #436: the auth callback — the connector's own attach log line
    // is built from it — reports the negotiated version, so a
    // downgraded session logs `wire=v1`, not the v2 it offered.
    assert_eq!(
        authed_wire,
        Some(kharon_connector::WIRE_VERSION),
        "the downgrade retry authenticated on wire v1"
    );
    assert_eq!(
        state.offered_version(),
        kharon_connector::WIRE_VERSION,
        "the state downgraded to v1 for the life of the process"
    );
}

/// A transport shim that, once `killed` flips, discards everything:
/// writes report success and vanish, reads report EOF. Bytes in
/// flight at the kill are never delivered to the peer — the core
/// case the parked-write tests cannot reach, because they only ever
/// write *after* a clean `detach_transport()`.
struct Killable<S> {
    inner: S,
    killed: Arc<std::sync::atomic::AtomicBool>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Killable<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.killed.load(std::sync::atomic::Ordering::SeqCst) {
            // EOF: nothing filled.
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Killable<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.killed.load(std::sync::atomic::Ordering::SeqCst) {
            // Swallowed: the peer never sees these bytes.
            return std::task::Poll::Ready(Ok(data.len()));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.killed.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Ready(Ok(()));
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

#[tokio::test]
async fn req_arch_006_in_flight_bytes_discarded_by_a_kill_replay_byte_exact() {
    let cdp = echo_server().await;
    let killed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (broker_io, agent_io) = tokio::io::duplex(256 * 1024);
    let broker = spawn_broker_v2(Killable {
        inner: broker_io,
        killed: Arc::clone(&killed),
    });
    let core = agent_core(cdp).unwrap();
    core.attach(Killable {
        inner: agent_io,
        killed: Arc::clone(&killed),
    })
    .await;
    let pair = Pair { broker, core };
    let mut io = pair.broker.open_stream().await.unwrap();
    io.write_all(b"before").await.unwrap();
    assert_eq!(read_n(&mut io, 6).await, b"before");

    // Kill the transport, then write: the frames go onto the dying
    // transport and are discarded unread by the peer. A deterministic
    // pattern, well past one frame, in the broker -> agent direction;
    // its echo is the agent -> broker direction across the resume.
    killed.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut pattern = Vec::with_capacity(64 * 1024);
    for i in 0..64 * 1024u32 {
        pattern.extend_from_slice(&i.to_be_bytes());
    }
    io.write_all(&pattern).await.unwrap();
    // Both cores notice the dead transport and park.
    wait_for("broker parks", || !pair.broker.transport_up()).await;
    let core2 = pair.core.clone();
    wait_for("agent parks", move || !core2.transport_up()).await;
    assert!(!pair.broker.is_dead() && !pair.core.is_dead());

    // Resume on a clean transport: the discarded bytes were retained
    // unacknowledged, so the replay delivers them exactly once, in
    // order — byte-exact against the pattern, echo included.
    pair.reattach().await;
    let echoed = read_n(&mut io, pattern.len()).await;
    assert_eq!(
        echoed, pattern,
        "the stream must be byte-exact across the kill and resume"
    );
}

#[tokio::test]
async fn req_arch_006_attached_stream_moves_many_replay_buffers_over_a_throttled_transport() {
    // A tiny duplex is the throttle: a few KiB in flight at most,
    // while the test moves >= 4 x REPLAY_BUFFER_BYTES through one
    // attached v2 stream. While attached the sender must wait for
    // ACK credit, never overflow-close: the healthy stream survives
    // with every byte intact.
    let cdp = echo_server().await;
    let (broker_io, agent_io) = tokio::io::duplex(64 * 1024);
    let broker = spawn_broker_v2(broker_io);
    let core = agent_core(cdp).unwrap();
    core.attach(agent_io).await;
    let io = broker.open_stream().await.unwrap();

    let total = 4 * kharon_connector::REPLAY_BUFFER_BYTES + 12345;
    let mut pattern = Vec::with_capacity(total);
    for i in 0..total {
        pattern.push((i % 251) as u8);
    }
    // Split the stream: the writer floods one half while the test
    // drains the echo on the other — neither direction may stall the
    // other past the ACK-credit wait.
    let (mut rd, mut wr) = tokio::io::split(io);
    let writer = tokio::spawn({
        let pattern = pattern.clone();
        async move {
            wr.write_all(&pattern).await.unwrap();
            wr
        }
    });
    let mut echoed = vec![0u8; total];
    tokio::time::timeout(Duration::from_secs(60), rd.read_exact(&mut echoed))
        .await
        .expect("the attached flood stalled")
        .unwrap();
    assert_eq!(
        echoed, pattern,
        "an attached stream must not lose bytes to the replay cap"
    );
    assert!(!broker.is_dead(), "the session survives an attached flood");
    let mut wr = writer.await.unwrap();
    wr.write_all(b"alive").await.unwrap();
    let mut buf = [0u8; 5];
    rd.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"alive");
}

#[tokio::test]
async fn req_arch_006_resume_while_a_pump_is_producing() {
    // A CDP server that pushes numbered 8-byte counters for as long
    // as the connection lives: the agent-side pump is producing
    // across the drop and the resume, the exact race where a live
    // frame used to overtake the replay and kill the transport.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut i: u64 = 0;
                loop {
                    if sock.write_all(&i.to_be_bytes()).await.is_err() {
                        break;
                    }
                    i += 1;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
        }
    });
    let pair = attached_pair(cdp).await;
    let mut io = pair.broker.open_stream().await.unwrap();
    let collected = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
    let reader = tokio::spawn({
        let collected = Arc::clone(&collected);
        async move {
            let mut buf = [0u8; 8];
            while io.read_exact(&mut buf).await.is_ok() {
                collected.lock().unwrap().push(u64::from_be_bytes(buf));
            }
            io
        }
    });
    wait_for("counters flowing", || collected.lock().unwrap().len() >= 50).await;
    pair.drop_transport().await;
    // Resume at once, while the server (and the agent's pump) are
    // still producing.
    pair.reattach().await;
    wait_for("counters resumed", || {
        collected.lock().unwrap().len() >= 200
    })
    .await;
    let got = collected.lock().unwrap().clone();
    let expected: Vec<u64> = (0..got.len() as u64).collect();
    assert_eq!(
        got, expected,
        "no lost, duplicated or reordered bytes across a resume under production"
    );
    assert!(
        !pair.broker.is_dead(),
        "a live frame racing the replay must not fail the transport"
    );
    reader.abort();
}

#[tokio::test]
async fn req_arch_006_stream_closed_while_parked_delivers_its_tail_then_eof() {
    // A recording CDP server: keeps every byte per connection and
    // flags when the connection reaches EOF.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let saw_eof = Arc::new(std::sync::atomic::AtomicBool::new(false));
    tokio::spawn({
        let received = Arc::clone(&received);
        let saw_eof = Arc::clone(&saw_eof);
        async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let received = Arc::clone(&received);
                let saw_eof = Arc::clone(&saw_eof);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => {
                                saw_eof.store(true, std::sync::atomic::Ordering::SeqCst);
                                break;
                            }
                            Ok(n) => received.lock().unwrap().extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        }
    });
    let pair = attached_pair(cdp).await;
    let io = pair.broker.open_stream().await.unwrap();
    pair.drop_transport().await;
    // Write the tail while parked (retained, unacknowledged), then
    // close the stream while still parked: dropping the MuxIo ends
    // the broker side of the stream. On resume the peer must see the
    // tail first and the CLOSE after it — a CLOSE sent first would
    // make the agent drop the slot and reset the replayed tail.
    let mut io = io;
    io.write_all(b"tail-before-close").await.unwrap();
    drop(io);
    pair.reattach().await;
    wait_for("the tail arrived", || {
        received.lock().unwrap().as_slice() == b"tail-before-close"
    })
    .await;
    wait_for("then the close arrived", || {
        saw_eof.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    assert_eq!(received.lock().unwrap().as_slice(), b"tail-before-close");
}

#[tokio::test]
async fn req_arch_006_cdp_close_while_parked_delivers_its_tail_then_eof() {
    // Agent-side mirror of the parked-tail test above (Nyx review
    // R2, PR #432): the CDP server writes its tail and then closes
    // while the transport is parked. The agent's `dial` must not
    // remove the slot on the copy's end — that drops the retained,
    // unacknowledged tail and the resume would deliver a clean EOF
    // with the tail silently truncated. The pump's `end_stream`
    // owns the close: the tail replays first, the CLOSE behind it.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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
                    // Hold the connection open until the test has
                    // parked the transport, then write the tail and
                    // close (a Chromium side that finishes and hangs
                    // up mid-park).
                    go.notified().await;
                    let _ = sock.write_all(b"tail-from-chromium").await;
                    let _ = sock.shutdown().await;
                });
            }
        }
    });
    let pair = attached_pair(cdp).await;
    let mut io = pair.broker.open_stream().await.unwrap();
    pair.drop_transport().await;
    // `notify_one`, not `notify_waiters`: it stores a permit when
    // the server task has not reached its wait yet.
    go.notify_one();
    // Let the agent's copy/pump move the tail into the retained
    // buffer and record the close while parked.
    tokio::time::sleep(Duration::from_millis(300)).await;
    pair.reattach().await;
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), io.read_to_end(&mut got))
        .await
        .expect("read_to_end timed out")
        .expect("the stream must end with EOF, not an error");
    assert_eq!(
        got, b"tail-from-chromium",
        "all 18 tail bytes must arrive after the resume, then EOF"
    );
}

/// REQ-ARCH-006 (Nyx review R5, PR #432): more than MAX_STREAMS
/// sequential broker-closed streams on one v2 session all open.
/// Before the fix the broker slot leaked on every close (the agent
/// removed its slot on the first CLOSE, so no answering CLOSE ever
/// came back) and the 33rd open failed `TooManyStreams`. The
/// crate-internal half of this test — both sides' stream maps
/// empty after every close — lives in `mux.rs`'s unit tests.
#[tokio::test]
async fn req_arch_006_more_than_max_streams_sequential_broker_closes_all_open() {
    let cdp = echo_server().await;
    let pair = attached_pair(cdp).await;
    for i in 0..kharon_connector::MAX_STREAMS + 8 {
        let mut io = pair
            .broker
            .open_stream()
            .await
            .unwrap_or_else(|e| panic!("open #{i} failed: {e}"));
        io.write_all(b"echo").await.unwrap();
        assert_eq!(read_n(&mut io, 4).await, b"echo");
        drop(io);
        // Let the close handshake (CLOSE out, answering CLOSE back,
        // both slots out) settle before the next open.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// REQ-ARCH-006 (Nyx review R5, PR #432): the CDP-closed mirror —
/// more than MAX_STREAMS sequential streams whose CDP side hangs
/// up after the echo all open, each ending in a clean EOF on the
/// broker side (the agent's slot was the leaking one here).
#[tokio::test]
async fn req_arch_006_more_than_max_streams_sequential_cdp_closes_all_open() {
    let cdp = close_after_echo_server().await;
    let pair = attached_pair(cdp).await;
    for i in 0..kharon_connector::MAX_STREAMS + 8 {
        let mut io = pair
            .broker
            .open_stream()
            .await
            .unwrap_or_else(|e| panic!("open #{i} failed: {e}"));
        io.write_all(b"echo").await.unwrap();
        assert_eq!(read_n(&mut io, 4).await, b"echo");
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(10), io.read(&mut byte))
            .await
            .expect("the CDP close must reach the broker as EOF")
            .unwrap();
        assert_eq!(n, 0, "stream {i} must be at EOF after the CDP close");
        drop(io);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn req_arch_006_dead_core_refuses_an_attach() {
    let cdp = echo_server().await;
    let pair = attached_pair(cdp).await;
    pair.broker.shutdown();
    assert!(pair.broker.is_dead());
    // An attach to the dead core is refused: no transport comes up
    // and no tasks spawn on it.
    let (broker_io, _agent_io) = tokio::io::duplex(1024);
    assert!(pair.broker.try_attach(broker_io).await.is_err());
    assert!(!pair.broker.transport_up());
}

#[tokio::test]
async fn req_arch_006_takeover_replaces_transport_not_core() {
    let cdp = echo_server().await;
    let pair = attached_pair(cdp).await;
    let mut io = pair.broker.open_stream().await.unwrap();
    io.write_all(b"one").await.unwrap();
    assert_eq!(read_n(&mut io, 3).await, b"one");
    let epoch_before = pair.broker.epoch();

    // A resume against a still-live session: attach a new transport
    // without parking first. One core, new epoch, streams continue.
    pair.reattach().await;
    assert!(pair.broker.epoch() > epoch_before);
    io.write_all(b"two").await.unwrap();
    assert_eq!(read_n(&mut io, 3).await, b"two");
}

/// A minimal v2 broker for the downgrade tests: real TLS, the real
/// hello codecs, a fixed issued token, one reusable session core.
/// In `drop_hello` mode it reads the hello and closes without
/// answering — an EOF mid-hello, the network flap that must NOT be
/// read as a v1-only broker.
struct V2TestBroker {
    addr: SocketAddr,
    pin: [u8; 32],
    sessions: Arc<std::sync::Mutex<Vec<BrokerSession>>>,
    resumed_flags: Arc<std::sync::Mutex<Vec<bool>>>,
    drop_hello: Arc<std::sync::atomic::AtomicBool>,
}

async fn v2_test_broker() -> V2TestBroker {
    use kharon_connector::{
        AUTH_OK, read_client_hello_any, server_config_from_pem, write_server_hello_v2,
    };
    use rcgen::generate_simple_self_signed;
    let certified = generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let pin = kharon_connector::pin_of_der(certified.cert.der());
    let config = server_config_from_pem(
        certified.cert.pem().as_bytes(),
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sessions: Arc<std::sync::Mutex<Vec<BrokerSession>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let resumed_flags = Arc::new(std::sync::Mutex::new(Vec::new()));
    let drop_hello = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    tokio::spawn({
        let sessions = Arc::clone(&sessions);
        let resumed_flags = Arc::clone(&resumed_flags);
        let drop_hello = Arc::clone(&drop_hello);
        async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let sessions = Arc::clone(&sessions);
                let resumed_flags = Arc::clone(&resumed_flags);
                let drop_hello = Arc::clone(&drop_hello);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(hello) = read_client_hello_any(&mut tls).await else {
                        return;
                    };
                    if drop_hello.load(std::sync::atomic::Ordering::SeqCst) {
                        // Read the offer, answer nothing, close:
                        // an EOF where the hello should be.
                        return;
                    }
                    let issued = [7u8; kharon_connector::SESSION_TOKEN_BYTES];
                    let resumed =
                        hello.resume() == Some(&issued[..]) && !sessions.lock().unwrap().is_empty();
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
    V2TestBroker {
        addr,
        pin,
        sessions,
        resumed_flags,
        drop_hello,
    }
}

#[tokio::test]
async fn req_arch_006_eof_mid_hello_does_not_downgrade_and_the_next_dial_resumes() {
    use kharon_connector::{AgentParams, AgentV2State, Transport, run_agent_v2};
    use zeroize::Zeroizing;
    let cdp = echo_server().await;
    let broker = v2_test_broker().await;
    let params = AgentParams {
        transport: Transport::Tls {
            broker: broker.addr,
            host: None,
        },
        server_name: "127.0.0.1".into(),
        pin: broker.pin,
        agent_id: "assistant".into(),
        token: Zeroizing::new("test-token".to_owned()),
        cdp,
        devtools: None,
        proxy: None,
        proxy_creds: None,
        outer_roots: None,
    };
    // 1. A normal v2 session, then a transport drop: the core parks.
    let first = tokio::spawn({
        let params = params.clone();
        async move {
            let mut state = AgentV2State::default();
            let r = run_agent_v2(&params, &mut state, &mut |_| {}).await;
            (state, r)
        }
    });
    wait_for("broker session up", || {
        broker
            .sessions
            .lock()
            .unwrap()
            .first()
            .is_some_and(|s| s.transport_up())
    })
    .await;
    let session = broker.sessions.lock().unwrap()[0].clone();
    let mut io = session.open_stream().await.unwrap();
    io.write_all(b"one").await.unwrap();
    assert_eq!(read_n(&mut io, 3).await, b"one");
    session.detach_transport();
    let (mut state, _) = tokio::time::timeout(Duration::from_secs(10), first)
        .await
        .expect("the agent noticed the drop")
        .unwrap();
    assert!(state.has_parked_core(), "the drop parked the agent core");

    // 2. The next dial meets an EOF mid-hello (the broker reads the
    // offer and closes): an ordinary failed dial. No downgrade, and
    // the parked core and token survive it.
    broker
        .drop_hello
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let result = run_agent_v2(&params, &mut state, &mut |_| {}).await;
    assert!(result.is_err(), "the EOF dial fails, as a dial");
    assert_eq!(
        state.offered_version(),
        kharon_connector::WIRE_VERSION_V2,
        "an EOF mid-hello must not stick the process to v1"
    );
    assert!(
        state.has_parked_core(),
        "an EOF mid-hello must not evict the parked core"
    );

    // 3. The dial after that still resumes the parked session.
    broker
        .drop_hello
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let third = tokio::spawn(async move {
        let r = run_agent_v2(&params, &mut state, &mut |_| {}).await;
        (state, r)
    });
    wait_for("the resume landed", || {
        broker.resumed_flags.lock().unwrap().contains(&true) && session.transport_up()
    })
    .await;
    io.write_all(b"two").await.unwrap();
    assert_eq!(read_n(&mut io, 3).await, b"two");
    session.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(10), third).await;
}
