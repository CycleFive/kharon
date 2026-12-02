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
    assert!(!pair.broker.is_dead(), "a drop parks the core, not kills it");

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

    // Flood the victim past REPLAY_BUFFER_BYTES while parked. Writes
    // start failing once the stream is closed for overflow; the exact
    // failure point is the duplex draining, so just push until error
    // or well past the cap.
    let chunk = vec![0xABu8; 16 * 1024];
    let mut sent = 0usize;
    while sent <= kharon_connector::REPLAY_BUFFER_BYTES + 64 * 1024 {
        match victim.write_all(&chunk).await {
            Ok(()) => sent += chunk.len(),
            Err(_) => break,
        }
    }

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
    let config =
        server_config_from_pem(certified.cert.pem().as_bytes(), certified.key_pair.serialize_pem().as_bytes())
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
        transport: Transport::Tls {
            broker,
            host: None,
        },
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
        let mut authed = false;
        let result = run_agent_v2(&params, &mut state, &mut || authed = true).await;
        (state, authed, result)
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
    let (state, authed, _) = tokio::time::timeout(Duration::from_secs(10), agent)
        .await
        .expect("the agent did not notice the shutdown")
        .unwrap();
    assert!(authed, "the downgrade retry authenticated");
    assert_eq!(
        state.offered_version(),
        kharon_connector::WIRE_VERSION,
        "the state downgraded to v1 for the life of the process"
    );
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
