//! #199: the agent connector over a WebSocket on `[public_ingress]`.
//!
//! The router and a `Hub` run in-process, and the connector dials the
//! plain-loopback listener directly (`outer_tls: false`), so everything
//! kharond adds is on the path: the upgrade checks, the ClientHello gate,
//! the 8-slot pre-auth budget (Argon2id included), TLS 1.3 only, and the
//! shutdown of held-open sessions.

mod api_support;
mod connector_support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use connector_support::*;
use futures_util::{SinkExt, StreamExt};
use kharon_connector::Transport as Dial;
use kharon_connector::WsByteStream;
use kharond::config::Config;
use kharond::connector::{
    AgentParams, ClientError, ConnectorEvent, SessionTransport, connect_pinned, run_agent_once,
};
use kharond::daemon::{self, PUBLIC_INGRESS_DRAIN};
use kharond::lock::StaticHardening;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use zeroize::Zeroizing;

const SUBPROTOCOL: &str = "kharon-connector.v1";
/// A valid `Sec-WebSocket-Key` (RFC 6455 section 1.3) and its accept value.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

type Edit = Box<dyn FnOnce(&mut Vec<String>)>;

/// A valid upgrade request, with `edit` applied to its header lines.
fn upgrade_request(edit: impl FnOnce(&mut Vec<String>)) -> String {
    let mut lines = vec![
        "GET /connector HTTP/1.1".to_owned(),
        "Host: 127.0.0.1".to_owned(),
        "Upgrade: websocket".to_owned(),
        "Connection: Upgrade".to_owned(),
        "Sec-WebSocket-Version: 13".to_owned(),
        format!("Sec-WebSocket-Key: {KEY}"),
        format!("Sec-WebSocket-Protocol: {SUBPROTOCOL}"),
    ];
    edit(&mut lines);
    lines.push(String::new());
    lines.push(String::new());
    lines.join("\r\n")
}

/// Send `request`, read the response head (or to EOF).
async fn http(addr: SocketAddr, request: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    let read = async {
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match tcp.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("no response");
    String::from_utf8_lossy(&head).into_owned()
}

fn status(head: &str) -> u16 {
    head.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// A WebSocket upgraded by tungstenite itself, with no inner TLS yet.
async fn raw_ws(addr: SocketAddr) -> tokio_tungstenite::WebSocketStream<TcpStream> {
    let mut req = format!("ws://{addr}/connector")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", SUBPROTOCOL.parse().unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    client_async(req, tcp).await.expect("upgrade").0
}

/// The socket is closed from the far side within a few seconds, and
/// nothing readable (a TLS alert, say) arrived first.
async fn expect_close_without_bytes(ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>) {
    let end = async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(other)) => panic!("expected a close, got {other:?}"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), end)
        .await
        .expect("the socket stayed open");
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_fill_over_public_ingress() {
    let rig = rig().await;
    let params = ws_dial(&rig, &rig.token);
    let agent = tokio::spawn(async move { run_agent_once(&params).await });
    eventually("ws attach", || rig.hub.is_connected("assistant")).await;
    {
        let events = rig.events.lock().unwrap();
        assert!(
            matches!(
                events.as_slice(),
                [ConnectorEvent::Attached {
                    transport: SessionTransport::Ws,
                    ..
                }]
            ),
            "{events:?}"
        );
        // #436: `run_agent_once` speaks v1, so the attach line ends
        // with the negotiated version, `wire=v1`.
        assert!(
            events[0]
                .to_string()
                .starts_with("agent connector attached: agent=assistant transport=ws peer=")
                && events[0].to_string().ends_with(" wire=v1"),
            "{}",
            events[0]
        );
    }

    let outcome = fill_once(&rig.hub).await;
    assert_eq!(outcome.status(), "filled", "{outcome:?}");
    assert!(!outcome.result_body().to_string().contains(CANARY));
    let saw_canary = rig
        .received
        .lock()
        .unwrap()
        .iter()
        .any(|m| m.to_string().contains(CANARY));
    assert!(saw_canary, "the fill did not reach the CDP stub");

    rig.hub.disconnect("assistant");
    let _ = tokio::time::timeout(Duration::from_secs(2), agent).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_upgrade_refusals() {
    let rig = rig().await;
    let a = rig.public;

    let ok = http(a, &upgrade_request(|_| {})).await;
    assert_eq!(status(&ok), 101, "{ok}");
    let lower = ok.to_ascii_lowercase();
    assert!(lower.contains(&format!(
        "sec-websocket-accept: {}",
        ACCEPT.to_ascii_lowercase()
    )));
    assert!(lower.contains(&format!("sec-websocket-protocol: {SUBPROTOCOL}")));

    let cases: [(&str, Edit, u16); 10] = [
        (
            "no subprotocol",
            Box::new(|l| l.retain(|h| !h.starts_with("Sec-WebSocket-Protocol"))),
            400,
        ),
        (
            "wrong subprotocol",
            Box::new(|l| {
                for h in l.iter_mut() {
                    if h.starts_with("Sec-WebSocket-Protocol") {
                        *h = "Sec-WebSocket-Protocol: other.v1".into();
                    }
                }
            }),
            400,
        ),
        (
            "subprotocol in another case",
            Box::new(|l| {
                for h in l.iter_mut() {
                    if h.starts_with("Sec-WebSocket-Protocol") {
                        *h = "Sec-WebSocket-Protocol: Kharon-Connector.V1".into();
                    }
                }
            }),
            400,
        ),
        (
            "origin",
            Box::new(|l| l.push("Origin: https://evil.example".into())),
            403,
        ),
        (
            "missing key",
            Box::new(|l| l.retain(|h| !h.starts_with("Sec-WebSocket-Key"))),
            400,
        ),
        (
            "wrong version",
            Box::new(|l| {
                for h in l.iter_mut() {
                    if h.starts_with("Sec-WebSocket-Version") {
                        *h = "Sec-WebSocket-Version: 8".into();
                    }
                }
            }),
            400,
        ),
        (
            "no upgrade header",
            Box::new(|l| l.retain(|h| !h.starts_with("Upgrade"))),
            400,
        ),
        (
            "no connection upgrade",
            Box::new(|l| {
                for h in l.iter_mut() {
                    if h.starts_with("Connection") {
                        *h = "Connection: keep-alive".into();
                    }
                }
            }),
            400,
        ),
        (
            "key not base64 of 16 bytes",
            Box::new(|l| {
                for h in l.iter_mut() {
                    if h.starts_with("Sec-WebSocket-Key") {
                        *h = "Sec-WebSocket-Key: abc".into();
                    }
                }
            }),
            400,
        ),
        (
            "POST",
            Box::new(|l| l[0] = "POST /connector HTTP/1.1".into()),
            404,
        ),
    ];
    let mut counted = 0;
    for (name, edit, want) in cases {
        let head = http(a, &upgrade_request(edit)).await;
        assert_eq!(status(&head), want, "{name}: {head}");
        if want != 404 {
            counted += 1;
        }
    }
    // Case-insensitive tokens, extensions ignored, a list of protocols.
    let head = http(
        a,
        &upgrade_request(|l| {
            for h in l.iter_mut() {
                if h.starts_with("Upgrade") {
                    *h = "Upgrade: WebSocket".into();
                }
                if h.starts_with("Connection") {
                    *h = "Connection: keep-alive, UPGRADE".into();
                }
                if h.starts_with("Sec-WebSocket-Protocol") {
                    *h = format!("Sec-WebSocket-Protocol: other, {SUBPROTOCOL}");
                }
            }
            l.push("Sec-WebSocket-Extensions: permessage-deflate".into());
        }),
    )
    .await;
    assert_eq!(status(&head), 101, "{head}");
    assert!(
        !head
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions"),
        "{head}"
    );

    let line = rig.ws.take_refusal_line().expect("refusals are counted");
    assert!(
        line.contains(&format!("protocol {counted}")) && line.contains("budget 0"),
        "{line}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_text_message_closes() {
    let rig = rig().await;
    let mut ws = raw_ws(rig.public).await;
    eventually("slot taken", || rig.hub.ws_preauth_in_flight() == 1).await;
    ws.send(Message::Text("hello".into())).await.unwrap();
    expect_close_without_bytes(&mut ws).await;
    eventually("slot released", || rig.hub.ws_preauth_in_flight() == 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ws_non_clienthello_first_record_closes_before_rustls() {
    let rig = rig().await;
    // Each is a plausible first record that is not a ClientHello.
    let records: [&[u8]; 4] = [
        &[0x17, 0x03, 0x03, 0x00, 0x05, 0x01, 0, 0, 0, 0], // application data
        &[0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0, 0, 0, 0], // handshake, not type 1
        &[0x16, 0x02, 0x00, 0x00, 0x05, 0x01, 0, 0, 0, 0], // SSL 2.0 era version
        b"GET / HTTP/1.1\r\n\r\n",
    ];
    for record in records {
        let mut ws = raw_ws(rig.public).await;
        ws.send(Message::Binary(record.to_vec())).await.unwrap();
        // A TLS alert would arrive as a binary message: none may.
        expect_close_without_bytes(&mut ws).await;
    }
    let mut counted = 0;
    eventually("hello refusals counted", || {
        if let Some(line) = rig.ws.take_refusal_line() {
            assert!(line.contains("budget 0, protocol 0"), "{line}");
            assert!(line.contains("tls 0, auth 0)"), "{line}");
            let n = line.split("hello ").nth(1).unwrap();
            let n = n.split(',').next().unwrap();
            counted += n.parse::<u32>().unwrap();
        }
        counted == 4
    })
    .await;
    eventually("slots released", || rig.hub.ws_preauth_in_flight() == 0).await;
}

fn inner_client(
    rig: &Rig,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pki_types::CertificateDer::from(rig.cert_der.clone()))
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(client))
}

/// Upgrade, inner TLS 1.3, hello; `hello_sent` counts the hellos that
/// are written and flushed. Then wait for the server hello.
async fn hello_then_wait(rig: &Rig, token: String, hello_sent: Arc<AtomicUsize>) -> u8 {
    let ws = raw_ws(rig.public).await;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = inner_client(rig, &[&rustls::version::TLS13])
        .connect(name, WsByteStream::new(ws))
        .await
        .expect("inner TLS 1.3");
    kharon_connector::write_client_hello(&mut tls, "assistant", &token)
        .await
        .unwrap();
    tls.flush().await.unwrap();
    hello_sent.fetch_add(1, Ordering::SeqCst);
    kharon_connector::read_server_hello(&mut tls).await.unwrap()
}

/// The window is the Argon2id verify: every token here costs about this
/// much, so eight of them stay in flight while the ninth knocks. At most
/// two verify at once (#219), so the eight finish in four rounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_preauth_budget_is_8_including_argon2() {
    // 64 MiB, 28 passes: about 0.9 s a verify, four rounds of two (3-5 s),
    // well inside the 10 s deadline, and the first slots free up no sooner
    // than the first round ends.
    let rig = Arc::new(rig_with(argon(65536, 28)).await);
    let hello_sent = Arc::new(AtomicUsize::new(0));
    let mut clients = Vec::new();
    for _ in 0..8 {
        let hello_sent = Arc::clone(&hello_sent);
        let token = rig.token.clone();
        let rig_ref = Arc::clone(&rig);
        clients.push(tokio::spawn(async move {
            hello_then_wait(&rig_ref, token, hello_sent).await
        }));
    }
    // Every hello is on the wire, and the first round of verifies is still
    // running: the 8 slots are held through the Argon2id phase.
    eventually("8 hellos sent", || hello_sent.load(Ordering::SeqCst) == 8).await;
    assert_eq!(rig.hub.ws_preauth_in_flight(), 8);

    let ninth = http(rig.public, &upgrade_request(|_| {})).await;
    assert_eq!(status(&ninth), 503, "{ninth}");
    assert_eq!(rig.hub.ws_preauth_in_flight(), 8, "the 503 took no slot");

    for client in clients {
        assert_eq!(client.await.unwrap(), 0, "AUTH_OK");
    }
    eventually("slots released", || rig.hub.ws_preauth_in_flight() == 0).await;
    let line = rig.ws.take_refusal_line().unwrap();
    assert!(line.contains("budget 1"), "{line}");
}

/// More failures than slots, of every kind: a leaked permit would show
/// as a 503 at the end.
#[tokio::test(flavor = "multi_thread")]
async fn ws_slot_released_on_failure() {
    let rig = rig().await;
    for _ in 0..10 {
        // Wrong token: Argon2id says no.
        let bad = ws_dial(&rig, &format!("{}nope", rig.token));
        let err = kharon_connector::connect_and_auth(&bad).await.err();
        assert_eq!(err, Some(ClientError::Unauthorized));
        // Gate refusal.
        let mut ws = raw_ws(rig.public).await;
        ws.send(Message::Binary(vec![0x15, 3, 3, 0, 2, 1, 0]))
            .await
            .unwrap();
        expect_close_without_bytes(&mut ws).await;
        // Text message.
        let mut ws = raw_ws(rig.public).await;
        ws.send(Message::Text("x".into())).await.unwrap();
        expect_close_without_bytes(&mut ws).await;
        // Passes the gate, fails the handshake (TLS 1.2 only).
        let ws = raw_ws(rig.public).await;
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let tls12 = inner_client(&rig, &[&rustls::version::TLS12]);
        assert!(tls12.connect(name, WsByteStream::new(ws)).await.is_err());
        // Upgraded and abandoned.
        drop(raw_ws(rig.public).await);
    }
    eventually("slots released", || rig.hub.ws_preauth_in_flight() == 0).await;
    let good = ws_dial(&rig, &rig.token);
    kharon_connector::connect_and_auth(&good)
        .await
        .expect("a slot is free after the failures");
    eventually("slots released", || rig.hub.ws_preauth_in_flight() == 0).await;
}

/// The WebSocket path is TLS 1.3 only.
#[tokio::test(flavor = "multi_thread")]
async fn ws_inner_tls12_refused() {
    let rig = rig().await;
    let ws = raw_ws(rig.public).await;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let connector = inner_client(&rig, &[&rustls::version::TLS12]);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(name, WsByteStream::new(ws)),
    )
    .await
    .expect("handshake hung");
    assert!(result.is_err(), "a TLS 1.2 handshake must not complete");
    eventually("slot released", || rig.hub.ws_preauth_in_flight() == 0).await;
    // A ClientHello passes the gate: this was a failed inner handshake,
    // counted under `tls`.
    let line = rig.ws.take_refusal_line().expect("the failure is counted");
    assert_eq!(
        line,
        "connector: refused 1 websocket connections in the last 60s \
         (budget 0, protocol 0, hello 0, tls 1, auth 0)"
    );
}

/// A refused credential on the public path is counted, never reported per
/// event: any stranger who completes inner TLS can produce one (#199).
#[tokio::test(flavor = "multi_thread")]
async fn ws_refused_credential_is_counted_not_logged() {
    let rig = rig().await;
    for _ in 0..3 {
        let bad = ws_dial(&rig, &format!("{}nope", rig.token));
        let err = kharon_connector::connect_and_auth(&bad).await.err();
        assert_eq!(err, Some(ClientError::Unauthorized));
    }
    eventually("slots released", || rig.hub.ws_preauth_in_flight() == 0).await;
    assert!(
        !rig.events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, ConnectorEvent::Refused { .. })),
        "no per-event line on the websocket path"
    );
    let line = rig.ws.take_refusal_line().expect("refusals are counted");
    assert_eq!(
        line,
        "connector: refused 3 websocket connections in the last 60s \
         (budget 0, protocol 0, hello 0, tls 0, auth 3)"
    );

    // The raw listener keeps its #150 line.
    let raw = AgentParams {
        token: Zeroizing::new(format!("{}nope", rig.token)),
        ..raw_dial(&rig)
    };
    assert_eq!(
        kharon_connector::connect_and_auth(&raw).await.err(),
        Some(ClientError::Unauthorized)
    );
    eventually("raw refusal logged", || {
        rig.events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, ConnectorEvent::Refused { .. }))
    })
    .await;
    assert_eq!(
        rig.ws.take_refusal_line(),
        None,
        "the raw path is not counted"
    );
}

/// A malformed hello after the inner handshake counts under `auth`.
#[tokio::test(flavor = "multi_thread")]
async fn ws_malformed_hello_counts_as_auth() {
    let rig = rig().await;
    let ws = raw_ws(rig.public).await;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = inner_client(&rig, &[&rustls::version::TLS13])
        .connect(name, WsByteStream::new(ws))
        .await
        .expect("inner TLS 1.3");
    tls.write_all(b"not a hello record\n").await.unwrap();
    tls.flush().await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut buf)).await;
    eventually("slot released", || rig.hub.ws_preauth_in_flight() == 0).await;
    let line = rig.ws.take_refusal_line().expect("counted");
    assert!(line.ends_with("hello 0, tls 0, auth 1)"), "{line}");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_and_ws_sessions_replace_each_other() {
    let rig = rig().await;
    let detached = |rig: &Rig, transport: SessionTransport| {
        rig.events.lock().unwrap().iter().any(|e| {
            matches!(e, ConnectorEvent::Detached { transport: t, replaced: true, .. } if *t == transport)
        })
    };

    // raw first, then ws evicts it.
    let raw = raw_dial(&rig);
    let raw_task = tokio::spawn(async move { run_agent_once(&raw).await });
    eventually("raw attach", || rig.hub.is_connected("assistant")).await;
    let ws = ws_dial(&rig, &rig.token);
    let ws_task = tokio::spawn(async move { run_agent_once(&ws).await });
    eventually("raw replaced", || detached(&rig, SessionTransport::Tls)).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), raw_task)
        .await
        .expect("the evicted raw agent kept its socket");
    assert!(rig.hub.is_connected("assistant"));

    // and back: a raw dial evicts the ws session.
    let raw = raw_dial(&rig);
    let raw_task = tokio::spawn(async move { run_agent_once(&raw).await });
    eventually("ws replaced", || detached(&rig, SessionTransport::Ws)).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), ws_task)
        .await
        .expect("the evicted ws agent kept its socket");
    assert!(rig.hub.is_connected("assistant"));
    rig.hub.disconnect("assistant");
    let _ = tokio::time::timeout(Duration::from_secs(5), raw_task).await;
}

/// A path-B daemon config on loopback ports: `[public_ingress]` plus the
/// given `[connector]` lines. Returns the config text and the tunnel token.
fn daemon_config(dir: &std::path::Path, cert: &Cert, connector: &str) -> (String, String) {
    std::fs::write(dir.join("tls.crt"), &cert.pem_cert).unwrap();
    std::fs::write(dir.join("tls.key"), &cert.pem_key).unwrap();
    let (secret, hash) = kharond::api::token::generate_tunnel("assistant");
    let token = secret.expose_secret().clone();
    let text = format!(
        r#"mode = "export"
data_dir = "{data}"

[export]
file = "{export}"

[agents.assistant]
token_hash = "{hash}"
connector_token_hash = "{hash}"
cdp = {{ endpoint = "ws://127.0.0.1:9222", via = "agent_connector" }}

[audit]
checkpoint_local_only = true

[memory]
require_mlock = false

[public_ingress]
listen = "127.0.0.1:0"

[connector]
{connector}
tls_cert_file = "{crt}"
tls_key_file = "{key}"
"#,
        data = dir.join("data").display(),
        export = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/export/password_protected.json"
        ),
        crt = dir.join("tls.crt").display(),
        key = dir.join("tls.key").display(),
    );
    (text, token)
}

/// The raw listener of a started daemon keeps the default version set:
/// a TLS 1.2-only client still completes the inner handshake there.
#[tokio::test(flavor = "multi_thread")]
async fn raw_listener_still_accepts_tls12() {
    let dir = tempfile::tempdir().unwrap();
    let cert = cert();
    let (text, _token) = daemon_config(
        dir.path(),
        &cert,
        "listen = \"127.0.0.1:0\"\nwebsocket = true",
    );
    let cfg = Config::from_toml_str(&text).unwrap();
    let daemon = daemon::start(&cfg, Box::new(StaticHardening::all_ok()))
        .await
        .unwrap();
    let raw = daemon.connector_addr().expect("raw listener");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(daemon.run(async {
        let _ = stopped.await;
    }));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pki_types::CertificateDer::from(cert.der.clone()))
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(raw).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(name, tcp)
        .await
        .expect("TLS 1.2 on the raw listener");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    drop(tls);
    let _ = stop.send(());
    let _ = tokio::time::timeout(PUBLIC_INGRESS_DRAIN + Duration::from_secs(2), server).await;
}

/// The daemon wires the hub's audit sink to the broker's log: a refused
/// credential for a configured agent over the websocket lands in
/// `audit.jsonl` as `connector_auth_fail` with `transport: "ws"` (#199).
#[tokio::test(flavor = "multi_thread")]
async fn daemon_audits_a_refused_ws_credential() {
    let dir = tempfile::tempdir().unwrap();
    let cert = cert();
    let (text, _token) = daemon_config(dir.path(), &cert, "websocket = true");
    let cfg = Config::from_toml_str(&text).unwrap();
    let daemon = daemon::start(&cfg, Box::new(StaticHardening::all_ok()))
        .await
        .unwrap();
    let public = daemon.public_ingress_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(daemon.run(async {
        let _ = stopped.await;
    }));

    let wrong = kharond::api::token::generate_tunnel("assistant")
        .0
        .expose_secret()
        .clone();
    let params = AgentParams {
        transport: Dial::Ws {
            host: "127.0.0.1".into(),
            port: public.port(),
            path: "/connector".into(),
            outer_tls: false,
        },
        server_name: "127.0.0.1".into(),
        pin: cert.pin,
        agent_id: "assistant".into(),
        token: Zeroizing::new(wrong),
        cdp: "127.0.0.1:9".parse().unwrap(),
        devtools: None,
        proxy: None,
        proxy_creds: None,
        outer_roots: None,
    };
    assert_eq!(
        kharon_connector::connect_and_auth(&params).await.err(),
        Some(ClientError::Unauthorized)
    );

    let log = dir.path().join("data/audit/audit.jsonl");
    eventually("connector_auth_fail in audit.jsonl", || {
        std::fs::read_to_string(&log).is_ok_and(|text| {
            text.lines().any(|l| {
                l.contains(r#""event":"connector_auth_fail""#)
                    && l.contains(r#""transport":"ws""#)
                    && l.contains(r#""agent_id":"assistant""#)
            })
        })
    })
    .await;

    let _ = stop.send(());
    let _ = tokio::time::timeout(PUBLIC_INGRESS_DRAIN + Duration::from_secs(2), server).await;
}

/// Counts swallowed by the rate limit reach `audit.jsonl` at shutdown, and
/// the chain still verifies (#219).
#[tokio::test(flavor = "multi_thread")]
async fn daemon_shutdown_flushes_pending_audit_counts() {
    let dir = tempfile::tempdir().unwrap();
    let cert = cert();
    let (text, _token) = daemon_config(dir.path(), &cert, "websocket = true");
    let cfg = Config::from_toml_str(&text).unwrap();
    let daemon = daemon::start(&cfg, Box::new(StaticHardening::all_ok()))
        .await
        .unwrap();
    let public = daemon.public_ingress_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(daemon.run(async {
        let _ = stopped.await;
    }));

    for _ in 0..2 {
        let wrong = kharond::api::token::generate_tunnel("assistant")
            .0
            .expose_secret()
            .clone();
        let params = AgentParams {
            transport: Dial::Ws {
                host: "127.0.0.1".into(),
                port: public.port(),
                path: "/connector".into(),
                outer_tls: false,
            },
            server_name: "127.0.0.1".into(),
            pin: cert.pin,
            agent_id: "assistant".into(),
            token: Zeroizing::new(wrong),
            cdp: "127.0.0.1:9".parse().unwrap(),
            devtools: None,
            proxy: None,
            proxy_creds: None,
            outer_roots: None,
        };
        assert_eq!(
            kharon_connector::connect_and_auth(&params).await.err(),
            Some(ClientError::Unauthorized)
        );
    }

    let _ = stop.send(());
    tokio::time::timeout(PUBLIC_INGRESS_DRAIN + Duration::from_secs(2), server)
        .await
        .expect("run() did not return")
        .unwrap()
        .unwrap();

    let log = dir.path().join("data/audit/audit.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(r#""event":"connector_auth_fail""#))
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains(r#""suppressed":0"#), "{}", lines[0]);
    assert!(lines[1].contains(r#""suppressed":1"#), "{}", lines[1]);
    assert!(
        lines[1].contains(r#""result":"suppressed_only""#),
        "{}",
        lines[1]
    );
    assert!(!lines[1].contains(r#""transport""#), "{}", lines[1]);
    let keys =
        kharond::audit::AuditKeys::load_or_generate(&dir.path().join("data/audit/keys")).unwrap();
    assert!(matches!(
        kharond::audit::verify(&log, &[], &keys.verifying_key()).unwrap(),
        kharond::audit::VerifyOutcome::Ok { .. }
    ));
}

/// A held-open, authenticated session ends when the daemon stops, inside
/// the drain bound, and `run()` returns.
#[tokio::test(flavor = "multi_thread")]
async fn ws_session_ends_at_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let cert = cert();
    let (text, token) = daemon_config(dir.path(), &cert, "websocket = true");
    let cfg = Config::from_toml_str(&text).unwrap();
    let daemon = daemon::start(&cfg, Box::new(StaticHardening::all_ok()))
        .await
        .unwrap();
    assert!(daemon.connector_addr().is_none(), "no raw listener");
    let public = daemon.public_ingress_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(daemon.run(async {
        let _ = stopped.await;
    }));

    let params = AgentParams {
        transport: Dial::Ws {
            host: "127.0.0.1".into(),
            port: public.port(),
            path: "/connector".into(),
            outer_tls: false,
        },
        server_name: "127.0.0.1".into(),
        pin: cert.pin,
        agent_id: "assistant".into(),
        token: Zeroizing::new(token),
        cdp: "127.0.0.1:9".parse().unwrap(),
        devtools: None,
        proxy: None,
        proxy_creds: None,
        outer_roots: None,
    };
    let session = kharon_connector::connect_and_auth(&params)
        .await
        .expect("authenticated");
    let held = tokio::spawn(session.serve());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!held.is_finished(), "the session is idle, not over");

    let started = tokio::time::Instant::now();
    let _ = stop.send(());
    let margin = Duration::from_secs(2);
    tokio::time::timeout(PUBLIC_INGRESS_DRAIN + margin, held)
        .await
        .expect("the held-open session outlived shutdown")
        .unwrap()
        .ok();
    tokio::time::timeout(PUBLIC_INGRESS_DRAIN + margin, server)
        .await
        .expect("run() did not return")
        .unwrap()
        .unwrap();
    assert!(
        started.elapsed() < PUBLIC_INGRESS_DRAIN,
        "the session ended by the abort, not by tracking: {:?}",
        started.elapsed()
    );
}

// ---- #219: the shared Argon2id cap and one pre-auth deadline ----------

/// Each verify takes about 1.3 s here (64 MiB, 40 passes).
fn slow() -> argon2::Argon2<'static> {
    argon(65536, 40)
}

/// Each verify takes about 6 s: it outlasts a 2 s deadline by far.
fn slower() -> argon2::Argon2<'static> {
    argon(65536, 200)
}

/// Each verify takes about 2.4 s here (64 MiB, 80 passes): the holders of
/// the shutdown-waiter test, which only have to outlast one waiter's ws
/// connect, inner TLS, hello and slot release (tens of milliseconds).
fn middling() -> argon2::Argon2<'static> {
    argon(65536, 80)
}

/// A raw (pinned TLS) hello; `hello_sent` counts the hellos written and
/// flushed. Then wait for the server hello.
async fn raw_hello_then_wait(rig: &Rig, token: String, hello_sent: Arc<AtomicUsize>) -> u8 {
    let tcp = TcpStream::connect(rig.raw).await.unwrap();
    let mut tls = connect_pinned("127.0.0.1", rig.pin, tcp).await.unwrap();
    kharon_connector::write_client_hello(&mut tls, "assistant", &token)
        .await
        .unwrap();
    tls.flush().await.unwrap();
    hello_sent.fetch_add(1, Ordering::SeqCst);
    kharon_connector::read_server_hello(&mut tls).await.unwrap()
}

/// Two raw hellos, started and verifying: both Argon2id permits are held.
async fn hold_both_permits(rig: &Arc<Rig>) -> Vec<tokio::task::JoinHandle<u8>> {
    let sent = Arc::new(AtomicUsize::new(0));
    let holders: Vec<_> = (0..2)
        .map(|_| {
            let rig = Arc::clone(rig);
            let sent = Arc::clone(&sent);
            tokio::spawn(async move { raw_hello_then_wait(&rig, rig.token.clone(), sent).await })
        })
        .collect();
    eventually("both permits held", || rig.hub.argon_in_flight() == 2).await;
    holders
}

async fn all_ok(handles: Vec<tokio::task::JoinHandle<u8>>) {
    all_ok_within(handles, Duration::from_secs(30)).await;
}

/// [`all_ok`] with a budget per handle, for slow runners.
async fn all_ok_within(handles: Vec<tokio::task::JoinHandle<u8>>, budget: Duration) {
    for h in handles {
        assert_eq!(
            tokio::time::timeout(budget, h)
                .await
                .expect("finished")
                .unwrap(),
            0,
            "AUTH_OK"
        );
    }
}

/// Two raw hellos take both permits; a ws hello behind them waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn argon2_runs_at_most_two_at_once_across_transports() {
    let rig = Arc::new(rig_with(slow()).await);
    let raw_done = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicUsize::new(0));
    let raws: Vec<_> = (0..2)
        .map(|_| {
            let rig = Arc::clone(&rig);
            let sent = Arc::clone(&sent);
            let raw_done = Arc::clone(&raw_done);
            tokio::spawn(async move {
                let r = raw_hello_then_wait(&rig, rig.token.clone(), sent).await;
                raw_done.store(true, Ordering::SeqCst);
                r
            })
        })
        .collect();
    eventually("both permits held", || rig.hub.argon_in_flight() == 2).await;

    let ws_sent = Arc::new(AtomicUsize::new(0));
    let ws_done_after_raw = Arc::new(AtomicBool::new(false));
    let ws = {
        let rig = Arc::clone(&rig);
        let ws_sent = Arc::clone(&ws_sent);
        let raw_done = Arc::clone(&raw_done);
        let flag = Arc::clone(&ws_done_after_raw);
        tokio::spawn(async move {
            let r = hello_then_wait(&rig, rig.token.clone(), ws_sent).await;
            flag.store(raw_done.load(Ordering::SeqCst), Ordering::SeqCst);
            r
        })
    };
    eventually("ws hello sent", || ws_sent.load(Ordering::SeqCst) == 1).await;
    assert_eq!(rig.hub.ws_preauth_in_flight(), 1);
    // The ws hello waits: the count never passes two.
    let until = tokio::time::Instant::now() + Duration::from_millis(400);
    while tokio::time::Instant::now() < until {
        assert_eq!(rig.hub.argon_in_flight(), 2, "capped at two, both held");
        assert_eq!(rig.hub.ws_preauth_in_flight(), 1);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    all_ok(raws).await;
    all_ok(vec![ws]).await;
    assert!(
        ws_done_after_raw.load(Ordering::SeqCst),
        "the ws verify started only after a raw verify finished"
    );
    eventually("permits released", || rig.hub.argon_in_flight() == 0).await;
}

/// The waiter's deadline passes while both permits are held: it gets no
/// server hello, is counted as `auth`, and is not audited. Review Focus 2
/// (no leak after the wait times out).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn argon_wait_timeout_counts_auth_and_sends_no_server_hello() {
    let rig = Arc::new(rig_with_deadline(slower(), Some(Duration::from_secs(2))).await);
    let audited = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&audited);
    rig.hub.set_audit(Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    let holders = hold_both_permits(&rig).await;

    let ws = raw_ws(rig.public).await;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = inner_client(&rig, &[&rustls::version::TLS13])
        .connect(name, WsByteStream::new(ws))
        .await
        .expect("inner TLS 1.3");
    kharon_connector::write_client_hello(&mut tls, "assistant", &rig.token)
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let hello = tokio::time::timeout(
        Duration::from_secs(5),
        kharon_connector::read_server_hello(&mut tls),
    )
    .await
    .expect("closed within the deadline, not held to the end of the hash");
    assert!(hello.is_err(), "no server hello before EOF: {hello:?}");
    eventually("slot released", || rig.hub.ws_preauth_in_flight() == 0).await;
    assert!(
        rig.hub.argon_in_flight() >= 1,
        "the waiter's deadline fell inside the holders' hashes"
    );
    let line = rig.ws.take_refusal_line().expect("counted");
    assert!(line.ends_with("hello 0, tls 0, auth 1)"), "{line}");
    assert_eq!(audited.load(Ordering::SeqCst), 0, "not audited");
    all_ok(holders).await;
    eventually("permits released", || rig.hub.argon_in_flight() == 0).await;
    assert_eq!(audited.load(Ordering::SeqCst), 0);
}

/// Review Focus 1: the semaphore is FIFO, so a raw hello behind queued ws
/// hellos still starts within its own deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raw_hello_gets_a_permit_behind_queued_ws_hellos() {
    let rig = Arc::new(rig_with(argon(65536, 16)).await);
    let ws_sent = Arc::new(AtomicUsize::new(0));
    let ws: Vec<_> = (0..8)
        .map(|_| {
            let rig = Arc::clone(&rig);
            let ws_sent = Arc::clone(&ws_sent);
            tokio::spawn(async move { hello_then_wait(&rig, rig.token.clone(), ws_sent).await })
        })
        .collect();
    eventually("8 ws hellos sent", || ws_sent.load(Ordering::SeqCst) == 8).await;
    assert_eq!(rig.hub.ws_preauth_in_flight(), 8);
    let raw_sent = Arc::new(AtomicUsize::new(0));
    let started = tokio::time::Instant::now();
    let raw = tokio::time::timeout(
        kharond::connector::RAW_PREAUTH_DEADLINE,
        raw_hello_then_wait(&rig, rig.token.clone(), raw_sent),
    )
    .await
    .expect("the raw hello started within RAW_PREAUTH_DEADLINE");
    assert_eq!(raw, 0, "AUTH_OK after {:?}", started.elapsed());
    all_ok(ws).await;
    eventually("permits released", || rig.hub.argon_in_flight() == 0).await;
}

/// Review Focus 2: a permit is not leaked when shutdown cancels a waiter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn argon_permit_released_after_wait_timeout_and_shutdown() {
    // The wait-timeout half is `argon_wait_timeout_...`, which ends on
    // `argon_in_flight() == 0`. Here: a waiter cancelled by shutdown.
    let rig = Arc::new(rig_with(middling()).await);
    let holders = hold_both_permits(&rig).await;
    let ws_sent = Arc::new(AtomicUsize::new(0));
    let waiter = {
        let rig = Arc::clone(&rig);
        let ws_sent = Arc::clone(&ws_sent);
        tokio::spawn(async move {
            // The server closes it at shutdown, so this errors or EOFs.
            let ws = raw_ws(rig.public).await;
            let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = inner_client(&rig, &[&rustls::version::TLS13])
                .connect(name, WsByteStream::new(ws))
                .await
                .expect("inner TLS 1.3");
            kharon_connector::write_client_hello(&mut tls, "assistant", &rig.token)
                .await
                .unwrap();
            tls.flush().await.unwrap();
            ws_sent.fetch_add(1, Ordering::SeqCst);
            kharon_connector::read_server_hello(&mut tls).await
        })
    };
    eventually("waiter hello sent", || ws_sent.load(Ordering::SeqCst) == 1).await;
    assert_eq!(rig.hub.ws_preauth_in_flight(), 1);
    assert_eq!(rig.hub.argon_in_flight(), 2);
    // "hello sent" is the client's flush. Let the server read the hello
    // through ws and inner TLS and reach the Argon2 permit wait (the
    // holders keep it busy for seconds), so shutdown cancels a waiter
    // that is waiting for a permit, not one still in the hello read.
    tokio::time::sleep(Duration::from_millis(200)).await;
    rig.ws.begin_shutdown();
    eventually("waiter's slot released", || {
        rig.hub.ws_preauth_in_flight() == 0
    })
    .await;
    assert_eq!(rig.hub.argon_in_flight(), 2, "only the waiter was dropped");
    assert!(waiter.await.unwrap().is_err());
    all_ok_within(holders, Duration::from_secs(120)).await;
    eventually("permits back to zero", || rig.hub.argon_in_flight() == 0).await;
    assert_eq!(
        rig.hub.argon_in_flight(),
        0,
        "no permit leaked by the cancelled waiter"
    );
}

/// Review Focus 3: a client that hangs up mid-hash does not free the
/// permit early.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn argon_permit_held_until_the_hash_finishes() {
    let rig = Arc::new(rig_with(slow()).await);
    {
        let tcp = TcpStream::connect(rig.raw).await.unwrap();
        let mut tls = connect_pinned("127.0.0.1", rig.pin, tcp).await.unwrap();
        kharon_connector::write_client_hello(&mut tls, "assistant", &rig.token)
            .await
            .unwrap();
        tls.flush().await.unwrap();
    } // dropped: the socket closes
    eventually("hash started", || rig.hub.argon_in_flight() == 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        rig.hub.argon_in_flight(),
        1,
        "the hash is still running, so the permit is still held"
    );
    eventually("hash finished", || rig.hub.argon_in_flight() == 0).await;
}

/// Review Focus 4: one deadline for the whole pre-auth stretch. The client
/// spends 0.6 s before its ClientHello and then sits on its hello; the
/// per-phase timers of old would have let it through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_slow_client_cannot_chain_phase_timers() {
    let rig = rig_with_deadline(argon(8, 1), Some(Duration::from_millis(1500))).await;
    let started = tokio::time::Instant::now();
    let ws = raw_ws(rig.public).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = inner_client(&rig, &[&rustls::version::TLS13])
        .connect(name, WsByteStream::new(ws))
        .await;
    // The hello is due at 2.0 s; the 1.5 s deadline has passed by 1.7 s.
    tokio::time::sleep_until(started + Duration::from_millis(1700)).await;
    assert_eq!(
        rig.hub.ws_preauth_in_flight(),
        0,
        "the slot is released at the deadline, not after the client's pacing"
    );
    let outcome = match tls {
        Ok(mut tls) => {
            let wrote = kharon_connector::write_client_hello(&mut tls, "assistant", &rig.token)
                .await
                .is_ok()
                && tls.flush().await.is_ok();
            if wrote {
                kharon_connector::read_server_hello(&mut tls).await.ok()
            } else {
                None
            }
        }
        Err(_) => None,
    };
    assert_ne!(outcome, Some(0), "a slow client never reaches AUTH_OK");
}

/// #219 AC2, phase gate: a socket that upgrades and then sends nothing is
/// freed by the one deadline, and counted as a `hello` refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_stall_in_the_gate_frees_the_slot_by_the_deadline() {
    let rig = rig_with_deadline(argon(8, 1), Some(Duration::from_millis(1500))).await;
    let started = tokio::time::Instant::now();
    let _ws = raw_ws(rig.public).await;
    eventually("slot taken", || rig.hub.ws_preauth_in_flight() == 1).await;
    tokio::time::sleep_until(started + Duration::from_millis(1800)).await;
    assert_eq!(rig.hub.ws_preauth_in_flight(), 0, "freed by the deadline");
    let line = rig.ws.take_refusal_line().expect("counted");
    assert!(line.contains("hello 1,"), "{line}");
}

/// #219 AC2, phase inner TLS: a ClientHello record header that passes the
/// gate, a truncated body, then silence. The deadline is not restarted by
/// the gate having finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_stall_in_inner_tls_frees_the_slot_by_the_deadline() {
    let rig = rig_with_deadline(argon(8, 1), Some(Duration::from_millis(1500))).await;
    let started = tokio::time::Instant::now();
    let mut ws = raw_ws(rig.public).await;
    // A late start: a fresh timer for this phase would run to 2.1 s.
    tokio::time::sleep(Duration::from_millis(600)).await;
    // Handshake record, TLS 1.0 legacy version, length 0x0100, ClientHello.
    ws.send(Message::Binary(vec![0x16, 0x03, 0x01, 0x01, 0x00, 0x01]))
        .await
        .unwrap();
    tokio::time::sleep_until(started + Duration::from_millis(1800)).await;
    assert_eq!(rig.hub.ws_preauth_in_flight(), 0, "freed by the deadline");
    let line = rig.ws.take_refusal_line().expect("counted");
    assert!(line.contains("tls 1,"), "{line}");
    assert!(line.contains("hello 0,"), "{line}");
}

/// The permit lives in the blocking task, not in the connection future:
/// shutdown drops the future mid-hash and the cap still counts the hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn argon_permit_held_after_the_connection_future_is_cancelled() {
    let rig = Arc::new(rig_with(slow()).await);
    let sent = Arc::new(AtomicUsize::new(0));
    let client = {
        let rig = Arc::clone(&rig);
        let sent = Arc::clone(&sent);
        tokio::spawn(async move { hello_then_wait(&rig, rig.token.clone(), sent).await })
    };
    eventually("hash started", || rig.hub.argon_in_flight() == 1).await;
    rig.ws.begin_shutdown();
    eventually("connection future dropped", || {
        rig.hub.ws_preauth_in_flight() == 0
    })
    .await;
    assert_eq!(
        rig.hub.argon_in_flight(),
        1,
        "the hash is still running after its connection was cancelled"
    );
    eventually("hash finished", || rig.hub.argon_in_flight() == 0).await;
    let _ = client.await;
}

#[test]
fn busy_event_text_is_pinned() {
    let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
    assert_eq!(
        ConnectorEvent::Busy { peer }.to_string(),
        "agent connector busy: credential check did not start in time"
    );
}
