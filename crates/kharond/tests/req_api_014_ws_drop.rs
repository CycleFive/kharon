//! #430 acceptance (REQ-API-014, REQ-ARCH-002): kill the connector's
//! WebSocket while a fill is in the page, and the caller still gets a
//! definite answer. The fill call reached the page and its answer was
//! lost with the tunnel, so the outcome is `unknown` / `connection_lost`
//! (never `filled`, never `error`), the values count as sent, and once
//! the agent re-attaches the next fill lands. The broker-side record
//! and lookup of that outcome are `req_api_014_fill_recovery.rs`.

mod api_support;
mod connector_support;

use std::sync::Arc;
use std::time::Duration;

use connector_support::*;
use kharon_connector::{Transport as Dial, run_agent_once};
use kharond::cdp::{Browser, CdpClient, CdpDial, CdpEndpoint, FillEngine, FillOutcome, Tunnel};
use kharond::connector::{AgentParams, Hub};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// A plain TCP hop between the agent and kharond's public ingress, the
/// network path a tunnel rides. [`Hop::cut`] kills every connection
/// through it at once, both ways, as a dropped path does.
struct Hop {
    port: u16,
    pipes: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
}

impl Hop {
    async fn start(upstream: std::net::SocketAddr) -> Hop {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pipes: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let held = Arc::clone(&pipes);
        tokio::spawn(async move {
            while let Ok((mut down, _)) = listener.accept().await {
                let pipe = tokio::spawn(async move {
                    let Ok(mut up) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
                });
                held.lock().unwrap().push(pipe);
            }
        });
        Hop { port, pipes }
    }

    /// Kill every connection through the hop.
    fn cut(&self) {
        for pipe in self.pipes.lock().unwrap().drain(..) {
            pipe.abort();
        }
    }
}

/// One fill over the agent's connector session: its outcome, and
/// whether the engine counted the values as sent.
async fn fill_over(hub: &Arc<Hub>) -> (FillOutcome, bool) {
    let endpoint =
        CdpEndpoint::validate("ws://127.0.0.1:9222", Tunnel::AgentConnector, None).unwrap();
    let dial = CdpDial::Connector {
        hub: Arc::clone(hub),
        agent_id: "assistant".into(),
    };
    let client = tokio::time::timeout(
        Duration::from_secs(5),
        CdpClient::connect_via(&endpoint, &dial),
    )
    .await
    .expect("connect timed out")
    .expect("connect");
    let browser = Browser::new(client);
    let ctx = browser.create_agent_context("assistant").await.unwrap();
    let plan = plan();
    let outcome = FillEngine::new(browser).fill(&plan, &ctx, false).await;
    (outcome, plan.values_sent.get())
}

#[tokio::test(flavor = "multi_thread")]
async fn req_api_014_ws_killed_mid_fill_is_unknown_then_recovers() {
    let rig = rig().await;
    // The page never answers the first fill call: the answer is still
    // in flight when the tunnel dies.
    let (stub, received) = cdp_stub_stalling(1).await;
    let hop = Hop::start(rig.public).await;
    let params = AgentParams {
        cdp: stub,
        transport: Dial::Ws {
            host: "127.0.0.1".into(),
            port: hop.port,
            path: "/connector".into(),
            outer_tls: false,
        },
        ..ws_dial(&rig, &rig.token)
    };

    let first = params.clone();
    let agent = tokio::spawn(async move { run_agent_once(&first).await });
    eventually("attach", || rig.hub.is_connected("assistant")).await;

    let hub = Arc::clone(&rig.hub);
    let fill = tokio::spawn(async move { fill_over(&hub).await });
    eventually("the fill call reaches the page", || {
        received
            .lock()
            .unwrap()
            .iter()
            .any(|m| m["method"] == "Runtime.callFunctionOn")
    })
    .await;

    // Kill the tunnel: the WebSocket's path goes away mid-fill.
    hop.cut();
    let (outcome, sent) = tokio::time::timeout(Duration::from_secs(15), fill)
        .await
        .expect("the fill hung after the tunnel died")
        .expect("the fill task panicked");
    assert_eq!(outcome.status(), "unknown", "{outcome:?}");
    assert_eq!(outcome.detail(), Some("connection_lost"), "{outcome:?}");
    assert!(sent, "the fill call left with the values");
    assert!(
        !outcome.result_body().to_string().contains(CANARY),
        "the outcome carries no value"
    );
    eventually("hub drops the agent", || !rig.hub.is_connected("assistant")).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), agent).await;

    // The agent reconnects, and the next fill lands.
    let second = params.clone();
    let agent = tokio::spawn(async move { run_agent_once(&second).await });
    eventually("re-attach", || rig.hub.is_connected("assistant")).await;
    let (outcome, _) = tokio::time::timeout(Duration::from_secs(15), fill_over(&rig.hub))
        .await
        .expect("the fill on the new session hung");
    assert_eq!(outcome.status(), "filled", "{outcome:?}");
    rig.hub.disconnect("assistant");
    let _ = tokio::time::timeout(Duration::from_secs(5), agent).await;
}
