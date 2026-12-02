//! #430 layer 1: drops are detected within `IDLE_TIMEOUT`, the end
//! reason is carried up, and a side built before #430 (20 s pings) stays
//! connected to a side built after it. Paused clock: no test sleeps.

use std::time::Duration;

use kharon_connector::{
    FRAME_PING, FRAME_PONG, Frame, IDLE_TIMEOUT, PING_INTERVAL, SessionEnd, encode_frame,
    serve_agent, spawn_broker,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;

/// The ping interval of a side built before #430.
const OLD_PING: Duration = Duration::from_secs(20);

#[test]
fn req_arch_002_timings_detect_within_20s() {
    assert_eq!(PING_INTERVAL, Duration::from_secs(5));
    assert_eq!(IDLE_TIMEOUT, Duration::from_secs(20));
    assert!(IDLE_TIMEOUT >= 3 * PING_INTERVAL);
}

/// A peer that never sends a frame (the edge went quiet with no close and
/// no reset) ends the broker session at `IDLE_TIMEOUT`, as an idle timeout.
#[tokio::test(start_paused = true)]
async fn req_arch_002_silent_peer_ends_broker_session_as_idle() {
    let (ours, _silent) = tokio::io::duplex(1 << 20);
    let session = spawn_broker(ours);
    let t0 = Instant::now();
    tokio::time::timeout(Duration::from_secs(60), session.closed())
        .await
        .expect("a silent peer was never detected");
    let took = t0.elapsed();
    assert!(
        took >= IDLE_TIMEOUT && took < IDLE_TIMEOUT + Duration::from_secs(1),
        "detected after {took:?}"
    );
    assert_eq!(session.end_reason(), Some(SessionEnd::IdleTimeout));
}

/// The agent half reports the same reason to its caller.
#[tokio::test(start_paused = true)]
async fn req_arch_002_silent_peer_ends_agent_session_as_idle() {
    let (ours, _silent) = tokio::io::duplex(1 << 20);
    let cdp = "127.0.0.1:9".parse().unwrap();
    let end = tokio::time::timeout(Duration::from_secs(60), serve_agent(ours, cdp))
        .await
        .expect("a silent peer was never detected")
        .unwrap();
    assert_eq!(end, SessionEnd::IdleTimeout);
}

/// A peer that closes cleanly reads as `closed by peer`, not idle.
#[tokio::test(start_paused = true)]
async fn req_arch_002_clean_close_is_not_idle() {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let session = spawn_broker(ours);
    drop(theirs);
    tokio::time::timeout(Duration::from_secs(5), session.closed())
        .await
        .expect("a closed peer was not noticed");
    assert_eq!(session.end_reason(), Some(SessionEnd::Closed));
}

/// `shutdown` is recorded as this side's own doing.
#[tokio::test(start_paused = true)]
async fn req_arch_002_shutdown_reason() {
    let (ours, _theirs) = tokio::io::duplex(1 << 20);
    let session = spawn_broker(ours);
    session.shutdown();
    session.closed().await;
    assert_eq!(session.end_reason(), Some(SessionEnd::Shutdown));
}

/// Read one frame header and payload from the raw side; `None` on EOF.
async fn next_frame(io: &mut DuplexStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    io.read_exact(&mut hdr).await.ok()?;
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    let mut payload = vec![0u8; len];
    io.read_exact(&mut payload).await.ok()?;
    Some((hdr[0], payload))
}

/// A peer built before #430: answers every PING with a PONG and sends its
/// own PING every 20 s. Counts the PINGs it received.
async fn old_peer(mut io: DuplexStream) -> usize {
    let mut pings_seen = 0;
    let mut tick = tokio::time::interval(OLD_PING);
    tick.tick().await;
    loop {
        tokio::select! {
            frame = next_frame(&mut io) => match frame {
                Some((t, _)) if t == FRAME_PING => {
                    pings_seen += 1;
                    if io.write_all(&encode_frame(&Frame::Pong).unwrap()).await.is_err() {
                        return pings_seen;
                    }
                }
                Some((t, _)) if t == FRAME_PONG => {}
                Some(_) => {}
                None => return pings_seen,
            },
            _ = tick.tick() => {
                if io.write_all(&encode_frame(&Frame::Ping).unwrap()).await.is_err() {
                    return pings_seen;
                }
            }
        }
    }
}

/// Mixed versions: a broker at 5 s / 20 s against an agent pinging every
/// 20 s stays up, because the old side answers the new side's pings.
#[tokio::test(start_paused = true)]
async fn req_arch_002_new_side_stays_up_against_old_pinger() {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let session = spawn_broker(ours);
    let peer = tokio::spawn(old_peer(theirs));
    let held = tokio::time::timeout(Duration::from_secs(60), session.closed()).await;
    assert!(
        held.is_err(),
        "the session dropped: {:?}",
        session.end_reason()
    );
    assert_eq!(session.end_reason(), None);
    session.shutdown();
    let pings = peer.await.unwrap();
    // 60 s at a 5 s interval: about a dozen pings reached the old side.
    assert!(pings >= 10, "only {pings} pings in 60 s");
}

/// Two current sides idle for a minute: pings keep both up.
#[tokio::test(start_paused = true)]
async fn req_arch_002_idle_pair_stays_up() {
    let (b, a) = tokio::io::duplex(1 << 20);
    let session = spawn_broker(b);
    let cdp = "127.0.0.1:9".parse().unwrap();
    let agent = tokio::spawn(serve_agent(a, cdp));
    let held = tokio::time::timeout(Duration::from_secs(60), session.closed()).await;
    assert!(
        held.is_err(),
        "the session dropped: {:?}",
        session.end_reason()
    );
    session.shutdown();
    let end = tokio::time::timeout(Duration::from_secs(5), agent)
        .await
        .expect("the agent did not notice the shutdown")
        .unwrap()
        .unwrap();
    // The agent sees its peer gone: on the read (clean close) or on its
    // next ping write (broken pipe), whichever comes first. Never idle.
    assert!(
        matches!(end, SessionEnd::Closed | SessionEnd::WriteError),
        "{end:?}"
    );
}
