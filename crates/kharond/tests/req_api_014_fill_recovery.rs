//! REQ-API-014 (#430 layer 2): recoverable fills.
//!
//! - A fill may carry the caller's own `request_id`. `kharon_status`
//!   with `fill_request_id` then says what it came to: `in_progress`,
//!   `unknown`, `not_found`, or the fill's own status. The calling
//!   agent's fills only.
//! - An id whose values reached the page never fills again: a reuse
//!   returns the recorded result with `replayed: true` and the backend
//!   is not called. An id still running is refused `request_id_in_use`.
//! - An id that stopped before any value left the broker (a pending
//!   approval) may run again.
//! - A fill whose values were sent and whose answer was lost (the
//!   connection dropped, or the handler was dropped) is `unknown`, not
//!   `error`: the page may have filled.
//! - A fill refused by the rate limits (REQ-RL-001) sent nothing: its
//!   id reads back `rate_limited`, its reply echoes the id, and the id
//!   may run again once the bucket refills.
//! - No reply or lookup carries a value; the outcome audit entry
//!   carries `fill_request_id`.

mod api_support;

use std::time::Duration;

use api_support::*;
use kharond::api::fill::{FillOperation, parse_fill};
use kharond::api::{ApiError, Detail, Outcome, Request, core::Operation, core::parse_request};
use serde_json::{Value, json};
use tokio::time::Instant;

const LIVE: &str = "https://login.example.com/signin";

struct Run {
    h: Harness,
    fake: FakeFill,
    replies: Vec<Value>,
}

fn run(answer: FakeAnswer, granted: bool) -> Run {
    let fake = FakeFill::new(answer).with_live_url(LIVE);
    let f = fake.clone();
    let h = Harness::with(false, move |b| b.with_fill_backend(Box::new(f)));
    if granted {
        h.grant_fixture_items();
    }
    Run {
        h,
        fake,
        replies: Vec::new(),
    }
}

fn body(request_id: Option<&str>) -> Vec<u8> {
    let mut b = json!({
        "item_id": ITEM_A,
        "target": {"cdp_target_id": "tab-1", "expected_origin": "https://login.example.com"},
        "fields": [{"kind": "username"}, {"kind": "password"}],
    });
    if let Some(id) = request_id {
        b["request_id"] = json!(id);
    }
    b.to_string().into_bytes()
}

impl Run {
    async fn fill_as(&mut self, token: &str, request_id: Option<&str>) -> Value {
        let agent = self.h.broker.authenticate(token).unwrap();
        let req = parse_fill(FillOperation::Fill, &body(request_id)).unwrap();
        let v = match self.h.broker.fill(&agent, req, Instant::now()).await {
            Ok(Outcome::Fill(r)) => serde_json::to_value(r).unwrap(),
            other => panic!("expected a fill result, got {other:?}"),
        };
        self.replies.push(v.clone());
        v
    }

    async fn fill(&mut self, request_id: Option<&str>) -> Value {
        let alpha = self.h.alpha.clone();
        self.fill_as(&alpha, request_id).await
    }

    fn lookup_as(&mut self, token: &str, id: &str) -> Value {
        let agent = self.h.broker.authenticate(token).unwrap();
        let req = parse_request(Operation::Status, [("fill_request_id", id)]).unwrap();
        let body = self.h.broker.dispatch(&agent, req).unwrap().body();
        self.replies.push(body.clone());
        body["fill"].clone()
    }

    fn lookup(&mut self, id: &str) -> Value {
        let alpha = self.h.alpha.clone();
        self.lookup_as(&alpha, id)
    }

    /// Every value the backend was handed.
    fn values(&self) -> Vec<String> {
        self.fake
            .seen()
            .into_iter()
            .flat_map(|p| p.fields.into_iter().map(|(_, _, v)| v))
            .filter(|v| !v.is_empty())
            .collect()
    }

    /// REQ-GOAL-001: no reply or lookup carried a value.
    fn assert_no_value_leaked(&self) {
        let values = self.values();
        assert!(!values.is_empty(), "the test never reached the backend");
        for reply in &self.replies {
            let text = reply.to_string();
            for v in &values {
                assert!(!text.contains(v.as_str()), "a value leaked into {text}");
            }
        }
    }

    fn outcome_entries(&self) -> Vec<Value> {
        self.h
            .audit
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| serde_json::to_value(e).unwrap())
            .filter(|e| e["event"] == "fill")
            .collect()
    }
}

#[tokio::test]
async fn req_api_014_reused_id_replays_and_never_refills() {
    let mut r = run(FakeAnswer::Filled, true);

    let first = r.fill(Some("login-1")).await;
    assert_eq!(first["status"], "filled", "{first}");
    assert_eq!(first["request_id"], "login-1");
    assert!(first.get("replayed").is_none(), "{first}");
    assert_eq!(r.fake.seen().len(), 1);

    let look = r.lookup("login-1");
    assert_eq!(look["status"], "filled", "{look}");
    assert_eq!(look["fields_filled"], json!(["username", "password"]));
    assert_eq!(look["operation"], "kharon_fill");

    // The retry an agent makes after a lost reply: answered from the
    // record, nothing reaches the browser.
    let again = r.fill(Some("login-1")).await;
    assert_eq!(again["status"], "filled", "{again}");
    assert_eq!(again["replayed"], true);
    assert_eq!(again["request_id"], "login-1");
    assert_eq!(r.fake.seen().len(), 1, "a replay must not fill again");

    // Another agent's lookup of the same id sees nothing.
    let beta = r.h.beta.clone();
    assert_eq!(r.lookup_as(&beta, "login-1")["status"], "not_found");
    assert_eq!(r.lookup("never-used")["status"], "not_found");

    // A fill with no id is untouched by all this.
    let plain = r.fill(None).await;
    assert_eq!(plain["status"], "filled");
    assert!(plain.get("request_id").is_none(), "{plain}");

    // The outcome entries name the caller's id; the replay is audited
    // too, under its own broker request id, with no dispatch.
    let fills = r.outcome_entries();
    assert_eq!(fills[0]["fill_request_id"], "login-1");
    assert_eq!(fills[1]["fill_request_id"], "login-1");
    assert_eq!(fills[1]["detail_code"], "request_id_replayed");
    assert!(fills[2].get("fill_request_id").is_none());
    r.assert_no_value_leaked();
}

#[tokio::test]
async fn req_api_014_connection_lost_after_send_is_unknown() {
    let mut r = run(FakeAnswer::Filled, true);
    r.fake.script([FakeAnswer::ConnectionLost]);

    let first = r.fill(Some("tunnel-drop")).await;
    assert_eq!(first["status"], "unknown", "{first}");
    assert_eq!(first["detail"], "connection_lost");
    assert_eq!(first["fields_filled"], json!([]));

    let look = r.lookup("tunnel-drop");
    assert_eq!(look["status"], "unknown", "{look}");
    assert_eq!(look["detail"], "connection_lost");

    // The values may be in the page: the same id never fills again.
    let again = r.fill(Some("tunnel-drop")).await;
    assert_eq!(again["status"], "unknown", "{again}");
    assert_eq!(again["replayed"], true);
    assert_eq!(r.fake.seen().len(), 1);
    r.assert_no_value_leaked();
}

#[tokio::test]
async fn req_api_014_dropped_handler_after_send_is_unknown() {
    let mut r = run(FakeAnswer::Stall, true);
    let broker = r.h.broker.clone();
    let agent = broker.authenticate(&r.h.alpha).unwrap();
    let req = parse_fill(FillOperation::Fill, &body(Some("held"))).unwrap();
    let task = tokio::spawn(async move { broker.fill(&agent, req, Instant::now()).await });

    // Wait for the fill to reach the backend (values sent, no answer).
    for _ in 0..200 {
        if !r.fake.seen().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(r.fake.seen().len(), 1, "the fill never reached the backend");

    assert_eq!(r.lookup("held")["status"], "in_progress");
    let busy = r.fill(Some("held")).await;
    assert_eq!(busy["status"], "error", "{busy}");
    assert_eq!(busy["detail"], "request_id_in_use");
    assert_eq!(r.fake.seen().len(), 1, "an id in use must not fill");

    // The client goes away mid-fill.
    task.abort();
    let _ = task.await;
    let look = r.lookup("held");
    assert_eq!(look["status"], "unknown", "{look}");
    assert_eq!(look["detail"], "reply_lost");
    r.assert_no_value_leaked();
}

#[tokio::test]
async fn req_api_014_unsent_fill_may_run_again_under_its_id() {
    // No grant yet: the first fill stops at pending_approval, before
    // anything was decrypted or sent.
    let mut r = run(FakeAnswer::Filled, false);
    let first = r.fill(Some("needs-ok")).await;
    assert_eq!(first["status"], "pending_approval", "{first}");
    assert_eq!(first["request_id"], "needs-ok");
    assert_eq!(r.lookup("needs-ok")["status"], "pending_approval");
    assert!(r.fake.seen().is_empty());

    r.h.grant_fixture_items();
    let second = r.fill(Some("needs-ok")).await;
    assert_eq!(second["status"], "filled", "{second}");
    assert!(second.get("replayed").is_none(), "{second}");
    assert_eq!(r.fake.seen().len(), 1);
    r.assert_no_value_leaked();
}

#[tokio::test]
async fn req_api_014_rate_limited_fill_reads_back_and_may_run_again() {
    use kharond::api::grant::{Channel, GrantAction, GrantScope, GrantTerms};
    use kharond::api::rate::RatePolicy;
    use kharond::config::GrantKind;
    use kharond::lock::{Clock, ManualClock};
    use std::sync::Arc;

    // A manual grant clock, so the per-agent bucket refills on demand.
    let clock = Arc::new(ManualClock::new());
    let fake = FakeFill::new(FakeAnswer::Filled).with_live_url(LIVE);
    let (f, c) = (fake.clone(), clock.clone());
    let h = Harness::with(false, move |b| {
        let grant_clock: Arc<dyn Clock> = c;
        b.with_fill_backend(Box::new(f))
            .with_grant_clock(grant_clock)
            .with_rate_policy(RatePolicy {
                fills_per_minute: 1,
                item_fills_per_window: 100, // isolate the per-agent bucket
                ..RatePolicy::default()
            })
    });
    // A per-origin grant (not `once`), so REQ-RL-004 does not let a
    // fill past a full bucket.
    h.broker
        .grant_store()
        .lock()
        .unwrap()
        .issue(
            "alpha",
            ITEM_A,
            GrantAction::Fill,
            "example.com",
            &GrantTerms {
                scope: GrantScope::Collection(fixture_collection_id()),
                kind: GrantKind::PerOrigin,
                ttl: Some(Duration::from_secs(24 * 60 * 60)),
                max_uses: None,
            },
            Channel::Cli,
            None,
            clock.now(),
        )
        .unwrap();
    let mut r = Run {
        h,
        fake,
        replies: Vec::new(),
    };

    // The first fill spends the bucket.
    assert_eq!(r.fill(None).await["status"], "filled");
    let limited = r.fill(Some("rl-1")).await;
    assert_eq!(limited["status"], "rate_limited", "{limited}");
    assert_eq!(limited["request_id"], "rl-1", "{limited}");
    assert_eq!(r.lookup("rl-1")["status"], "rate_limited");
    assert_eq!(r.fake.seen().len(), 1);

    // Nothing was sent, so the same id fills once the bucket refills.
    clock.advance(Duration::from_secs(61));
    let again = r.fill(Some("rl-1")).await;
    assert_eq!(again["status"], "filled", "{again}");
    assert!(again.get("replayed").is_none(), "{again}");
    assert_eq!(r.fake.seen().len(), 2);
    assert_eq!(r.lookup("rl-1")["status"], "filled");
    r.assert_no_value_leaked();
}

#[test]
fn req_api_014_ids_are_validated() {
    for bad in ["", "has space", "slash/no", &"a".repeat(65)] {
        let err = parse_fill(FillOperation::Fill, &body(Some(bad))).unwrap_err();
        assert!(
            err == ApiError::bad_request(Detail::InvalidRequestId)
                || err == ApiError::bad_request(Detail::InvalidFillRequest),
            "{bad:?}: {err:?}"
        );
        assert_eq!(
            parse_request(Operation::Status, [("fill_request_id", bad)]).unwrap_err(),
            ApiError::bad_request(Detail::InvalidRequestId),
            "{bad:?}"
        );
    }
    assert!(parse_fill(FillOperation::Fill, &body(Some(&"Z9_-".repeat(16)))).is_ok());
    assert_eq!(
        parse_request(
            Operation::Status,
            [("fill_request_id", "a"), ("fill_request_id", "b")]
        )
        .unwrap_err(),
        ApiError::bad_request(Detail::DuplicateParameter)
    );
    assert_eq!(
        parse_request(Operation::Status, [("other", "a")]).unwrap_err(),
        ApiError::bad_request(Detail::UnknownParameter)
    );
    assert_eq!(
        parse_request(Operation::Status, []).unwrap(),
        Request::Status
    );
}
