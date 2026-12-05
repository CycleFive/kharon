//! #435: value-free operator log lines for fills and grants.
//!
//! One line per fill outcome and one per grant decision, beside the
//! audit record (REQ-AUD-003†): the lines carry the same identifiers
//! the audit entries carry (broker fill `request_id`, grant /
//! grant-request ids, item id), the site as a serialized origin, the
//! method rung when a fill consulted one, the status, and the fixed
//! detail code where there is one. No field value, username or
//! selector can appear (REQ-AUD-004, REQ-GOAL-001): the canary tests
//! below drive fills whose backend receives the fixture password —
//! the sentinel — and scan every emitted line for the sentinel and
//! for every 8-byte window of it.
//!
//! The broker's sink is captured through
//! [`Broker::with_op_log_sink`]; production prints the same lines to
//! stderr as `kharond: {event}`.

mod api_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use api_support::{
    CHEAP_FLOOR, FakeAnswer, FakeFill, ITEM_A, ITEM_B, RecordingAudit, TestSession,
    assert_no_canary, cheap_argon, fixture_collection_id,
};
use kharond::api::fill::FillOperation;
use kharond::api::grant::{Channel, GrantAction, GrantScope, GrantTerms};
use kharond::api::token::{TokenStore, generate_with};
use kharond::api::{Broker, OpEvent, Outcome, parse_fill, parse_grant};
use kharond::config::GrantKind;
use kharond::lock::{Clock, LockController, LockPolicy, ManualClock, StaticHardening};
use kharond::origin::OriginConfig;
use serde_json::{Value, json};
use tokio::time::Instant;

const ORIGIN: &str = "https://login.example.com";
/// The fixture password of item A: the secret a filled fill's plan
/// carries to the backend. Ground truth for the canary scan — the
/// first test asserts the backend really received it.
const SENTINEL: &str = "fixture-password-no-key-123";

type TestBroker = Broker<TestSession, Arc<ManualClock>>;

struct Rig {
    broker: Arc<TestBroker>,
    clock: Arc<ManualClock>,
    audit: RecordingAudit,
    fake: FakeFill,
    lines: Arc<Mutex<Vec<String>>>,
    alpha: String,
}

impl Rig {
    /// An unlocked broker whose backend fills successfully and
    /// observes `https://login.example.com/signin` as the live page,
    /// on a manual clock shared by the lock and grant timers, with
    /// the operator sink captured.
    fn new(answer: FakeAnswer) -> Self {
        let (alpha, ha) = generate_with(&cheap_argon(), "alpha");
        let (_beta, hb) = generate_with(&cheap_argon(), "beta");
        let tokens = TokenStore::with_floor(
            [("alpha", ha.as_str()), ("beta", hb.as_str())],
            &CHEAP_FLOOR,
        )
        .unwrap();
        let clock = Arc::new(ManualClock::new());
        let mut lock = LockController::new(
            LockPolicy::default(),
            clock.clone(),
            Box::new(StaticHardening::all_ok()),
        );
        lock.unlock(|| Ok::<_, ()>(TestSession::fixture())).unwrap();
        let audit = RecordingAudit::default();
        let fake = FakeFill::new(answer).with_live_url("https://login.example.com/signin");
        let lines: Arc<Mutex<Vec<String>>> = Arc::default();
        let captured = Arc::clone(&lines);
        let grant_clock: Arc<dyn Clock> = clock.clone();
        let broker = Broker::new(
            tokens,
            lock,
            Box::new(audit.clone()),
            OriginConfig::default(),
        )
        .with_grant_clock(grant_clock)
        .with_fill_backend(Box::new(fake.clone()))
        .with_op_log_sink(Arc::new(move |event: &OpEvent| {
            captured.lock().unwrap().push(event.to_string());
        }));
        Self {
            broker: Arc::new(broker),
            clock,
            audit,
            fake,
            lines,
            alpha: alpha.expose_secret().clone(),
        }
    }

    fn agent(&self) -> kharond::api::AgentId {
        self.broker.authenticate(&self.alpha).unwrap()
    }

    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    fn fill_lines(&self) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|l| l.starts_with("fill: "))
            .collect()
    }

    fn grant_lines(&self) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|l| l.starts_with("grant: "))
            .collect()
    }

    /// Seed a collection-wide per-origin grant over the fixture
    /// items, straight in the store (as `Harness` does): no broker
    /// grant decision runs, so no operator line is expected for it.
    fn seed_grant(&self) {
        let mut store = self.broker.grant_store().lock().unwrap();
        let now = kharond::lock::SystemClock.now();
        store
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
                now,
            )
            .unwrap();
    }

    async fn fill(&self, body: Value) -> Value {
        let req = parse_fill(FillOperation::Fill, body.to_string().as_bytes()).unwrap();
        match self.broker.fill(&self.agent(), req, Instant::now()).await {
            Ok(Outcome::Fill(r)) => serde_json::to_value(r).unwrap(),
            other => panic!("expected a fill outcome, got {other:?}"),
        }
    }

    async fn request_grant(&self, item_id: &str, origin: &str) -> kharond::api::GrantRequestBody {
        let args = parse_grant(
            json!({
                "item_id": item_id,
                "target": {"cdp_target_id": "tab-1", "expected_origin": origin},
                "action": "fill",
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        match self
            .broker
            .request_grant(&self.agent(), args, Instant::now())
            .await
            .unwrap()
        {
            Outcome::GrantRequest(body) => body,
            other => panic!("expected a grant request outcome, got {other:?}"),
        }
    }

    /// The audit entry of `event` (first match), as JSON.
    fn audit_entry(&self, event: &str) -> Value {
        self.audit
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| serde_json::to_value(e).unwrap())
            .find(|e| e["event"] == event)
            .unwrap_or_else(|| panic!("no {event} audit entry"))
    }
}

/// No canary, and no 8-byte window of the sentinel, in `line`.
fn assert_value_free(line: &str) {
    assert_no_canary(line);
    for window in SENTINEL.as_bytes().windows(8) {
        let window = std::str::from_utf8(window).unwrap();
        assert!(
            !line.contains(window),
            "sentinel window {window:?} in: {line}"
        );
    }
}

#[tokio::test]
async fn filled_fill_emits_exactly_one_value_free_line() {
    let rig = Rig::new(FakeAnswer::Filled);
    rig.seed_grant();
    assert!(rig.lines().is_empty(), "seeding the store is no decision");

    let out = rig
        .fill(json!({
            "item_id": ITEM_A,
            "target": {"cdp_target_id": "T-1", "expected_origin": ORIGIN},
            "fields": [
                {"kind": "username"},
                {"kind": "password", "selector": "#pw-field-xyz"},
            ],
        }))
        .await;
    assert_eq!(out["status"], "filled", "{out}");

    // Ground truth: the backend really received the sentinel value
    // (and the username), so a leak would have something to leak.
    let seen = rig.fake.seen();
    assert_eq!(seen.len(), 1);
    let values: Vec<&str> = seen[0].fields.iter().map(|f| f.2.as_str()).collect();
    assert!(
        values.contains(&SENTINEL),
        "backend saw the sentinel: {values:?}"
    );
    assert!(values.contains(&"fixture-user-a@example.com"));

    // Exactly one line: the dispatch is a sub-step and emits none.
    let lines = rig.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    // The fields, cross-referenced against the audit outcome entry.
    let entry = rig.audit_entry("fill");
    assert!(
        line.contains(&format!(
            "request_id={}",
            entry["request_id"].as_str().unwrap()
        )),
        "{line}"
    );
    assert!(
        line.contains(&format!("grant_id={}", entry["grant_id"].as_str().unwrap())),
        "{line}"
    );
    assert!(line.contains(&format!("item_id={ITEM_A}")), "{line}");
    assert!(
        line.contains(&format!("site={ORIGIN}")),
        "live origin, serialized: {line}"
    );
    assert!(line.contains("rung=-"), "no method consulted: {line}");
    assert!(line.contains("status=filled"), "{line}");
    assert!(
        !line.contains("detail="),
        "no detail on a filled fill: {line}"
    );
    // Value-free: no sentinel (or any window of it), no username,
    // and the agent-supplied selector is not echoed either.
    assert_value_free(line);
    assert!(!line.contains("fixture-user-a@example.com"), "{line}");
    assert!(!line.contains("#pw-field-xyz"), "selector echoed: {line}");
}

#[tokio::test]
async fn refused_fills_each_emit_exactly_one_value_free_line() {
    let rig = Rig::new(FakeAnswer::Filled);
    rig.seed_grant();

    // A named grant that does not exist: `denied` / `grant_denied`,
    // before any decrypt or backend call.
    let bogus = format!("g_{}", "f".repeat(32));
    let out = rig
        .fill(json!({
            "item_id": ITEM_A,
            "target": {"cdp_target_id": "T-1", "expected_origin": ORIGIN},
            "fields": [{"kind": "password"}],
            "grant_id": bogus,
        }))
        .await;
    assert_eq!(out["status"], "denied", "{out}");
    assert_eq!(out["detail"], "grant_denied", "{out}");
    assert!(
        rig.fake.seen().is_empty(),
        "a refused fill reaches no backend"
    );

    let lines = rig.fill_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    let entry = rig.audit_entry("fill");
    assert!(
        line.contains(&format!(
            "request_id={}",
            entry["request_id"].as_str().unwrap()
        )),
        "{line}"
    );
    assert!(
        line.contains(&format!("grant_id={bogus}")),
        "the presented grant: {line}"
    );
    assert!(line.contains(&format!("item_id={ITEM_A}")), "{line}");
    assert!(
        line.contains(&format!("site={ORIGIN}")),
        "the validated claim: {line}"
    );
    assert!(line.contains("status=denied"), "{line}");
    assert!(line.contains("detail=grant_denied"), "{line}");
    assert_value_free(line);

    // An unknown item: a second, distinct refusal, a second line.
    let out = rig
        .fill(json!({
            "item_id": "aaaaaaaa-0000-4000-8000-0000000000ff",
            "target": {"cdp_target_id": "T-1", "expected_origin": ORIGIN},
            "fields": [{"kind": "password"}],
        }))
        .await;
    assert_eq!(out["status"], "not_found", "{out}");
    let lines = rig.fill_lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].contains("status=not_found"), "{}", lines[1]);
    assert!(lines[1].contains("detail=unknown_item"), "{}", lines[1]);
    assert!(lines[1].contains("grant_id=-"), "{}", lines[1]);
    assert_value_free(&lines[1]);
}

#[tokio::test]
async fn dropped_fill_emits_exactly_one_aborted_line() {
    let rig = Rig::new(FakeAnswer::Stall);
    rig.seed_grant();
    let agent = rig.agent();
    let req = parse_fill(
        FillOperation::Fill,
        json!({
            "item_id": ITEM_A,
            "target": {"cdp_target_id": "T-1", "expected_origin": ORIGIN},
            "fields": [{"kind": "username"}, {"kind": "password"}],
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    {
        let fut = rig.broker.fill(&agent, req, Instant::now());
        tokio::pin!(fut);
        tokio::select! {
            _ = &mut fut => panic!("a stalled fill cannot finish"),
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        assert_eq!(rig.fake.seen().len(), 1, "backend reached");
    } // `fut` dropped here: the client went away mid-fill.

    let lines = rig.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("status=aborted"), "{}", lines[0]);
    assert!(lines[0].contains("detail=handler_dropped"), "{}", lines[0]);
    let entry = rig.audit_entry("fill_aborted");
    assert!(
        lines[0].contains(&format!(
            "request_id={}",
            entry["request_id"].as_str().unwrap()
        )),
        "{}",
        lines[0]
    );
    assert_value_free(&lines[0]);
}

#[tokio::test]
async fn grant_decisions_each_emit_exactly_one_line() {
    let rig = Rig::new(FakeAnswer::Filled);

    // A grantless fill creates a pending request: one grant line
    // (pending), then the fill's own line (pending_approval).
    let out = rig
        .fill(json!({
            "item_id": ITEM_A,
            "target": {"cdp_target_id": "T-1", "expected_origin": ORIGIN},
            "fields": [{"kind": "password"}],
        }))
        .await;
    assert_eq!(out["status"], "pending_approval", "{out}");
    let request_id = out["grant_request_id"].as_str().unwrap().to_owned();
    let lines = rig.lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("grant: "), "{}", lines[0]);
    assert!(
        lines[0].contains(&format!("request_id={request_id}")),
        "{}",
        lines[0]
    );
    assert!(lines[0].contains("grant_id=-"), "{}", lines[0]);
    assert!(
        lines[0].contains(&format!("item_id={ITEM_A}")),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].contains(&format!("site={ORIGIN}")),
        "observed origin: {}",
        lines[0]
    );
    assert!(lines[0].contains("status=pending"), "{}", lines[0]);
    assert!(lines[1].starts_with("fill: "), "{}", lines[1]);
    assert!(lines[1].contains("status=pending_approval"), "{}", lines[1]);
    assert_value_free(&lines[0]);

    // A deduped retry of the same request is not a new decision:
    // no new line.
    let again = rig.request_grant(ITEM_A, ORIGIN).await;
    assert_eq!(again.state, "pending");
    assert_eq!(again.grant_request_id.as_deref(), Some(request_id.as_str()));
    assert_eq!(rig.lines().len(), 2, "{:?}", rig.lines());

    // Approval: one `issued` line naming the new grant.
    let view = rig
        .broker
        .approve_grant_request(&request_id, &GrantTerms::once_item(ITEM_A), Channel::Cli)
        .unwrap();
    let grant_lines = rig.grant_lines();
    assert_eq!(grant_lines.len(), 2, "{grant_lines:?}");
    let issued = &grant_lines[1];
    assert!(
        issued.contains(&format!("request_id={request_id}")),
        "{issued}"
    );
    assert!(
        issued.contains(&format!("grant_id={}", view.id)),
        "{issued}"
    );
    assert!(issued.contains(&format!("item_id={ITEM_A}")), "{issued}");
    assert!(issued.contains(&format!("site={ORIGIN}")), "{issued}");
    assert!(issued.contains("status=issued"), "{issued}");
    assert_value_free(issued);

    // The approved fill runs under that grant: one fill line naming it.
    let out = rig
        .fill(json!({
            "item_id": ITEM_A,
            "target": {"cdp_target_id": "T-1", "expected_origin": ORIGIN},
            "fields": [{"kind": "password"}],
        }))
        .await;
    assert_eq!(out["status"], "filled", "{out}");
    let fill_lines = rig.fill_lines();
    assert_eq!(fill_lines.len(), 2, "{fill_lines:?}");
    assert!(
        fill_lines[1].contains(&format!("grant_id={}", view.id)),
        "{}",
        fill_lines[1]
    );
    assert!(fill_lines[1].contains("status=filled"), "{}", fill_lines[1]);
    assert_value_free(&fill_lines[1]);

    // Owner denial: one `denied` / `owner_denied` line.
    let body = rig.request_grant(ITEM_B, ORIGIN).await;
    assert_eq!(body.state, "pending");
    let denied_id = body.grant_request_id.clone().unwrap();
    let before = rig.grant_lines().len();
    rig.broker
        .deny_grant_request(&denied_id, Channel::Cli)
        .unwrap();
    let grant_lines = rig.grant_lines();
    assert_eq!(grant_lines.len(), before + 1, "{grant_lines:?}");
    let denied = grant_lines.last().unwrap();
    assert!(
        denied.contains(&format!("request_id={denied_id}")),
        "{denied}"
    );
    assert!(denied.contains("status=denied"), "{denied}");
    assert!(denied.contains("detail=owner_denied"), "{denied}");

    // Timeout denial (REQ-APR-003): one `denied` / `request_timeout`
    // line when the expiry pass runs.
    let body = rig.request_grant(ITEM_B, ORIGIN).await;
    let expiring_id = body.grant_request_id.clone().unwrap();
    let before = rig.grant_lines().len();
    rig.clock.advance(Duration::from_secs(121));
    assert_eq!(rig.broker.expire_grant_requests().unwrap(), 1);
    let grant_lines = rig.grant_lines();
    assert_eq!(grant_lines.len(), before + 1, "{grant_lines:?}");
    let expired = grant_lines.last().unwrap();
    assert!(
        expired.contains(&format!("request_id={expiring_id}")),
        "{expired}"
    );
    assert!(expired.contains("status=denied"), "{expired}");
    assert!(expired.contains("detail=request_timeout"), "{expired}");

    // A claim that disagrees with the observed origin: the request
    // is born refused — one `origin_mismatch` line, never pending.
    let before = rig.grant_lines().len();
    let body = rig.request_grant(ITEM_A, "https://other.example.com").await;
    assert_eq!(body.state, "origin_mismatch");
    let grant_lines = rig.grant_lines();
    assert_eq!(grant_lines.len(), before + 1, "{grant_lines:?}");
    let mismatch = grant_lines.last().unwrap();
    assert!(mismatch.contains("status=origin_mismatch"), "{mismatch}");
    assert!(
        mismatch.contains(&format!("site={ORIGIN}")),
        "the observed origin, not the claim: {mismatch}"
    );

    // Reuse (#418): a live grant is returned instead of a request —
    // one `existing_grant` line naming it, no new request id.
    let body = rig.request_grant(ITEM_A, ORIGIN).await;
    let pending_id = body.grant_request_id.clone().unwrap();
    let view = rig
        .broker
        .approve_grant_request(
            &pending_id,
            &GrantTerms {
                scope: GrantScope::Item(ITEM_A.into()),
                kind: GrantKind::PerOrigin,
                ttl: None,
                max_uses: None,
            },
            Channel::Cli,
        )
        .unwrap();
    let before = rig.grant_lines().len();
    let body = rig.request_grant(ITEM_A, ORIGIN).await;
    assert_eq!(body.state, "granted");
    assert_eq!(body.grant_id.as_deref(), Some(view.id.as_str()));
    let grant_lines = rig.grant_lines();
    assert_eq!(grant_lines.len(), before + 1, "{grant_lines:?}");
    let reused = grant_lines.last().unwrap();
    assert!(reused.contains("request_id=-"), "{reused}");
    assert!(
        reused.contains(&format!("grant_id={}", view.id)),
        "{reused}"
    );
    assert!(reused.contains("status=existing_grant"), "{reused}");

    // Every line of the whole run is value-free.
    for line in rig.lines() {
        assert_value_free(&line);
    }
}
