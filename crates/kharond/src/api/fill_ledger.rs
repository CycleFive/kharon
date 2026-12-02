//! Recoverable fills (#430 layer 2, REQ-API-014).
//!
//! A `fill` / `fill_totp` may carry the caller's own `request_id`. The
//! ledger keeps, per agent, what each such id came to, so an agent
//! whose connection dropped mid-fill can ask `kharon_status` instead of
//! guessing. A fill without one is not recorded: an id the broker made
//! would be lost with the very reply it was meant to recover. It holds the status, the
//! fixed detail code and the kinds filled: the same strings a
//! [`FillResult`] carries, never a value.
//!
//! An id whose values reached the page is never filled again: a reuse
//! returns the recorded outcome (`replayed: true`). That is what makes
//! "ask, then retry" safe: a retry under the same id cannot submit a
//! form twice. An id whose fill stopped before any value left the
//! broker (a refusal, a pending approval) may run again.
//!
//! The ledger is memory only, bounded per agent ([`PER_AGENT`]) and by
//! age ([`TTL`]). A broker restart forgets it; the audit log keeps the
//! same outcome on the fill's entry, under `fill_request_id`.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use schemars::JsonSchema;
use serde::Serialize;
use tokio::time::Instant;

use super::fill::{FillOperation, FillResult};

/// Longest caller-supplied `request_id`.
pub const MAX_REQUEST_ID_LEN: usize = 64;
/// Records kept per agent; the oldest settled record goes first.
pub const PER_AGENT: usize = 256;
/// How long a record answers a lookup.
pub const TTL: Duration = Duration::from_secs(60 * 60);

/// A caller-supplied id: 1..=64 of `[A-Za-z0-9_-]`.
pub fn valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_REQUEST_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `kharon_status`'s answer for one fill id. Fixed strings and kinds
/// only (REQ-API-006): no value, no length, no selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FillLookup {
    /// The id asked about.
    pub request_id: String,
    /// `in_progress`, `unknown`, `not_found`, or a fill status
    /// (`filled`, `field_not_found`, `timeout`, ...).
    pub status: &'static str,
    /// The fill's fixed detail code, if it had one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    /// Kinds filled (only on `filled`).
    pub fields_filled: Vec<&'static str>,
    /// `kharon_fill` or `kharon_fill_totp`. Absent on `not_found`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<&'static str>,
    /// Unix seconds the record last changed. Absent on `not_found`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
}

impl FillLookup {
    fn not_found(id: &str) -> Self {
        Self {
            request_id: id.to_owned(),
            status: "not_found",
            detail: None,
            fields_filled: Vec::new(),
            operation: None,
            at: None,
        }
    }
}

#[derive(Debug, Clone)]
enum State {
    /// The fill is running.
    InProgress,
    /// It ended. `dispatched`: the values left the broker, so the id is
    /// spent and a reuse replays the result.
    Done {
        result: FillResult,
        dispatched: bool,
    },
}

#[derive(Debug, Clone)]
struct Record {
    operation: FillOperation,
    state: State,
    at: u64,
    touched: Instant,
}

/// What [`FillLedger::begin`] decided for an id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begin {
    /// Run the fill; the id now reads `in_progress`.
    Run,
    /// The id's values already reached the page: answer with this and
    /// do not fill.
    Replay(FillResult),
    /// A fill under this id is still running.
    InUse,
}

/// Per-agent fill outcomes by request id.
#[derive(Debug, Default)]
pub struct FillLedger {
    agents: HashMap<String, Agent>,
}

#[derive(Debug, Default)]
struct Agent {
    records: HashMap<String, Record>,
    /// Insertion order, for eviction. May hold ids already removed.
    order: VecDeque<String>,
}

impl Agent {
    fn expire(&mut self, now: Instant) {
        self.records
            .retain(|_, r| now.saturating_duration_since(r.touched) < TTL);
        let records = &self.records;
        self.order.retain(|id| records.contains_key(id));
    }

    /// Make room for one more: drop the oldest record that is not
    /// running. Running ones are never dropped (a lookup must not lose
    /// a fill in flight), so a full ledger of running fills grows past
    /// the cap by at most the fills actually running.
    fn make_room(&mut self) {
        while self.records.len() >= PER_AGENT {
            let victim = self.order.iter().position(|id| {
                self.records
                    .get(id)
                    .is_some_and(|r| !matches!(r.state, State::InProgress))
            });
            match victim {
                Some(i) => {
                    if let Some(id) = self.order.remove(i) {
                        self.records.remove(&id);
                    }
                }
                None => return,
            }
        }
    }
}

impl FillLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// A fill under `id` is starting.
    pub fn begin(&mut self, agent: &str, id: &str, operation: FillOperation, at: u64) -> Begin {
        let now = Instant::now();
        let a = self.agents.entry(agent.to_owned()).or_default();
        a.expire(now);
        if let Some(r) = a.records.get_mut(id) {
            match &r.state {
                State::InProgress => return Begin::InUse,
                State::Done {
                    result,
                    dispatched: true,
                } => {
                    let mut replay = result.clone();
                    replay.replayed = true;
                    return Begin::Replay(replay);
                }
                State::Done {
                    dispatched: false, ..
                } => {
                    r.operation = operation;
                    r.state = State::InProgress;
                    r.at = at;
                    r.touched = now;
                    return Begin::Run;
                }
            }
        }
        a.make_room();
        a.order.push_back(id.to_owned());
        a.records.insert(
            id.to_owned(),
            Record {
                operation,
                state: State::InProgress,
                at,
                touched: now,
            },
        );
        Begin::Run
    }

    /// The fill under `id` ended with `result`. `dispatched`: its values
    /// left the broker.
    pub fn finish(
        &mut self,
        agent: &str,
        id: &str,
        result: &FillResult,
        dispatched: bool,
        at: u64,
    ) {
        let Some(r) = self
            .agents
            .get_mut(agent)
            .and_then(|a| a.records.get_mut(id))
        else {
            return;
        };
        let mut result = result.clone();
        result.replayed = false;
        r.state = State::Done { result, dispatched };
        r.at = at;
        r.touched = Instant::now();
    }

    /// The fill under `id` ended without a result (its handler was
    /// dropped, or it failed with an API error). If its values had left
    /// the broker the outcome is `unknown` and the id is spent;
    /// otherwise nothing happened in the page and the record goes.
    pub fn abandon(
        &mut self,
        agent: &str,
        id: &str,
        values_sent: bool,
        detail: &'static str,
        at: u64,
    ) {
        let Some(a) = self.agents.get_mut(agent) else {
            return;
        };
        let Some(r) = a.records.get_mut(id) else {
            return;
        };
        if !matches!(r.state, State::InProgress) {
            return;
        }
        if values_sent {
            r.state = State::Done {
                result: FillResult::unknown(detail),
                dispatched: true,
            };
            r.at = at;
            r.touched = Instant::now();
        } else {
            a.records.remove(id);
        }
    }

    /// What `id` came to, for `agent` only.
    pub fn lookup(&mut self, agent: &str, id: &str) -> FillLookup {
        let now = Instant::now();
        let Some(a) = self.agents.get_mut(agent) else {
            return FillLookup::not_found(id);
        };
        a.expire(now);
        let Some(r) = a.records.get(id) else {
            return FillLookup::not_found(id);
        };
        let (status, detail, fields_filled) = match &r.state {
            State::InProgress => ("in_progress", None, Vec::new()),
            State::Done { result, .. } => {
                (result.status, result.detail, result.fields_filled.clone())
            }
        };
        FillLookup {
            request_id: id.to_owned(),
            status,
            detail,
            fields_filled,
            operation: Some(r.operation.tool_name()),
            at: Some(r.at),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled() -> FillResult {
        FillResult {
            status: "filled",
            fields_filled: vec!["username", "password"],
            grant_request_id: None,
            detail: None,
            rung: None,
            request_id: None,
            replayed: false,
        }
    }

    #[test]
    fn req_api_014_request_id_shape() {
        assert!(valid_request_id("a"));
        assert!(valid_request_id(&"Z9_-".repeat(16)));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id(&"a".repeat(65)));
        assert!(!valid_request_id("a b"));
        assert!(!valid_request_id("a/b"));
        assert!(!valid_request_id("é"));
    }

    #[tokio::test(start_paused = true)]
    async fn req_api_014_dispatched_id_replays_and_never_reruns() {
        let mut l = FillLedger::new();
        assert_eq!(l.begin("a", "x", FillOperation::Fill, 1), Begin::Run);
        assert_eq!(l.begin("a", "x", FillOperation::Fill, 1), Begin::InUse);
        assert_eq!(l.lookup("a", "x").status, "in_progress");
        l.finish("a", "x", &filled(), true, 2);
        match l.begin("a", "x", FillOperation::Fill, 3) {
            Begin::Replay(r) => {
                assert_eq!(r.status, "filled");
                assert!(r.replayed);
            }
            other => panic!("{other:?}"),
        }
        let look = l.lookup("a", "x");
        assert_eq!(look.status, "filled");
        assert_eq!(look.fields_filled, vec!["username", "password"]);
        assert_eq!(look.at, Some(2));
        // Scoped to the agent.
        assert_eq!(l.lookup("b", "x").status, "not_found");
    }

    #[tokio::test(start_paused = true)]
    async fn req_api_014_undispatched_id_may_run_again() {
        let mut l = FillLedger::new();
        assert_eq!(l.begin("a", "x", FillOperation::Fill, 1), Begin::Run);
        let mut pending = filled();
        pending.status = "pending_approval";
        pending.fields_filled.clear();
        l.finish("a", "x", &pending, false, 2);
        assert_eq!(l.lookup("a", "x").status, "pending_approval");
        assert_eq!(l.begin("a", "x", FillOperation::Fill, 3), Begin::Run);
    }

    #[tokio::test(start_paused = true)]
    async fn req_api_014_abandon_after_dispatch_is_unknown() {
        let mut l = FillLedger::new();
        l.begin("a", "sent", FillOperation::Fill, 1);
        l.abandon("a", "sent", true, "handler_dropped", 2);
        let look = l.lookup("a", "sent");
        assert_eq!(look.status, "unknown");
        assert_eq!(look.detail, Some("handler_dropped"));
        assert!(matches!(
            l.begin("a", "sent", FillOperation::Fill, 3),
            Begin::Replay(r) if r.status == "unknown"
        ));

        l.begin("a", "unsent", FillOperation::Fill, 1);
        l.abandon("a", "unsent", false, "handler_dropped", 2);
        assert_eq!(l.lookup("a", "unsent").status, "not_found");
    }

    #[tokio::test(start_paused = true)]
    async fn req_api_014_records_expire_and_are_bounded() {
        let mut l = FillLedger::new();
        l.begin("a", "old", FillOperation::Fill, 1);
        l.finish("a", "old", &filled(), true, 1);
        tokio::time::advance(TTL).await;
        assert_eq!(l.lookup("a", "old").status, "not_found");

        l.begin("a", "running", FillOperation::Fill, 1);
        for i in 0..PER_AGENT + 10 {
            let id = format!("id{i}");
            l.begin("a", &id, FillOperation::Fill, 1);
            l.finish("a", &id, &filled(), true, 1);
        }
        let a = &l.agents["a"];
        assert!(a.records.len() <= PER_AGENT, "{}", a.records.len());
        // The running fill survived eviction; the oldest settled went.
        assert_eq!(l.lookup("a", "running").status, "in_progress");
        assert_eq!(l.lookup("a", "id0").status, "not_found");
        assert_eq!(
            l.lookup("a", &format!("id{}", PER_AGENT + 9)).status,
            "filled"
        );
    }
}
