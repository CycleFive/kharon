# #431 implementation notes — refinements, not redesigns

The implementation follows the approved design comment on #431. Four
points needed a decision the design text did not pin down exactly;
each is recorded here with its reasoning. None changes a SPEC-level
behaviour in REQ-ARCH-006 as written.

1. **The v2 server hello carries a flags byte.** The design's layout
   was `KHCN | 2 | 0 | u16be token_len | session token`. As
   implemented: `KHCN | 2 | status | flags | u16be token_len | token`
   on `AUTH_OK`, with flag bit 0 = "this attach resumed your parked
   session". Reason: without it the agent cannot tell a successful
   resume from a quiet new session (wrong/expired token is specified
   to look like a normal attach). If it guessed wrong it would keep a
   stale core whose stream ids collide with the broker's fresh core.
   With the flag, `run_agent_v2` keeps its core exactly when the
   broker kept its own, and discards it otherwise. Refusals keep the
   short 6-byte body in either version.

2. **A v1-shaped `AUTH_UNAUTHORIZED` is a refusal, not a downgrade.**
   The downgrade signal is a v1-shaped `AUTH_PROTOCOL` (or a close
   before the hello) in answer to a v2 offer. A v1-shaped refusal
   means the broker understood enough to refuse the credential;
   retrying as v1 would just be refused again, slower. (kharond
   itself writes refusals in the version the peer offered, so this
   only matters for third-party v1 brokers.)

3. **`--check` keeps speaking v1.** The probe authenticates fully and
   has always replaced the agent's live session; under v2 a v1 attach
   is a non-resuming attach, so a check also destroys parked state —
   the #281 rule the design requires, with no new probe semantics.
   The check's printed note ("a successful check replaces this
   agent's live broker session") remains accurate.

4. **Canary posture for parked buffers.** The acceptance list asks
   for a canary-scan test with a parked buffer present. The daemon's
   canary scans check outputs (logs, audit, replies) and heap state
   for leaked fill values. As amended in the PR #432 review round,
   the test (`v2_parked_canary_is_never_reported_or_delivered_late`,
   plus `v2_canary_scan_after_ack_and_after_overflow_close`) uses
   the `memscan` helper on the test process itself: while parked,
   the scan finds the canary (the retained `Zeroizing` copy plus the
   plain transit copies it passed through — `send_data`'s payload,
   the replay snapshot's `to_vec()`, the frame encoder — which
   cannot reasonably be zeroized in place and are documented as such
   in the test); after grace-expiry teardown it finds zero. The ACK
   and overflow-close phases assert the same collapse after a heap
   scrub, bounded by a small residual of unattributable copies in
   the test process's own allocator arena, documented in the test.
   The storage half of the posture is structural: retained payloads
   are `Zeroizing<Vec<u8>>`, wiped on ack, overflow, expiry and
   eviction (every drop path out of the per-stream buffer), which is
   the property the heap scan verifies. As amended again in the
   second PR #432 review round, the ACK phase no longer relies on
   the scrubbed teardown scan (which cannot tell zeroize from
   free): it scans live, after the ACK and before any shutdown,
   with no scrub, and asserts the count drops by at least the
   retained copy in an A/B comparison in the same live process —
   post-ACK (after filler churn has made both pumps' transit
   buffers common to both scans) against a re-parked scan with the
   canary retained again. The overflow phase stays teardown-based,
   as its claim is that no copy survives the close.

5. **Known limit: `detached_closes` survives one drop, not two**
   (Duet, PR #432 review round 2). CLOSEs for slots already removed
   outright (e.g. a dial teardown while detached) are drained onto
   the next attach and requeued only when the outbox send itself
   errors. A CLOSE that was queued onto a transport which then dies
   before the peer reads it is lost — unlike a retained stream's
   own CLOSE, which rides in `pending_close` and is re-sent on
   every attach while the slot lives. Keeping removed-slot ids
   indefinitely to close this gap was not judged worth the state;
   the peer's slot is reaped at session end in the worst case.

## Stall bound wording

The crate doc states the real stall bound as detection + grace
(~90 s + 30 s today). #430 (Duet) had not landed when this was
written, so the doc does not claim the ~20 s detection figure as
current; it will become true when #430's `IDLE_TIMEOUT` change lands,
with no v2 change needed — `GRACE_WINDOW` is the only constant this
work adds to that sum.
