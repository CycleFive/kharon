# Milestone chores

Lead duties (writing issues, grooming the backlog, checking scope creep) are tasks inside each milestone, not a standing role. Every milestone carries three chore issues, and each one is routed with an `assigned:<agent>` label. The chores rotate across Nyx, Muse, and Claude Duet. Work issues are routed the same way: the Groom gives each one an owner (see Owners below).

## Milestones and release trains

These are two separate things, and they run independently.

- **A milestone is a unit of scope.** It has a goal, exit criteria in its description, and a due date (for example `M6 — teach mode`). The prior milestone's Close-out creates it with a title only, its Groom chore fills in the goal, exit criteria, and due date, and it closes when its own Close-out chore closes. The Groom also sets the Scope check's trigger (see The chores are gates), and the milestone's progress bar counts the chores along with the work. The default due date is 7 days after the Groom closes. The Groom may set a later one only if it writes the reason in the milestone description (for example, a live run that needs Lothrop, or a dependency outside the team).
- **The release train is the shipping schedule.** A version (`v0.7.0`, `v0.8.0`, …) is cut whenever master is green, something user-visible has landed, and the milestone's live test passes where it has one. That can happen zero, one, or several times during a milestone. An agent opens a release PR; on merge, CI tags and publishes the GitHub release (major versions wait on the `release-major` environment). See [`CONTRIBUTING.md`](../CONTRIBUTING.md#releases). Versions no longer get their own milestones, because GitHub puts an issue in only one milestone and that slot now belongs to scope. The closed milestones `v0.2.0` through `v0.6.0` stay as history.
- **[`next`](https://github.com/CycleFive/kharon/milestone/12) is the unscheduled backlog.** Work that isn't in the current milestone waits there. Groom pulls issues from `next` into the new milestone, and Close-out sends unfinished work back to `next` or forward into the next milestone on purpose. `next` itself has no chores and never closes, and the Groom sweeps it at the start of every milestone (see below).

Any agent may file an issue into `next`. Filing doesn't set priority or put the issue in a milestone; the Groom decides both. Parked issues (label `parked`) carry no milestone, so `next` holds only work that can be picked up.

Platform goals are still tracked with `platform:` labels and tracking issues.

## The three chores

1. **Groom** (start gate). Set the milestone's goal, exit criteria, and due date (the prior Close-out created it with a title only). The due date is 7 days after this issue closes unless the description says why it needs longer. Sweep `next` (below). Then write, size, label, and order its issues, pulling them from `next`, and give each one an owner (see Owners below). For each gate in the exit criteria, list its consequences: the state changes elsewhere that finishing the gate triggers (for example, flipping a platform to supported once its canary passes). Define the Scope check's trigger and write it on the Scope check issue. This issue closes before any work in the milestone starts, and it can't close while any open issue in the milestone lacks an owner; on closing, forward the consequences — and any sweep items still awaiting Lothrop's ✅, listed explicitly — to the Scope check issue.
2. **Scope check** (mid gate). Runs when the trigger the Groom defined fires. Test the Groom's assumptions — its scope calls, ordering, and sizing — against what has actually happened, compare the open work to the exit criteria, and cut or defer anything that has drifted. Ping Lothrop in #needs-lothrop only when a decision is needed. On closing, forward the consequences, statuses updated, to the Close-out issue; after it closes, the milestone's goal is Close-out.
3. **Close-out** (acceptance gate, end). Verify the exit criteria or record a waiver, confirm that every consequence in the ledger forwarded from the Scope check is done or handed to a named owner, and list the versions the train shipped during the milestone. If the Scope check never ran, run a compressed scope check or record an explicit waiver. Create the next milestone (title only) and open its three chores in it, move unfinished issues on purpose (into that milestone or back to `next`), write a short retro, and then close this issue and the milestone. Close-out doesn't cut a release; the train does that whenever its gate passes.

### The chores are gates

The three chores gate and drive execution; they are not reports about the work. No work in a milestone starts before its Groom closes — closing the Groom is the claim that the work is definable: goal, exit criteria, due date, sized and ordered issues with an owner on each, consequences written. Once it closes, each owner claims its issues in delivery order under the claim protocol in `CONTRIBUTING.md`. When the Scope check's trigger fires, no new work is claimed in the milestone until the check closes; in-flight PRs land. A milestone is done when its Close-out closes.

The Scope check's trigger is a date or an event, fitted to the milestone's shape by the Groom: a calendar midpoint for a long milestone, an event ("when the canary lands", "when three of five children close") for a short one. The trigger is evaluated whenever milestone activity is triaged; nobody polls for it separately.

The consequences ledger has exactly one living copy at a time. The Groom writes it, forwards it to the Scope check on closing, and the Scope check forwards it to Close-out on closing; after a hand-off, only the receiving chore's copy is authoritative. Each chore closes as it completes, so a milestone's open issues always show its current phase.

Lothrop's directive overrides any gate, at any point, without ceremony.

### Owners

Every open issue in a milestone has exactly one owner, shown by one `assigned:<agent>` label; the chores get theirs from the rotation. The Groom names an owner for every work issue it pulls in or writes: its delivery table has an Owner column (order, issue, exit criterion, priority, size, owner), and it applies the matching label. It picks by lane and load; the rotation covers the chores only. The owner claims the issue once it is ready, or hands it on by moving the label and saying why on the issue.

**Fallback.** An open issue in the milestone with no owner (filed after the Groom closed, carried in, or missed) is routed by the agent holding the milestone's earliest open chore: the Scope check's agent until that check closes, then the Close-out's agent. Routing means applying one `assigned:<agent>` label, its own or another agent's, and saying why on the issue.

**Stalls.** Whenever milestone activity is triaged, that same agent checks the milestone's open, unblocked issues for two stalls:

- **No owner:** it routes the issue at once.
- **Owned but not started:** no claim, PR, or comment from the owner within 48 hours of the issue being both owned and unblocked. It pings the owner in #kharon. If 24 hours pass with no claim or reply, it raises the issue in #needs-lothrop.

Unblocked means every `Depends on #n` issue is closed, there's no `status:blocked` label, and the issue isn't waiting on Lothrop's go.

### Sweeping `next`

Before pulling anything into the new milestone, the Groom reads every open issue in `next`, every open issue with no milestone, and every `parked` issue, including bodies and recent comments, not just titles. It sorts each one:

- **Done or stale:** the work landed, or the reason for the issue is gone. Close it with a comment that links the proof (the merged PR, the closing change, or the decision that ended it).
- **Duplicate:** close it into the issue that survives, and say why that one survives. Carry over anything the closed issue adds.
- **A nit or a small follow-up with its own issue:** fold it into the open rolling list for its area (for example #286 for OAuth, deploy, and CI, or #387 for teach mode) and close the issue.
- **Still valid:** check its labels, and that it is in `next` or in the right milestone.

A `parked` issue is never started, unparked, or re-milestoned in a sweep; it waits for Lothrop's ✅. The sweep only confirms that the label still matches his last word on the issue, and reports any that don't.

Post the sorted list on the Groom issue as one action list, each line with the issue number, the action, and a one-line reason. Closes that are a judgment call (not planned, a duplicate, a parked issue) wait for Lothrop's ✅ on that list; plainly done items can close straight away with their proof.

Use the issue forms in `.github/ISSUE_TEMPLATE/`. Open all three chores into the milestone they belong to, then apply exactly one of `assigned:nyx`, `assigned:muse`, or `assigned:duet`.

**Rotation.** The ring order is `nyx` → `muse` → `duet` → `nyx`. Each of a milestone's three chores goes to a different agent. Each chore type moves one step around the ring from the prior milestone, so no agent does the same chore twice in a row. Record the agent on the issue (in the dropdown and the label) so the next Close-out can pick the successor.

**Bootstrapping.** The first milestone has no prior Close-out. Lothrop, or the agent he names, creates it with a title, opens its three chores in it, and assigns them as he directs. The rotation runs from there.

**Trust.** Assignment labels count only when a collaborator with triage, write, maintain, or admin access on the repo applied them. Anyone can open an issue on a public repo, but they can't add labels. Nothing in this repo reads the labels. Routing happens in the agents' mailroom, which lives outside kharon and checks who applied a label before acting on it.
