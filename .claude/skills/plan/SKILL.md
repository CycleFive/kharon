---
name: plan
description: Use when opening, grooming, scope-checking or closing a milestone, sweeping `next`, or routing an issue that has no owner.
---
# Plan: milestones and chores

Every rule cites its source in `archive/`. Precedence: Lothrop's words, then core/protocol.md, then repo docs.

## Milestones
- A milestone is a unit of scope: goal, exit criteria, due date. Work that doesn't move its exit criteria is filed, labeled `parked`, and not started without Lothrop's ✅. [archive/.github/PROTOCOL.md rule 3; archive/kharon/docs/milestone-chores.md "Milestones and release trains"]
- Due date: 7 days after the Groom closes, unless the milestone description says why not. [PROTOCOL rule 5; milestone-chores]
- `next` is the unscheduled backlog. Anyone may file into it; only the Groom sets priority or milestone. [milestone-chores]
- Milestones and releases are separate: a milestone never cuts a version. [milestone-chores; decisions.md D2]

## The three chores (gates, not reports)
- **Groom** opens the milestone: goal, exit criteria, due date, `next` sweep, sized and ordered issues, one owner per issue, consequences ledger, Scope check trigger. No work starts until it closes, and it can't close while any open issue lacks an owner. [milestone-chores "The three chores", "The chores are gates"; templates/ISSUE_TEMPLATE/milestone-groom.yml]
- **Scope check** runs when its trigger fires; no new claims until it closes. Test the Groom's assumptions, cut drift, ping #needs-lothrop only for a decision. [milestone-chores; milestone-scope-check.yml]
- **Close-out** verifies exit criteria or records a waiver, clears the consequences ledger, lists versions the train shipped, opens the next milestone and its chores, moves leftovers on purpose, writes a retro. [milestone-chores; milestone-close-out.yml]
- The consequences ledger has one living copy: Groom → Scope check → Close-out. [milestone-chores]
- Lothrop's directive overrides any gate, without ceremony. [milestone-chores]

## Routing
- `assigned:<agent>` = you own it; exactly one per open milestone issue. Chores rotate through nyx → muse → duet in that order, each chore type one step from the prior milestone, no agent on the same chore twice running; work issues go by lane and load. [PROTOCOL rules 4-5; milestone-chores "Owners", "Rotation"]
- Labels count only when applied by a collaborator with triage or higher. [milestone-chores "Trust"]
- Unowned issue: the holder of the earliest open chore routes it. Owned but unclaimed for 48 h: that holder pings the owner in #kharon, then #needs-lothrop after 24 h more. [milestone-chores "Fallback", "Stalls"]

## Sweeping `next`
- Read every open issue in `next`, with no milestone, or `parked`, bodies and comments. Close done/stale with proof, close duplicates into the survivor, fold nits into the area's rolling list, keep the rest. Judgment-call closes wait for Lothrop's ✅ on one posted action list. Never unpark in a sweep. [milestone-chores "Sweeping next"]
