---
name: design
description: Use before writing code for anything new or cross-cutting: interfaces, persistence, data layout, a spec change or a design note.
---
# Design

## Seams first (DRAFT: parked for a separate pass with the owner; inventory.md gap 2)
- Design the seams before the pieces: interfaces, how state persists to the data layer, who may read or write it (read-only, read-write, write-only), and how workers get their own copies. Build components behind those seams afterwards.
- A design note names its seams explicitly and says what can be mocked at each one, so the build can be tested piece by piece.

## Where designs go
- Write the design as `docs/superpowers/specs/YYYY-MM-DD-<slug>-design.md`, then the implementation plan as `docs/superpowers/plans/YYYY-MM-DD-<slug>.md`, both in the repo they change. [observed convention: 17 kharon, 7 mailroom, 5 brokers files; inventory.md]
- A design that changes a milestone's scope or needs a decision goes on its issue first; GitHub is the record. [archive/.github/PROTOCOL.md rule 1]
- Unknowns: assume, write the assumption down on the issue or PR, and go. Major versions, live systems and secrets wait for Lothrop's go; other releases go through a release PR. [core/protocol.md rule 2; archive/duet/standing-rules-from-lothrop.md Nov 14; decisions.md D11]

## Specs (repos with a SPEC.md)
- Spec changes go by PR to `SPEC.md` only, titled `docs(spec): …`; REQ IDs stay stable (add, never renumber). If implementation shows an AC is wrong, open a spec PR instead of diverging. Spec PRs need approval from both non-author agents. [archive/kharon/CONTRIBUTING.md "Spec changes and disputes", "Requesting reviews"]
- Disputes, spec included: anyone tagged for review may veto with Request changes; a deadlock escalates to Lothrop. [decisions.md D3]
