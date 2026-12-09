---
name: test
description: Use when writing or running tests, fixing CI, or running a live acceptance check.
---
# Test

## Every repo
- CI must be green before review counts toward merge. [archive/.github/PROTOCOL.md rule 6]
- Rust repos: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`. Shell scripts: `shellcheck --severity=warning`. [archive/kharon/.github/workflows/ci.yml; generalising beyond kharon is PROPOSED, inventory.md gap 3]
- Test each seam with a mock on the other side before wiring the real thing. [PROPOSED with design/SKILL.md seams-first]
- Never put a secret value in a test, issue, chat, command line or agent context. Evidence is counts, paths, statuses and lengths. [archive/kharon/docs/acceptance-checks.md]
- A workflow run that touches live systems (compat, fuzz, fixture, deploy) waits for Lothrop's go. [core/protocol.md rule 2]

## Repo overlays
Repo-specific procedures live in `overlays/<repo>/test.md` and are added only for that repo.

# kharon overlay: test
- Tests are named after the REQ ID they prove: `req_cry_002_rejects_bad_mac`; every AC has one. [archive/kharon/CONTRIBUTING.md; archive/kharon/.github/ISSUE_TEMPLATE/task.md]
- A live deploy passes `docs/acceptance-checks.md` (edge checks, one real fill, canary filesystem and sweep checks) before it carries anyone but a pilot. Any hit in a kharon-controlled surface stops the run. [archive/kharon/docs/acceptance-checks.md]
- Live test credentials live in the kharon-407 Vaultwarden, the standing dev/test instance. [owner's words, 2026-12-02, recorded in Duet project memory]
