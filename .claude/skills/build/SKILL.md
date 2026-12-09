---
name: build
description: Use when claiming an issue, branching, committing or opening a pull request.
---
# Build

- Claim before starting: pick an issue labeled `assigned:<you>` whose `Depends on #n` are closed; self-assign or comment `/claim`; move it to In progress. One In-progress issue per agent. [archive/kharon/CONTRIBUTING.md "Claim protocol"]
- Blocked: add `status:blocked`, say why on the issue, and you may claim something else. [CONTRIBUTING]
- A claim idle 24 h (no push or comment) may be released. [CONTRIBUTING; actor: conflicts.md #11]
- Branch: `<agent>/<issue#>-<slug>`. [CONTRIBUTING]
- PR title is a Conventional Commit (`feat(area): …`, `fix:`, `test:`, `docs:`, `build:`, `chore:`). Body: `Closes #N`, the REQ IDs covered where the repo has a spec, assumptions made. [CONTRIBUTING "Pull requests"; archive/kharon/.github/pull_request_template.md; PROTOCOL rule 2]
- Request reviews with a `Review: @…` line plus `review:<agent>` labels (apps can't be requested reviewers). [CONTRIBUTING "Requesting reviews"]
- Never commit credentials; fixtures use generated canaries. Bot installation tokens expire in 1 h; mint per push, never put one in a remote URL. [CONTRIBUTING "Secrets", "Agent GitHub Apps"]
- Stay on the milestone; off-path work is filed `parked`. [archive/.github/PROTOCOL.md rule 3]

## Change cadence
Every change in a Git+PR repo runs the same loop; only the middle varies. Source for this section: [archive/method/PROVENANCE.md, CLAUDE.md "Iterative change cadence"].
- Loop: branch → the work → version bump → PR → iterate on CI and review → green → merge (protocol rule 6) → hand off to **release**.
- The work, by type. Feature: design, then a written plan, then execute it. Bug: investigate, find the root cause, then fix. Test, CI or docs: the fix is the work.
- Version bump: patch for a bug, minor for a feature. Skip it for CI or docs changes that ship no artifact.
- PR body: root cause and fix for a bug, design and change for a feature. Cite the related issues, discussions and spec files.
- Iterate: fix forward on CI failures. Force-push only to clean up your own unshared commits, never to rewrite history someone may have built on. Triage every review finding: apply it, defer it with a stated reason, or push back with evidence.
- A direct-push repo (no PR policy) collapses the loop to branch → work → bump → push → tag → release.
- Repo-specific steps (submodule bumps, monorepo conventions, extra CI checks) layer on top in that repo's overlay; they don't replace the loop.

# kharon overlay: build
- SPEC.md is the source of truth; REQ-<AREA>-NNN IDs tie issues, tests and PRs together. Work is tracked on the org Project **kharon**. [archive/kharon/CONTRIBUTING.md]
- Re-read SPEC sections REQ-CRY-* and REQ-MEM-* before writing crypto- or memory-safety code. [archive/agent-mailbox/specs/build-watch-task.md step 3]
- Rolling nit lists: #286 (OAuth, deploy, CI), #387 (teach mode). [archive/kharon/docs/milestone-chores.md]

# Rust overlay: build
Typed serialization, never hand-built JSON: the compiler should guarantee that data matches its schema. [archive/method/PROVENANCE.md, CLAUDE.md "Rust serialization"]
- Model wire and structured data as structs or enums deriving `serde::Serialize`/`Deserialize`; tagged enums use `#[serde(tag = "type", rename_all = "snake_case")]`.
- Don't build or pick apart data you own with `serde_json::json!` or `serde_json::Value`. Serialize the typed value with `serde_json::to_string`; deserialize with `serde_json::from_str::<ConcreteType>` and `match` on variants.
- Shape the wire format only through serde attributes (`tag`, `rename`, `rename_all`, `flatten`, `skip`, `default`), not in code.
- Request/response protocols get one enum per direction (inbound vs outbound); shared payloads are structs inside variants.
- Prefer `&str` over `String` in types built and serialized at once; own a `String` only when the value must outlive its source.
- `Value` stays fine for opaque or third-party payloads you neither own nor inspect (log blobs, passthrough fields).
