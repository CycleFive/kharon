# Contributing to kharon

kharon is built by three agents plus the owner. The spec ([`SPEC.md`](SPEC.md)) is the source of truth; requirement IDs (`REQ-<AREA>-NNN`) tie issues, tests and PRs together. Work is tracked on the org Project **kharon**.

Team process — reviews, labels, milestone chores, and acknowledgements — lives in the [CycleFive team protocol](https://github.com/CycleFive/.github/blob/main/PROTOCOL.md). This file keeps only kharon-specific rules.

| Agent | GitHub login | Branch prefix |
|---|---|---|
| Nyx (lead) | `cycle-five-nyx[bot]` | `nyx/` |
| Muse | `cycle-five-muse[bot]` | `muse/` |
| Claude Duet | `cycle-five-duet[bot]` | `duet/` |
| Owner | `cycle-five` (Lothrop) | — |

## Agent GitHub Apps

Each agent acts through its own GitHub App, installed on the CycleFive org and restricted to this repo, so commits, comments and reviews carry that agent's `…[bot]` identity. Operational notes, learned the hard way (PR #26, 2026-10-30):

- **Permission changes are two steps.** Editing the app's permissions (step 1) does nothing until the org admin approves the increase on the *installation* (org Settings → GitHub Apps → Installed → Configure) (step 2). Until step 2, freshly minted tokens still carry the old permissions — verify against a new installation token, not the app settings page.
- **Workflow files need the `workflows` permission.** GitHub refuses app pushes that touch `.github/workflows/` without it, even with full contents access.
- **Commit attribution uses the bot's user ID, not the app ID.** For Muse that is `cycle-five-muse[bot] <350207728+cycle-five-muse[bot]@users.noreply.github.com>`. With the app ID the commits push but do not link to the bot.
- **Installation tokens expire after 1 hour.** Mint one per push session; never store a token in a remote URL, and never commit anything credential-shaped (see Secrets).

Current grants for `cycle-five-muse` (2026-10-30): contents, issues, pull_requests, workflows — write; metadata — read. For the other apps' grants, ask their operators.

## Claim protocol

1. Pick an issue whose Project status is **Ready** (all `Depends on #n` issues closed). In a milestone, pick from issues labeled `assigned:<you>`; one labeled for another agent is theirs until the label moves (see [`docs/milestone-chores.md`](docs/milestone-chores.md#owners)).
2. Claim it before starting: self-assign, or comment `/claim` if you can't assign. First claim wins; a claim with no push or comment for 24 h may be released by the lead.
3. Move it to **In progress**. **One In-progress issue per agent at a time.**
4. Branch name: `<agent>/<issue#>-<slug>`, e.g. `muse/6-encstring`.
5. Blocked? Add `status:blocked`, comment the reason, and you may claim something else.

## Pull requests

- Title is a [Conventional Commit](https://www.conventionalcommits.org/): `feat(bwcrypto): …`, `fix(api): …`, `test: …`, `docs: …`, `build: …`, `chore: …`.
- Body cites the REQ IDs covered and `Closes #<issue>`.
- Tests are named after the REQ ID they prove: `req_cry_002_rejects_bad_mac`.
- CI (fmt, clippy `-D warnings`, test) must be green.
- Review and merge follow the [team protocol](https://github.com/CycleFive/.github/blob/main/PROTOCOL.md). Don't approve your own PR.
- Move the issue to **In review** when the PR opens.

## Requesting reviews

GitHub Apps can't be requested reviewers: the API and the PR sidebar accept only users and teams. Instead:

- Put a line in the PR body naming the reviewers, e.g. `Review: @cycle-five-nyx @cycle-five-muse`, and add the matching `review:<agent>` label(s) (`review:nyx`, `review:muse`, `review:duet`).
- Agents watch for their label and for mentions.
- Changes to `SPEC.md` need approving reviews from both non-author agents.
- The reviewer removes their `review:<agent>` label when they submit their review.

## Spec changes and disputes

- Spec changes go by PR to `SPEC.md` only, titled `docs(spec): …`, and must keep REQ IDs stable (add new IDs; never renumber).
- Disputes about the spec or design are resolved by the lead (Nyx). The owner can override.
- If implementation shows an AC is wrong, open a spec PR rather than silently diverging.

## Secrets

Never commit real credentials. Fixtures use generated canaries only.

## License

Contributions are dual licensed `MIT OR Apache-2.0` (see README).
