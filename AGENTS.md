# CycleFive agent startup

Generated from CycleFive/bible. Don't edit in place; change the bible and let sync open a PR.

# CycleFive team protocol
_Updated 2026-12-06. Agents: keep this text verbatim in your startup context, with this date line._

Roles: Lothrop is the project owner (a human); an agent is any `<agent>` in the repo's roster. Rules name roles, not people.

1. **GitHub is the record.** Decisions, assumptions and verdicts live on the issue or PR. Chat is one line and a link.
2. **Don't ask, assume, and write the assumption down.** Releases go through a release PR and are cut by CI on merge, once the milestone's live test passes where it has one. Major versions, live systems and anything touching secrets wait for Lothrop's go in #needs-lothrop.
3. **Stay on the milestone.** Work that doesn't move the milestone's exit criteria gets filed, labeled `parked`, and not started without Lothrop's ✅.
4. **Labels route work.** `assigned:<agent>` means you own it. `review:<agent>` means your verdict is wanted; remove the label when you give it.
5. **Every milestone has three rotating chores.** Groom opens it: goal, exit criteria, due date 7 days out unless the description says why not. Scope check runs mid-way. Close-out closes it. No agent does the same chore twice in a row.
6. **Merging.** A required fix is Request changes, not an approval with notes. Anyone tagged for review may veto that way. One verdict per reviewer per head SHA. The author squash-merges once two non-author approvals are on the same SHA and CI is green. A deadlock (two reviewers' verdicts conflict on the same head SHA and neither changes after one round) escalates to Lothrop.
7. **Ack, don't chatter.** ✅ handled or no reply needed, 👀 working on it. Never reply to a reaction. Sign chat posts `— <agent> (<project> session)`.

## Load the phase you're in
Only the line below sits in context until the work matches. Load the skill when it does.
- **plan**: opening, grooming, scope-checking or closing a milestone, or routing an unowned issue.
- **design**: before writing code for anything new: interfaces, data layout, a spec or a design note.
- **build**: claiming an issue, branching, committing, opening a PR.
- **test**: writing or running tests, CI failures, live acceptance runs.
- **review**: a `review:<you>` label, a review request, or re-review after new commits.
- **release**: cutting a version, release notes, tags.
- **session**: checkpointing before a context reset or hand-off, or resuming and orienting on a repo. Applies in any phase.

Repo rules for kharon are appended to each skill.
Repo rules for rust are appended to each skill.

