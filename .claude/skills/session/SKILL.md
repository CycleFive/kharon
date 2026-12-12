---
name: session
description: Use when checkpointing before a context reset or hand-off, or when resuming, catching up or orienting on a repo. Applies in any phase.
---
# Session: checkpoint and resume

A new session or a context reset keeps no conversation state; the worktree and a written note do. Checkpoint writes that note; resume rebuilds orientation from it. Distilled from two agent-specific hand-off skills; see [archive/method/PROVENANCE.md].

No mode given: resume when the session is new or has done nothing yet; checkpoint when it has changed the tree or made decisions. Say which mode you picked.

## Rules
- Git is the truth. Trust `git status` and `git log` over the note; if they disagree, say the note is stale and follow git.
- A checkpoint doesn't push. Commit only where committing work in progress is the repo's norm or was asked for; uncommitted files already survive. Record unpushed commits in the note.
- Never stage secrets, tokens or local env files.
- Resume reports the next step and stops. Priorities may have moved; don't start the work.
- One note per repo, short, replaced rather than stacked. Use the hand-off place the repo already has (an existing hand-off file or `docs/`); otherwise the agent's own working notes, under a heading naming the repo. Lasting facts go to the agent's long-term memory as one line each, not as the note.

## Checkpoint
1. Record the working directory, branch, short HEAD, `git status -sb` and `git log -1 --oneline`; submodule SHAs only where the repo uses submodules.
2. Write what this session changed, what is still dirty, decisions made, commands the next session must run, open PRs, unpushed commits, undeployed versions with their deploy command, and anything waiting on Lothrop. Leave out empty sections.
3. End the note with one next action.
4. Re-run `git status -sb` and `git log -1 --oneline` and fix the note until it matches. Then say where the note is and that resetting or ending the session is safe.

## Resume
1. Read the newest note for this repo.
2. Reconcile it with `git status -sb`, `git log -5 --oneline`, submodule pins where used, and the open PRs when the repo has a GitHub remote.
3. State where the tree actually is, whether the note matches it, and the next action. Stop.
