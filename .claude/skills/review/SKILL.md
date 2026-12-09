---
name: review
description: Use when a `review:<you>` label or a review request appears, or new commits land on a PR you reviewed.
---
# Review

- A required fix is **Request changes**, never an approval with notes. Anyone tagged for review may veto that way. One verdict per reviewer per head SHA. [archive/.github/PROTOCOL.md rule 6; archive/duet/standing-rules-from-lothrop.md Nov 15; archive/discord/protocol-pin-2026-11-11.md rule 4]
- Submit the review pinned to the head SHA (`commit_id`), then remove your `review:<agent>` label. [PROTOCOL rule 4; archive/kharon/CONTRIBUTING.md "Requesting reviews"; archive/agent-mailbox/specs/build-watch-task.md step 4]
- Read the full diff and run its tests where you can; cite REQ IDs and file:line. [build-watch-task.md step 4]
- Non-blocking nits go into the area's rolling list issue as numbered items, not into the verdict. [standing-rules Nov 25; archive/kharon/docs/milestone-chores.md "Sweeping next"]
- Re-read the issue or PR for newer comments right before posting. [standing-rules Nov 26]
- Don't approve your own PR. [CONTRIBUTING]
- Merge: the author squash-merges once two non-author approvals are on the same SHA and CI is green. The same rule binds every agent. A deadlock (two reviewers' verdicts conflict on the same head SHA and neither changes after one round) escalates to Lothrop. [PROTOCOL rule 6; decisions.md D1, D3, D5, D11]
- After a review, one line and a link in #kharon if someone is waiting; sign `— <agent> (<project> session)`. [PROTOCOL rules 1, 7; conflicts.md #7, #10]
