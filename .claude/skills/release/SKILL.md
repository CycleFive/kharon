---
name: release
description: Use when cutting a version, writing release notes or tagging.
---
# Release

- Open a release PR when master is green, at least one user-visible change has landed and the milestone's live test passes where it has one, as often as that happens; a milestone never cuts one. [archive/kharon/docs/milestone-chores.md; archive/kharon/docs/roadmap.md "How work and releases are organised"]
- A release goes through a release PR and is cut by CI on merge, once the milestone's live test passes where it has one. Major versions wait for Lothrop's go in #needs-lothrop. [core/protocol.md rule 2; decisions.md D11]
- Tag from an up-to-date master (`git pull --ff-only`) with an annotated tag, signed where the repo signs, and push it. The GitHub release is published by the cycle-five identity. Notes list the issues shipped and the supported platforms. [roadmap.md]
- A platform counts as supported only once its canary test and live check pass. [roadmap.md]
- A crate's release includes its crates.io publish. [archive/duet memory, lyric_finder; PROPOSED as general rule]
- Close-out lists the versions the train shipped and raises a missing cut in #kharon rather than cutting one. [archive/kharon/.github/ISSUE_TEMPLATE/milestone-close-out.yml]

## Who creates the GitHub release
This is the default when a repo has nothing else in place, not a hard rule. A repo whose own workflow or docs say how it releases follows those. [archive/method/PROVENANCE.md, CLAUDE.md "Iterative change cadence"; decisions.md D8]
- Look in `.github/workflows/` for a workflow triggered on `tags:` that creates the release.
- If one does, the tag push is the release. Don't run `gh release create`: it wins the race, the workflow then fails on the existing tag, and the release ships with no artifacts while looking normal.
- If none does, cut the release by hand with `gh release create` every time, after the deploy is verified: deploy, then release. One release may cover several tags shipped together. Nothing flags a missing one, so the release page is the only record of what each version changed.
- Unsure which case applies: push the tag and watch. A release that appears by itself means a workflow owns it.
