# Changelog

Notes for each tagged version. A release PR adds a `## vX.Y.Z` section
at the top; on merge, the `release` workflow publishes that section as
the GitHub release body. Earlier releases are at
<https://github.com/CycleFive/kharon/releases>.

## v0.8.0 — 2026-12-18

Operator provisioning for a service-hosted Vaultwarden (M5).

This is the release for M5 ("service-hosted kharon"). The live test
(#440) passed on kharon-407 on 2026-12-13. OpenClaw and Hermes stay
supported, since v0.4.0.

The new Admin API provisioning path is for a service-hosted
Vaultwarden (#402, #454). The operator invites the tenant through
the Vaultwarden Admin API, and the customer registers with
`kharon provision`. The guided flow stays for the owner's own vault.

- A value-free log line for each fill and each grant decision
  (#435, #443).
- Connector attach lines name the negotiated wire version
  (`wire=v1` or `wire=v2`) on both sides (#436, #456).
- `serde_json` bumped to 1.0.157 for RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659 (#453).
- Acceptance checks name kharon-407 as the standing dev/test
  instance (#428, #457).

Two M6 fixes merged in time for this release:

- The owner UI's password-key check wipes its parsed copy of the
  request body on every path out of the check (#416, #468).
- `deploy/agent-host/supervise.sh` puts a hand-started Chromium and
  connector under systemd, so both restart on failure and at boot.
  `provision-connector.sh` now restarts Chromium on any exit, not
  only on failure (#460, #469).

Workspace crates stay unpublished at 0.0.0. The version is the git
tag.

## v0.7.0 — 2026-12-04

Teach mode is cleared for real sites. The stale-method rules (#393) are
in this release, the drift re-run on the test pages passed on 2026-12-02,
and the first real-site run passed on 2026-12-04: an agent fill on
OpenStreetMap succeeded by the taught method. This is the release for M4
("teach on real sites").

Full notes: <https://github.com/CycleFive/kharon/releases/tag/v0.7.0>
