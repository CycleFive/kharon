# Acceptance checks for a live deploy

These are the checks a new managed deploy has to pass before it carries
anyone but a pilot. They're written from the #201 acceptance run
(2026-11-12) and the #223 edge-rule verification. They cover the edge,
one real fill, and the canary checks for REQ-GOAL-002 (SPEC §1).

**No secret value goes in this repository, an issue, a chat, a command
line or an agent's context.** Evidence posts carry counts, paths,
statuses and lengths only.

Milestone live runs (#422, #440) don't stand up a new deploy each
time. They use the standing test instance, kharon-407, under the rules
in [Standing test instance](#6-standing-test-instance-kharon-407).

## 1. Edge

Run [`deploy/checks/edge-checks.sh`](../deploy/checks/edge-checks.sh)
from an internet host. Not from the tailnet, and not from an agent host.

```sh
GATEWAY=kharon.example.com OWNER=kharon-owner.example.com OAUTH=1 ./deploy/checks/edge-checks.sh
```

Every scored line must be `ok`; `info` lines are reported, and fail
only on a 5xx or no answer. Read the script's header for what each switch
does and which checks write an audit entry. The checks are the ones in
the deployment guide's
[Verifying](deployment.md#verifying) and
[Checks on the first live deploy](deployment.md#checks-on-the-first-live-deploy)
sections, plus the `/connector` upgrade answers from
[Over WebSocket](deployment.md#over-websocket-through-the-public-gateway-199).
Two checks can't run from outside, so they stay manual:
- the owner UI's `421` for a wrong `Host`, from inside the holder's
  namespace, as in the guide;
- the `/connector` burst check in the
  [rate-limit checklist](deployment.md#per-customer-deploy-checklist-the-connector-rate-limit-required-223),
  which gets the source address blocked.

## 2. One real fill

1. **The canary item.** The customer adds a vault item to the kharon
   collection with a random password (for example 29 bytes) and a
   username, and its URI set to the test login page's **exact origin,
   scheme included**. In #201, an item stored as `http://…` for an
   `https://…` page was refused as `origin_mismatch` four times, and the
   agent side can't see why, because the metadata shows only the host.
   Five consecutive `origin_mismatch` fills suspend the agent (REQ-RL-002) until the owner runs `kharon unsuspend`.
2. **The test page.** An `https` login page you control, with a
   username and a password field. It should report field lengths only,
   never the values.
3. **The fill.** The agent:
   - opens the page in the agent host's Chromium;
   - calls `kharon_request_grant` for the item with the page's origin;
   - after the customer approves on the owner UI, calls `kharon_fill`
     with `submit: false`.

   Expect `status: filled` with the fields named, and lengths that
   match the item. The agent reports the grant id and the
   `created_by_channel`; the broker operator reports the audit `seq`s.

## 3. Canary filesystem check (agent host)

Run this on the host whose Chromium took the fill, after the fill.

The **customer** types the canary at a hidden prompt. It must never be
pasted to the agent or to the person running the commands:

```sh
PAT=$(mktemp)                   # a fresh 0600 file, not a fixed name in /tmp
( IFS= read -rs C; printf '%s' "$C" > "$PAT"; unset C )
wc -c < "$PAT"                  # must equal the canary's known length
sudo grep -rlF -f "$PAT" / \
  --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=run \
  2>/dev/null | grep -vxF "$PAT" | wc -l      # must be 0
```

While the pattern file exists, anything running as the same user can
read it, the agent included. Stop the agent runtime for this check, or
run it as a different user.

- **The length check** catches a stray newline or a mistyped value; a
  wrong pattern makes a `0` meaningless.
- **`--exclude-dir`** matches a directory name at any depth, not only
  `/proc` and the others at the root.
- **Saved passwords in the fill profile.** Find `Login Data` under the
  fill browser's profile directory, copy it, and count rows with
  `sqlite3 <copy> 'select count(*) from logins'`. Expect 0, or no file.
  Don't open other browsers' `Login Data`; they aren't the fill profile.
- **Clean up:** `shred -u "$PAT"` when done.

Pass: 0 files, and the fill profile has no saved logins.

The `grep` only sees the canary's plaintext bytes. A `0` says nothing
about compressed or encoded stores, which is why the `Login Data` row
count is a separate check.

After acceptance, delete or rotate the canary item in the vault: its
value has been typed on two hosts.

## 4. Canary sweep (broker and edge)

With a pattern file made the same way on the broker host (`mktemp`,
kept in `$PAT`), count
matches with `grep -cF -f` or `grep -rlF -f` only. Never print matching
lines.

| Surface | Command shape | Expect |
|---|---|---|
| kharond log | `docker compose logs kharon 2>&1 \| grep -cF -f "$PAT"` | 0 |
| cloudflared log | `docker compose logs cloudflared 2>&1 \| grep -cF -f "$PAT"` | 0 |
| journal since the fill | `sudo journalctl --since '<fill time>' \| grep -cF -f "$PAT"` | 0 |
| `/var/log` | `sudo grep -rlF -f "$PAT" /var/log \| wc -l` | 0 |
| kharond's data volume, audit log and keys included | `sudo grep -rlF -f "$PAT" <volume path> \| wc -l` | 0 |
| agent connector log (agent host) | `journalctl -u kharon-agent-connector \| grep -cF -f "$PAT"` | 0 |

Two legs are covered by construction rather than by grep:
- **`/mcp`:** its requests and responses have no credential field
  (REQ-GOAL-001, `docs/api/mcp-tools.json`).
- **The edge on `/connector`:** it sees only the inner TLS
  (REQ-ARCH-002). A `101` on `wss://<gateway>/connector`, followed by an
  inner ServerHello, shows this.

Shred the pattern files afterwards.

**Agent-runtime state is a different surface.** That means the
agent's own databases, chat history and notes. In #201 the only hits
were in the agent runtime's own SQLite and WAL files, after the canary
value had been seen and repeated in a chat, not through a fill. If the
canary ever reached a chat, rotate it to a new value and redo sections
2–4. Don't open those files to investigate.

## 5. Stop rule

Any hit in a kharon-controlled surface stops the run: the broker's
logs or data volume, cloudflared, the connector, or the fill browser
profile. Post only the surface and the count, then file a bug. Tick
an acceptance row only with its evidence linked.

## 6. Standing test instance (kharon-407)

kharon-407 is the first-run install from #407. On 2026-12-02 Lothrop
decided to keep it as the semi-permanent dev/test instance, and to
redeploy it with updates for each live test instead of building a new
rig per run. Both parts of #422 ran on it, and so does M5's live run
(#440).

**Which instance.** A live run uses kharon-407 unless its issue names
another rig. Where it runs, its hostnames and its tunnel stay out of
this repository, issues and chat. Evidence calls it kharon-407.

### Before each run

Do these in order and post each result on the run's issue.

1. **Lothrop's go.** kharon-407 is a live system, so a run starts only
   after his go in #needs-lothrop (team protocol rule 2). The redeploy
   is part of the run.
2. **The agent host's connector is up**, before the redeploy.
   - **With systemd** (a host set up by `provision-connector.sh` or
     `supervise.sh`):
     `systemctl is-enabled browser.service kharon-agent-connector.service`
     reads `enabled` twice and
     `systemctl is-active browser.service kharon-agent-connector.service`
     reads `active` twice, and
     `journalctl -u kharon-agent-connector -n 20` shows `authenticated`
     since the unit's last start. A unit that is missing or `disabled`
     means the host was set up by hand and won't come back after a
     reboot: run
     [`deploy/agent-host/supervise.sh`](../deploy/agent-host/supervise.sh)
     there first
     ([Keeping it running after a reboot](agent-runtime-setup.md#keeping-it-running-after-a-reboot)).
   - **Without systemd** (a container or hosted runtime, like the
     agent host behind kharon-407; `/run/systemd/system` is absent and
     `supervise.sh` refuses there): check that headless Chromium and
     `kharon-agent-connector` are both running (for example
     `pgrep -af 'chromium|kharon-agent-connector'`) and that the
     connector's log shows `authenticated` since its last start. If
     the host or container restarted since the last run, restart both
     under the runtime's own supervisor first, browser before
     connector, and check again.

   Either way, don't probe with `kharon-agent-connector --check`: it
   replaces the live session. An agent-host reboot nobody followed up
   is what cost #440 19.5 minutes at the doctor step (#460).
3. **Redeploy** from master at the commit the run pins. In the
   instance's checkout, check out that commit, then
   `docker compose build kharon` and `docker compose up -d kharon`.
   Name the service, so only the kharon container is recreated: a bare
   `docker compose up -d` also recreates any other service in the
   project whose config has drifted, such as cloudflared or a bundled
   Vaultwarden. **Keep the data volume:** never
   `docker compose down -v`, and never delete or replace the volume.
   It holds kharond's state, including the audit log and the teach
   registry.
4. **Record** the commit and the new image id (for example
   `docker compose images kharon`) in the run's evidence.
5. **`kharon doctor` passes 6/6**, `agent attached` included:
   `docker compose exec kharon kharon doctor`. Run the container's
   binary, which matches the redeployed commit; a `kharon` CLI on the
   host may be an older build. If `agent attached` fails, the agent
   host's connector has to reattach to the new daemon first. Nothing
   else starts until doctor reads `6 passed, 0 failed`.
6. **List the teach registry** with
   `docker compose exec kharon kharon teach list` and post it
   verbatim. Methods stay in the registry between runs on purpose (the
   OpenStreetMap method from #422 part B is one). A method the run
   didn't expect is reported, not removed.

### The vault

- **Test logins only:** the login-fixtures pair from
  [first-run](first-run.md#7-check-it-with-kharon-doctor-then-do-a-first-fill)
  and the throwaway account from #422 part B. Never a real account,
  and never a login anyone uses.
- The test credentials live in kharon-407's own Vaultwarden and
  nowhere else: not in this repository, an issue, a chat, a command
  line or an agent's context.
- A run that needs a Vaultwarden of its own, like #440's
  service-hosted instance, stands up or resets only that instance. It
  leaves the Vaultwarden that holds the standing test logins as it is.

### During and after a run

- **Lothrop owns unlock and approvals.** The master password and the
  passkey are his, and only he approves a grant. kharond stays locked
  until he unlocks it.
- **Agents never read item values:** not in the web vault, not with
  `bw`, not from a log. Evidence is counts, statuses, lengths and
  value-free log lines, and the stop rule in section 5 applies.
- **A run removes only the methods it imported**
  (`kharon teach remove <DOMAIN>`) and posts `teach list` afterwards.
- Leave the instance running at the run's commit. The next run
  redeploys it.
