#!/usr/bin/env bash
# Put an agent host's Chromium and kharon-agent-connector under systemd,
# so both come back on failure and at boot (#460).
#
# For a path (B) host whose connector is already configured
# (/etc/kharon-connector/connector.toml and the token file, from the
# setup bundle's apply.sh or by hand) but whose Chromium, connector or
# both were started by hand. A hand-started process does not come back
# after a reboot: in #422 part B and #440 the broker sat at doctor 5/6,
# `agent attached` failing, until someone restarted both by hand.
# A host set up by provision-connector.sh already has these units and
# does not need this.
#
# It writes two units, enables them and (re)starts them:
#   browser.service                 Chromium, headless, CDP on 127.0.0.1
#   kharon-agent-connector.service  the unit provision-connector.sh writes
# It installs no package and touches no credential, config or policy.
# It reads connector.toml only for the CDP port, and the token file
# only for its owner and mode.
#
# Inputs (environment):
#   BROWSER_BIN    Chromium-family binary (default /usr/bin/chromium)
#   BROWSER_USER   the uid Chromium runs as (default browser). It must
#                  exist and must not be root or connector.
#   USER_DATA_DIR  the profile directory (default
#                  /var/lib/browser/profile). Its parent must be owned
#                  by BROWSER_USER, mode 0700, and outside /home, /root
#                  and /run/user (the unit has ProtectHome=yes).
#   BROWSER_ARGS   optional extra Chromium flags, space separated, for
#                  example --no-sandbox on a runtime without user
#                  namespaces. Never --remote-debugging-address.
#   POLICY_DIR     the managed-policy directory of BROWSER_BIN, when the
#                  script can't tell it from the path
#   SKIP_BROWSER   set to 1 to write only the connector unit, for a host
#                  whose Chromium a runtime already supervises
#
# It refuses, and changes nothing, when:
#   - it is not root, or the host has no systemd;
#   - connector.toml or the token file is missing, or the token file is
#     not owned by `connector` or is readable by group or others;
#   - connector.toml names no explicit loopback cdp or cdp_url (the
#     Hermes preset: Hermes owns that browser);
#   - the browser's managed policy has no no-password-manager file;
#   - a connector, or a CDP listener on the port, is running outside
#     these units. Stop it first: two connectors for one agent evict
#     each other (#281), and two browsers can't share the port.
#
# Re-running is safe: the units are rewritten and restarted.

set -euo pipefail

BROWSER_BIN="${BROWSER_BIN:-/usr/bin/chromium}"
BROWSER_USER="${BROWSER_USER:-browser}"
USER_DATA_DIR="${USER_DATA_DIR:-/var/lib/browser/profile}"
BROWSER_ARGS="${BROWSER_ARGS:-}"
POLICY_DIR="${POLICY_DIR:-}"
SKIP_BROWSER="${SKIP_BROWSER:-0}"

CONFIG=/etc/kharon-connector/connector.toml
TOKEN=/etc/kharon-connector/token
CONNECTOR_UNIT=kharon-agent-connector.service
BROWSER_UNIT=browser.service

die() { printf 'supervise.sh: %s\n' "$*" >&2; exit 1; }
say() { printf 'supervise.sh: %s\n' "$*"; }

put_file() {
    install -D -m "$2" -o root -g root /dev/stdin "$1"
}

# in_unit PID UNIT: is PID in UNIT's cgroup?
in_unit() {
    grep -qs "/$2\$" "/proc/$1/cgroup"
}

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -d /run/systemd/system ] || die "no systemd here: run Chromium and the connector under the runtime's own supervisor (docs/agent-runtime-setup.md)"

# The connector side must already be in place.
[ -f "$CONFIG" ] || die "no $CONFIG: install the connector first (the bundle's apply.sh, or docs/agent-runtime-setup.md)"
[ -f "$TOKEN" ] || die "no $TOKEN: install the tunnel credential first"
id -u connector >/dev/null 2>&1 || die "no connector user: the unit runs as connector (apply.sh creates it)"
[ -x /usr/local/bin/kharon-agent-connector ] || die "no /usr/local/bin/kharon-agent-connector"
read -r token_owner token_mode < <(stat -c '%U %a' "$TOKEN")
[ "$token_owner" = connector ] || die "$TOKEN is owned by $token_owner, not connector: the unit runs as connector"
case "$token_mode" in
    400|600) ;;
    *) die "$TOKEN is mode $token_mode: the connector refuses a credential readable by group or others (use 0400)" ;;
esac

# The CDP port, from the connector's own config.
cdp_line="$(sed -n -E 's/^[[:space:]]*(cdp|cdp_url)[[:space:]]*=[[:space:]]*"([^"]*)".*$/\2/p' "$CONFIG")"
[ -n "$cdp_line" ] || die "$CONFIG has no cdp or cdp_url: with the Hermes preset Hermes owns the browser; supervise the connector under Hermes's user instead (docs/agent-runtime-setup.md)"
[ "$(printf '%s\n' "$cdp_line" | wc -l)" -eq 1 ] || die "$CONFIG sets both cdp and cdp_url"
cdp_hostport="${cdp_line#*://}"
cdp_hostport="${cdp_hostport%%/*}"
CDP_PORT="${cdp_hostport##*:}"
cdp_host="${cdp_hostport%:*}"
case "$CDP_PORT" in
    ''|*[!0-9]*) die "can't read a port from cdp = \"$cdp_line\"" ;;
esac
[ "$CDP_PORT" -ge 1 ] && [ "$CDP_PORT" -le 65535 ] || die "cdp port $CDP_PORT is out of range"
case "$cdp_host" in
    127.0.0.1) ;;
    '[::1]')
        [ "$SKIP_BROWSER" = 1 ] || die "cdp is [::1], but browser.service binds 127.0.0.1: point cdp at 127.0.0.1:$CDP_PORT, or set SKIP_BROWSER=1"
        ;;
    *) die "cdp host $cdp_host is not loopback" ;;
esac

# Nothing hand-started may be left running beside the units.
command -v pgrep >/dev/null 2>&1 || die "no pgrep (Debian: procps)"
command -v ss >/dev/null 2>&1 || die "no ss (Debian: iproute2)"
for pid in $(pgrep -f '(^|/)kharon-agent-connector( |$)' || true); do
    in_unit "$pid" "$CONNECTOR_UNIT" \
        || die "a connector is running outside $CONNECTOR_UNIT (pid $pid): stop it first, or the two evict each other"
done
listeners="$(ss -Hltnp "sport = :$CDP_PORT" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true)"
if [ "$SKIP_BROWSER" = 1 ]; then
    [ -n "$listeners" ] || say "nothing listens on 127.0.0.1:$CDP_PORT yet; the connector waits for the runtime's browser"
else
    for pid in $listeners; do
        in_unit "$pid" "$BROWSER_UNIT" \
            || die "something outside $BROWSER_UNIT listens on port $CDP_PORT (pid $pid): stop the hand-started browser first"
    done
fi

if [ "$SKIP_BROWSER" != 1 ]; then
    [ -x "$BROWSER_BIN" ] || die "BROWSER_BIN $BROWSER_BIN is not an executable file"
    case "$BROWSER_BIN" in
        /*) ;;
        *) die "BROWSER_BIN must be an absolute path" ;;
    esac
    case "$BROWSER_BIN$USER_DATA_DIR" in
        *[!A-Za-z0-9._/-]*) die "BROWSER_BIN and USER_DATA_DIR may hold only letters, digits and . _ / -" ;;
    esac
    case "$BROWSER_ARGS" in
        *[!A-Za-z0-9=,._/:\ -]*) die "BROWSER_ARGS may hold only letters, digits, spaces and = , . _ / : -" ;;
        *remote-debugging*|*user-data-dir*) die "BROWSER_ARGS must not set the debugging address, port or profile" ;;
    esac
    [ "$BROWSER_USER" != root ] && [ "$BROWSER_USER" != connector ] \
        || die "BROWSER_USER must be neither root nor connector"
    id -u "$BROWSER_USER" >/dev/null 2>&1 || die "no user $BROWSER_USER (provision-connector.sh creates browser)"
    case "$USER_DATA_DIR" in
        /*) ;;
        *) die "USER_DATA_DIR must be an absolute path" ;;
    esac
    case "$USER_DATA_DIR/" in
        /home/*|/root/*|/run/user/*) die "USER_DATA_DIR is under a path ProtectHome=yes hides" ;;
    esac
    profile_parent="$(dirname "$USER_DATA_DIR")"
    [ -d "$profile_parent" ] || die "$profile_parent does not exist (install -d -m 0700 -o $BROWSER_USER -g $BROWSER_USER $profile_parent)"
    read -r parent_owner parent_mode < <(stat -c '%U %a' "$profile_parent")
    [ "$parent_owner" = "$BROWSER_USER" ] && [ "$parent_mode" = 700 ] \
        || die "$profile_parent must be owned by $BROWSER_USER with mode 0700 (it is $parent_owner, $parent_mode)"

    # The managed policy of the browser this unit runs.
    if [ -z "$POLICY_DIR" ]; then
        resolved="$(readlink -f "$BROWSER_BIN")"
        case "$resolved" in
            */chromium|*/chromium-browser|/usr/lib/chromium/*) POLICY_DIR=/etc/chromium/policies/managed ;;
            /opt/google/chrome/*) POLICY_DIR=/etc/opt/chrome/policies/managed ;;
            *chrome-for-testing*|*chrome_for_testing*|*/chrome-linux64/chrome) POLICY_DIR=/etc/opt/chrome_for_testing/policies/managed ;;
            *) die "can't tell $resolved's managed-policy directory: set POLICY_DIR" ;;
        esac
    fi
    grep -qs '"PasswordManagerEnabled": *false' "$POLICY_DIR"/*.json \
        || die "no policy turning the password manager off in $POLICY_DIR: write no-password-manager.json there first (docs/agent-runtime-setup.md, step 2)"

    extra=""
    [ -z "$BROWSER_ARGS" ] || extra=" $BROWSER_ARGS"
    put_file /etc/systemd/system/browser.service 0644 <<UNIT
[Unit]
Description=Chromium for the agent (CDP on 127.0.0.1:${CDP_PORT})
After=network-online.target
Wants=network-online.target

[Service]
User=${BROWSER_USER}
Group=$(id -gn "$BROWSER_USER")
UMask=0077
ExecStart=${BROWSER_BIN} --headless=new \\
    --remote-debugging-address=127.0.0.1 --remote-debugging-port=${CDP_PORT} \\
    --user-data-dir=${USER_DATA_DIR} \\
    --no-first-run --no-default-browser-check --password-store=basic${extra} \\
    about:blank
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
UNIT
fi

put_file /etc/systemd/system/kharon-agent-connector.service 0644 <<'UNIT'
[Unit]
Description=Outbound TLS connector to loopback CDP
After=network-online.target browser.service
Wants=network-online.target

[Service]
User=connector
Group=connector
ExecStart=/usr/local/bin/kharon-agent-connector --config /etc/kharon-connector/connector.toml
Restart=always
RestartSec=1
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadOnlyPaths=/etc/kharon-connector

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
if [ "$SKIP_BROWSER" = 1 ]; then
    systemctl enable -q "$CONNECTOR_UNIT"
    systemctl restart "$CONNECTOR_UNIT"
else
    systemctl enable -q "$BROWSER_UNIT" "$CONNECTOR_UNIT"
    systemctl restart "$BROWSER_UNIT"
    # Wait for CDP, so the connector's first dial finds the browser.
    cdp_up=0
    for _ in $(seq 1 30); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$CDP_PORT") 2>/dev/null; then
            cdp_up=1
            break
        fi
        sleep 1
    done
    [ "$cdp_up" = 1 ] || die "$BROWSER_UNIT started but CDP never opened on 127.0.0.1:$CDP_PORT in 30s (journalctl -u $BROWSER_UNIT)"
    systemctl restart "$CONNECTOR_UNIT"
fi

units="$CONNECTOR_UNIT"
[ "$SKIP_BROWSER" = 1 ] || units="$BROWSER_UNIT $CONNECTOR_UNIT"
for unit in $units; do
    systemctl is-enabled --quiet "$unit" || die "$unit is not enabled"
    systemctl is-active --quiet "$unit" || die "$unit did not start (journalctl -u $unit)"
done
say "$units enabled and running; they restart on failure and at boot"
say "check: journalctl -u $CONNECTOR_UNIT shows 'authenticated', and kharond logs 'agent connector attached'"
