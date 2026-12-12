#!/usr/bin/env bash
# M1 gate: 14 checks on a real Linux + Docker host (the test VM), run as root.
#
# Run AFTER `install.sh` and
#   cs setup --yes --config-root /srv/cs-gate/config --data-root /srv/cs-gate/data --v6-mode nat66
# Prints one `PASS <n> <check>` or `FAIL <n> <check>: <reason>` line per check and a
# `<passed>/14 passed` summary; exits non-zero when any check fails. A failing check never
# aborts the rest. All output is masked: public IPv4/IPv6 addresses are replaced; 2001:db8::/32,
# RFC 1918, loopback, link-local and ULA stay. No secret value is ever read or printed.
set -uo pipefail

CONFIG_ROOT="${CS_GATE_CONFIG_ROOT:-/srv/cs-gate/config}"
DATA_ROOT="${CS_GATE_DATA_ROOT:-/srv/cs-gate/data}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
NET="stackhull"
APP="heimdall"
CONTAINER="cs-${APP}"
PROJECT="cs-${APP}"
CONFIG_DIR="${CONFIG_ROOT}/Heimdall"
LABEL_APP="io.stackhull.app"
# Test-only digest-pinned busybox (same pin as tests/integration/conftest.py TEST_BUSYBOX).
BUSYBOX="docker.io/library/busybox:1.37.0@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e"
TOTAL=14
PASSED=0
PY=""

read -r -d '' MASK_PY <<'PYEOF' || true
import ipaddress
import re
import sys

V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)")
V6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])")


def keep(addr):
    return not addr.is_global or (addr.version == 6 and addr in ipaddress.ip_network("2001:db8::/32"))


def sub4(m):
    try:
        a = ipaddress.IPv4Address(m.group(0))
    except ValueError:
        return m.group(0)
    return m.group(0) if keep(a) else "<public-v4>"


def sub6(m):
    try:
        a = ipaddress.IPv6Address(m.group(0))
    except ValueError:
        return m.group(0)
    return m.group(0) if keep(a) else "<public-v6>"


for line in sys.stdin:
    sys.stdout.write(V6.sub(sub6, V4.sub(sub4, line)))
    sys.stdout.flush()
PYEOF

mask() { "$PY" -c "$MASK_PY"; }

ok() { # <n> <check>
    PASSED=$((PASSED + 1))
    printf 'PASS %s %s\n' "$1" "$2"
}

bad() { # <n> <check> <reason>
    printf 'FAIL %s %s: %s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n' ' ' | cut -c1-400)"
}

# Run a parse snippet over stdin; its stdout is the failure reason (empty on success).
pyjson() { "$PY" -c "$1"; }

tail_of() { printf '%s' "$1" | tail -n 5; }

find_python() {
    local cs_bin
    cs_bin="$(readlink -f "$(command -v cs 2>/dev/null)" 2>/dev/null || true)"
    if [ -n "$cs_bin" ] && [ -x "$(dirname "$cs_bin")/python" ]; then
        PY="$(dirname "$cs_bin")/python" # the installed venv: has the stackhull package
    else
        PY="$(command -v python3 2>/dev/null || true)"
    fi
    if [ -z "$PY" ]; then
        echo "FAIL 0 prerequisites: no python found (need the installed cs venv or python3)" >&2
        exit 2
    fi
}

home_net() { # <app>: the stack network cs-<group> when the container is attached there, else the core bridge (NETSEG, v1.7.1)
    local c g nets n
    c="cs-$1"
    g="$("$PY" -c '
import sys
from stackhull.apps.registry import Registry
print(Registry.load().get(sys.argv[1]).group)
' "$1" 2>/dev/null)"
    nets="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "$c" 2>/dev/null)"
    [ -n "$nets" ] || { echo "$NET"; return; }
    if [ -n "$g" ] && printf '%s\n' "$nets" | grep -qx "cs-${g}"; then echo "cs-${g}"; return; fi
    if printf '%s\n' "$nets" | grep -qx "$NET"; then echo "$NET"; return; fi
    for n in $nets; do
        case "$n" in
            cs-observe | cs-vpn-gluetun | cs-edge | cs-vpn-*) ;;
            cs-*) echo "$n"; return ;;
        esac
    done
    printf '%s\n' "$nets" | head -n 1
}

# --- the 14 checks -----------------------------------------------------------

check_1() {
    local name="network is dual-stack" insp settings reason
    insp="$(docker network inspect "$NET" --format '{{.EnableIPv6}} {{json .IPAM.Config}}' 2>&1)" ||
        { bad 1 "$name" "docker network inspect failed: $(tail_of "$insp")"; return; }
    settings="$(cs settings show network --json 2>/dev/null)" ||
        { bad 1 "$name" "cs settings show network --json failed"; return; }
    reason="$(printf '%s\n%s\n' "$insp" "$settings" | pyjson '
import ipaddress, json, sys
lines = sys.stdin.read().split("\n", 1)
head, _, cfg = lines[0].partition(" ")
net = json.loads(lines[1])["network"]
bad = []
if head != "true":
    bad.append("EnableIPv6=" + head)
subs = [ipaddress.ip_network(c["Subnet"]) for c in json.loads(cfg or "[]")]
v4 = [s for s in subs if s.version == 4]
v6 = [s for s in subs if s.version == 6]
if len(v4) != 1 or v4[0].prefixlen != 24:
    bad.append("want one v4 /24, got " + ",".join(map(str, v4)))
if len(v6) != 1 or v6[0].prefixlen != 80 or not v6[0].subnet_of(ipaddress.ip_network("2001:db8::/32")):
    bad.append("want one v6 /80 inside 2001:db8::/32, got " + ",".join(map(str, v6)))
if v4 and str(v4[0]) != str(net.get("v4_subnet")):
    bad.append("v4 differs from settings (" + str(net.get("v4_subnet")) + ")")
if v6 and str(v6[0]) != str(net.get("v6_subnet")):
    bad.append("v6 differs from settings (" + str(net.get("v6_subnet")) + ")")
print("; ".join(bad))
' 2>&1)"
    if [ -z "$reason" ]; then ok 1 "$name"; else bad 1 "$name" "$reason"; fi
}

check_2() {
    local name="doctor" out reason
    out="$(cs doctor --json 2>/dev/null)"
    reason="$(printf '%s' "$out" | pyjson '
import json, sys
d = json.load(sys.stdin)
c = {x["id"]: x for x in d["checks"]}
bad = []
fails = [i for i, x in c.items() if x["status"] == "fail"]
if fails:
    bad.append("failing: " + ", ".join(fails))
for libc in ("musl", "glibc"):
    x = c.get("ipv6.probe." + libc)
    if x is None:
        bad.append("ipv6.probe." + libc + " missing")
        continue
    data = x.get("data") or {}
    if x["status"] != "ok" or data.get("egress") is not True or data.get("first_family") != "v6":
        bad.append("ipv6.probe.%s status=%s egress=%s first_family=%s" % (
            libc, x["status"], data.get("egress"), data.get("first_family")))
for i in ("storage.hardlink", "docker.version"):
    x = c.get(i)
    if x is None or x["status"] != "ok":
        bad.append(i + " is " + (x["status"] if x else "missing"))
print("; ".join(bad))
' 2>&1)"
    if [ -z "$reason" ]; then ok 2 "$name"; else bad 2 "$name" "$reason"; fi
}

check_3() {
    local name="storage layout" got want="911:911 775" d reason=""
    for d in torrents media cross-seeds; do
        got="$(stat -c '%u:%g %a' "${DATA_ROOT}/${d}" 2>&1)" || { reason="${reason}${d}: stat failed; "; continue; }
        [ "$got" = "$want" ] || reason="${reason}${d} is ${got}, want ${want}; "
    done
    if [ -z "$reason" ]; then ok 3 "$name"; else bad 3 "$name" "$reason"; fi
}

check_4() {
    local name="real hardlink" src dst a b reason=""
    src="${DATA_ROOT}/torrents/.m1-gate-link-$$"
    dst="${DATA_ROOT}/media/.m1-gate-link-$$"
    if ! : >"$src" 2>/dev/null; then
        bad 4 "$name" "cannot create a file in ${DATA_ROOT}/torrents"
        return
    fi
    if ln "$src" "$dst" 2>/dev/null; then
        a="$(stat -c '%i' "$src")"
        b="$(stat -c '%i' "$dst")"
        [ "$a" = "$b" ] || reason="inodes differ ($a vs $b)"
    else
        reason="ln from torrents/ into media/ failed"
    fi
    rm -f -- "$src" "$dst"
    if [ -z "$reason" ]; then ok 4 "$name"; else bad 4 "$name" "$reason"; fi
}

check_5() {
    local name="install" out rc job_id logfile
    out="$(timeout 900 cs install "$APP" 2>&1)"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        bad 5 "$name" "cs install exited $rc: $(tail_of "$out")"
        return
    fi
    if printf '%s\n' "$out" | grep -qF 'health gate passed'; then
        ok 5 "$name"
        return
    fi
    job_id="$(printf '%s\n' "$out" | sed -n 's/^job \([0-9][0-9]*\):.*/\1/p' | head -n 1)"
    logfile="${STATE_DIR}/jobs/${job_id}.log"
    if [ -n "$job_id" ] && grep -qF 'health gate passed' "$logfile" 2>/dev/null; then
        ok 5 "$name"
    else
        bad 5 "$name" "exit 0 but no 'health gate passed' in the job output or log: $(tail_of "$out")"
    fi
}

check_6() {
    local name="digest pin + labels" got image label
    got="$(docker inspect "$CONTAINER" --format "{{.Config.Image}} {{index .Config.Labels \"${LABEL_APP}\"}}" 2>&1)" ||
        { bad 6 "$name" "docker inspect failed: $(tail_of "$got")"; return; }
    image="${got%% *}"
    label="${got#* }"
    case "$image" in
        *@sha256:*) ;;
        *) bad 6 "$name" "image is not digest-pinned: $image"; return ;;
    esac
    if [ "$label" = "$APP" ]; then ok 6 "$name"; else bad 6 "$name" "label ${LABEL_APP}=${label}, want ${APP}"; fi
}

projects() { docker compose ls -a --format json 2>/dev/null; }

check_7() {
    local name="one project per app" out reason
    out="$(projects)" || { bad 7 "$name" "docker compose ls failed"; return; }
    reason="$(printf '%s' "$out" | PROJECT="$PROJECT" pyjson '
import json, os, sys
names = [p["Name"] for p in json.load(sys.stdin)]
bad = []
if os.environ["PROJECT"] not in names:
    bad.append("project " + os.environ["PROJECT"] + " missing (have: " + ",".join(names) + ")")
if "stackhull" in names:
    bad.append("a project named stackhull exists")
print("; ".join(bad))
' 2>&1)"
    if [ -z "$reason" ]; then ok 7 "$name"; else bad 7 "$name" "$reason"; fi
}

check_8() {
    local name="dual-stack container" addrs v4 v6 port code reason="" net
    net="$(home_net "$APP")"
    addrs="$(docker inspect "$CONTAINER" --format "{{with index .NetworkSettings.Networks \"${net}\"}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}" 2>&1)" ||
        { bad 8 "$name" "docker inspect failed: $(tail_of "$addrs")"; return; }
    v4="${addrs%% *}"
    v6="${addrs#* }"
    if [ -z "$v4" ] || [ -z "$v6" ] || [ "$v4" = "$addrs" ]; then
        bad 8 "$name" "container has no v4/v6 address on ${net} (got: ${addrs})"
        return
    fi
    port="$("$PY" -c '
from stackhull.apps.registry import Registry
print(Registry.load().get("heimdall").http_port)
' 2>/dev/null)"
    case "$port" in
        '' | *[!0-9]*) bad 8 "$name" "could not read the web port from the heimdall manifest"; return ;;
    esac
    if ! command -v curl >/dev/null 2>&1; then
        bad 8 "$name" "curl is not installed on the host"
        return
    fi
    code="$(curl -fsS -o /dev/null -w '%{http_code}' --max-time 15 "http://${v4}:${port}/" 2>/dev/null)"
    [ "$code" = "200" ] || reason="${reason}v4 returned '${code}'; "
    code="$(curl -fsS -6 -g -o /dev/null -w '%{http_code}' --max-time 15 "http://[${v6}]:${port}/" 2>/dev/null)"
    [ "$code" = "200" ] || reason="${reason}v6 returned '${code}'; "
    if [ -z "$reason" ]; then ok 8 "$name"; else bad 8 "$name" "$reason"; fi
}

check_9() {
    local name="alias" out rc net
    net="$(home_net "$APP")"
    out="$(timeout 180 docker run --rm --network "$net" "$BUSYBOX" nslookup "$APP" 2>&1)"
    rc=$?
    if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'Address'; then
        ok 9 "$name"
    else
        bad 9 "$name" "nslookup ${APP} exit ${rc}: $(tail_of "$out")"
    fi
}

check_10() {
    local name="ownership" got
    got="$(stat -c '%u:%g' "$CONFIG_DIR" 2>&1)" || { bad 10 "$name" "stat failed: $got"; return; }
    if [ "$got" = "911:911" ]; then ok 10 "$name"; else bad 10 "$name" "${CONFIG_DIR} is ${got}, want 911:911"; fi
}

started_at() { docker inspect "$CONTAINER" --format '{{.State.StartedAt}}' 2>/dev/null; }

check_11() {
    local name="real restart" before after out rc
    before="$(started_at)"
    out="$(timeout 600 cs restart "$APP" 2>&1)"
    rc=$?
    after="$(started_at)"
    if [ "$rc" -ne 0 ]; then
        bad 11 "$name" "cs restart exited $rc: $(tail_of "$out")"
    elif [ -z "$before" ] || [ -z "$after" ]; then
        bad 11 "$name" "StartedAt unreadable (before='${before}' after='${after}')"
    elif [ "$before" = "$after" ]; then
        bad 11 "$name" "StartedAt unchanged: ${before}"
    else
        ok 11 "$name"
    fi
}

check_12() {
    local name="remove keeps config" out rc reason=""
    out="$(timeout 600 cs remove "$APP" --yes 2>&1)"
    rc=$?
    [ "$rc" -eq 0 ] || reason="cs remove exited ${rc}: $(tail_of "$out"); "
    docker inspect "$CONTAINER" >/dev/null 2>&1 && reason="${reason}container still exists; "
    projects | grep -qF "\"${PROJECT}\"" && reason="${reason}project ${PROJECT} still exists; "
    [ -d "$CONFIG_DIR" ] || reason="${reason}${CONFIG_DIR} is gone; "
    docker network inspect "$NET" >/dev/null 2>&1 || reason="${reason}network ${NET} is gone; "
    # a marker that check 13 looks for, proving the reinstall reuses the config dir
    [ -d "$CONFIG_DIR" ] && : >"${CONFIG_DIR}/.m1-gate-marker" 2>/dev/null
    if [ -z "$reason" ]; then ok 12 "$name"; else bad 12 "$name" "$reason"; fi
}

check_13() {
    local name="re-install is idempotent" out rc reason=""
    out="$(timeout 900 cs install "$APP" 2>&1)"
    rc=$?
    [ "$rc" -eq 0 ] || reason="cs install exited ${rc}: $(tail_of "$out"); "
    [ -e "${CONFIG_DIR}/.m1-gate-marker" ] || reason="${reason}config dir was not reused (marker gone); "
    out="$(timeout 600 cs remove "$APP" --yes 2>&1)"
    rc=$?
    [ "$rc" -eq 0 ] || reason="${reason}cs remove exited ${rc}: $(tail_of "$out"); "
    rm -f -- "${CONFIG_DIR}/.m1-gate-marker"
    if [ -z "$reason" ]; then ok 13 "$name"; else bad 13 "$name" "$reason"; fi
}

check_14() {
    local name="state perms" got reason=""
    got="$(stat -c '%a' "$STATE_DIR" 2>&1)" || reason="stat ${STATE_DIR} failed; "
    [ "$got" = "700" ] || reason="${reason}${STATE_DIR} is ${got}, want 700; "
    got="$(stat -c '%a' "${STATE_DIR}/cs.db" 2>&1)" || reason="${reason}stat cs.db failed; "
    [ "$got" = "600" ] || reason="${reason}cs.db is ${got}, want 600; "
    if [ -z "$reason" ]; then ok 14 "$name"; else bad 14 "$name" "$reason"; fi
}

main() {
    check_1; check_2; check_3; check_4; check_5; check_6; check_7
    check_8; check_9; check_10; check_11; check_12; check_13; check_14
    printf '%s/%s passed\n' "$PASSED" "$TOTAL"
    [ "$PASSED" -eq "$TOTAL" ]
}

find_python
main 2>&1 | mask
exit "${PIPESTATUS[0]}"
