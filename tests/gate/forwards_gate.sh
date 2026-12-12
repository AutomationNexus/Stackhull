#!/usr/bin/env bash
# WP-175 gate: port-forward notices and AdGuard automatic DoT/DoQ (ADR-082, WP-172, WP-173). Run as root on
# the sandbox VM (never the production VM), after the all-apps install, next to m4_gate.sh.
#   forwards_gate.sh [flags]   F1-F2 forward notices, F3-F5 AdGuard auto-DoT
#   forwards_gate.sh --cleanup puts back what this script changed (AdGuard's access list, the 853 binds it made)
# Flags:
#   --section forwards|adguard|all   which checks run (default all). The adguard section prints SKIP with a
#                                    reason when adguard is not installed or the `adguard.dot_reconcile`
#                                    schedule is absent (WP-173 not in the running build), so the script
#                                    can run before WP-173 lands.
#   --adguard fresh|adopted          how adguard was installed (default fresh: the wizard path writes the
#                                    activity row `hook.adguard.fresh`; an adopted install has no marker)
# Env: CS_GATE_NET picks the Docker network adguard is read on (default `stackhull`; when adguard
#      is not on it, as on a post-NETSEG install, its first joined network by name is used).
# Checks:
#   F1 forwards.notices       a notice exists for every public-bound forward-required port, and none for an
#                             app of internal exposure or an app that is not installed
#   F2 forwards.hand-tick     a hand-tick clears an open notice (forward.done row), an untick reopens it
#                             (forward.undone row); the notice is put back as it was
#   F3 adguard.dot.marker     fresh: one hook.adguard.fresh row; adopted: none
#   F4 adguard.dot.empty      allowed_clients empty: nothing binds 853 (ports table and the host's sockets)
#   F5 adguard.dot.bind       one ClientID added through AdGuard's own API, adguard.dot_reconcile run: 853/tcp
#                             and 853/udp bind; the previous access list and the binds are then put back
# Plex is tested unclaimed: no check here depends on it. Prints PASS/FAIL/SKIP lines, then `<passed>/<total>
# passed[, <k> skipped]`; exits non-zero when any check fails. Output goes through the same mask as m4_gate.sh.
# Never printed: a ClientID, AdGuard's password or any config value, an address, the domain. Counts, app ids,
# ports and protocols only. The password reaches curl through a 0600 file in a 0700 temp dir that the EXIT
# trap removes; never argv. `set -x` is never used.
set -uo pipefail
umask 077

MODE=run
SECTION=all
AG_KIND=fresh
usage() { sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p' | sed '$d' >&2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --section | --adguard)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
            if [ "$1" = --section ]; then SECTION="$2"; else AG_KIND="$2"; fi
            shift 2
            ;;
        --cleanup) MODE=cleanup; shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done
case "$SECTION" in forwards | adguard | all) ;; *) echo "--section must be forwards, adguard or all" >&2; exit 2 ;; esac
case "$AG_KIND" in fresh | adopted) ;; *) echo "--adguard must be fresh or adopted" >&2; exit 2 ;; esac

CS="${CS_GATE_CS:-cs}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
NET="${CS_GATE_NET:-stackhull}"  # pre-NETSEG default; ag_prepare falls back to any network adguard joined
GATE_HOME="/root/forwards-gate"
DOMAIN="${CS_GATE_DOMAIN:-}"
PY3="python3"
TMP=""
TOKH=""
PORT=8800
TOTAL=0
PASSED=0
SKIPPED=0
API_CODE=""
AG_ACCESS_SAVED="$GATE_HOME/adguard.access"  # the access list before this script changed it (cleanup restores)
AG_BOUND_MARK="$GATE_HOME/adguard.853"       # this script made the 853 binds (cleanup removes them)

read -r -d '' MASK_PY <<'PYEOF' || true
import ipaddress
import os
import re
import sys

V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)")
V6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])")
DOM = os.environ.get("GATE_MASK_DOMAIN", "")
DOM_RE = re.compile(re.escape(DOM), re.I) if DOM else None
HOSTS = sorted({h for h in os.environ.get("GATE_MASK_HOST", "").split() if len(h) >= 3}, key=len, reverse=True)
HOST_RE = re.compile(r"(?<![\w.-])(?:" + "|".join(re.escape(h) for h in HOSTS) + r")(?![\w-])", re.I) if HOSTS else None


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
    line = V6.sub(sub6, V4.sub(sub4, line))
    if DOM_RE:
        line = DOM_RE.sub("<domain>", line)
    if HOST_RE:
        line = HOST_RE.sub("<host>", line)
    sys.stdout.write(line)
    sys.stdout.flush()
PYEOF

# argv: state dir. stdin: GET /api/system/forwards, then (second arg) GET /api/network/ports in a file.
# Prints one line per problem (BAD ...), `COUNT <entries>` and `REQ <required entries>`. Ids only, never an address.
read -r -d '' NOTICES_PY <<'PYEOF' || true
import json
import sqlite3
import sys

state, ports_file = sys.argv[1], sys.argv[2]
fwd = json.load(sys.stdin)["forwards"]
ports = json.load(open(ports_file, encoding="utf-8"))["ports"]
db = sqlite3.connect("file:%s/cs.db?mode=ro" % state, uri=True, timeout=10)
expo = {i: e for i, e in db.execute("SELECT id, exposure FROM apps WHERE installed = 1")}
for f in fwd:
    app = f["app"]
    if app not in expo:
        print("BAD notice %s for an app that is not installed" % f["id"])
    elif expo[app] == "internal":
        print("BAD notice %s for an app of internal exposure" % f["id"])
    if f["need"] == "required" and not any(
        # a routes.tcp entrypoint (stalwart smtp/smtps/imaps) is bound on Traefik's rows (net/forward.py)
        p["app_id"] in (app, "traefik") and p["proto"] == f["proto"] and p["host_port"] == f["port"]
        for p in ports
    ):
        print("BAD required notice %s without a bound port" % f["id"])
print("COUNT %d" % len(fwd))
print("REQ %d" % sum(1 for f in fwd if f["need"] == "required"))
print("INTERNAL %d" % sum(1 for a, e in expo.items() if e == "internal"))
PYEOF

# argv: id. stdin: GET /api/system/forwards. Prints the entry's state, `none` when absent.
read -r -d '' FSTATE_PY <<'PYEOF' || true
import json
import sys

for f in json.load(sys.stdin)["forwards"]:
    if f["id"] == sys.argv[1]:
        print(f["state"])
        break
else:
    print("none")
PYEOF

# stdin: GET /api/system/forwards. Prints the id of the first open notice, nothing when there is none.
read -r -d '' FPICK_PY <<'PYEOF' || true
import json
import sys

for f in json.load(sys.stdin)["forwards"]:
    if f["state"] == "open":
        print(f["id"])
        break
PYEOF

# argv: action, target. stdin: GET /api/activity. Prints how many rows match.
read -r -d '' ACT_PY <<'PYEOF' || true
import json
import sys

n = sum(1 for it in json.load(sys.stdin)["items"] if it.get("action") == sys.argv[1] and (len(sys.argv) < 3 or it.get("target") == sys.argv[2]))
print(n)
PYEOF

# argv: state dir. Prints how many adguard.dot.bound rows the current adguard install has (rows after its
# newest app.removed, the scope certs/adguard_dot.py uses). Read-only.
read -r -d '' BOUNDROWS_PY <<'PYEOF' || true
import sqlite3
import sys

db = sqlite3.connect("file:%s/cs.db?mode=ro" % sys.argv[1], uri=True, timeout=10)
since = db.execute("SELECT COALESCE(MAX(id), 0) FROM activity WHERE action = 'app.removed' AND target = 'adguard'").fetchone()[0]
print(db.execute("SELECT COUNT(*) FROM activity WHERE action = 'adguard.dot.bound' AND target = 'adguard' AND id > ?",
                 (since,)).fetchone()[0])
PYEOF

# argv: container port, proto. stdin: GET /api/network/ports. Prints how many adguard rows match.
read -r -d '' BINDS_PY <<'PYEOF' || true
import json
import sys

port, proto = int(sys.argv[1]), sys.argv[2]
print(sum(1 for p in json.load(sys.stdin)["ports"] if p["app_id"] == "adguard" and p["container_port"] == port and p["proto"] == proto))
PYEOF

# stdin: AdGuard's /control/access/list. Prints the allowed_clients count.
read -r -d '' AGCOUNT_PY <<'PYEOF' || true
import json
import sys

print(len(json.load(sys.stdin).get("allowed_clients") or []))
PYEOF

# stdin: POST /api/system/doctor. Prints the apps.adguard_dot state (empty when the check is absent).
read -r -d '' DOTSTATE_PY <<'PYEOF' || true
import json
import sys

for c in json.load(sys.stdin).get("checks") or []:
    if c.get("id") == "apps.adguard_dot":
        print((c.get("data") or {}).get("state") or "")
        break
PYEOF

# argv: output file, gate-made suffix. stdin: the access list. Writes the list with one more allowed client.
# The ClientID is generated here and goes only into the file.
read -r -d '' AGADD_PY <<'PYEOF' || true
import json
import secrets
import sys

doc = json.load(sys.stdin)
doc["allowed_clients"] = list(doc.get("allowed_clients") or []) + ["gate" + secrets.token_hex(6)]
json.dump({k: doc.get(k) or [] for k in ("allowed_clients", "disallowed_clients", "blocked_hosts")}, open(sys.argv[1], "w"))
PYEOF

# argv: output file. stdin: the access list. Writes the three lists only (the shape /control/access/set takes).
read -r -d '' AGKEEP_PY <<'PYEOF' || true
import json
import sys

doc = json.load(sys.stdin)
json.dump({k: doc.get(k) or [] for k in ("allowed_clients", "disallowed_clients", "blocked_hosts")}, open(sys.argv[1], "w"))
PYEOF

# argv: output file. stdin: the password. Writes the login body.
read -r -d '' AGLOGIN_PY <<'PYEOF' || true
import json
import sys

json.dump({"name": "admin", "password": sys.stdin.read().rstrip("\r\n")}, open(sys.argv[1], "w"))
PYEOF

mask() { GATE_MASK_DOMAIN="$DOMAIN" GATE_MASK_HOST="$(hostname -s 2>/dev/null) $(hostname -f 2>/dev/null)" "$PY3" -I -c "$MASK_PY"; }
pyrun() { "$PY3" -I -c "$@"; }
info() { printf '     %s\n' "$*" >&2; }

ok() { PASSED=$((PASSED + 1)); TOTAL=$((TOTAL + 1)); printf 'PASS %s %s\n' "$1" "$2"; }
bad() { TOTAL=$((TOTAL + 1)); printf 'FAIL %s %s: %s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n' ' ' | cut -c1-400)"; return 1; }
skip() { SKIPPED=$((SKIPPED + 1)); TOTAL=$((TOTAL + 1)); printf 'SKIP %s %s: %s\n' "$1" "$2" "$3"; }
verdict() { if [ -z "$3" ]; then ok "$1" "$2"; else bad "$1" "$2" "$3" || true; fi; }

cleanup() { [ -n "$TMP" ] && rm -rf -- "$TMP"; }

init_api() {
    local p
    p="$(sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CS_TOML" 2>/dev/null | head -n 1)"
    PORT="${p:-8800}"
    TOKH="$TMP/token.h"
    [ -r "$STATE_DIR/local-token" ] || return 1
    printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$STATE_DIR/local-token")" >"$TOKH"
}

# cs_api METHOD PATH [JSON]: prints the body; 0 for a 2xx answer, the status in API_CODE.
cs_api() {
    local m="$1" p="$2" args
    args=(-sS --max-time 90 -X "$m" -H "@${TOKH}" -H 'Accept: application/json' -o "$TMP/api.body" -w '%{http_code}')
    if [ $# -ge 3 ]; then args+=(-H 'Content-Type: application/json' --data-binary "$3"); fi
    API_CODE="$(curl "${args[@]}" "http://127.0.0.1:${PORT}${p}" 2>"$TMP/api.err")"
    cat "$TMP/api.body" 2>/dev/null
    case "$API_CODE" in 2??) return 0 ;; *) return 1 ;; esac
}

urlq() { pyrun 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }

act_count() { # <action> <target>: matching activity rows (newest 200)
    cs_api GET "/api/activity?limit=200&action=$(urlq "$1")&target=$(urlq "$2")" | pyrun "$ACT_PY" "$1" "$2"
}

# --- forward notices -----------------------------------------------------------------------------------------

check_f1() {
    local n="forwards.notices" out reason
    cs_api GET /api/network/ports >"$TMP/ports.json" || { bad F1 "$n" "GET /api/network/ports answered ${API_CODE}"; return; }
    cs_api GET /api/system/forwards >"$TMP/fwd.json" || { bad F1 "$n" "GET /api/system/forwards answered ${API_CODE}"; return; }
    out="$(pyrun "$NOTICES_PY" "$STATE_DIR" "$TMP/ports.json" <"$TMP/fwd.json" 2>&1)" || { bad F1 "$n" "cannot read the notices: ${out}"; return; }
    info "notices: $(printf '%s\n' "$out" | sed -n 's/^COUNT //p') total, $(printf '%s\n' "$out" | sed -n 's/^REQ //p') required, $(printf '%s\n' "$out" | sed -n 's/^INTERNAL //p') internal-exposure apps installed"
    reason="$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"
    if [ -z "$reason" ] && [ "$(printf '%s\n' "$out" | sed -n 's/^COUNT //p')" = 0 ]; then
        skip F1 "$n" "no installed domain app has a public-bound forward port, so there is no notice to check"
        return
    fi
    verdict F1 "$n" "$reason"
}

check_f2() {
    local n="forwards.hand-tick" id q done0 reason="" st
    id="$(cs_api GET /api/system/forwards | pyrun "$FPICK_PY")"
    [ -n "$id" ] || { skip F2 "$n" "no open notice to tick"; return; }
    q="${id%%:*}"
    rest="${id#*:}"
    done0="$(act_count forward.done "$id")"
    cs_api PUT "/api/system/forwards/${q}/${rest}" '{"done":true}' >/dev/null || reason="${reason}tick answered ${API_CODE}; "
    st="$(cs_api GET /api/system/forwards | pyrun "$FSTATE_PY" "$id")"
    [ "$st" = done ] || reason="${reason}after the tick the notice is ${st}, want done; "
    [ "$(act_count forward.done "$id")" -gt "$done0" ] 2>/dev/null || reason="${reason}no new forward.done row; "
    local undone0
    undone0="$(act_count forward.undone "$id")"
    cs_api PUT "/api/system/forwards/${q}/${rest}" '{"done":false}' >/dev/null || reason="${reason}untick answered ${API_CODE}; "
    st="$(cs_api GET /api/system/forwards | pyrun "$FSTATE_PY" "$id")"
    [ "$st" = open ] || reason="${reason}after the untick the notice is ${st}, want open; "
    [ "$(act_count forward.undone "$id")" -gt "$undone0" ] 2>/dev/null || reason="${reason}no new forward.undone row; "
    verdict F2 "$n" "$reason"
}

# --- AdGuard automatic DoT/DoQ -------------------------------------------------------------------------------

AG_URL=""
ag_prepare() { # 0 when adguard's web UI answers a login; the cookie jar is $TMP/ag.jar
    local ip code
    ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${NET}\").IPAddress}}" cs-adguard 2>/dev/null)"
    [ -n "$ip" ] || ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' cs-adguard 2>/dev/null | awk '{print $1; exit}')"
    [ -n "$ip" ] || return 1
    AG_URL="http://${ip}:3000"
    "$CS" credentials reveal adguard admin_password </dev/null 2>/dev/null | pyrun "$AGLOGIN_PY" "$TMP/ag.login" || return 1
    [ -s "$TMP/ag.login" ] || return 1
    code="$(curl -sS --max-time 30 -c "$TMP/ag.jar" -H 'Content-Type: application/json' --data-binary "@$TMP/ag.login" \
        -o /dev/null -w '%{http_code}' "${AG_URL}/control/login" 2>/dev/null)"
    rm -f -- "$TMP/ag.login"
    [ "$code" = 200 ]
}

ag_get_access() { curl -sS --max-time 30 -b "$TMP/ag.jar" -o "$1" -w '%{http_code}' "${AG_URL}/control/access/list" 2>/dev/null; }
ag_set_access() { # <file>: the body file; prints the status
    curl -sS --max-time 30 -b "$TMP/ag.jar" -H 'Content-Type: application/json' --data-binary "@$1" -o /dev/null \
        -w '%{http_code}' "${AG_URL}/control/access/set" 2>/dev/null
}

ag_binds() { # <proto>: how many adguard rows bind container port 853
    cs_api GET /api/network/ports | pyrun "$BINDS_PY" 853 "$1"
}
host_853() { # sockets listening on :853 on the host (counts only)
    ss -H -lntu 2>/dev/null | awk '{n=split($5,a,":"); if (a[n]=="853") c++} END {print c+0}'
}

AG_READY=""
ag_guard() { # <n> <check>: 0 when the adguard section can run; prints SKIP and returns 1 otherwise
    if [ -z "$AG_READY" ]; then
        if ! cs_api GET /api/apps?installed=true | pyrun 'import json, sys
sys.exit(0 if any(a["id"] == "adguard" and a["state"] == "running" for a in json.load(sys.stdin)["apps"]) else 1)'; then
            AG_READY="adguard is not installed and running"
        elif ! cs_api GET /api/system/schedules | pyrun 'import json, sys
sys.exit(0 if any(s["name"] == "adguard.dot_reconcile" for s in json.load(sys.stdin)) else 1)'; then
            AG_READY="the adguard.dot_reconcile schedule is absent (this build lacks it)"
        elif ! ag_prepare; then
            AG_READY="cannot log in to adguard's web API"
        else
            AG_READY=ok
        fi
    fi
    [ "$AG_READY" = ok ] && return 0
    skip "$1" "$2" "$AG_READY"
    return 1
}

check_f3() {
    local n="adguard.dot.marker" c
    ag_guard F3 "$n" || return
    c="$(cs_api GET "/api/activity?limit=200&action=hook.adguard.fresh" | pyrun "$ACT_PY" hook.adguard.fresh)"
    info "hook.adguard.fresh rows: ${c} (install kind ${AG_KIND})"
    if [ "$AG_KIND" = fresh ]; then
        [ "${c:-0}" -ge 1 ] 2>/dev/null && ok F3 "$n" || bad F3 "$n" "a fresh install wrote no hook.adguard.fresh row" || true
    else
        [ "${c:-0}" = 0 ] && ok F3 "$n" || bad F3 "$n" "an adopted install has ${c} hook.adguard.fresh rows, want 0" || true
    fi
}

check_f4() {
    local n="adguard.dot.empty" reason="" cnt tcp udp
    ag_guard F4 "$n" || return
    [ "$AG_KIND" = fresh ] || { skip F4 "$n" "adopted install: CS never binds 853 on its own"; return; }
    [ "$(ag_get_access "$TMP/ag.access")" = 200 ] || { bad F4 "$n" "cannot read the access list"; return; }
    cnt="$(pyrun "$AGCOUNT_PY" <"$TMP/ag.access")"
    if [ "$cnt" != 0 ]; then
        skip F4 "$n" "allowed_clients holds ${cnt} entries at the start; the gate does not remove existing clients"
        return
    fi
    tcp="$(ag_binds tcp)"
    udp="$(ag_binds udp)"
    [ "$tcp" = 0 ] || reason="${reason}853/tcp is bound while allowed_clients is empty; "
    [ "$udp" = 0 ] || reason="${reason}853/udp is bound while allowed_clients is empty; "
    [ "$(host_853)" = 0 ] || reason="${reason}a host socket listens on 853 while allowed_clients is empty; "
    verdict F4 "$n" "$reason"
}

check_f5() {
    local n="adguard.dot.bind" reason="" cnt job i tcp=0 udp=0 state=""
    ag_guard F5 "$n" || return
    [ "$AG_KIND" = fresh ] || { skip F5 "$n" "adopted install: CS never binds 853 on its own"; return; }
    # the reconcile binds once per fresh install; a later unbind (this gate's own cleanup included) is the
    # operator's choice and is never fought, so a second run on the same install cannot bind again
    cnt="$(pyrun "$BOUNDROWS_PY" "$STATE_DIR" 2>/dev/null)"
    if [ "${cnt:-0}" != 0 ]; then
        skip F5 "$n" "this adguard install was already bound once (${cnt} adguard.dot.bound rows); reinstall adguard with a wiped config to re-run F5"
        return
    fi
    # only a TLS-ready pipeline can bind: dns01_cloudflare with the wildcard issued and adguard attached.
    # Under http-01 (or a pipeline still issuing/attaching) the reconcile never binds, so a bind here is
    # impossible by design, not a defect (docs: certs/adguard_dot.py, the doctor's apps.adguard_dot state).
    state="$(cs_api POST /api/system/doctor | pyrun "$DOTSTATE_PY" 2>/dev/null || true)"
    case "$state" in
        http01) skip F5 "$n" "the certificate challenge is http01, not dns01_cloudflare: the reconcile never binds 853 under an HTTP challenge"; return ;;
        issuing | issue_backoff | tls_pending | count_unknown) skip F5 "$n" "the DoT pipeline is not ready to bind yet (doctor state: ${state})"; return ;;
    esac
    [ "$(ag_get_access "$TMP/ag.access")" = 200 ] || { bad F5 "$n" "cannot read the access list"; return; }
    pyrun "$AGKEEP_PY" "$AG_ACCESS_SAVED" <"$TMP/ag.access" || { bad F5 "$n" "cannot save the access list"; return; }
    cnt="$(pyrun "$AGCOUNT_PY" <"$TMP/ag.access")"
    if [ "$cnt" != 0 ] || [ "$(ag_binds tcp)" != 0 ] || [ "$(ag_binds udp)" != 0 ]; then
        rm -f -- "$AG_ACCESS_SAVED"
        skip F5 "$n" "starts from allowed_clients=${cnt} and existing 853 binds; the gate needs the empty fresh state"
        return
    fi
    pyrun "$AGADD_PY" "$TMP/ag.add" <"$TMP/ag.access" || { bad F5 "$n" "cannot build the access list"; return; }
    : >"$AG_BOUND_MARK"
    [ "$(ag_set_access "$TMP/ag.add")" = 200 ] || reason="${reason}adguard refused the client; "
    rm -f -- "$TMP/ag.add"
    job="$(cs_api POST /api/system/schedules/adguard.dot_reconcile/run | pyrun 'import json, sys
print(json.load(sys.stdin).get("job") or "")' 2>/dev/null)"
    info "dot_reconcile run: job ${job:-none}"
    for i in $(seq 1 60); do # up to 5 minutes: the reconcile binds and redeploys
        tcp="$(ag_binds tcp)"
        udp="$(ag_binds udp)"
        # one row per address family (v4, and v6 on a dual-stack host)
        [ "$tcp" -ge 1 ] 2>/dev/null && [ "$udp" -ge 1 ] 2>/dev/null && break
        sleep 5
    done
    [ "$tcp" -ge 1 ] 2>/dev/null || reason="${reason}853/tcp is not bound once a client exists (rows ${tcp}); "
    [ "$udp" -ge 1 ] 2>/dev/null || reason="${reason}853/udp is not bound once a client exists (rows ${udp}); "
    [ "$(host_853)" -ge 1 ] 2>/dev/null || reason="${reason}no host socket listens on 853; "
    ag_restore || reason="${reason}the previous access list or the 853 binds could not be put back; "
    verdict F5 "$n" "$reason"
}

# Puts back adguard's access list and removes the binds this script made; 0 when both are done.
ag_restore() {
    local rc=0
    if [ -f "$AG_ACCESS_SAVED" ]; then
        if ag_prepare && [ "$(ag_set_access "$AG_ACCESS_SAVED")" = 200 ]; then rm -f -- "$AG_ACCESS_SAVED"; else rc=1; fi
    fi
    if [ -f "$AG_BOUND_MARK" ]; then
        "$CS" network bind adguard 853/tcp --remove --yes >/dev/null 2>&1 </dev/null || true
        "$CS" network bind adguard 853/udp --remove --yes >/dev/null 2>&1 </dev/null || true
        if [ "$(ag_binds tcp)" = 0 ] && [ "$(ag_binds udp)" = 0 ]; then rm -f -- "$AG_BOUND_MARK"; else rc=1; fi
    fi
    return "$rc"
}

cleanup_run() {
    local rc=0
    if [ -f "$AG_ACCESS_SAVED" ] || [ -f "$AG_BOUND_MARK" ]; then
        ag_restore && echo "restored adguard's access list and removed the 853 binds this gate made" || rc=1
    else
        echo "nothing to restore"
    fi
    echo "cleanup finished with status ${rc}"
    return "$rc"
}

run_checks() {
    trap 'ag_restore >/dev/null 2>&1' EXIT # a killed run still puts adguard back
    trap 'exit 130' INT TERM
    case "$SECTION" in forwards | all) check_f1; check_f2 ;; esac
    case "$SECTION" in adguard | all) check_f3; check_f4; check_f5 ;; esac
    if [ "$SKIPPED" -gt 0 ]; then printf '%s/%s passed, %s skipped\n' "$PASSED" "$TOTAL" "$SKIPPED"; else printf '%s/%s passed\n' "$PASSED" "$TOTAL"; fi
    [ $((PASSED + SKIPPED)) -eq "$TOTAL" ]
}

if [ "$(id -u)" != 0 ]; then echo "run this as root on the sandbox VM" >&2; exit 2; fi
PY3="$(command -v python3 2>/dev/null || true)"
[ -n "$PY3" ] || { echo "FAIL prerequisites: python3 not found" >&2; exit 2; }
TMP="$(mktemp -d /tmp/fwdgate.XXXXXX)"
chmod 700 "$TMP"
mkdir -p "$GATE_HOME"
chmod 700 "$GATE_HOME"
trap cleanup EXIT
trap 'exit 130' INT TERM
init_api || { echo "FAIL prerequisites: no local API token" >&2; exit 2; }
if [ "$MODE" = cleanup ]; then
    cleanup_run 2>&1 | (trap '' INT; mask)
    exit "${PIPESTATUS[0]}"
fi
run_checks 2>&1 | (trap '' INT; mask)
exit "${PIPESTATUS[0]}"
