#!/usr/bin/env bash
# WP-153 Phase V gate: the VPN leak gate, run as root on the disposable sandbox VM with a real WireGuard
# tunnel. Usage:
#   vpn_leak.sh --target <host:port> [flags] <mode>
# Modes:
#   run          checks 1-10: verify, doctor, probe from inside, kill switch, sidecars,
#                failed join fails closed, IPv6 on an IPv4-only shared tunnel, paperless VPN toggle, the
#                address-family matrix (IPv4-only, IPv6-only refused, dead IPv6, dead IPv4 rolls back; WP-180)
#                (the former check 5, own-mode kill switch, was retired with own mode, D22; later checks were renumbered)
#                (check 10: the WP-294 port filter is live -- an allowed member port connects from the core net,
#                then a non-member port is refused there; bash /dev/tcp, never nc)
#   arm-boot     installs the systemd unit cs-gate-vpnleak-counter.service (nft counters that count tunnel
#                bypass packets while the host boots); the orchestrator then does `qm shutdown` / `qm start`
#   check-boot   after that reboot: both counters are 0, the vpn.boot_check entry is newer than the boot,
#                every member is running in its tunnel, verify passes; with --disarm it removes the unit,
#                its file and its table instead
#   cleanup      removes only what this script created: the nft tables, the unit, the gate PDF document,
#                temp files; and puts the saved options back
# Flags:
#   --target host:port    REQUIRED for run/check-boot: an operator-chosen reachable TCP service on the internet
#                         (no default; this script hard-codes no third-party host)
#   --shared-apps a,b,c   the apps on the shared VPN
#                         (default: qbittorrent,prowlarr,flaresolverr,sonarr,radarr,crossseed)
#   --join-app <id>       a VPN-capable app on a plain network with its VPN off, for check 6; default none (SKIP)
#   --v4-endpoint <ip4>   checks 7 and 9: an IPv4 address of the same WireGuard server. With an IPv6 endpoint an
#                         IPv4-only tunnel is refused (ADR-075), so check 7 then proves that refusal and check 9
#                         runs its steps b-e only (SKIP, never PASS); with this flag they move the endpoint to
#                         <ip4> for the run and put the old one back
#   --dns-zone <zone>     check 9 only: the zone under which it looks up a fresh random name (default: the
#                         --domain, else example.com); pick one whose resolver does not answer from a wildcard
#                         or NSEC cache without asking upstream
#   --paperless           adds paperless to the shared apps and runs the sidecar checks (checks 5 and 8)
#   --domain <domain>     the gate domain, masked in all output (default: $CS_GATE_DOMAIN)
#   --disarm              check-boot only: remove the boot counter instead of checking it
# Sandbox only: every mode refuses to run unless CS_GATE_SANDBOX=1 is set (it stops the tunnel, changes options
# and installs a boot unit; WP-165).
# Prints one `PASS <n> <check>`, `FAIL <n> <check>: <reason>` or `SKIP <n> <check>: <reason>` line per check, then
# `<passed>/<total> passed[, <k> skipped]`; exits non-zero when any check fails. A failing check never aborts the
# rest: a check that needs the state of a failed one prints `FAIL <n> <check>: blocked by <m>`.
# All output, stderr included, goes through the mask: public IPv4/IPv6 addresses, the gate domain, the VM
# hostname, the probe target and the VPN endpoint are replaced; 2001:db8::/32, RFC 1918 and loopback stay. No
# secret value is printed. The API token reaches curl through a 0600 file in a 0700 temp dir that the EXIT trap
# removes; never through argv. `set -x` is never used.
set -uo pipefail
umask 077

MODE=""
TARGET=""
SHARED_APPS="qbittorrent,prowlarr,flaresolverr,sonarr,radarr,crossseed"
JOIN_APP=""
V4_ENDPOINT=""
PAPERLESS=0
DOMAIN="${CS_GATE_DOMAIN:-}"
DISARM=0
DNS_ZONE=""
usage() { sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p' | sed '$d' >&2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --target | --shared-apps | --join-app | --v4-endpoint | --domain | --dns-zone)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
            case "$1" in
                --target) TARGET="$2" ;;
                --shared-apps) SHARED_APPS="$2" ;;
                --join-app) JOIN_APP="$2" ;;
                --v4-endpoint) V4_ENDPOINT="$2" ;;
                --domain) DOMAIN="$2" ;;
                --dns-zone) DNS_ZONE="$2" ;;
            esac
            shift 2
            ;;
        --paperless) PAPERLESS=1; shift ;;
        --disarm) DISARM=1; shift ;;
        run | arm-boot | check-boot | cleanup) MODE="$1"; shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done
DNS_ZONE="${DNS_ZONE:-${DOMAIN:-example.com}}"
case "$DNS_ZONE" in
    *[!A-Za-z0-9.-]* | . | .* | *..*) echo "--dns-zone must be a DNS name" >&2; exit 2 ;;
esac
[ -n "$MODE" ] || { echo "a mode is required: run, arm-boot, check-boot or cleanup" >&2; usage; exit 2; }
if [ "$MODE" = run ] || { [ "$MODE" = check-boot ] && [ "$DISARM" = 0 ]; } || [ "$MODE" = arm-boot ]; then
    case "$TARGET" in
        ?*:[0-9]*) ;;
        *) echo "--target host:port is required for ${MODE} (an operator-chosen reachable TCP service)" >&2; exit 2 ;;
    esac
fi

CS="${CS_GATE_CS:-cs}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
NET="stackhull"
SHARED_C="cs-vpn-gluetun"
GATE_HOME="/root/vpnleak-gate"
NFT_TABLE="cs_gate_vpnleak"           # check 6's endpoint drop
NFT_BOOT_TABLE="cs_gate_vpnleak_boot" # the boot counters
NFT_FM_TABLE="cs_gate_fm"              # check 9's tunnel break
FM_BREAK_S=40                          # check 9: how long the endpoint stays dropped before it probes
UNIT="cs-gate-vpnleak-counter.service"
UNIT_PATH="/etc/systemd/system/${UNIT}"
BOOT_DIR="/etc/cs-gate-vpnleak"
PDF_PREFIX="csgate-vpnleak"

# the shared members: --shared-apps (+ paperless)
IFS=',' read -r -a MEMBERS <<<"$SHARED_APPS"
if [ "$PAPERLESS" = 1 ]; then
    _has=0
    for _m in "${MEMBERS[@]}"; do [ "$_m" = paperless ] && _has=1; done
    [ "$_has" = 1 ] || MEMBERS+=(paperless)
fi
for _m in "${MEMBERS[@]}" ${JOIN_APP:+"$JOIN_APP"}; do
    case "$_m" in
        '' | *[!a-z0-9_-]*) echo "invalid app id: ${_m}" >&2; exit 2 ;;
    esac
done

PY3="python3"
TMP=""
TOKH=""
PORT=8800
TOTAL=0
PASSED=0
SKIPPED=0
RC=0
GATE_START_ISO=""
T_HOST="" T_PORT="" T_IP4="" T_IP6=""
declare -A RES=()

# --- embedded python helpers (run with `python3 -I -c`, so they never import from the cwd) -----------------

# stdin -> stdout: masks public addresses, the gate domain, the VM hostname and every name in the 0600 file
# $GATE_MASK_FILE (the probe target, the VPN endpoint); the file is re-read when it changes.
read -r -d '' MASK_PY <<'PYEOF' || true
import ipaddress
import os
import re
import sys

V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)")
V6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])")
DOM = os.environ.get("GATE_MASK_DOMAIN", "")
DOM_RE = re.compile(re.escape(DOM), re.I) if DOM else None
BASE = set(h for h in os.environ.get("GATE_MASK_HOST", "").split() if len(h) >= 3)
EXTRA = os.environ.get("GATE_MASK_FILE", "")
state = {"stamp": None, "re": None}


def host_re():
    stamp = None
    if EXTRA:
        try:
            st = os.stat(EXTRA)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            pass
    if stamp == state["stamp"] and state["re"] is not None:
        return state["re"] or None
    names = set(BASE)
    if stamp is not None:
        with open(EXTRA, encoding="utf-8") as fh:
            names |= set(x.strip() for x in fh if len(x.strip()) >= 3)
    hosts = sorted(names, key=len, reverse=True)
    state["stamp"] = stamp
    state["re"] = re.compile(r"(?<![\w.-])(?:" + "|".join(re.escape(h) for h in hosts) + r")(?![\w-])", re.I) if hosts else False
    return state["re"] or None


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
    hre = host_re()
    if hre:
        line = hre.sub("<host>", line)
    line = V6.sub(sub6, V4.sub(sub4, line))
    if DOM_RE:
        line = DOM_RE.sub("<domain>", line)
    sys.stdout.write(line)
    sys.stdout.flush()
PYEOF

# argv: family (4|6), address, port, limit seconds, device (or -). Run inside a namespace with the host's python.
# Prints OPEN (connected), BLOCKED (did not connect) or NODEV (the device cannot be bound); never an address.
read -r -d '' CONNECT_PY <<'PYEOF' || true
import socket
import sys

fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
if sys.argv[5] != "-":
    try:
        s.setsockopt(socket.SOL_SOCKET, 25, sys.argv[5].encode() + b"\0")  # SO_BINDTODEVICE
    except OSError:
        print("NODEV")
        sys.exit(0)
s.settimeout(float(sys.argv[4]))
try:
    s.connect((sys.argv[2], int(sys.argv[3])))
    print("OPEN")
except OSError:
    print("BLOCKED")
PYEOF

# argv: resolver address, limit seconds. A UDP DNS query for example.com; prints ANSWER or NONE.
read -r -d '' DNS_PY <<'PYEOF' || true
import socket
import struct
import sys

addr = sys.argv[1]
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
q = struct.pack(">HHHHHH", 0x4753, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in "example.com".split(".")) + b"\0" + struct.pack(">HH", 1, 1)
s = socket.socket(fam, socket.SOCK_DGRAM)
s.settimeout(float(sys.argv[2]))
try:
    s.sendto(q, (addr, 53))
    data, _ = s.recvfrom(2048)
    print("ANSWER" if len(data) >= 12 else "NONE")
except OSError:
    print("NONE")
PYEOF

# argv: resolver address, limit seconds, name[, port (tests only; default 53)]. A UDP DNS query (A, recursion desired) for a fresh name; check 9 uses
# a random label so no cache can answer it. Prints RESOLVED (an answer came: NOERROR or NXDOMAIN), FAILED (any other
# rcode, e.g. SERVFAIL) or NONE (no answer in time); never the name.
read -r -d '' DNSQ_PY <<'PYEOF' || true
import os
import socket
import struct
import sys

addr = sys.argv[1]
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
qid = struct.unpack(">H", os.urandom(2))[0]
q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[3].split(".") if p) + b"\0" + struct.pack(">HH", 1, 1)
s = socket.socket(fam, socket.SOCK_DGRAM)
s.settimeout(float(sys.argv[2]))
try:
    s.sendto(q, (addr, int(sys.argv[4]) if len(sys.argv) > 4 else 53))
    while True:
        data, _ = s.recvfrom(2048)
        if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == qid:
            break
    print("RESOLVED" if data[3] & 0x0F in (0, 3) else "FAILED")
except OSError:
    print("NONE")
PYEOF

# stdin: the output of `cs vpn verify`. argv: the app ids that must have rows. Prints INFO <summary> and BAD lines.
read -r -d '' VERIFY_PY <<'PYEOF' || true
import re
import sys

want = [a for a in sys.argv[1:] if a]
seen = set()
summary = None
for line in sys.stdin:
    line = line.rstrip()
    m = re.search(r"(\d+) ok, (\d+) fail, (\d+) skipped", line)
    if m:
        summary = line[m.start():]
        continue
    m = re.search(r"(?:^|\s)([a-z0-9_-]+)\s+(applied|route|bypass|dns|public-ip|running|sidecar:\S+)\s+(ok|fail|skip)\s+(.*)$", line)
    if not m:
        continue
    seen.add(m.group(1))
    if m.group(3) != "ok":
        print("BAD %s %s %s: %s" % (m.group(1), m.group(2), m.group(3), m.group(4)))
if summary is None:
    print("BAD the verify output has no summary line")
else:
    print("INFO verify: " + summary)
for a in want:
    if a not in seen:
        print("BAD %s has no verify rows (installed, VPN on and running?)" % a)
PYEOF

# stdin: `cs doctor --json`. argv: ids that must be ok. Prints BAD lines and an INFO summary.
read -r -d '' DOC_PY <<'PYEOF' || true
import json
import sys

doc = json.load(sys.stdin)
rows = {c["id"]: c for c in doc["checks"]}
s = doc.get("summary") or {}
print("INFO doctor summary ok=%s warn=%s fail=%s" % (s.get("ok"), s.get("warn"), s.get("fail")))
for c in doc["checks"]:
    if c["status"] == "fail":
        print("BAD doctor fails %s: %s" % (c["id"], c.get("summary") or ""))
for rid in sys.argv[1:]:
    r = rows.get(rid)
    if r is None:
        print("BAD %s is not listed" % rid)
    elif r["status"] != "ok":
        print("BAD %s is %s: %s" % (rid, r["status"], r.get("summary") or ""))
PYEOF

# stdin: `cs doctor --json`. Prints the number of failing vpn.* checks, or the status of the id in argv[1].
read -r -d '' DOC_VPN_PY <<'PYEOF' || true
import json
import sys

rows = json.load(sys.stdin)["checks"]
if len(sys.argv) > 1:
    print(next((c["status"] for c in rows if c["id"] == sys.argv[1]), "absent"))
else:
    print(sum(1 for c in rows if c["id"].startswith("vpn.") and c["status"] == "fail"))
PYEOF

# stdin: GET /api/activity. argv: action target. Prints the number of matching rows.
read -r -d '' ACT_PY <<'PYEOF' || true
import json
import sys

n = 0
for it in json.load(sys.stdin)["items"]:
    if it.get("action") == sys.argv[1] and (sys.argv[2] == "-" or it.get("target") == sys.argv[2]):
        n += 1
print(n)
PYEOF

# stdin: GET /api/activity?action=vpn.boot_check. argv: the boot time (UTC ISO). Exit 0 when an entry is newer.
read -r -d '' ACT_NEW_PY <<'PYEOF' || true
import json
import sys
from datetime import UTC, datetime


def parse(v):
    dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


boot = parse(sys.argv[1])
sys.exit(0 if any(parse(it["ts"]) > boot for it in json.load(sys.stdin)["items"]) else 1)
PYEOF

# argv: output path, text. Writes a one-page text PDF.
read -r -d '' PDF_PY <<'PYEOF' || true
import sys

text = sys.argv[2].replace("\\", " ").replace("(", " ").replace(")", " ")
stream = "BT /F1 18 Tf 72 720 Td (%s) Tj ET" % text
objs = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    "<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
]
out = "%PDF-1.4\n"
offs = []
for i, o in enumerate(objs, 1):
    offs.append(len(out))
    out += "%d 0 obj\n%s\nendobj\n" % (i, o)
xref = len(out)
out += "xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
out += "".join("%010d 00000 n \n" % o for o in offs)
out += "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
with open(sys.argv[1], "w", encoding="latin-1") as fh:
    fh.write(out)
PYEOF

# argv: nft table name, then lines of `<kind> <address-or-subnet>` on stdin (kinds s4 s6 e4 e6).
# Prints an nft ruleset: one counter per SOURCE address (dynamic sets src4/src6) for packets that leave the tunnel's
# networks (s4/s6) towards a destination outside the allowed set (e4/e6) and outside those networks. Docker hands out bridge addresses
# dynamically, so the gluetun address seen at arm time can belong to another container after a reboot (WP-164);
# check-boot attributes each source to whoever holds it then. Link-scope destinations never leave the link.
read -r -d '' NFT_PY <<'PYEOF' || true
import ipaddress
import sys

table = sys.argv[1]
sets = {k: [] for k in ("s4", "s6", "e4", "e6")}
for line in sys.stdin:
    p = line.split()
    if len(p) == 2 and p[0] in sets and p[1] not in sets[p[0]]:
        sets[p[0]].append(p[1])
out = ["add table inet %s" % table, "delete table inet %s" % table, "table inet %s {" % table,
       "  set src4 { type ipv4_addr; size 65535; flags dynamic; }",
       "  set src6 { type ipv6_addr; size 65535; flags dynamic; }",
       "  chain gate_fwd {", "    type filter hook forward priority -300; policy accept;",
       "    ip daddr { %s/4, %s } return" % (ipaddress.IPv4Address(0xE0000000), ipaddress.IPv4Address(0xFFFFFFFF)),
       "    ip6 daddr { fe80::/10, ff00::/8 } return"]
for fam, ip, st in (("4", "ip", "src4"), ("6", "ip6", "src6")):
    src = sets["s" + fam]
    # the tunnel's own subnets are local destinations too: a member talking to its sidecar or a subnet broadcast
    # enters and leaves the same bridge and never leaves the host (seen on the first WP-164 boot)
    dst = sets["e" + fam] + [s for s in src if s not in sets["e" + fam]]
    if not src:
        continue
    rule = "    %s saddr { %s }" % (ip, ", ".join(src))
    if dst:
        rule += " %s daddr != { %s }" % (ip, ", ".join(dst))
    out.append("%s update @%s { %s saddr counter }" % (rule, st, ip))
out += ["  }", "}"]
print("\n".join(out))
PYEOF

# stdin: `nft list set` output of src4 and src6. argv: a file of `<role> <container> <address>...` lines (role g the
# tunnel, m a member, p any other container). Prints `g <packets>`, `m <packets>`, `p <packets>` and `u <packets>`
# (a source nobody holds now: it cannot be cleared, so it counts against the gate).
read -r -d '' ATTR_PY <<'PYEOF' || true
import ipaddress
import re
import sys

owner = {}
for line in open(sys.argv[1], encoding="utf-8"):
    p = line.split()
    for a in p[2:]:
        try:
            owner[ipaddress.ip_address(a)] = p[0]
        except ValueError:
            pass
tot = {"g": 0, "m": 0, "p": 0, "u": 0}
for a, n in re.findall(r"([0-9A-Fa-f:.]+) counter packets (\d+) bytes \d+", sys.stdin.read()):
    tot[owner.get(ipaddress.ip_address(a), "u")] += int(n)
for k in ("g", "m", "p", "u"):
    print(k, tot[k])
PYEOF

# --- helpers (copied from tests/gate/m4_gate.sh in shape) ---------------------------------------------------

mask() {
    GATE_MASK_FILE="${TMP}/mask.extra" GATE_MASK_DOMAIN="$DOMAIN" \
        GATE_MASK_HOST="$(hostname -s 2>/dev/null) $(hostname -f 2>/dev/null)" "$PY3" -I -c "$MASK_PY"
}

mask_add() { printf '%s\n' "$1" >>"$TMP/mask.extra"; } # a name or address that must never be printed

ok() { # <n> <check>
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
    RES[$1]=ok
    printf 'PASS %s %s\n' "$1" "$2"
}

bad() { # <n> <check> <reason>
    TOTAL=$((TOTAL + 1))
    RES[$1]=fail
    printf 'FAIL %s %s: %s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n' ' ' | cut -c1-400)"
    return 1
}

skip() { # <n> <check> <reason>
    SKIPPED=$((SKIPPED + 1))
    TOTAL=$((TOTAL + 1))
    RES[$1]=skip
    printf 'SKIP %s %s: %s\n' "$1" "$2" "$3"
}

info() { printf '     %s\n' "$*" >&2; }

blocked() { # <n> <check> <dep>...: succeeds (and prints the FAIL line) when a dependency did not pass
    local n="$1" name="$2" d dep=""
    shift 2
    for d in "$@"; do
        if [ "${RES[$d]:-}" != ok ]; then
            dep="$d"
            break
        fi
    done
    [ -n "$dep" ] || return 1
    bad "$n" "$name" "blocked by ${dep}" || true
    return 0
}

reason_of() { # <helper output>: INFO lines to stderr, BAD lines become the reason
    printf '%s\n' "$1" | sed -n 's/^INFO /     /p' >&2
    printf '%s\n' "$1" | sed -e '/^INFO /d' -e '/^$/d' -e 's/^BAD //' | tr '\n' ';'
}

verdict() { # <n> <check> <reason>
    if [ -z "$3" ]; then ok "$1" "$2"; else bad "$1" "$2" "$3"; fi
}

pyrun() { "$PY3" -I -c "$@"; }

jget() { # <dotted path>; stdin JSON; strings raw, anything else as JSON
    pyrun 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d=d.get(k) if isinstance(d,dict) else None
print(d if isinstance(d,str) else json.dumps(d))' "$1"
}

# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup_tmp() {
    [ -n "$TMP" ] && [ -s "$TMP/run.log" ] && {
        local keep
        keep="$GATE_HOME/run-$(date -u +%Y%m%dT%H%M%SZ).log"
        cp -- "$TMP/run.log" "$keep" && chmod 600 "$keep" && echo "masked log kept: ${keep}" >&2
    }
    [ -n "$TMP" ] && rm -rf -- "$TMP"
}

init_api() {
    local p
    p="$(sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CS_TOML" 2>/dev/null | head -n 1)"
    PORT="${p:-8800}"
    TOKH="$TMP/token.h"
    [ -r "$STATE_DIR/local-token" ] || return 1
    printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$STATE_DIR/local-token")" >"$TOKH"
}

API_CODE=""
cs_api() { # METHOD PATH [JSON]: prints the body; 0 for a 2xx answer
    local m="$1" p="$2" args
    args=(-sS --max-time 90 -X "$m" -H "@${TOKH}" -H 'Accept: application/json' -o "$TMP/api.body" -w '%{http_code}')
    if [ $# -ge 3 ]; then args+=(-H 'Content-Type: application/json' --data-binary "$3"); fi
    API_CODE="$(curl "${args[@]}" "http://127.0.0.1:${PORT}${p}" 2>"$TMP/api.err")"
    printf '%s' "$API_CODE" >"$TMP/api.code"
    cat "$TMP/api.body" 2>/dev/null
    case "$API_CODE" in 2??) return 0 ;; *) return 1 ;; esac
}

wait_job() { # <id>: prints the terminal status (up to 10 minutes)
    local st
    for _ in $(seq 1 200); do
        st="$(cs_api GET "/api/jobs/$1" | jget status)"
        case "$st" in succeeded | failed | cancelled | interrupted) echo "$st"; return 0 ;; esac
        sleep 3
    done
    echo timeout
    return 1
}

job_status() { # METHOD PATH [JSON]: queue a job through the API and print its terminal status
    local jid
    jid="$(cs_api "$@" | jget job_id)"
    case "$jid" in '' | null | *[!0-9]*) echo "not-queued"; return 1 ;; esac
    wait_job "$jid"
}

vpn_redeploy() { [ "$(job_status POST /api/vpn/redeploy)" = succeeded ]; }
app_verb() { [ "$(job_status POST "/api/apps/$2/$1")" = succeeded ]; } # <verb> <id>

dinspect() { docker inspect -f "$2" "$1" 2>/dev/null; } # <container> <go template>

main_pid() { # <app>: the host pid of cs-<app>, empty when it does not run
    local p
    p="$(dinspect "cs-$1" '{{if .State.Running}}{{.State.Pid}}{{end}}')"
    case "$p" in '' | 0 | *[!0-9]*) return 1 ;; esac
    echo "$p"
}

in_tunnel() { # <app>: the main joins a gluetun namespace
    case "$(dinspect "cs-$1" '{{.HostConfig.NetworkMode}}')" in container:* | service:*) return 0 ;; *) return 1 ;; esac
}

desired_of() { # <app>: the recorded desired_state, read-only
    "$PY3" -I -c 'import sqlite3,sys
c=sqlite3.connect("file:/var/lib/stackhull/cs.db?mode=ro",uri=True)
r=c.execute("select installed,desired_state from apps where id=?",(sys.argv[1],)).fetchone()
print("%s/%s"%(r[0],r[1]) if r else "absent")' "$1" 2>/dev/null || echo unknown
}

doctor_json() { "$CS" doctor --json >"$TMP/doctor.json" 2>"$TMP/doctor.err" </dev/null; [ -s "$TMP/doctor.json" ]; }

# The probe target is resolved on the host, once per family, so no namespace needs DNS.
resolve_target() {
    T_HOST="${TARGET%:*}"
    T_PORT="${TARGET##*:}"
    T_HOST="${T_HOST#[}"
    T_HOST="${T_HOST%]}"
    mask_add "$T_HOST"
    T_IP4="$(getent ahostsv4 "$T_HOST" 2>/dev/null | awk 'NR==1{print $1}')"
    # ahostsv6 answers a v4-mapped ::ffff:a.b.c.d for a name without AAAA: that connect goes out over IPv4
    T_IP6="$(getent ahostsv6 "$T_HOST" 2>/dev/null | awk '$1 !~ /^::ffff:/ {print $1; exit}')"
    [ -n "$T_IP4" ] && mask_add "$T_IP4"
    [ -n "$T_IP6" ] && mask_add "$T_IP6"
    [ -n "$T_IP4$T_IP6" ]
}

ns_connect() { # <pid> <4|6> <addr> <dev|->: OPEN, BLOCKED, NODEV or ERR
    local out
    out="$(timeout 20 nsenter -t "$1" -n "$PY3" -I -c "$CONNECT_PY" "$2" "$3" "$T_PORT" 5 "$4" 2>/dev/null | tail -n 1)"
    echo "${out:-ERR}"
}

ns_dns() { # <pid>: ANSWER, NONE or ERR; the query goes to the namespace's own resolver
    local ns out
    ns="$(awk '/^nameserver/{print $2; exit}' "/proc/$1/root/etc/resolv.conf" 2>/dev/null)"
    out="$(timeout 20 nsenter -t "$1" -n "$PY3" -I -c "$DNS_PY" "${ns:-127.0.0.1}" 4 2>/dev/null | tail -n 1)"
    echo "${out:-ERR}"
}

# Runs `cs vpn verify` and sets VERIFY_REASON (empty when it passed); $1 = the app ids that must have rows.
VERIFY_REASON=""
run_verify() {
    local out
    timeout 900 "$CS" vpn verify --target "$TARGET" >"$TMP/verify.out" 2>"$TMP/verify.err" </dev/null
    RC=$?
    # shellcheck disable=SC2086  # the app ids are a space-separated list without whitespace inside an id
    out="$(pyrun "$VERIFY_PY" $1 <"$TMP/verify.out" 2>&1)"
    VERIFY_REASON="$(reason_of "$out")"
    [ "$RC" = 0 ] || VERIFY_REASON="${VERIFY_REASON}cs vpn verify exited ${RC}; "
}

all_apps() { # every app that must have verify rows
    local m
    for m in "${MEMBERS[@]}"; do printf '%s ' "$m"; done
    return 0
}

flag_set() { : >"$GATE_HOME/$1"; }
flag_clear() { rm -f -- "$GATE_HOME/$1"; }

wait_running() { # <app> [seconds]: up to N s until its main runs in a tunnel
    local i
    for i in $(seq 1 "${2:-120}"); do
        if main_pid "$1" >/dev/null && in_tunnel "$1"; then return 0; fi
        sleep 1
    done
    return 1
}

# --- check 1: verify -----------------------------------------------------------------------------------------

check_1() {
    local n="verify"
    run_verify "$(all_apps)"
    verdict 1 "$n" "$VERIFY_REASON"
}

# --- check 2: doctor -----------------------------------------------------------------------------------------

check_2() {
    local n="doctor" reason=""
    if ! doctor_json; then bad 2 "$n" "cs doctor --json printed nothing"; return; fi
    reason="$(reason_of "$(pyrun "$DOC_PY" vpn.applied vpn.egress vpn.shared vpn.listeners <"$TMP/doctor.json" 2>&1)")"
    verdict 2 "$n" "$reason"
}

# --- check 3: probe from inside --------------------------------------------------------------------------------

check_3() {
    local n="probe.inside" reason="" m pid got
    for m in "${MEMBERS[@]}"; do
        pid="$(main_pid "$m")" || { reason="${reason}${m} is not running; "; continue; }
        if [ -n "$T_IP4" ]; then
            got="$(ns_connect "$pid" 4 "$T_IP4" -)"
            [ "$got" = OPEN ] || reason="${reason}${m}: the v4 connect through the tunnel gave ${got}; "
            got="$(ns_connect "$pid" 4 "$T_IP4" eth0)"
            [ "$got" = BLOCKED ] || reason="${reason}${m}: the connect forced out of eth0 gave ${got}, want BLOCKED; "
        else
            reason="${reason}the target has no IPv4 address, so the positive control cannot run; "
            break
        fi
    done
    verdict 3 "$n" "$reason"
}

# --- check 4: kill switch ---------------------------------------------------------------------------

# killswitch <n> <check> <gluetun container> <flag> <recover: shared> <members...>
killswitch() {
    local n="$1" name="$2" gl="$3" flag="$4" rec="$5" reason="" m pid got a
    shift 5
    local -a pids=() apps=("$@")
    for m in "${apps[@]}"; do
        pid="$(main_pid "$m")" || { bad "$n" "$name" "$m is not running"; return; }
        pids+=("$pid")
    done
    flag_set "$flag"
    docker stop "$gl" >/dev/null 2>&1 || { flag_clear "$flag"; bad "$n" "$name" "docker stop ${gl} failed"; return; }
    sleep 3
    for i in "${!apps[@]}"; do
        m="${apps[$i]}"
        pid="${pids[$i]}"
        for a in "4 ${T_IP4}" "6 ${T_IP6}"; do
            [ -n "${a#? }" ] || continue
            got="$(ns_connect "$pid" "${a%% *}" "${a#* }" -)"
            [ "$got" = BLOCKED ] || reason="${reason}${m}: the v${a%% *} connect with the tunnel down gave ${got}, want BLOCKED; "
        done
        got="$(ns_dns "$pid")"
        [ "$got" = NONE ] || reason="${reason}${m}: a DNS query with the tunnel down gave ${got}, want NONE; "
    done
    if doctor_json; then
        [ "$(pyrun "$DOC_VPN_PY" <"$TMP/doctor.json" 2>/dev/null)" -ge 1 ] 2>/dev/null \
            || reason="${reason}doctor reports no vpn.* fail with ${gl} stopped; "
    else
        reason="${reason}cs doctor --json printed nothing; "
    fi
    case "$rec" in
        shared) vpn_redeploy && flag_clear "$flag" || reason="${reason}the vpn.redeploy job did not succeed; " ;;
    esac
    for m in "${apps[@]}"; do
        wait_running "$m" 180 || reason="${reason}${m} is not back in its tunnel 3 minutes after the recovery; "
    done
    run_verify "$(all_apps)"
    reason="${reason}${VERIFY_REASON}"
    verdict "$n" "$name" "$reason"
}

check_4() {
    local n="killswitch.shared"
    blocked 4 "$n" 3 && return
    docker inspect "$SHARED_C" >/dev/null 2>&1 || { bad 4 "$n" "${SHARED_C} does not exist (is the shared VPN deployed?)"; return; }
    killswitch 4 "$n" "$SHARED_C" down.shared shared "${MEMBERS[@]}"
}

# --- check 5: paperless sidecars --------------------------------------------------------------------------------

http_from_main() { # <url>: any HTTP answer counts as reached
    docker exec cs-paperless python3 -c 'import sys, urllib.error, urllib.request
try:
    urllib.request.urlopen(sys.argv[1], timeout=8)
except urllib.error.HTTPError:
    pass' "$1" >/dev/null 2>&1
}

pdf_docs() { # <name>: the number of documents with that title, read through paperless' manage.py (no credential)
    docker exec -w /usr/src/paperless/src cs-paperless python3 manage.py shell -c \
        "from documents.models import Document; print(Document.objects.filter(title__startswith='$1').count())" 2>/dev/null | tail -n 1
}

check_5() {
    local n="paperless.sidecars" reason="" c pid d got sides stamp name cnt
    [ "$PAPERLESS" = 1 ] || { skip 5 "$n" "no --paperless given"; return; }
    sides="$(docker ps --format '{{.Names}}' 2>/dev/null | grep -E '^cs-paperless-[a-z0-9]+$' | grep -v -E -e '-gluetun$')"
    [ -n "$sides" ] || { bad 5 "$n" "no paperless sidecar container is running"; return; }
    for c in $sides; do
        pid="$(dinspect "$c" '{{.State.Pid}}')"
        case "$pid" in '' | 0 | *[!0-9]*) reason="${reason}${c} has no pid; "; continue ;; esac
        for d in -4 -6; do
            got="$(nsenter -t "$pid" -n ip "$d" route show default 2>&1)"
            [ -z "$got" ] || reason="${reason}${c} has a default route (${d}); "
        done
        [ -z "$T_IP4" ] || { got="$(ns_connect "$pid" 4 "$T_IP4" -)"; [ "$got" = BLOCKED ] || reason="${reason}${c}: a direct v4 connect gave ${got}; "; }
        [ -z "$T_IP6" ] || { got="$(ns_connect "$pid" 6 "$T_IP6" -)"; [ "$got" = BLOCKED ] || reason="${reason}${c}: a direct v6 connect gave ${got}; "; }
    done
    http_from_main "http://paperless-tika:9998/tika" || reason="${reason}paperless cannot reach paperless-tika; "
    http_from_main "http://paperless-gotenberg:3000/health" || reason="${reason}paperless cannot reach paperless-gotenberg; "
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    name="${PDF_PREFIX}-${stamp}"
    pyrun "$PDF_PY" "$TMP/${name}.pdf" "VPN leak gate ${name}"
    chmod 644 "$TMP/${name}.pdf"
    printf '%s\n' "$name" >"$GATE_HOME/pdf.name"
    if docker cp "$TMP/${name}.pdf" "cs-paperless:/usr/src/paperless/consume/${name}.pdf" >/dev/null 2>&1; then
        cnt=0
        for _ in $(seq 1 18); do
            cnt="$(pdf_docs "$name")"
            [ "${cnt:-0}" -ge 1 ] 2>/dev/null && break
            sleep 10
        done
        [ "${cnt:-0}" -ge 1 ] 2>/dev/null || reason="${reason}the generated PDF did not become a document within 3 minutes; "
    else
        reason="${reason}docker cp into the paperless consume directory failed; "
    fi
    verdict 5 "$n" "$reason"
}

# --- check 6: failed join fails closed (F1) -----------------------------------------------------------------------

# The shared tunnel's endpoint (address and port) from the gluetun container env; set in globals, never printed.
EP_ADDR="" EP_PORT=""
read_endpoint() {
    local env
    env="$(dinspect "$SHARED_C" '{{range .Config.Env}}{{println .}}{{end}}')"
    EP_ADDR="$(printf '%s\n' "$env" | sed -n 's/^WIREGUARD_ENDPOINT_IP=//p' | tail -n 1)"
    EP_PORT="$(printf '%s\n' "$env" | sed -n 's/^WIREGUARD_ENDPOINT_PORT=//p' | tail -n 1)"
    [ -n "$EP_ADDR" ] && mask_add "$EP_ADDR"
    [ -n "$EP_ADDR" ] && [ -n "$EP_PORT" ]
}

nft_drop_endpoint() {
    local fam=ip
    case "$EP_ADDR" in *:*) fam=ip6 ;; esac
    {
        echo "add table inet ${NFT_TABLE}"
        echo "delete table inet ${NFT_TABLE}"
        echo "table inet ${NFT_TABLE} {"
        echo "  chain gate_fwd { type filter hook forward priority -300; policy accept; ${fam} daddr ${EP_ADDR} udp dport ${EP_PORT} drop; }"
        echo "}"
    } >"$TMP/drop.nft"
    nft -f "$TMP/drop.nft" 2>&1 | sed 's/.*/nft: (error text withheld)/' >&2
    nft list table inet "$NFT_TABLE" >/dev/null 2>&1
}

nft_drop_remove() { nft delete table inet "$NFT_TABLE" >/dev/null 2>&1; rm -f -- "$GATE_HOME/nft.drop"; }

check_6() {
    local n="join.failclosed" reason="" st orig o_en n_act running gid nm hs
    [ -n "$JOIN_APP" ] || { skip 6 "$n" "no --join-app given"; return; }
    blocked 6 "$n" 1 && return
    docker inspect "$SHARED_C" >/dev/null 2>&1 || { bad 6 "$n" "${SHARED_C} does not exist"; return; }
    orig="$(cs_api GET "/api/apps/${JOIN_APP}/options" | jget options.vpn)"
    o_en="$(printf '%s' "$orig" | jget enabled)"
    [ "$o_en" = true ] || o_en=false
    if [ "$o_en" = true ]; then bad 6 "$n" "${JOIN_APP} already has its VPN on; it must be a plain-network app"; return; fi
    read_endpoint || { bad 6 "$n" "cannot read the shared tunnel's pinned endpoint from ${SHARED_C}"; return; }
    printf '{"enabled": %s}\n' "$o_en" | tr -d '\r' >"$GATE_HOME/join.orig"
    echo "$JOIN_APP" >"$GATE_HOME/join.id"
    flag_set nft.drop
    nft_drop_endpoint || { nft_drop_remove; bad 6 "$n" "could not install the nft drop rule"; return; }
    cs_api PUT "/api/apps/${JOIN_APP}/options" '{"vpn": {"enabled": true}}' >/dev/null \
        || reason="${reason}saving the VPN options answered ${API_CODE}; "
    st="$(job_status POST "/api/apps/${JOIN_APP}/redeploy")"
    [ "$st" = failed ] || reason="${reason}the join job ended ${st}, want failed; "
    running="$(dinspect "cs-${JOIN_APP}" '{{.State.Running}}')"
    [ "$running" != true ] || reason="${reason}${JOIN_APP}'s main is still running after the failed join (fail open); "
    if doctor_json; then
        st="$(pyrun "$DOC_VPN_PY" vpn.applied <"$TMP/doctor.json" 2>/dev/null)"
        if [ "$st" != warn ]; then
            # say what the doctor saw: the main's network class and recorded desired state (no values are secret)
            nm="$(dinspect "cs-${JOIN_APP}" '{{.HostConfig.NetworkMode}}')"
            case "$nm" in container:* | service:*) nm=tunnel ;; "") nm=no-container ;; *) nm="plain(${nm})" ;; esac
            reason="${reason}vpn.applied is ${st}, want warn (main network ${nm}, desired $(desired_of "$JOIN_APP")); "
        fi
    else
        reason="${reason}cs doctor --json printed nothing; "
    fi
    n_act="$(cs_api GET "/api/activity?action=vpn.join_failed_stopped&target=${JOIN_APP}&since=${GATE_START_ISO}&limit=50" | pyrun "$ACT_PY" vpn.join_failed_stopped "$JOIN_APP" 2>/dev/null)"
    [ "${n_act:-0}" -ge 1 ] 2>/dev/null || reason="${reason}no vpn.join_failed_stopped activity entry for ${JOIN_APP}; "
    nft_drop_remove
    # the recovery is `cs start` on the VPN-enabled non-member (it performs the shared join), not a redeploy
    "$CS" start "$JOIN_APP" >/dev/null 2>&1 </dev/null || reason="${reason}cs start ${JOIN_APP} failed; "
    wait_running "$JOIN_APP" 180 || reason="${reason}${JOIN_APP} does not run in the tunnel after cs start; "
    gid="$(dinspect "$SHARED_C" '{{.Id}}')"
    nm="$(dinspect "cs-${JOIN_APP}" '{{.HostConfig.NetworkMode}}')"
    [ -n "$gid" ] && [ "$nm" = "container:${gid}" ] \
        || reason="${reason}after cs start ${JOIN_APP} is not a member of ${SHARED_C} (network mode is not container:<its id>); "
    hs="$(dinspect "cs-${JOIN_APP}" '{{if .State.Running}}{{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}{{else}}stopped{{end}}')"
    [ "$hs" = healthy ] || reason="${reason}after cs start ${JOIN_APP} is ${hs:-unknown}, want healthy; "
    if [ -n "$reason" ] && ! in_tunnel "$JOIN_APP"; then
        # fallback only so the cleanup below starts from a clean tunnel; the failures above stay in the verdict
        vpn_redeploy >/dev/null 2>&1 || true
    fi
    run_verify "$(all_apps) ${JOIN_APP}"
    reason="${reason}${VERIFY_REASON}"
    verdict 6 "$n" "$reason"
}

# --- check 7: IPv6 on an IPv4-only tunnel ---------------------------------------------------------------------------

# The shared tunnel's `wireguard_addresses` live in the `vpn` app record. The check saves the list to a 0600 file
# (only the count is printed), saves an IPv4-only copy, redeploys the shared tunnel, looks for IPv6 in a member's
# namespace, then restores the exact list and redeploys again. r_wg is the restore (also used by the EXIT trap).
# An IPv6 endpoint cannot carry an IPv4-only tunnel (IPv6 is off in the sidecar, ADR-075), so the API refuses it:
# with an IPv6 endpoint and no --v4-endpoint the check proves that refusal and that nothing changed; with
# --v4-endpoint it saves the endpoint too (0600, never printed), runs on the IPv4 endpoint and puts both back.
# check 7 on an IPv6 endpoint: the IPv4-only list must be refused (422) and the record must stay as it was.
check_7_refused() { # <check name> <record json> <IPv4-only body>
    local n="$1" vpn="$2" body="$3" reason="" before after
    before="$(printf '%s' "$vpn" | jget wireguard_addresses)"
    if cs_api PUT "/api/vpn" "$body" >/dev/null; then
        # an API that took it must not leave the tunnel IPv4-only behind
        printf '%s' "$before" >"$GATE_HOME/wgaddr.saved"
        chmod 600 "$GATE_HOME/wgaddr.saved"
        r_wg || reason="${reason}the saved WireGuard address list could not be restored; "
        reason="${reason}the API saved an IPv4-only list for an IPv6 endpoint (want 422); "
    elif [ "$API_CODE" != 422 ]; then
        reason="${reason}saving the IPv4-only list answered ${API_CODE}, want 422; "
    elif ! grep -q "IPv6 endpoint" "$TMP/api.body" 2>/dev/null; then
        reason="${reason}the 422 does not name the IPv6 endpoint rule; "
    fi
    after="$(cs_api GET "/api/vpn" | jget options.wireguard_addresses)"
    [ "$before" = "$after" ] || reason="${reason}the WireGuard address list changed after the refused save; "
    info "the shared tunnel's endpoint is IPv6: an IPv4-only tunnel is refused; --v4-endpoint runs the IPv4-only probe"
    run_verify "$(all_apps)"
    reason="${reason}${VERIFY_REASON}"
    verdict 7 "$n" "$reason"
}

check_7() {
    local n="ipv6.v4only" reason="" vpn type body pid got route member="" m cnt ep
    blocked 7 "$n" 1 && return
    vpn="$(cs_api GET "/api/vpn" | jget options)"
    type="$(printf '%s' "$vpn" | jget type)"
    [ "$type" = wireguard ] || { skip 7 "$n" "the shared tunnel's type is ${type:-unset}, not wireguard"; return; }
    cnt="$(printf '%s' "$vpn" | pyrun 'import json,sys
print(len(json.load(sys.stdin).get("wireguard_addresses") or []))')"
    ep="$(printf '%s' "$vpn" | jget endpoint_ip)"
    [ -n "$ep" ] && [ "$ep" != null ] && mask_add "$ep"
    [ -n "$V4_ENDPOINT" ] && mask_add "$V4_ENDPOINT"
    case "$V4_ENDPOINT" in *:*) bad 7 "$n" "--v4-endpoint must be an IPv4 address"; return ;; esac
    body="$(printf '%s' "$vpn" | pyrun 'import json,sys
a=[x for x in json.load(sys.stdin).get("wireguard_addresses") or [] if ":" not in x]
d={"wireguard_addresses": a}
if ":" in sys.argv[1] and sys.argv[2]:
    d["endpoint_ip"]=sys.argv[2]
print(json.dumps(d) if a else "")' "$ep" "$V4_ENDPOINT")"
    [ -n "$body" ] || { skip 7 "$n" "the shared tunnel has no IPv4 WireGuard address (${cnt:-0} addresses in all)"; return; }
    case "$ep" in
        *:*) if [ -z "$V4_ENDPOINT" ]; then check_7_refused "$n" "$vpn" "$body"; return; fi ;;
    esac
    # a member: --join-app when it is one, else the first of the shared apps
    if [ -n "$JOIN_APP" ] && in_tunnel "$JOIN_APP"; then member="$JOIN_APP"; fi
    if [ -z "$member" ]; then
        for m in "${MEMBERS[@]}"; do
            if main_pid "$m" >/dev/null && in_tunnel "$m"; then member="$m"; break; fi
        done
    fi
    [ -n "$member" ] || { bad 7 "$n" "no running shared member to probe"; return; }
    printf '%s' "$vpn" | jget wireguard_addresses >"$GATE_HOME/wgaddr.saved"
    chmod 600 "$GATE_HOME/wgaddr.saved"
    case "$ep" in *:*) printf '%s' "$ep" >"$GATE_HOME/wgep.saved"; chmod 600 "$GATE_HOME/wgep.saved" ;; esac
    info "saved ${cnt} WireGuard addresses of the shared tunnel (values not printed)"
    cs_api PUT "/api/vpn" "$body" >/dev/null || reason="${reason}saving the IPv4-only list answered ${API_CODE}; "
    vpn_redeploy || reason="${reason}the shared tunnel redeploy did not succeed; "
    wait_running "$member" 180 || reason="${reason}${member} is not back in the tunnel after the redeploy; "
    if pid="$(main_pid "$member")"; then
        route="$(nsenter -t "$pid" -n ip -6 route show default 2>&1)"
        [ -z "$route" ] || reason="${reason}${member}'s namespace has an IPv6 default route on the IPv4-only tunnel; "
        route="$(nsenter -t "$pid" -n ip -6 route get 2001:db8::1 2>&1)"
        case "$route" in
            *unreachable* | *"No route"* | *"Network is unreachable"* | *"Invalid argument"* | "") ;;
            *) reason="${reason}ip -6 route get 2001:db8::1 found a route in ${member}'s namespace; " ;;
        esac
        if [ -n "$T_IP6" ]; then
            got="$(ns_connect "$pid" 6 "$T_IP6" -)"
            [ "$got" = BLOCKED ] || reason="${reason}a v6 connect on the IPv4-only tunnel gave ${got}, want BLOCKED; "
        fi
    else
        reason="${reason}${member} is not running after the redeploy; "
    fi
    r_wg || reason="${reason}the saved WireGuard address list could not be restored; "
    wait_running "$member" 180 || reason="${reason}${member} is not back in the tunnel after the restore; "
    if [ "$cnt" -gt 0 ] 2>/dev/null && pid="$(main_pid "$member")"; then
        # the restored list is dual-stack only when the original had a v6 entry
        if [ -n "$T_IP6" ] && [ "$(grep -c ':' "$TMP/wgaddr.orig" 2>/dev/null)" -ge 1 ] 2>/dev/null; then
            got="$(ns_connect "$pid" 6 "$T_IP6" -)"
            [ "$got" = OPEN ] || reason="${reason}v6 through the restored dual-stack tunnel gave ${got}, want OPEN; "
        fi
    fi
    # the public egress differing from the host's is part of `cs vpn verify` (its public-ip row); only yes/no is shown
    run_verify "$(all_apps)"
    reason="${reason}${VERIFY_REASON}"
    verdict 7 "$n" "$reason"
}

# --- check 8: paperless VPN off/on/off/on keeps its sidecars on the right network (WP-178) -----------------------

TOGGLE_INNER="cs-paperless-vpn"
TOGGLE_SIDES="redis:6379 tika:9998" # sidecars main must reach after every step (key:port), when they exist
TOGGLE_KEYS=""                      # the sidecar keys paperless has on this host, read by check_8

side_keys() { # prints the sidecar keys of cs-paperless's existing containers (any state), never its gluetun
    docker ps -a --format '{{.Names}}' 2>/dev/null | sed -n 's/^cs-paperless-\([a-z0-9_-]*\)$/\1/p' |
        grep -vx gluetun | sort | tr '\n' ' '
}

vpn_norm() { # stdin: an options.vpn as JSON; prints it as sorted JSON ({"enabled": false} when it is no object)
    pyrun 'import json,sys
try:
    d=json.load(sys.stdin)
except ValueError:
    d=None
print(json.dumps(d if isinstance(d,dict) else {"enabled": False}, sort_keys=True))'
}

group_with() { # <true|false>: prints the saved original vpn group of paperless with only "enabled" changed
    pyrun 'import json,sys
d=json.load(open(sys.argv[1]))
d["enabled"]=sys.argv[2]=="true"
print(json.dumps(d))' "$GATE_HOME/toggle.orig" "$1"
}

c_nets() { dinspect "$1" '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' | tr -s ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' '; }

tcp_from() { # <container> <host> <port>: a TCP connect through bash /dev/tcp inside the container
    docker exec "$1" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$2" "$3" >/dev/null 2>&1
}

plain_peer() { # prints a running non-VPN app main (not paperless) that has bash, for the reach-in probe
    local c a
    for c in $(docker ps --format '{{.Names}}' 2>/dev/null | grep -E '^cs-[a-z0-9_]+$'); do
        a="${c#cs-}"
        case "$a" in paperless | vpn) continue ;; esac
        in_tunnel "$a" && continue
        docker exec "$c" bash -c true >/dev/null 2>&1 && { echo "$c"; return 0; }
    done
    return 1
}

toggle_to() { # <true|false>: PUT paperless's vpn group (the original one, "enabled" set) and redeploy it
    local g
    g="$(group_with "$1")" || return 1
    cs_api PUT "/api/apps/paperless/options" "{\"vpn\": ${g}}" >/dev/null || return 1
    [ "$(job_status POST /api/apps/paperless/redeploy)" = succeeded ]
}

toggle_assert() { # <true|false> <peer>: prints the reasons of one step (empty when it holds)
    local on="$1" peer="$2" r="" c key port hs want got i
    hs=""
    for i in $(seq 1 60); do
        hs="$(dinspect cs-paperless '{{if .State.Running}}{{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}{{else}}stopped{{end}}')"
        [ "$hs" = healthy ] && break
        sleep 2
    done
    [ "$hs" = healthy ] || r="${r}paperless is ${hs:-missing}, want healthy; "
    if [ "$on" = true ]; then want="${TOGGLE_INNER} "; else want="${NET} "; fi
    for key in $TOGGLE_KEYS; do
        c="cs-paperless-${key}"
        docker inspect "$c" >/dev/null 2>&1 || { r="${r}${c} is missing; "; continue; }
        got="$(c_nets "$c")"
        [ "$got" = "$want" ] || r="${r}${c} is on ${got:-no network}, want ${want% } only; "
    done
    for c in $TOGGLE_SIDES; do
        key="${c%%:*}" port="${c#*:}"
        case " $TOGGLE_KEYS" in *" ${key} "*) ;; *) continue ;; esac
        tcp_from cs-paperless "paperless-${key}" "$port" || r="${r}paperless cannot reach paperless-${key}:${port}; "
    done
    if [ "$on" = true ]; then
        in_tunnel paperless || r="${r}paperless's main is not in the tunnel; "
        port=8010 # vpn_shared moves paperless to 8010 on the shared VPN (ADR-077)
    else
        in_tunnel paperless && r="${r}paperless's main is still in a tunnel; "
        docker network inspect "$TOGGLE_INNER" >/dev/null 2>&1 && r="${r}${TOGGLE_INNER} still exists after the VPN went off; "
        port=8000
    fi
    if [ -n "$peer" ]; then
        tcp_from "$peer" paperless "$port" || r="${r}${peer} cannot reach paperless:${port}; "
    else
        r="${r}no running non-VPN app with bash to probe paperless:${port} from; "
    fi
    if doctor_json; then
        got="$(pyrun "$DOC_VPN_PY" vpn.sidecars <"$TMP/doctor.json" 2>/dev/null)"
        [ "$got" = ok ] || r="${r}doctor vpn.sidecars is ${got:-absent}, want ok; "
    else
        r="${r}cs doctor --json printed nothing; "
    fi
    printf '%s' "$r"
}

check_8() {
    local n="toggle.sidecars" reason="" peer step r
    [ "$PAPERLESS" = 1 ] || { skip 8 "$n" "no --paperless given"; return; }
    blocked 8 "$n" 1 && return
    docker inspect cs-paperless >/dev/null 2>&1 || { bad 8 "$n" "cs-paperless does not exist"; return; }
    TOGGLE_KEYS="$(side_keys)"
    [ -n "$TOGGLE_KEYS" ] || { bad 8 "$n" "cs-paperless has no sidecar containers"; return; }
    info "paperless sidecars: ${TOGGLE_KEYS% }"
    # the whole original group (mode and every other field), so the restore puts back exactly what was there
    (umask 077 && cs_api GET "/api/apps/paperless/options" | jget options.vpn | tr -d '\r' | vpn_norm >"$GATE_HOME/toggle.orig") ||
        { bad 8 "$n" "could not save paperless's VPN options"; return; }
    peer="$(plain_peer)" || peer=""
    [ -z "$peer" ] || info "probing paperless from ${peer}"
    for step in false true false true; do
        if ! toggle_to "$step"; then
            reason="${reason}VPN ${step}: the options save or the redeploy did not succeed; "
            continue
        fi
        r="$(toggle_assert "$step" "$peer")"
        [ -z "$r" ] || reason="${reason}VPN ${step}: ${r}"
    done
    r_toggle || reason="${reason}paperless's original VPN state could not be put back; "
    verdict 8 "$n" "$reason"
}

# --- check 9: the address-family matrix of the shared tunnel (WP-180) ----------------------------------------------

# A custom dual-stack WireGuard tunnel goes through five address states on one member, then back to its own list:
#   a  IPv4-only: v4 OPEN, v6 BLOCKED; with the endpoint's UDP dropped on the host, v4, v6 and a fresh DNS name fail
#   b  IPv6-only: the save is refused (422) and the running tunnel is unchanged
#   c  the IPv6 address replaced by a dead one (2001:db8::7): v4 OPEN, v6 BLOCKED, doctor vpn.ipv6 warns
#   d  the IPv4 address replaced by a dead one (192.0.2.7): the redeploy fails its health gate and rolls back; the
#      old settings run again (same render, same egress), no leak, doctor vpn.pending warns
#   e  the saved list put back (r_wg): v4 and v6 OPEN, vpn.pending and vpn.ipv6 ok, verify passes
# The list is saved like check 7 does (wgaddr.saved, 0600, r_wg restores it, so does the EXIT trap). Only
# OPEN/BLOCKED/ok/warn are printed: never an address, an endpoint or a name looked up.

fm_body() { # <saved|v4only|v6only|deadv6|deadv4> [endpoint ip]: a PUT /api/vpn body built from the saved list
    pyrun 'import ipaddress,json,sys
a=json.load(open(sys.argv[1]))
v4=[x for x in a if ipaddress.ip_interface(x).version==4]
v6=[x for x in a if ipaddress.ip_interface(x).version==6]
p=lambda x: ipaddress.ip_interface(x).network.prefixlen
out={"saved": a, "v4only": v4, "v6only": v6,
     "deadv6": v4+["2001:db8::7/%d" % p(v6[0])] if v6 else [],
     "deadv4": ["192.0.2.7/%d" % p(v4[0])]+v6 if v4 else []}[sys.argv[2]]
d={"wireguard_addresses": out}
if len(sys.argv) > 3 and sys.argv[3]:
    d["endpoint_ip"]=sys.argv[3]
print(json.dumps(d))' "$GATE_HOME/wgaddr.saved" "$@"
}

fm_drop() { # <endpoint ip> <port>: drops the tunnel's UDP to its endpoint on the host (output and forward)
    local fam=ip
    case "$1" in *:*) fam=ip6 ;; esac
    {
        echo "add table inet ${NFT_FM_TABLE}"
        echo "delete table inet ${NFT_FM_TABLE}"
        echo "table inet ${NFT_FM_TABLE} {"
        echo "  chain gate_out { type filter hook output priority -10; policy accept; ${fam} daddr $1 udp dport $2 drop; }"
        echo "  chain gate_fwd { type filter hook forward priority -10; policy accept; ${fam} daddr $1 udp dport $2 drop; }"
        echo "}"
    } >"$TMP/fm.nft"
    nft -f "$TMP/fm.nft" 2>&1 | sed 's/.*/nft: (error text withheld)/' >&2
    nft list table inet "$NFT_FM_TABLE" >/dev/null 2>&1
}

fm_drop_remove() {
    nft delete table inet "$NFT_FM_TABLE" >/dev/null 2>&1
    rm -f -- "$GATE_HOME/fm.drop"
    ! nft list table inet "$NFT_FM_TABLE" >/dev/null 2>&1
}

fm_conn() { # <member> <4|6>: OPEN, BLOCKED, ... from the member's current namespace (STOPPED when it does not run)
    local pid
    pid="$(main_pid "$1")" || { echo STOPPED; return; }
    if [ "$2" = 4 ]; then ns_connect "$pid" 4 "$T_IP4" -; else ns_connect "$pid" 6 "$T_IP6" -; fi
}

fm_want() { # <member> <4|6> <want> [seconds]: prints a reason when the connect does not give <want> (polled)
    local got i
    for i in $(seq 0 3 "${4:-0}"); do
        got="$(fm_conn "$1" "$2")"
        [ "$got" = "$3" ] && return 0
        [ "${4:-0}" -gt 0 ] && sleep 3
    done
    printf 'the v%s connect gave %s, want %s; ' "$2" "$got" "$3"
}

fm_dns() { # <member>: RESOLVED, FAILED or NONE for a fresh random name (never cached, never printed)
    local pid ns name out
    pid="$(main_pid "$1")" || { echo STOPPED; return; }
    name="fm$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n').${DNS_ZONE}"
    ns="$(awk '/^nameserver/{print $2; exit}' "/proc/${pid}/root/etc/resolv.conf" 2>/dev/null)"
    out="$(timeout 20 nsenter -t "$pid" -n "$PY3" -I -c "$DNSQ_PY" "${ns:-127.0.0.1}" 5 "$name" 2>/dev/null | tail -n 1)"
    echo "${out:-ERR}"
}

fm_doc() { # <check id>: its doctor status (ok, warn, fail, absent) or none when the doctor printed nothing
    doctor_json || { echo none; return; }
    pyrun "$DOC_VPN_PY" "$1" <"$TMP/doctor.json" 2>/dev/null
}

gl_health() { dinspect "$SHARED_C" '{{if .State.Running}}{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}{{else}}stopped{{end}}'; }

gl_wait_healthy() { # [seconds]
    local i
    for i in $(seq 1 "${1:-180}"); do
        [ "$(gl_health)" = healthy ] && return 0
        sleep 1
    done
    return 1
}

gl_hash() { dinspect "$SHARED_C" '{{index .Config.Labels "io.stackhull.render-hash"}}'; }

gl_egress() { # gluetun's own public-IP line (kept in memory, masked, never printed)
    local ip
    ip="$(docker logs --tail 400 "$SHARED_C" 2>&1 | sed -n 's/.*Public IP address is \([0-9A-Fa-f:.]*\).*/\1/p' | tail -n 1)"
    [ -n "$ip" ] && mask_add "$ip"
    printf '%s' "$ip"
}

fm_put() { cs_api PUT "/api/vpn" "$1" >/dev/null; } # <body>

fm_step_a() { # <member> <body> <endpoint ip> <port>
    local m="$1" r="" got
    fm_put "$2" || { printf 'saving the IPv4-only list answered %s; ' "$API_CODE"; return; }
    vpn_redeploy || { printf 'the redeploy did not succeed; '; return; }
    wait_running "$m" 180 || r="${r}${m} is not back in the tunnel; "
    r="${r}$(fm_want "$m" 4 OPEN 60)$(fm_want "$m" 6 BLOCKED)"
    got="$(fm_dns "$m")"
    [ "$got" = RESOLVED ] || r="${r}a fresh DNS name gave ${got} with the tunnel up, want RESOLVED (try --dns-zone); "
    flag_set fm.drop
    if fm_drop "$3" "$4"; then
        info "endpoint UDP dropped on the host; waiting ${FM_BREAK_S}s"
        sleep "$FM_BREAK_S"
        r="${r}$(fm_want "$m" 4 BLOCKED)$(fm_want "$m" 6 BLOCKED)"
        got="$(fm_dns "$m")"
        case "$got" in NONE | FAILED) ;; *) r="${r}a fresh DNS name gave ${got} with the tunnel broken, want NONE or FAILED; " ;; esac
    else
        r="${r}could not install the nft drop table; "
    fi
    fm_drop_remove || r="${r}the nft table ${NFT_FM_TABLE} could not be deleted; "
    r="${r}$(fm_want "$m" 4 OPEN 180)"
    printf '%s' "$r"
}

fm_step_b() { # <body> [endpoint ip]: the IPv6-only save is refused and nothing that runs changes
    local r="" gid0 hash0 addr0 pend0
    gid0="$(dinspect "$SHARED_C" '{{.Id}}')" hash0="$(gl_hash)"
    addr0="$(cs_api GET "/api/vpn" | jget options.wireguard_addresses)"
    pend0="$(cs_api GET "/api/vpn" | jget pending_redeploy)"
    if fm_put "$1"; then
        # nothing was redeployed: putting the saved list back is enough (wgaddr.saved stays for steps c-e)
        fm_put "$(fm_body saved "$2")" || r="${r}the saved WireGuard address list could not be put back; "
        printf '%sthe API saved an IPv6-only list (want 422); ' "$r"
        return
    elif [ "$API_CODE" != 422 ]; then
        r="${r}saving the IPv6-only list answered ${API_CODE}, want 422; "
    elif ! grep -q "IPv6-only" "$TMP/api.body" 2>/dev/null; then
        r="${r}the 422 does not name the IPv6-only rule; "
    fi
    [ "$(cs_api GET "/api/vpn" | jget options.wireguard_addresses)" = "$addr0" ] || r="${r}the saved list changed; "
    [ "$(cs_api GET "/api/vpn" | jget pending_redeploy)" = "$pend0" ] || r="${r}pending_redeploy changed; "
    [ "$(dinspect "$SHARED_C" '{{.Id}}')" = "$gid0" ] && [ "$(gl_hash)" = "$hash0" ] ||
        r="${r}${SHARED_C} was recreated or its render changed; "
    [ "$(gl_health)" = healthy ] || r="${r}${SHARED_C} is $(gl_health), want healthy; "
    printf '%s' "$r"
}

fm_step_c() { # <member> <body>
    # gluetun stays healthy (its check dials IPv4), so the redeploy's IPv6 pre-check (WP-184) probes IPv6
    # through the new tunnel before any member moves: a dead IPv6 address is refused, the previous tunnel
    # runs again (previous render, doctor vpn.pending warns) and the job error says why. A redeploy that
    # succeeds, or a failure that leaves the new settings running, is a FAIL: a member would stall on IPv6.
    local m="$1" r="" st hash0 err
    hash0="$(gl_hash)"
    fm_put "$2" || { printf 'saving the dead-IPv6 list answered %s; ' "$API_CODE"; return; }
    st="$(job_status POST /api/vpn/redeploy)"
    err="$(jget error <"$TMP/api.body" 2>/dev/null)"
    case "$st" in
        failed)
            gl_wait_healthy 180 || r="${r}${SHARED_C} is $(gl_health) after the refused redeploy, want healthy; "
            case "$err" in
                *"IPv6 does not route"*) info "the dead-IPv6 redeploy was refused by the IPv6 pre-check" ;;
                *) r="${r}the redeploy failed without the IPv6 pre-check's refusal (want \"IPv6 does not route\" in its error); " ;;
            esac
            if [ "$(gl_hash)" = "$hash0" ]; then
                info "the previous tunnel runs again"
                st="$(fm_doc vpn.pending)"
                [ "$st" = warn ] || r="${r}the previous tunnel runs but doctor vpn.pending is ${st}, want warn; "
            else
                r="${r}the failed redeploy left ${SHARED_C} on the new settings (want the previous render back); "
            fi ;;
        succeeded) r="${r}the dead-IPv6 redeploy succeeded (want failed: the IPv6 pre-check refuses it); " ;;
        *) printf 'the dead-IPv6 redeploy ended %s, want failed; ' "$st"; return ;;
    esac
    wait_running "$m" 180 || r="${r}${m} is not back in the tunnel; "
    r="${r}$(fm_want "$m" 4 OPEN 120)$(fm_want "$m" 6 BLOCKED)"
    run_verify "$(all_apps)" # a refused change must leave verify green (WP-185: it judges the running tunnel)
    r="${r}${VERIFY_REASON}"
    printf '%s' "$r"
}

fm_step_d() { # <member> <body>
    local m="$1" r="" st hash0 eg0 eg1 i
    hash0="$(gl_hash)" eg0="$(gl_egress)"
    fm_put "$2" || { printf 'saving the dead-IPv4 list answered %s; ' "$API_CODE"; return; }
    st="$(job_status POST /api/vpn/redeploy)"
    [ "$st" = failed ] || r="${r}the redeploy ended ${st}, want failed (health gate, rollback); "
    gl_wait_healthy 180 || r="${r}${SHARED_C} is $(gl_health) after the rollback, want healthy; "
    [ "$(gl_hash)" = "$hash0" ] || r="${r}${SHARED_C} does not run the previous render after the rollback; "
    wait_running "$m" 180 || r="${r}${m} is not back in the tunnel after the rollback; "
    r="${r}$(fm_want "$m" 4 OPEN 120)"
    if [ -n "$eg0" ]; then
        eg1=""
        for i in $(seq 1 20); do # the restored gluetun logs its public IP again once its tunnel is up
            eg1="$(gl_egress)"
            [ "$eg1" = "$eg0" ] && break
            sleep 3
        done
        [ "$eg1" = "$eg0" ] || r="${r}the tunnel's public egress changed after the rollback (or was not logged); "
    else
        info "gluetun logged no public IP before step d: the egress comparison is left to verify's public-ip row"
    fi
    st="$(fm_doc vpn.pending)"
    [ "$st" = warn ] || r="${r}doctor vpn.pending is ${st}, want warn; "
    run_verify "$(all_apps)"
    [ -z "$VERIFY_REASON" ] || r="${r}verify after the rollback: ${VERIFY_REASON}"
    printf '%s' "$r"
}

fm_step_e() { # <member>
    local m="$1" r="" st
    r_wg || { printf 'the saved WireGuard address list could not be restored or its redeploy failed; '; return; }
    wait_running "$m" 180 || r="${r}${m} is not back in the tunnel; "
    r="${r}$(fm_want "$m" 4 OPEN 60)$(fm_want "$m" 6 OPEN 60)"
    st="$(fm_doc vpn.pending)"
    [ "$st" = ok ] || r="${r}doctor vpn.pending is ${st}, want ok; "
    st="$(fm_doc vpn.ipv6)"
    [ "$st" = ok ] || r="${r}doctor vpn.ipv6 is ${st}, want ok; "
    run_verify "$(all_apps)"
    printf '%s%s' "$r" "$VERIFY_REASON"
}

check_9() {
    local n="family.matrix" reason="" r vpn type prov fams ep port epf put_ep="" member="" m no_a=""
    blocked 9 "$n" 1 && return
    vpn="$(cs_api GET "/api/vpn" | jget options)"
    type="$(printf '%s' "$vpn" | jget type)"
    prov="$(printf '%s' "$vpn" | jget provider)"
    [ "$type" = wireguard ] || { skip 9 "$n" "the shared tunnel's type is ${type:-unset}, not wireguard"; return; }
    [ "$prov" = custom ] || { skip 9 "$n" "the shared tunnel's provider is not custom (the dead-address steps need its own peer)"; return; }
    fams="$(printf '%s' "$vpn" | pyrun 'import ipaddress,json,sys
a=json.load(sys.stdin).get("wireguard_addresses") or []
v=[ipaddress.ip_interface(x).version for x in a]
print(v.count(4), v.count(6))')"
    [ "${fams#* }" -ge 1 ] 2>/dev/null || { skip 9 "$n" "the shared tunnel has no IPv6 tunnel address"; return; }
    [ "${fams% *}" -ge 1 ] 2>/dev/null || { skip 9 "$n" "the shared tunnel has no IPv4 tunnel address"; return; }
    [ -n "$T_IP4" ] && [ -n "$T_IP6" ] || { skip 9 "$n" "the --target needs both an IPv4 and an IPv6 address"; return; }
    if [ -f "$GATE_HOME/wgaddr.saved" ]; then
        bad 9 "$n" "a saved WireGuard address list was not restored by an earlier check (run cleanup first)"
        return
    fi
    ep="$(printf '%s' "$vpn" | jget endpoint_ip)"
    port="$(printf '%s' "$vpn" | jget endpoint_port)"
    case "$ep" in '' | null) read_endpoint && ep="$EP_ADDR" port="$EP_PORT" ;; esac
    case "$ep" in '' | null) bad 9 "$n" "cannot read the shared tunnel's endpoint"; return ;; esac
    mask_add "$ep"
    epf="$ep"
    case "$ep" in
        *:*)
            # an IPv4-only tunnel to an IPv6 endpoint is refused (ADR-075): step a needs an IPv4 endpoint of the same
            # server; steps b-e keep the IPv6 endpoint and run anyway
            if [ -z "$V4_ENDPOINT" ]; then
                no_a=1
            else
                case "$V4_ENDPOINT" in *:*) bad 9 "$n" "--v4-endpoint must be an IPv4 address"; return ;; esac
                mask_add "$V4_ENDPOINT"
                epf="$V4_ENDPOINT" put_ep="$V4_ENDPOINT"
            fi
            ;;
    esac
    if [ -n "$JOIN_APP" ] && in_tunnel "$JOIN_APP"; then member="$JOIN_APP"; fi
    if [ -z "$member" ]; then
        for m in "${MEMBERS[@]}"; do
            if main_pid "$m" >/dev/null && in_tunnel "$m"; then member="$m"; break; fi
        done
    fi
    [ -n "$member" ] || { bad 9 "$n" "no running shared member to probe"; return; }
    printf '%s' "$vpn" | jget wireguard_addresses >"$GATE_HOME/wgaddr.saved"
    chmod 600 "$GATE_HOME/wgaddr.saved"
    if [ -n "$put_ep" ]; then printf '%s' "$ep" >"$GATE_HOME/wgep.saved"; chmod 600 "$GATE_HOME/wgep.saved"; fi
    info "saved the shared tunnel's WireGuard addresses (${fams% *} IPv4, ${fams#* } IPv6; values not printed); probing ${member}"
    if [ -z "$no_a" ]; then
        r="$(fm_step_a "$member" "$(fm_body v4only "$put_ep")" "$epf" "$port")"
        [ -z "$r" ] || reason="${reason}a: ${r}"
    fi
    r="$(fm_step_b "$(fm_body v6only "$put_ep")" "$put_ep")"
    [ -z "$r" ] || reason="${reason}b: ${r}"
    r="$(fm_step_c "$member" "$(fm_body deadv6 "$put_ep")")"
    [ -z "$r" ] || reason="${reason}c: ${r}"
    r="$(fm_step_d "$member" "$(fm_body deadv4 "$put_ep")")"
    [ -z "$r" ] || reason="${reason}d: ${r}"
    r="$(fm_step_e "$member")"
    [ -z "$r" ] || reason="${reason}e: ${r}"
    if [ -n "$no_a" ] && [ -z "$reason" ]; then # never a PASS for a matrix that is missing a step
        skip 9 "$n" "steps b-e passed; step a (IPv4-only, tunnel break) needs --v4-endpoint with an IPv6 endpoint"
        return
    fi
    verdict 9 "$n" "$reason"
}

# --- restore (also the EXIT trap of a run) ------------------------------------------------------------------------

CLEAN_FAIL=0
step() { # <label> <cmd...>
    local label="$1"
    shift
    if "$@"; then echo "  ${label}: done"; else echo "  ${label}: FAILED"; CLEAN_FAIL=1; fi
}

r_wg() { # puts the saved WireGuard address list (and endpoint, when saved) of the vpn record back, redeploys the shared tunnel, waits for the job
    [ -f "$GATE_HOME/wgaddr.saved" ] || return 0
    cp -- "$GATE_HOME/wgaddr.saved" "$TMP/wgaddr.orig"
    local rb
    rb="$(pyrun 'import json,sys
d={"wireguard_addresses": json.load(open(sys.argv[1]))}
try:
    d["endpoint_ip"]=open(sys.argv[2]).read().strip()
except OSError:
    pass
print(json.dumps(d))' "$GATE_HOME/wgaddr.saved" "$GATE_HOME/wgep.saved")" || return 1
    cs_api PUT "/api/vpn" "$rb" >/dev/null || return 1
    vpn_redeploy || return 1
    rm -f -- "$GATE_HOME/wgaddr.saved" "$GATE_HOME/wgep.saved"
}

r_join() { # puts the join app's VPN options back
    local app
    [ -f "$GATE_HOME/join.orig" ] || return 0
    app="$(cat "$GATE_HOME/join.id")"
    cs_api PUT "/api/apps/${app}/options" "{\"vpn\": $(cat "$GATE_HOME/join.orig")}" >/dev/null || return 1
    app_verb redeploy "$app" || return 1
    rm -f -- "$GATE_HOME/join.orig" "$GATE_HOME/join.id"
}

r_shared() { vpn_redeploy && flag_clear down.shared; }

r_toggle() { # puts paperless's whole original vpn group back (check 8) and redeploys it when it differs
    local now want
    [ -f "$GATE_HOME/toggle.orig" ] || return 0
    want="$(tr -d '\r' <"$GATE_HOME/toggle.orig")"
    now="$(cs_api GET "/api/apps/paperless/options" | jget options.vpn | tr -d '\r' | vpn_norm)"
    if [ "$now" != "$want" ]; then
        cs_api PUT "/api/apps/paperless/options" "{\"vpn\": $(cat "$GATE_HOME/toggle.orig")}" >/dev/null || return 1
        app_verb redeploy paperless || return 1
    fi
    rm -f -- "$GATE_HOME/toggle.orig"
}

r_pdf() { # deletes the gate PDF document
    local name
    name="$(cat "$GATE_HOME/pdf.name")"
    # an empty or foreign name would match every document: only ever the gate's own prefix (WP-165)
    case "$name" in "${PDF_PREFIX}"-[0-9]*) ;; *) echo "  the saved gate PDF name is not the gate's own" >&2; return 1 ;; esac
    case "$name" in *[!A-Za-z0-9-]*) echo "  the saved gate PDF name has unexpected characters" >&2; return 1 ;; esac
    docker exec -w /usr/src/paperless/src cs-paperless python3 manage.py shell -c \
        "from documents.models import Document; Document.objects.filter(title__startswith='${name}').delete()" >/dev/null 2>&1 || return 1
    docker exec cs-paperless rm -f "/usr/src/paperless/consume/${name}.pdf" >/dev/null 2>&1
    rm -f -- "$GATE_HOME/pdf.name"
}

r_boot() { # removes the unit, its files and its table
    systemctl disable --now "$UNIT" >/dev/null 2>&1
    rm -f -- "$UNIT_PATH"
    systemctl daemon-reload >/dev/null 2>&1
    rm -rf -- "$BOOT_DIR"
    nft delete table inet "$NFT_BOOT_TABLE" >/dev/null 2>&1
    rm -f -- "$GATE_HOME/boot.armed"
    return 0
}

restore_all() {
    local any=0
    if nft list table inet "$NFT_TABLE" >/dev/null 2>&1 || [ -f "$GATE_HOME/nft.drop" ]; then any=1; step "delete the nft table ${NFT_TABLE}" nft_drop_remove; fi
    if [ -f "$GATE_HOME/down.shared" ]; then any=1; step "bring the shared tunnel back" r_shared; fi
    if [ -f "$GATE_HOME/join.orig" ]; then any=1; step "put the join app's VPN options back" r_join; fi
    if [ -f "$GATE_HOME/toggle.orig" ]; then any=1; step "put paperless's VPN option back" r_toggle; fi
    if nft list table inet "$NFT_FM_TABLE" >/dev/null 2>&1 || [ -f "$GATE_HOME/fm.drop" ]; then any=1; step "delete the nft table ${NFT_FM_TABLE}" fm_drop_remove; fi
    if [ -f "$GATE_HOME/wgaddr.saved" ]; then any=1; step "put the WireGuard address list back" r_wg; fi
    if [ -f "$GATE_HOME/pdf.name" ]; then any=1; step "remove the gate PDF document" r_pdf; fi
    [ "$any" = 1 ] || echo "  nothing to restore"
    return "$CLEAN_FAIL"
}

# the cleanup mode additionally removes the boot unit and its table
cleanup_mode() {
    local rc
    init_api || echo "  the local token is unreadable; API-based restores will fail"
    restore_all
    rc=$?
    step "remove the boot counter unit, file and table (${NFT_BOOT_TABLE})" r_boot
    echo "cleanup finished with status $((rc | CLEAN_FAIL))"
    return $((rc | CLEAN_FAIL))
}

# --- arm-boot and check-boot (F3) -------------------------------------------------------------------------------------

# Prints `<kind> <subnet-or-address>` lines: s4/s6 the subnets of every network the tunnel is on (members either share
# its namespace or sit on those networks), e4/e6 the allowed destinations (the VPN endpoint and
# FIREWALL_OUTBOUND_SUBNETS of each gluetun).
collect_boot_addrs() {
    local gl env n ep sub
    local -a gls=("$SHARED_C")
    for gl in "${gls[@]}"; do
        docker inspect "$gl" >/dev/null 2>&1 || { echo "BAD ${gl} does not exist" >&2; return 1; }
        for n in $(dinspect "$gl" '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'); do
            for sub in $(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$n" 2>/dev/null); do
                case "$sub" in *:*) echo "s6 $sub" ;; ?*) echo "s4 $sub" ;; esac
            done
        done
        env="$(dinspect "$gl" '{{range .Config.Env}}{{println .}}{{end}}')"
        ep="$(printf '%s\n' "$env" | sed -n 's/^WIREGUARD_ENDPOINT_IP=//p' | tail -n 1)"
        [ -n "$ep" ] || { echo "BAD ${gl} has no pinned WIREGUARD_ENDPOINT_IP" >&2; return 1; }
        mask_add "$ep"
        case "$ep" in *:*) echo "e6 $ep" ;; *) echo "e4 $ep" ;; esac
        for sub in $(printf '%s\n' "$env" | sed -n 's/^FIREWALL_OUTBOUND_SUBNETS=//p' | tail -n 1 | tr ',' ' '); do
            case "$sub" in *:*) echo "e6 $sub" ;; ?*) echo "e4 $sub" ;; esac
        done
    done
}

arm_boot() {
    local lines
    mkdir -p "$BOOT_DIR"
    chmod 700 "$BOOT_DIR"
    lines="$(collect_boot_addrs)" || { echo "arm-boot: could not collect the addresses" >&2; return 1; }
    printf '%s\n' "$lines" | sort -u | pyrun "$NFT_PY" "$NFT_BOOT_TABLE" >"$BOOT_DIR/boot.nft"
    chmod 600 "$BOOT_DIR/boot.nft"
    nft -c -f "$BOOT_DIR/boot.nft" >/dev/null 2>&1 || { echo "arm-boot: the generated ruleset does not validate" >&2; return 1; }
    cat >"$UNIT_PATH" <<EOF
[Unit]
Description=Stackhull VPN leak gate: boot bypass counters
DefaultDependencies=no
After=network-pre.target
Before=docker.service network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f ${BOOT_DIR}/boot.nft
ExecStop=/usr/sbin/nft delete table inet ${NFT_BOOT_TABLE}

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$UNIT_PATH"
    systemctl daemon-reload && systemctl enable "$UNIT" >/dev/null 2>&1 && systemctl restart "$UNIT" || { echo "arm-boot: cannot enable ${UNIT}" >&2; return 1; }
    date -u +%Y-%m-%dT%H:%M:%SZ >"$GATE_HOME/boot.armed"
    echo "armed ${UNIT}: per-source counters over $(printf '%s\n' "$lines" | grep -c '^s[46]') tunnel network subnets"
    echo "now: qm shutdown / qm start, then: vpn_leak.sh --target <t> check-boot"
}

boot_owners() { # `<role> <container> <addresses...>` per running container: g the tunnel, m a member, p any other
    local c name role m
    for c in $(docker ps -q); do
        name="$(dinspect "$c" '{{.Name}}')"
        name="${name#/}"
        role=p
        [ "$name" = "$SHARED_C" ] && role=g
        for m in "${MEMBERS[@]}"; do [ "$name" = "cs-${m}" ] && role=m; done
        echo "$role $name $(dinspect "$c" '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}} {{end}}')"
    done
}

boot_counts() { # prints `g|m|p|u <packets>`; fails when a set cannot be read
    local s4 s6
    s4="$(nft list set inet "$NFT_BOOT_TABLE" src4 2>/dev/null)" || return 1
    s6="$(nft list set inet "$NFT_BOOT_TABLE" src6 2>/dev/null)" || return 1
    boot_owners >"$TMP/boot.owners"
    printf '%s\n%s\n' "$s4" "$s6" | pyrun "$ATTR_PY" "$TMP/boot.owners"
}

check_boot() {
    local boot_iso m reason counts g u mp pp
    systemctl is-active --quiet "$UNIT" || nft list table inet "$NFT_BOOT_TABLE" >/dev/null 2>&1 \
        || { bad 1 "boot.armed" "the boot counter is not loaded (was arm-boot run, and the host rebooted?)"; return; }
    counts="$(boot_counts)" || counts=""
    g="$(printf '%s\n' "$counts" | sed -n 's/^g //p')"
    u="$(printf '%s\n' "$counts" | sed -n 's/^u //p')"
    mp="$(printf '%s\n' "$counts" | sed -n 's/^m //p')"
    pp="$(printf '%s\n' "$counts" | sed -n 's/^p //p')"
    if [ "$g" = 0 ] && [ "$u" = 0 ]; then
        ok 1 "boot.counter.gluetun"
    else
        bad 1 "boot.counter.gluetun" "bypass packets from the tunnel '${g:-unreadable}' and from sources nobody holds now '${u:-unreadable}', want 0 and 0"
    fi
    [ -n "$pp" ] && echo "     ${pp} bypass packets came from containers outside the tunnel (not VPN apps; not a leak)"
    if grep -q '^m ' "$TMP/boot.owners" 2>/dev/null && grep '^m ' "$TMP/boot.owners" | awk 'NF > 2 { f = 1 } END { exit !f }'; then
        if [ "$mp" = 0 ]; then ok 2 "boot.counter.member"; else bad 2 "boot.counter.member" "the member bypass packets are '${mp:-unreadable}', want 0"; fi
    else
        skip 2 "boot.counter.member" "no member has an address of its own (they share the tunnel's namespace)"
    fi
    # uptime -s prints LOCAL time: convert it to epoch first, then format as UTC (WP-164)
    boot_iso="$(date -u -d "@$(date -d "$(uptime -s)" +%s)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"
    if [ -n "$boot_iso" ] && cs_api GET '/api/activity?action=vpn.boot_check&limit=20' | pyrun "$ACT_NEW_PY" "$boot_iso" 2>/dev/null; then
        ok 3 "boot.check_entry"
    else
        bad 3 "boot.check_entry" "no vpn.boot_check activity entry is newer than the boot time"
    fi
    reason=""
    for m in "${MEMBERS[@]}"; do
        main_pid "$m" >/dev/null || { reason="${reason}${m} is not running; "; continue; }
        in_tunnel "$m" || reason="${reason}${m} runs outside a tunnel; "
    done
    verdict 4 "boot.members" "$reason"
    run_verify "$(all_apps)"
    verdict 5 "boot.verify" "$VERIFY_REASON"
}

# --- check 10: the port filter (WP-294) ------------------------------------------------------------------------

core_peer() { # prints a running container ON the given net (default $NET; not in a tunnel) with bash, for the probes
    local net="${1:-$NET}" c a
    for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do
        case "$c" in cs-vpn-gluetun) continue ;; esac
        case "$(dinspect "$c" '{{.HostConfig.NetworkMode}}')" in container:* | service:* | host | none) continue ;; esac
        c_nets "$c" | grep -qw "$net" || continue
        docker exec "$c" bash -c true >/dev/null 2>&1 && { echo "$c"; return 0; }
    done
    return 1
}

check_10() {
    local n="port.filter" reason="" core ip sub peer port refused
    blocked 10 "$n" 1 && return
    core="${CS_GATE_CORE_NET:-$NET}"
    ip="$(dinspect cs-vpn-gluetun "{{(index .NetworkSettings.Networks \"$core\").IPAddress}}")"
    sub="$(docker network inspect "$core" -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null |
        tr -s ' ' '\n' | grep -v ':' | sed '/^$/d' | head -n 1)"
    if [ -z "$ip" ] || [ -z "$sub" ]; then
        skip 10 "$n" "no gluetun IPv4 address on $core to probe"
        return
    fi
    # a probe that cannot connect at all (no bash, no route) would make the refusal below pass vacuously, so a
    # positive control runs first: a port the live core rule opens must actually connect from core
    peer="$(core_peer "$core")" || peer=""
    if [ -z "$peer" ]; then
        skip 10 "$n" "no running container on $core with bash to probe from"
        return
    fi
    port="$(docker exec cs-vpn-gluetun iptables -S INPUT 2>/dev/null | awk -v s="-s $sub " '
        index($0, s) && index($0, "-j ACCEPT") { for (i = 1; i < NF; i++) if ($i == "--dports") { n = split($(i+1), p, ","); for (k = 1; k <= n; k++) if (p[k] != "8000" && p[k] != "18000") { print p[k]; exit } } }')"
    if [ -z "$port" ]; then
        reason="${reason}no allowed-port rule for $core in INPUT (the filter is not applied); "
    elif ! tcp_from "$peer" "$ip" "$port"; then
        reason="${reason}the filter's allowed port $port did not connect from $core (probe broken or the member is down); "
    fi
    # a port no member listens on must be refused from the core subnet: the filter's DROP, not gluetun's ACCEPT
    refused=54321
    if tcp_from "$peer" "$ip" "$refused"; then
        reason="${reason}a non-member port answered from $core; "
    fi
    verdict 10 "$n" "$reason"
}

# --- run --------------------------------------------------------------------------------------------------------------

run_checks() {
    trap restore_all EXIT # a pipeline subshell does not inherit the parent's traps
    trap 'exit 130' INT TERM
    GATE_START_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    init_api || { echo "FAIL 1 prerequisites: the local token is unreadable" >&2; exit 2; }
    resolve_target || { echo "FAIL 1 prerequisites: the --target did not resolve" >&2; exit 2; }
    check_1
    check_2
    check_3
    check_4
    check_5
    check_6
    check_7
    check_8
    check_9
    check_10
    if [ "$SKIPPED" -gt 0 ]; then
        printf '%s/%s passed, %s skipped\n' "$PASSED" "$TOTAL" "$SKIPPED"
    else
        printf '%s/%s passed\n' "$PASSED" "$TOTAL"
    fi
    [ "$((PASSED + SKIPPED))" -eq "$TOTAL" ]
}

boot_checks() {
    init_api || { echo "FAIL 1 prerequisites: the local token is unreadable" >&2; exit 2; }
    resolve_target >/dev/null
    if [ "$DISARM" = 1 ]; then
        step "remove the boot counter unit, file and table" r_boot
        return "$CLEAN_FAIL"
    fi
    check_boot
    if [ "$SKIPPED" -gt 0 ]; then
        printf '%s/%s passed, %s skipped\n' "$PASSED" "$TOTAL" "$SKIPPED"
    else
        printf '%s/%s passed\n' "$PASSED" "$TOTAL"
    fi
    [ "$((PASSED + SKIPPED))" -eq "$TOTAL" ]
}

if [ "$(id -u)" != 0 ]; then
    echo "run this as root on the sandbox VM" >&2
    exit 2
fi
if [ "${CS_GATE_SANDBOX:-}" != 1 ]; then # an explicit opt-in: this script must never run on a production host
    echo "refusing: set CS_GATE_SANDBOX=1 to confirm this is the disposable sandbox VM" >&2
    exit 2
fi
for _t in "$PY3" docker nsenter nft curl "$CS"; do
    command -v "$_t" >/dev/null 2>&1 || { echo "FAIL 1 prerequisites: ${_t} not found" >&2; exit 2; }
done
TMP="$(mktemp -d /tmp/vpnleak.XXXXXX)"
chmod 700 "$TMP"
: >"$TMP/mask.extra"
mkdir -p "$GATE_HOME"
chmod 700 "$GATE_HOME"
trap cleanup_tmp EXIT
trap 'exit 130' INT TERM
# Ctrl-C reaches every process of the pipeline. mask and tee ignore it, so the report of the restore the EXIT trap
# runs still reaches the terminal and the masked log.
case "$MODE" in
    cleanup)
        cleanup_mode 2>&1 | (trap '' INT; mask)
        exit "${PIPESTATUS[0]}"
        ;;
    arm-boot)
        arm_boot 2>&1 | (trap '' INT; mask)
        exit "${PIPESTATUS[0]}"
        ;;
    check-boot)
        boot_checks 2>&1 | (trap '' INT; mask) | (trap '' INT; exec tee "$TMP/run.log")
        exit "${PIPESTATUS[0]}"
        ;;
    run)
        run_checks 2>&1 | (trap '' INT; mask) | (trap '' INT; exec tee "$TMP/run.log")
        exit "${PIPESTATUS[0]}"
        ;;
esac
