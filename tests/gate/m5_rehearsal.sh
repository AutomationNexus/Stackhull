#!/usr/bin/env bash
# WP-41 M5 gate, run as root, one --phase at a time:
#   clean-vm   host A, a clean VM: bootstrap, re-run, self-update, forced-failure rollback, uninstall (16 checks)
#   isolation  host B, the VM clone: the human's attestations plus the egress probes (9 checks)
#   baseline   host B: the pre-bootstrap v1 inventory, app state and edge, recorded (checks 26-28)
#   bootstrap  host B: install.sh next to v1 on a free --port (checks 29-32)
#   dryrun     host B: the wizard attestation, the dry-run report and the read-only proof (checks 33-39)
#   apply      host B: the migration apply and the V1-V24 battery (checks 40-66)
#   rollback   host B: the rollback and the v1-restored checks (67-82)
#   reapply    host B: a fresh dry-run, a second apply and the battery (83-108)
#   finalize   host B: the finalize, then V1 and V2 (109-115)
#   post-reboot host B after a reboot: the manager, the battery subset and no v1 return (116-123)
#   evidence   assembles m5-evidence.md from the phase logs (--logs <dir>) and counts leaks (check 124)
# Usage: m5_rehearsal.sh --phase <phase> [flags]
#   --wheel <file> --gate1 <file> --gate2 <file>   clean-vm: the V, V+gate1 and V+gate2 wheels (SHA256SUMS next
#                                                   to the V wheel, or --sums <file>; install.sh next to this script)
#   --domain <domain>      isolation only: saved in the state file; later phases read it from there
#   --blocked-probe <host:port> / --allowed-probe <url>   isolation: the egress allowlist must block / allow these
#   --port <p>             the manager's panel port for later phases (clean-vm uses the cs.toml port)
#   --logs <dir>           evidence: where the m5-<phase>.log files are (default the cwd)
#   --work-dir <dir>       default /root/cs-m5-gate (0700; files 0600): the state and each phase result
#   --install-args "<args>" extra install.sh flags (e.g. an offline kit's --offline --find-links <dir>), word-split
#                          into every install of this phase; empty by default; only the flag names are printed
# Environment (later phases): CS_GATE_QBIT_USER and CS_GATE_QBIT_PASSWORD, read by name and never printed.
# Prints one `PASS <check>` or `FAIL <check>: <reason>` line per check, then `SUMMARY <phase>: <p>/<t> passed`;
# exits non-zero when any check fails. A failing check never aborts the rest of its phase.
# Every phase after `isolation` calls `interlock` first: it refuses to run unless the work dir holds a passed
# isolation result recorded on THIS host (sha256 of /etc/machine-id) and the phase before it ran.
# All output goes through the mask: public IPv4/IPv6 addresses, the domain (`<domain>`) and the host names
# (`<hostname>`) are replaced; 2001:db8::/32, RFC 1918 and loopback stay. No secret value is printed: the setup
# token is held in a variable and a 0600 temp file in a 0700 temp dir, then shredded. `set -x` is never used.
set -uo pipefail
umask 077

PHASES=(clean-vm isolation baseline bootstrap dryrun apply rollback reapply finalize post-reboot evidence)
PHASE=""
WHEEL="" GATE1="" GATE2="" SUMS="" DOMAIN="" BLOCKED_PROBE="" ALLOWED_PROBE="" PORT_ARG="" LOGS_DIR="." INSTALL_ARGS=""
WORK="/root/cs-m5-gate"
usage() { sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p' | sed '$d' >&2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --phase | --wheel | --gate1 | --gate2 | --sums | --domain | --blocked-probe | --allowed-probe | --port | --logs | --work-dir | --install-args)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
            case "$1" in
                --phase) PHASE="$2" ;;
                --wheel) WHEEL="$2" ;;
                --gate1) GATE1="$2" ;;
                --gate2) GATE2="$2" ;;
                --sums) SUMS="$2" ;;
                --domain) DOMAIN="$2" ;;
                --blocked-probe) BLOCKED_PROBE="$2" ;;
                --allowed-probe) ALLOWED_PROBE="$2" ;;
                --port) PORT_ARG="$2" ;;
                --logs) LOGS_DIR="$2" ;;
                --work-dir) WORK="$2" ;;
                --install-args) INSTALL_ARGS="$2" ;;
            esac
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done
_known=0
for _p in "${PHASES[@]}"; do [ "$PHASE" = "$_p" ] && _known=1; done
[ "$_known" = 1 ] || { echo "--phase must be one of: ${PHASES[*]}" >&2; exit 2; }

CS="/usr/local/bin/cs"
OPT="/opt/stackhull"
ETC="/etc/stackhull"
STATE="/var/lib/stackhull"
SVC="stackhull.service"
UNIT_FILE="/etc/systemd/system/${SVC}"
DROPIN_DIR="/etc/systemd/system/${SVC}.d"
DROPIN="${DROPIN_DIR}/m5-gate-fail.conf"
V1_NET="cognitivesystems"
V1_LABEL="com.docker.compose.project=cognitivesystems"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="${SCRIPT_DIR}/install.sh"
[ -f "$INSTALL_SH" ] || INSTALL_SH="${PWD}/install.sh"

# Pinned helper image (digest-pinned; the script refuses to start without @sha256:). The M3 and M4 gates' pin.
BUSYBOX_IMAGE="docker.io/library/busybox:1.37@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e"

PY3="python3"
TMP=""
TOKH=""
PORT=8800
TOTAL=0
PASSED=0
DROPIN_ACTIVE=0
ANS=""

# --- embedded python helpers (run with `python3 -I -c`, so they never import from the cwd) -----------------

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
        line = HOST_RE.sub("<hostname>", line)
    sys.stdout.write(line)
    sys.stdout.flush()
PYEOF

# argv: field path (dotted). stdin JSON. Strings raw, anything else as JSON.
read -r -d '' JGET_PY <<'PYEOF' || true
import json
import sys

d = json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print(d if isinstance(d, str) else json.dumps(d))
PYEOF

# stdin: `cs doctor --json`. Prints one `BAD <id>: <summary>` per failing check.
read -r -d '' DOCFAIL_PY <<'PYEOF' || true
import json
import sys

try:
    checks = json.load(sys.stdin)["checks"]
except (ValueError, KeyError, TypeError):
    print("no doctor JSON", file=sys.stderr)
    sys.exit(1)
for c in checks:
    if c["status"] == "fail":
        print("BAD %s: %s" % (c["id"], c.get("summary") or ""))
    elif c["status"] == "warn" and "cert" in c["id"] and sys.argv[1:] == ["probe"]:
        print("INFO warn %s" % c["id"])
if sys.argv[1:] == ["probe"]:  # V2: both IPv6 probes reach the internet, in the first family the mode implies
    # The product's verdict is the contract (net/probe_v6.py classify, migrate s11 verify): `ok` is v6 first, or v4
    # first under v6_mode ula (D20 addendum, WP-68); v4 first under nat66/routed is `warn`, which V2 fails.
    by = {c["id"]: c for c in checks}
    for i in ("ipv6.probe.musl", "ipv6.probe.glibc"):
        c = by.get(i) or {}
        d = c.get("data") or {}
        if c.get("status") != "ok" or not d.get("egress"):
            print("BAD %s: status %s, egress %s, first family %s" % (i, c.get("status"), d.get("egress"), d.get("first_family")))
        elif d.get("first_family") == "v4":
            print("INFO %s: v4 first, ok under v6_mode ula" % i)
PYEOF

# stdin: GET /api/activity. argv: result|-. Prints how many system.self_update rows carry that result.
read -r -d '' ACT_PY <<'PYEOF' || true
import json
import sys

want = sys.argv[1]
n = 0
for it in json.load(sys.stdin)["items"]:
    if it.get("action") != "system.self_update":
        continue
    det = it.get("detail") or {}
    if want == "-" or (isinstance(det, dict) and det.get("result") == want):
        n += 1
print(n)
PYEOF

# stdin: `docker inspect` of the v1 containers. Prints the router hosts (Host(`x`) in traefik rule labels), sorted;
# a container labelled traefik.enable=false (any case) is skipped.
read -r -d '' ROUTERS_PY <<'PYEOF' || true
import json
import re
import sys

hosts = set()
for c in json.load(sys.stdin):
    labels = (c.get("Config") or {}).get("Labels") or {}
    if str(labels.get("traefik.enable", "")).strip().lower() == "false":
        continue  # Traefik ignores the container, so its router labels serve nothing
    for k, v in labels.items():
        if k.startswith("traefik.http.routers.") and k.endswith(".rule"):
            hosts.update(re.findall(r"Host\(`([^`]+)`\)", v))
print("\n".join(sorted(hosts)))
PYEOF

# stdin: `docker inspect` of the v1 containers (inv, state, ids, probes), or argv: two .states files (cmp).
# inv: `C name image imageid cfg` with cfg = sha256/12 of Config, HostConfig and Mounts (env values only hashed).
# state: `S name status health restartcount startedat`, the volatile part, kept out of the inventory.
# ids: `P name puid pgid` (no leading slash; `-` when unset), the only env values printed (WP-131).
# probes: the dirs check 82 writes in: /config unless it is a read-only bind, then the first other rw bind (WP-131).
# cmp: `BAD name ...` when a container's StartedAt moved while its RestartCount did not (a start the restart policy
# did not make), `WARN name ...` for any other run-state change (a restart loop, a health flip).
read -r -d '' INV_PY <<'PYEOF' || true
import hashlib
import json
import sys

mode = sys.argv[1]
if mode == "cmp":
    def load(f):
        out = {}
        for ln in open(f, encoding="utf-8"):
            w = ln.split()
            if len(w) == 6 and w[0] == "S":
                out[w[1]] = w[2:]
        return out

    a, b = load(sys.argv[2]), load(sys.argv[3])
    for n in sorted(set(a) & set(b)):
        if a[n] == b[n]:
            continue
        if a[n][3] != b[n][3] and a[n][2] == b[n][2]:
            print("BAD %s started again with restart count %s" % (n, b[n][2]))
        else:
            print("WARN %s run state %s/%s/restarts %s -> %s/%s/restarts %s" % (n, a[n][0], a[n][1], a[n][2], b[n][0], b[n][1], b[n][2]))
    sys.exit(0)
for c in json.load(sys.stdin):
    name = c.get("Name") or "-"
    if mode == "inv":
        mounts = sorted(c.get("Mounts") or [], key=lambda m: str(m.get("Destination")))
        keep = {"Config": c.get("Config"), "HostConfig": c.get("HostConfig"), "Mounts": mounts}
        cfg = hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()[:12]
        print("C %s %s %s %s" % (name, (c.get("Config") or {}).get("Image") or "-", c.get("Image") or "-", cfg))
    elif mode == "ids":
        env = dict(e.split("=", 1) for e in (c.get("Config") or {}).get("Env") or [] if "=" in e)
        print("P %s %s %s" % (name.lstrip("/"), env.get("PUID") or "-", env.get("PGID") or "-"))
    elif mode == "probes":
        binds = [m for m in c.get("Mounts") or [] if m.get("Type") == "bind"]
        if not any(m.get("Destination") == "/config" and not m.get("RW") for m in binds):
            print("/config")
        rw = [m.get("Destination") for m in binds if m.get("RW") and m.get("Destination") not in (None, "/config")]
        if rw:
            print(rw[0])
    else:
        st = c.get("State") or {}
        health = (st.get("Health") or {}).get("Status") or "-"
        print("S %s %s %s %s %s" % (name, st.get("Status") or "-", health, c.get("RestartCount", 0), st.get("StartedAt") or "-"))
PYEOF

# argv: the run's ownership-paths.jsonl.gz (s07a CHANGE_LIST: one `{"root", "path", "uid", "gid"}` per chowned
# entry, path "." for the root itself, uid/gid its owner before the chown), the D19 owner uid:gid, the apply's changed
# count (MIG_PY owned). Check 82 after a rollback: each listed path that still exists is owned uid:gid or by its
# recorded previous owner, as a v1 entrypoint re-chowns its own config dir on restart (MIGRATION section 6, WP-131).
# Prints `BAD` lines and one `INFO` counts line; never a path.
read -r -d '' RBOWN_PY <<'PYEOF' || true
import collections
import gzip
import json
import os
import sys

own, owned = tuple(int(x) for x in sys.argv[2].split(":")), int(sys.argv[3] or 0)
n = at_own = back = gone = 0
other = collections.Counter()
try:
    with gzip.open(sys.argv[1], "rt", encoding="utf-8") as fh:
        for ln in fh:
            if not ln.strip():
                continue
            x = json.loads(ln)
            n += 1
            try:
                st = os.lstat(os.path.normpath(os.path.join(x["root"], x["path"])))
            except FileNotFoundError:
                gone += 1
                continue
            if (st.st_uid, st.st_gid) == own:
                at_own += 1
            elif (st.st_uid, st.st_gid) == (int(x["uid"]), int(x["gid"])):
                back += 1
            else:
                other["%d:%d" % (st.st_uid, st.st_gid)] += 1
except (OSError, EOFError, ValueError, KeyError, TypeError) as exc:
    print("BAD the ownership path list is unreadable (%s)" % type(exc).__name__)
    sys.exit(0)
if not n and owned:
    print("BAD the ownership path list is empty, the apply changed %d" % owned)
if other:
    top = ", ".join("%s x%d" % kv for kv in other.most_common(3))
    print("BAD %d of %d listed paths are owned neither %d:%d nor by their recorded previous owner (%s)" % (sum(other.values()), n, own[0], own[1], top))
print("INFO listed %d (the apply changed %d): %d at %d:%d, %d back at the recorded owner, %d gone" % (n, owned, at_own, own[0], own[1], back, gone))
PYEOF

# stdin: an *arr list endpoint. argv: app, kind. Prints `app<TAB>kind<TAB>name`, sorted.
read -r -d '' NAMES_PY <<'PYEOF' || true
import json
import sys

for n in sorted(str(x.get("name", "")) for x in json.load(sys.stdin)):
    print("%s\t%s\t%s" % (sys.argv[1], sys.argv[2], n))
PYEOF

# stdin: qbit /api/v2/torrents/info. Prints `hash<TAB>save_path<TAB>content_path<TAB>progress<TAB>state`, sorted.
read -r -d '' TORR_PY <<'PYEOF' || true
import json
import sys

for t in sorted(json.load(sys.stdin), key=lambda t: t["hash"]):
    print("\t".join([t["hash"], t.get("save_path", ""), t.get("content_path", ""), "%.4f" % t.get("progress", 0), t.get("state", "")]))
PYEOF

# argv: base.tsv new.tsv (the TORR_PY format). Prints one line per violation of the torrent comparison (counts only).
read -r -d '' TORRCMP_PY <<'PYEOF' || true
import sys


def load(p):
    return {f[0]: f for f in (ln.rstrip("\n").split("\t") for ln in open(p, encoding="utf-8")) if len(f) == 5}


a, b = load(sys.argv[1]), load(sys.argv[2])
if set(a) != set(b):
    print("the hash set differs (-%d +%d)" % (len(set(a) - set(b)), len(set(b) - set(a))))
both = set(a) & set(b)
paths = sum(1 for h in both if a[h][1:3] != b[h][1:3])
lower = sum(1 for h in both if float(b[h][3]) < float(a[h][3]))
sick = sum(1 for h in both if b[h][4] in ("missingFiles", "error") and a[h][4] not in ("missingFiles", "error"))
for n, what in ((paths, "paths changed"), (lower, "with lower progress"), (sick, "newly missingFiles or error")):
    if n:
        print("%d torrents %s" % (n, what))
PYEOF

# argv: config.toml. Prints Stalwart's proxy.trusted-networks as sorted JSON (tomllib, else the raw line).
read -r -d '' STALWART_PY <<'PYEOF' || true
import json
import sys

txt = open(sys.argv[1], encoding="utf-8").read()
v = None
try:
    import tomllib

    d = tomllib.loads(txt)
    v = (d.get("proxy") or {}).get("trusted-networks", d.get("proxy.trusted-networks"))
except Exception:
    v = " ".join(ln.split("=", 1)[-1].strip() for ln in txt.splitlines() if "trusted-networks" in ln)
print(json.dumps(v, sort_keys=True))
PYEOF

# argv: config.toml. Prints a sha256/16 of the keys Stalwart's configure manages (WP-138): the certificate table, the
# fallback admin, use-x-forwarded and the three PROXY listeners' trusted-networks. Never a value (the admin secret).
read -r -d '' MAILCFG_PY <<'PYEOF' || true
import hashlib
import json
import re
import sys

txt = open(sys.argv[1], encoding="utf-8").read()
LIS = ("smtp", "submissions", "imaptls")


def num(n):
    if isinstance(n, dict):
        n = {k: num(v) for k, v in n.items()}
        if n and all(k.isdigit() for k in n):
            return [n[k] for k in sorted(n, key=int)]
    return n


try:
    import tomllib

    d = num(tomllib.loads(txt))
    srv = d.get("server") or {}
    lis = srv.get("listener") or {}
    keep = {
        "certificate": d.get("certificate"),
        "fallback-admin": (d.get("authentication") or {}).get("fallback-admin"),
        "use-x-forwarded": (srv.get("http") or {}).get("use-x-forwarded"),
        "trusted": {n: ((lis.get(n) or {}).get("proxy") or {}).get("trusted-networks") for n in LIS},
    }
except ImportError:  # no tomllib (python < 3.11): the managed lines, order-free
    want = ("certificate.", "authentication.fallback-admin.", "server.http.use-x-forwarded")
    want += tuple("server.listener.%s.proxy.trusted-networks" % n for n in LIS)
    sec, keep = "", []
    for ln in txt.splitlines():
        h = re.match(r"^\s*\[([^\[\]]+)\]\s*(#.*)?$", ln)
        if h:
            sec = h.group(1).strip() + "."
        elif "=" in ln and not ln.lstrip().startswith("#"):
            k, v = ln.split("=", 1)
            full = sec + re.sub(r"\s+", "", k)
            if full.startswith(want):
                keep.append(full + "=" + v.strip())
    keep = sorted(keep)
print(hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()[:16])
PYEOF

# argv: mode, report.json, [expected EnableIPv6 true|false, baseline dashboard kind]. Table modes: paths map roots venv settings ips images sideimages kept takeovers.
# check: `BAD <reason>` lines plus one `INFO` counts line. paths: `container<TAB>path` per section 3 path.
# summary: the sanitized names-and-counts summary (check 39).
read -r -d '' DRYRPT_PY <<'PYEOF' || true
import json
import os
import sys

mode = sys.argv[1]
r = json.load(open(sys.argv[2], encoding="utf-8"))
plan = r.get("plan") or {}
secs = {s.get("n"): (s.get("data") or {}) for s in r.get("sections") or []}
apps = plan.get("apps") or []
rows = (secs.get(2) or {}).get("containers") or []
oos = sorted(c["container"] for c in rows if c.get("kind") in ("out_of_set", "leftover"))
sides = {a["app_id"]: [str(s.get("v1_container")) for s in a.get("sidecars") or []] for a in apps}
paths = [(a.get("v1_container"), p) for a in apps for p in ((secs.get(3) or {}).get("apps") or {}).get(a["app_id"], {}).get("paths", [])]
if mode == "check":
    bad = []
    if r.get("blockers"):
        bad.append("%d blockers (%s)" % (len(r["blockers"]), ",".join(sorted({b["code"] for b in r["blockers"]}))))
    # a leftover (v1 Redis, Traefik_cert_dumper) is a documented removal (MIGRATION section 1, section 3 item 9,
    # section 5 step 10): it must be listed in the plan's removals like an out-of-set container, not mapped
    gone = {c.get("container") for c in (plan.get("removals") or {}).get("containers") or []}
    lost = [c["container"] for c in rows if c.get("kind") in ("out_of_set", "leftover") and c["container"] not in gone]
    # a v1 sidecar (BetterDesk_server, Paperless_gotenberg) is stopped, removed and restored with its app (MIGRATION
    # section 5 step 3, ARCH section 6): it is mapped when the plan lists it under that app's sidecars
    other = [c["container"] for c in rows if c.get("kind") not in ("app", "out_of_set", "leftover")
             and not (c.get("kind") == "sidecar" and c["container"] in sides.get(c.get("app_id"), ()))]
    if lost or other or not rows:
        bad.append("%d containers are neither mapped nor a listed removal (of %d)" % (len(lost) + len(other), len(rows)))
    res = [p["result"] for _, p in paths]
    if res.count("fail"):
        bad.append("%d section 3 paths fail" % res.count("fail"))
    # MIGRATION section 3 item 4: rendered must cover v1; an addition passes only when it is one of the derived
    # trusted_proxy_cidrs (the adopted bridge subnets), the same networks v1's Traefik already trusts
    st = (secs.get(4) or {}).get("stalwart_trusted_networks")
    derived = ((secs.get(4) or {}).get("network") or {}).get("derived_trusted_proxy_cidrs") or []
    if isinstance(st, dict):
        wide = [n for n in st.get("added") or [] if n not in derived]
        if not st.get("ok") or wide:
            bad.append("the Stalwart trusted-networks do not cover v1 or add a non-derived network (%d added outside %s)" % (len(wide), ",".join(derived) or "none"))
    if bool((plan.get("network") or {}).get("enable_ipv6")) != (sys.argv[3] == "true"):
        bad.append("EnableIPv6 in the report differs from the baseline (%s)" % sys.argv[3])
    kind = ((secs.get(1) or {}).get("dashboard") or {}).get("kind")
    if kind not in ("unit", "none") or (sys.argv[4] == "unit" and kind != "unit"):
        bad.append("the v1 dashboard is classified %s, baseline %s" % (kind, sys.argv[4]))
    for b in bad:
        print("BAD " + b)
    print("INFO apps=%d out_of_set=%d paths=%d warn=%d deferred=%d blockers=%d leftover=%d sidecar=%d" % (len(apps), len(oos), len(res), res.count("warn"), res.count("deferred"), len(r.get("blockers") or []), sum(c.get("kind") == "leftover" for c in rows), sum(c.get("kind") == "sidecar" for c in rows)))
elif mode == "paths":
    for c, p in paths:
        print("%s\t%s" % (c, p["path"]))
elif mode == "map":
    for a in apps:
        print("%s\t%s" % (a.get("v1_container"), a["app_id"]))
elif mode == "roots":
    for x in (secs.get(8) or {}).get("roots") or []:
        print("%s\t%s\t%s" % (x.get("label"), x.get("root"), x.get("wrong")))
elif mode == "venv":
    lay = plan.get("install_layout") or {}
    print("%s\t%s" % (lay.get("kind") or "", lay.get("venv") or ""))
elif mode == "settings":
    st = plan.get("settings") or {}
    print("%s\t%s\t%s" % (st.get("config_root") or "", st.get("data_root") or "", os.path.dirname(plan.get("v1_state_path") or "")))
elif mode == "ips":
    for a in apps:
        for n, ip in (a.get("static_ips") or {}).items():
            for fam, addr in sorted(ip.items()):
                print("%s\t%s\t%s\t%s" % (a["app_id"], n, fam, addr))
elif mode == "images":
    for a in apps:
        print("%s\t%s" % (a["app_id"], a.get("image") or ""))
elif mode == "sideimages":  # the image each v1 sidecar ran (V24 names a migrated sidecar that runs another)
    for a in apps:
        for s in a.get("sidecars") or []:
            print("%s\t%s\t%s" % (a["app_id"], s.get("v1_container"), s.get("image") or ""))
elif mode == "takeovers":
    for x in plan.get("links") or []:
        if x.get("rename"):
            print("%s\t%s\t%s\t%s" % (x.get("app"), x.get("kind"), x.get("name"), x["rename"]))
elif mode == "kept":
    kd = {d for c in (plan.get("removals") or {}).get("containers", []) for d in c.get("kept_dirs") or []}
    kd |= {os.path.join((plan.get("settings") or {}).get("config_root") or "", d) for d in (secs.get(9) or {}).get("orphan_config_dirs") or []}
    print("\n".join(sorted(kd | set((secs.get(9) or {}).get("left_behind") or []))))
else:
    print("apps (v1 container -> app id):")
    for a in sorted(apps, key=lambda a: a["app_id"]):
        print("  %s -> %s" % (a.get("v1_container"), a["app_id"]))
    print("sidecars (v1 container -> app id):")
    for n, app_id in sorted((n, a) for a, side in sides.items() for n in side) or [("none", None)]:
        print("  %s" % n + (" -> %s" % app_id if app_id else ""))
    print("out-of-set: %s" % (", ".join(oos) or "none"))
    tk = [x for x in plan.get("links") or [] if x.get("rename")]
    print("takeovers (%d):" % len(tk))
    for x in tk:
        print("  %s %s %s -> %s" % (x.get("app"), x.get("kind"), x.get("name"), x["rename"]))
    print("ownership per root (entries, wrong owner):")
    for x in (secs.get(8) or {}).get("roots") or []:
        print("  %s: %s, %s" % (x.get("label"), x.get("entries"), x.get("wrong")))
    print("estimated downtime: %s s" % (secs.get(10) or {}).get("total_s"))
PYEOF

# argv: evidence file. Counts what must not be there: `domain=N hosts=N ipv4=N ipv6=N`. Never prints a match.
read -r -d '' EVCOUNT_PY <<'PYEOF' || true
import ipaddress
import os
import re
import sys

txt = open(sys.argv[1], encoding="utf-8", errors="replace").read()
dom = os.environ.get("GATE_MASK_DOMAIN", "")
hosts = [h for h in os.environ.get("GATE_MASK_HOST", "").split() if len(h) >= 3]
n_dom = len(re.findall(re.escape(dom), txt, re.I)) if dom else 0
n_host = sum(len(re.findall(r"(?<![\w.-])" + re.escape(h) + r"(?![\w-])", txt, re.I)) for h in set(hosts))


def public(rx, cls):
    n = 0
    for m in re.findall(rx, txt):
        try:
            a = cls(m)
        except ValueError:
            continue
        n += a.is_global and not (a.version == 6 and a in ipaddress.ip_network("2001:db8::/32"))
    return n


v4 = public(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)", ipaddress.IPv4Address)
v6 = public(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])", ipaddress.IPv6Address)
print("domain=%d hosts=%d ipv4=%d ipv6=%d" % (n_dom, n_host, v4, v6))
PYEOF

# argv: secrets dir, out file. Writes every single-line value of 8+ chars to the 0600 out file; prints only the count.
read -r -d '' SECVALS_PY <<'PYEOF' || true
import os
import sys

vals = set()
for d, _, fs in os.walk(sys.argv[1]):
    for f in fs:
        try:
            v = open(os.path.join(d, f), "rb").read().decode("utf-8").strip()
        except (OSError, UnicodeDecodeError):
            continue
        if len(v) >= 8 and "\n" not in v and "\r" not in v:
            vals.add(v)
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("".join(v + "\n" for v in sorted(vals)))
print("loaded %d" % len(vals))
PYEOF

# stdin: `cs migrate --status --json`. argv: state | runid | steps | summary | downtime | owned | kept <config_root>.
# steps: `BAD` per step that is not done. summary: `INFO` lines (wall time, step 7a, per-app table) as names and counts only.
# kept: the dirs of kept_data, one per line, absolute. owned: the sum of the per-root changed counts.
read -r -d '' MIG_PY <<'PYEOF' || true
import json
import os
import sys
from datetime import datetime

d = json.load(sys.stdin)
mode = sys.argv[1]
steps = d.get("steps") or []


def secs(s):
    if not s.get("started_at") or not s.get("finished_at"):
        return None
    return (datetime.fromisoformat(s["finished_at"]) - datetime.fromisoformat(s["started_at"])).total_seconds()


if mode == "state":
    print(d.get("state"))
elif mode == "runid":
    print(d.get("run_id") or "")
elif mode == "steps":
    for s in steps:
        if s["state"] != "done":
            print("BAD step %s is %s%s" % (s["id"], s["state"], " (%s)" % s["error"] if s.get("error") else ""))
    if not steps:
        print("BAD the status lists no steps")
elif mode == "summary":
    t = [s for s in steps if s.get("started_at") and s.get("finished_at")]
    if t:
        wall = (max(datetime.fromisoformat(s["finished_at"]) for s in t) - min(datetime.fromisoformat(s["started_at"]) for s in t)).total_seconds()
        print("INFO wall time %.0f s; steps done %d of %d" % (wall, sum(s["state"] == "done" for s in steps), len(steps)))
    own = d.get("ownership") or {}
    print("INFO step 7a %s s; ownership %s" % (next((secs(s) for s in steps if s["id"] == "s7a"), None), ", ".join("%s changed %s of %s" % (k, v.get("changed"), v.get("seen")) for k, v in sorted(own.items()))))
    print("INFO edge downtime %s s" % d.get("edge_downtime_s"))
    for a in d.get("apps") or []:
        print("INFO app %s %s" % (a["app_id"], a["state"]))
elif mode == "downtime":
    print(d.get("edge_downtime_s"))
elif mode == "owned":
    print(sum(int(v.get("changed") or 0) for v in (d.get("ownership") or {}).values()))
elif mode == "kept":
    kd = d.get("kept_data") or {}
    out = {x for v in (kd.get("containers") or {}).values() for x in v}
    out |= {x if os.path.isabs(x) else os.path.join(sys.argv[2], x) for x in (kd.get("orphan_config_dirs") or []) + (kd.get("left_behind") or [])}
    print("\n".join(sorted(out)))
PYEOF

# stdin: `cs links list --json` (a bare list) or `cs links sync --json`. argv: list | sync.
# Prints `BAD` lines, an `INFO` count line, and for sync `WRITES <n>`. The LINKS section 8 manual steps may be `checklist`.
read -r -d '' LNK_PY <<'PYEOF' || true
import json
import sys

doc = json.load(sys.stdin)
rows = doc["links"] if isinstance(doc, dict) else doc
SEC8 = {"plex-signin", "plex-setup", "qbit-connection"}
for r in rows:
    mode, st = r.get("mode"), r.get("status")
    name = "%s->%s %s" % (r.get("consumer"), r.get("provider"), r.get("capability"))
    if st in ("error", "conflict", "exists-unmanaged"):
        print("BAD link %s is %s" % (name, st))
    elif st == "checklist" and r.get("error") in SEC8:
        print("INFO link %s is a manual step (%s)" % (name, r.get("error")))
    elif st == "pending" and str(r.get("error") or "").startswith("deferred:"):
        # links/reconcile.py: a v1 deferral (the consumer's first update) or the shared-VPN join deferral (a redeploy)
        if str(r.get("error") or "").startswith("deferred: the consumer has not joined the shared VPN yet"):
            print("INFO link %s waits for its consumer's redeploy to join the shared VPN" % name)
        else:
            print("INFO link %s is deferred (the consumer runs its v1 image)" % name)
    elif (mode == "auto" and st != "ok") or (mode != "auto" and st not in ("ok", "checklist")):
        print("BAD link %s (%s) is %s" % (name, mode, st))
print("INFO links: %d" % len(rows))
if sys.argv[1] == "sync":
    print("WRITES %s" % doc.get("writes_total"))
PYEOF

# argv: base arr-names.tsv, new arr-names.tsv, takeovers.tsv (app, kind, name, rename). Prints one line per violation of V21:
# the takeovers renamed exactly as the report listed, the rarrnomore entries gone, nothing else changed.
read -r -d '' LNAMES_PY <<'PYEOF' || true
import sys


def rows(p):
    return {tuple(ln.rstrip("\n").split("\t")) for ln in open(p, encoding="utf-8") if ln.strip()}


# The plan's takeover kinds are s08's names; the arr-names lists use the *arr API resource names. A copy of
# src/stackhull/migrate/steps/s08_links.py RESOURCES (this helper runs under the host python3, not the cs
# venv, so it cannot import it; tests/unit/test_gate_m5.py keeps the two equal).
RESOURCES = {"download_clients": "downloadclient", "notifications": "notification", "applications": "applications", "indexer_proxies": "indexerProxy"}
base, new = rows(sys.argv[1]), rows(sys.argv[2])
ren = {(r[0], RESOURCES.get(r[1], r[1]), r[2]): r[3]
       for r in (ln.rstrip("\n").split("\t") for ln in open(sys.argv[3], encoding="utf-8") if ln.strip())}
want = set()
for a, k, n in base:
    if "rarrnomore" in n.lower():
        continue
    want.add((a, k, ren.get((a, k, n), n)))
if want - new:
    print("%d expected names are missing (renamed or kept)" % len(want - new))
if new - want:
    print("%d names are new or still carry an old name" % len(new - want))
if any("rarrnomore" in n.lower() for _, _, n in new):
    print("a rarrnomore entry is still there")
PYEOF

# argv: app ids. Run with the cs venv python (as the M4 gate's REG_PY): the bundled manifests, never a per-app list.
# `RUNAS <id>`: main does not run as 911 during the rehearsal, either `runs_as: image` (ADR-052) or `v1.cutover.runs_as:
# v1` (WP-116: v1's own user while on the v1 digest, which V24 requires). `SSO <id> <host>...`: auth default has sso (D12).
read -r -d '' MANI_PY <<'PYEOF' || true
import sys

from stackhull.apps.registry import Registry

reg = Registry.load()
for a in sys.argv[1:]:
    try:
        m = reg.get(a)
    except Exception:
        continue
    cut = getattr(m.v1, "cutover", None)
    if m.containers.main.runs_as == "image" or (cut is not None and cut.runs_as == "v1"):
        print("RUNAS", a)
    if "sso" in m.auth.default.split("+"):
        extra = getattr(getattr(getattr(m, "routes", None), "http", None), "additional_hosts", None) or ()
        print("SSO", a, m.http_host or a, *extra)
PYEOF

# argv: state dir, pgid. Walks the state dir like `state.perms` (S2) with the M4 gate's copy of the rule table; the
# default rule (0700 dirs, 0600 files, root) also covers migration/<ts>/ (S17). Prints `BAD` lines and `CHECKED <n>`.
read -r -d '' PERMS_PY <<'PYEOF' || true
import os
import re
import stat
import sys

root, pgid = sys.argv[1], int(sys.argv[2])
RESTORE = re.compile(r"^\.(?:pre-)?restore-\d{8}T\d{6}Z$")
bad = []
checked = 0


def rule(p, is_dir):
    if len(p) >= 3 and p[0] == "stacks" and p[2] == "files" or len(p) >= 5 and p[0] == "snapshots" and p[3:5] == ("stack", "files"):
        return ((0o750,) if is_dir else (0o640, 0o750)), pgid, None, True
    if p and p[0] == "certs":
        return ((0o750,) if is_dir else (0o640,)), pgid, None, True
    if p[:2] == ("acme", "webroot"):
        return (0o755,), None, 65534, True
    if p[:2] == ("acme", "lego"):
        return ((0o700,) if is_dir else (0o600,)), None, 65534, True
    if len(p) >= 3 and p[:2] == ("acme", "run"):
        return ((0o700,) if is_dir else (0o400, 0o600)), None, 65534, True
    return ((0o700,) if is_dir else (0o600,)), None, 0, False


stack = [(root, ())]
while stack:
    path, parts = stack.pop()
    try:
        st = os.lstat(path)
    except OSError:
        continue
    rp = parts[1:] if len(parts) > 1 and RESTORE.match(parts[0]) else parts
    rel = "/".join(parts) or "."
    if stat.S_ISLNK(st.st_mode):
        if not (len(rp) == 3 and rp[0] == "certs" and rp[2] == "current"):
            bad.append("%s is a symlink" % rel)
        continue
    checked += 1
    is_dir = stat.S_ISDIR(st.st_mode)
    modes, gid, owner, exc = rule(rp, is_dir)
    if stat.S_IMODE(st.st_mode) not in modes or (owner is not None and st.st_uid != owner) or (gid is not None and st.st_gid != gid):
        bad.append("%s is %04o %d:%d" % (rel, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid))
    if not exc and st.st_uid != 0:
        bad.append("%s is owned by %d" % (rel, st.st_uid))
    if is_dir and rp[:2] != ("acme", "webroot"):
        try:
            names = sorted(os.listdir(path))
        except OSError:
            continue
        stack.extend((os.path.join(path, n), parts + (n,)) for n in reversed(names))
for b in bad[:8]:
    print("BAD %s" % b)
if len(bad) > 8:
    print("BAD (+%d more)" % (len(bad) - 8))
print("CHECKED %d" % checked)
PYEOF

# --- helpers ---------------------------------------------------------------------------------------

mask() { GATE_MASK_DOMAIN="$DOMAIN" GATE_MASK_HOST="$(hostname -s 2>/dev/null) $(hostname -f 2>/dev/null)" "$PY3" -I -c "$MASK_PY"; }
pyrun() { "$PY3" -I -c "$@"; }
info() { printf '     %s\n' "$*"; }

ok() { # <check>
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
    printf 'PASS %s\n' "$1"
}

bad() { # <check> <reason>
    TOTAL=$((TOTAL + 1))
    printf 'FAIL %s: %s\n' "$1" "$(printf '%s' "$2" | tr '\n' ' ' | cut -c1-400)"
    return 1
}

verdict() { # <check> <reason>: empty reason passes
    if [ -z "$2" ]; then ok "$1"; else bad "$1" "$2" || true; fi
}

state_get() { sed -n "s/^$1=//p" "$WORK/state.env" 2>/dev/null | head -n 1; }
state_put() { # <key> <value>: replaces the key in the 0600 state file
    local f="$WORK/state.env"
    touch "$f" && chmod 600 "$f"
    { grep -v "^$1=" "$f" 2>/dev/null; printf '%s=%s\n' "$1" "$2"; } >"$f.new" && mv -f -- "$f.new" "$f"
}
machine_sha() { sha256sum /etc/machine-id 2>/dev/null | cut -d' ' -f1; }
result_of() { cut -d' ' -f1 "$WORK/$1.result" 2>/dev/null; }

prev_of() {
    case "$1" in
        baseline) echo isolation ;; bootstrap) echo baseline ;; dryrun) echo bootstrap ;; apply) echo dryrun ;;
        rollback) echo apply ;; reapply) echo rollback ;; finalize) echo reapply ;; post-reboot) echo finalize ;;
        evidence) echo post-reboot ;;
    esac
}

# The interlock: every phase after `isolation` calls this first. It exits 2 (after a FAIL line) unless this host
# passed `isolation` (the recorded machine-id hash is this host's) and the phase before this one ran and passed.
# `rollback` may also follow a failed `apply` as a recovery rehearsal; the gate result is then fail.
interlock() { # <phase>
    local want have prev pr
    want="$(cut -d' ' -f2 "$WORK/isolation.result" 2>/dev/null)"
    have="$(machine_sha)"
    if [ "$(result_of isolation)" != pass ] || [ -z "$have" ] || [ "$want" != "$have" ]; then
        printf 'FAIL interlock: no passed isolation result from this host in %s; run --phase isolation on the clone first\n' "$WORK"
        exit 2
    fi
    prev="$(prev_of "$1")"
    pr="$(result_of "$prev")"
    if [ "$pr" = pass ]; then return 0; fi
    if [ "$1" = rollback ] && [ "$pr" = fail ]; then
        info "note: apply failed; rollback runs as a recovery rehearsal and the gate result stays fail"
        touch "$WORK/gate-failed"
        return 0
    fi
    printf 'FAIL interlock: phase %s has not passed (%s), so %s will not run\n' "$prev" "${pr:-not run}" "$1"
    exit 2
}

# A human's answer from the terminal: sets ANS (y or n). The question and the answer go to the log.
ask() { # <tag> <question>
    local tag="$1" line=""
    shift
    ANS=n
    { : </dev/tty; } 2>/dev/null || { info "no terminal for the prompt ${tag}"; return 1; }
    printf '\n%s (%s) [y/N]: ' "$*" "$tag" >/dev/tty
    IFS= read -r -t 900 line </dev/tty || line=""
    case "$line" in y | Y | yes | YES | Yes) ANS=y ;; esac
    printf 'ASK %s: %s -> %s\n' "$tag" "$*" "$ANS"
    [ "$ANS" = y ]
}

sums_file() { # prints the SHA256SUMS path
    if [ -n "$SUMS" ]; then printf '%s' "$SUMS"; else printf '%s/SHA256SUMS' "$(dirname "$WHEEL")"; fi
}
want_sha() { # <file>: the sha256 SHA256SUMS lists for the file's basename
    awk -v f="$(basename -- "$1")" '{n=$2; sub(/^\*/, "", n); if (n == f) print $1}' "$(sums_file)" | head -n 1
}
wheel_version() { basename -- "$1" | sed -n 's/^stackhull-\(.*\)-py3-none-any\.whl$/\1/p'; }

cfg_port() { sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$ETC/cs.toml" 2>/dev/null | head -n 1; }
set_port() { PORT="${PORT_ARG:-$(cfg_port)}"; PORT="${PORT:-8800}"; }

health_json() { curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null; }
wait_health() { # <version> [seconds]: succeeds once /api/health reports ok and that version
    local want="$1" i max="${2:-90}" h
    for i in $(seq 1 "$max"); do
        h="$(health_json)" || h=""
        if [ -n "$h" ] && [ "$(printf '%s' "$h" | pyrun "$JGET_PY" status 2>/dev/null)" = ok ] \
            && [ "$(printf '%s' "$h" | pyrun "$JGET_PY" version 2>/dev/null)" = "$want" ]; then return 0; fi
        sleep 1
        : "$i"
    done
    return 1
}

tok_header() { # the local token as a curl header file (0600)
    TOKH="$TMP/token.h"
    [ -r "$STATE/local-token" ] || return 1
    printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$STATE/local-token")" >"$TOKH"
}
act_count() { # <result|->: self-update activity rows with that result
    curl -fsS --max-time 20 -H "@${TOKH}" "http://127.0.0.1:${PORT}/api/activity?action=system.self_update&limit=200" 2>/dev/null \
        | pyrun "$ACT_PY" "$1" 2>/dev/null || echo -1
}
wait_act() { # <result> <count>: wait up to 60 s until the rows reach the count
    local i
    for i in $(seq 1 30); do
        [ "$(act_count "$1")" -ge "$2" ] && return 0
        sleep 2
    done
    return 1
}

cur_venv() { basename -- "$(readlink "$OPT/current" 2>/dev/null)" 2>/dev/null; }
venv_set() { # the sorted venv dir names, space separated
    local d out=""
    for d in $(cd "$OPT" 2>/dev/null && ls -d venv-* 2>/dev/null | LC_ALL=C sort); do out="${out}${d} "; done
    printf '%s' "${out% }"
}
exists_any() { local p; for p in "$@"; do [ -e "$p" ] && return 0; done; return 1; }
shred_rm() { shred -u -- "$@" 2>/dev/null || rm -f -- "$@"; }

install_arg_names() { # the flag words of --install-args (values left out), for the evidence
    local a n=""
    # shellcheck disable=SC2086  # word-split on purpose, the same way run_install passes them
    for a in $INSTALL_ARGS; do case "$a" in -*) n="${n:+$n }${a%%=*}" ;; esac; done
    printf '%s' "${n:-none}"
}
run_install() { # <wheel> [extra args]: output kept in a 0600 file; sets IRC. --install-args go last
    local w="$1"
    shift
    [ -z "$INSTALL_ARGS" ] || info "install.sh extra flags: $(install_arg_names)"
    # shellcheck disable=SC2086  # --install-args is word-split on purpose
    bash "$INSTALL_SH" --wheel "$w" --wheel-sha256 "$(want_sha "$w")" "$@" $INSTALL_ARGS >"$TMP/install.out" 2>&1
    IRC=$?
}
show_install() { # the install log with the setup token line replaced
    awk 'p {print "<setup-token>"; p=0; next} /one-time setup token/ {p=1} {print}' "$TMP/install.out" | sed 's/^/     /'
}
token_lines() { grep -c 'one-time setup token' "$TMP/install.out"; }
token_value() { awk 'p {print; exit} /one-time setup token/ {p=1}' "$TMP/install.out"; }

scrub_secrets() { # credentials, API-key headers, the secrets-store values and the evidence draft never outlive the phase
    shred_rm "$TMP"/qb.* "$TMP"/key.* "$TMP"/secret-values "$TMP"/evidence.md
}

cleanup_phase() {
    [ -z "$TMP" ] || scrub_secrets
    if [ "$DROPIN_ACTIVE" = 1 ] || [ -e "$DROPIN" ]; then
        rm -f -- "$DROPIN"
        rmdir "$DROPIN_DIR" 2>/dev/null
        systemctl daemon-reload 2>/dev/null
        DROPIN_ACTIVE=0
    fi
}
# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup_main() { [ -z "$TMP" ] || rm -rf -- "$TMP"; }

tm() { printf '%s\t%s\n' "$1" "$2" >>"$WORK/timings.tsv"; } # <label> <seconds>: the evidence phase lists these

finish_phase() { # <phase>
    tm "$1" "$SECONDS"
    printf 'SUMMARY %s: %s/%s passed\n' "$1" "$PASSED" "$TOTAL"
    if [ "$PASSED" -eq "$TOTAL" ] && [ "$TOTAL" -gt 0 ]; then
        printf 'pass %s\n' "$(machine_sha)" >"$WORK/$1.result"
        return 0
    fi
    printf 'fail %s\n' "$(machine_sha)" >"$WORK/$1.result"
    return 1
}

# --- phase clean-vm (host A): checks 1-16 --------------------------------------------------------------

phase_clean_vm() {
    local V V1 V2 sha_v sha_1 sha_2 out r1 r2 why tok tokf n a b c i pre_ps pre_net
    V="$(wheel_version "$WHEEL")" V1="$(wheel_version "$GATE1")" V2="$(wheel_version "$GATE2")"
    sha_v="$(want_sha "$WHEEL")" sha_1="$(want_sha "$GATE1")" sha_2="$(want_sha "$GATE2")"
    why=""
    [ -f "$INSTALL_SH" ] || why="install.sh not found next to the script or in the cwd; "
    [ -n "$V" ] && [ "$V1" = "${V}+gate1" ] && [ "$V2" = "${V}+gate2" ] || why="${why}--wheel, --gate1 and --gate2 must be <V>, <V>+gate1 and <V>+gate2 wheels; "
    [ -n "$sha_v" ] && [ -n "$sha_1" ] && [ -n "$sha_2" ] || why="${why}SHA256SUMS must list all three wheels; "
    if [ -z "$why" ]; then
        for i in "$WHEEL:$sha_v" "$GATE1:$sha_1" "$GATE2:$sha_2"; do
            [ "$(sha256sum "${i%%:*}" 2>/dev/null | cut -d' ' -f1)" = "${i##*:}" ] || why="${why}$(basename -- "${i%%:*}") does not match SHA256SUMS; "
        done
    fi
    exists_any "$OPT" "$ETC" "$STATE" "$UNIT_FILE" "$CS" && why="${why}this is not a clean VM (a Stackhull path exists); "
    command -v docker >/dev/null 2>&1 || why="${why}docker is missing; "
    if [ -n "$why" ]; then
        bad clean-vm.prerequisites "$why" || true
        return
    fi
    set_port
    pre_ps="$(docker ps -a --format '{{.ID}} {{.Names}}' | sort)"
    pre_net="$(docker network ls --format '{{.ID}} {{.Name}}' | sort)"
    tok_header 2>/dev/null || true

    # 1 cv.floor: the floor refuses before any write. A v1-line release (0.1.5) and the highest pre-redesign
    # version both stop, --yes included. (A bare `install.sh --yes` is no longer a floor case: since v1.1.1
    # PyPI's latest is a redesign release, so it installs that.)
    out="$(bash "$INSTALL_SH" --version 0.1.5 2>&1)" r1=$?
    a="$out"
    out="$(bash "$INSTALL_SH" --version 0.9.99 --yes 2>&1)" r2=$?
    why=""
    [ "$r1" -ne 0 ] && [ "$r2" -ne 0 ] || why="a floor refusal exited 0 (${r1}, ${r2}); "
    printf '%s\n%s\n' "$a" "$out" | grep -q -e '--wheel' || why="${why}the messages do not name --wheel; "
    exists_any "$OPT" "$ETC" "$STATE" "$UNIT_FILE" && why="${why}a path was written; "
    verdict cv.floor "$why"

    # 2 cv.preflight_only
    out="$(bash "$INSTALL_SH" --preflight-only --wheel "$WHEEL" 2>&1)" r1=$?
    why=""
    [ "$r1" -eq 0 ] || why="exit ${r1}: $(printf '%s' "$out" | tail -n 2); "
    exists_any "$OPT" "$ETC" "$STATE" "$UNIT_FILE" && why="${why}a path exists afterwards; "
    verdict cv.preflight_only "$why"

    # 3 cv.install
    run_install "$WHEEL" --yes
    show_install
    why=""
    [ "$IRC" -eq 0 ] || why="exit ${IRC}; "
    grep -q "^wheel sha256: ${sha_v}\$" "$TMP/install.out" || why="${why}the printed sha256 differs from SHA256SUMS; "
    wait_health "$V" 90 || why="${why}health is not ok at ${V}; "
    [ "$(token_lines)" = 1 ] || why="${why}$(token_lines) setup-token lines, want 1; "
    tok="$(token_value)"
    [ "${#tok}" -ge 16 ] || why="${why}no setup token captured; "
    verdict cv.install "$why"
    tok_header || true

    # 4 cv.token_not_stored (SECURITY S7)
    why=""
    tokf="$TMP/setup.tok"
    if [ "${#tok}" -ge 16 ]; then
        printf '%s\n' "$tok" >"$tokf"
        for i in "$OPT" "$ETC" "$STATE"; do
            n="$(grep -r -a -c -F -f "$tokf" "$i" 2>/dev/null | awk -F: '{s += $NF} END {print s + 0}')"
            [ "$n" = 0 ] || why="${why}${n} hits under ${i}; "
        done
        n="$(journalctl -u "$SVC" --no-pager 2>/dev/null | grep -a -c -F -f "$tokf")"
        [ "${n:-0}" = 0 ] || why="${why}${n} hits in the unit's journal; "
    else
        why="no token to search for; "
    fi
    shred_rm "$tokf" "$TMP/install.out"
    tok=""
    verdict cv.token_not_stored "$why"

    # 5 cv.unit (RISKS R11)
    out="$(systemctl show "$SVC" -p UMask -p ProtectHome -p ProtectSystem -p NoNewPrivileges -p User 2>&1)"
    why=""
    for i in UMask=0077 ProtectHome=no ProtectSystem=no NoNewPrivileges=yes User=; do
        printf '%s\n' "$out" | grep -qx -- "$i" || why="${why}want ${i}; "
    done
    verdict cv.unit "$why"

    # 6 cv.layout
    why=""
    [ "$(stat -c %a "$STATE" 2>/dev/null)" = 700 ] || why="the state dir is not 0700; "
    n="$(find "$STATE" -perm /077 -print 2>/dev/null | wc -l)"
    [ "$n" = 0 ] || why="${why}${n} paths are group/other accessible under the state dir; "
    # S20: the config dir holds no secret (core/unit.py writes it 0755/0644), so only writability and ownership matter.
    n="$(find "$ETC" -perm /022 -print 2>/dev/null | wc -l)"
    [ "$n" = 0 ] || why="${why}${n} paths are group/other writable under the config dir; "
    n="$(find "$ETC" ! -user root -print 2>/dev/null | wc -l)"
    [ "$n" = 0 ] || why="${why}${n} paths are not root-owned under the config dir; "
    grep -Eq '^\[dev\]|fixture_apps_dir' "$ETC/cs.toml" 2>/dev/null && why="${why}cs.toml has a [dev] table or fixture_apps_dir; "
    [ "$(cur_venv)" = "venv-${V}" ] || why="${why}current is $(cur_venv), want venv-${V}; "
    [ "$(readlink "$CS" 2>/dev/null)" = "$OPT/current/bin/cs" ] || why="${why}${CS} does not link to the current venv; "
    verdict cv.layout "$why"

    # 7 cv.doctor
    out="$("$CS" doctor --preflight --json 2>&1)" r1=$?
    why=""
    [ "$r1" -eq 0 ] || why="exit ${r1}; "
    why="${why}$(printf '%s' "$out" | pyrun "$DOCFAIL_PY" 2>&1 | tr '\n' ';')"
    verdict cv.doctor "$why"

    # 8 cv.rerun: no restart, no file change
    a="$(systemctl show "$SVC" -p ActiveEnterTimestamp --value)"
    b="$(sha256sum "$UNIT_FILE" "$ETC/cs.toml" | cut -d' ' -f1 | tr '\n' ' ')"
    run_install "$WHEEL" --yes
    why=""
    [ "$IRC" -eq 0 ] || why="exit ${IRC}; "
    [ "$(systemctl show "$SVC" -p ActiveEnterTimestamp --value)" = "$a" ] || why="${why}the service restarted; "
    [ "$(sha256sum "$UNIT_FILE" "$ETC/cs.toml" | cut -d' ' -f1 | tr '\n' ' ')" = "$b" ] || why="${why}the unit file or cs.toml changed; "
    shred_rm "$TMP/install.out"
    verdict cv.rerun "$why"

    # 9 cv.selfupdate_ok
    tok_header || true
    a="$(act_count ok)"
    out="$("$CS" self-update --wheel "$GATE1" --yes 2>&1)" r1=$?
    info "$(printf '%s' "$out" | tail -n 1)"
    why=""
    [ "$r1" -eq 0 ] && printf '%s' "$out" | grep -q 'self-update ok' || why="result is not ok (exit ${r1}); "
    wait_health "$V1" 90 || why="${why}health does not report ${V1}; "
    [ "$(cur_venv)" = "venv-${V1}" ] || why="${why}current is $(cur_venv); "
    [ "$(venv_set)" = "venv-${V} venv-${V1}" ] || why="${why}venvs are: $(venv_set); "
    wait_act ok $((a + 1)) && [ "$(act_count ok)" = $((a + 1)) ] || why="${why}no single new ok activity row; "
    verdict cv.selfupdate_ok "$why"

    # 10 cv.selfupdate_not_higher
    a="$(cur_venv)"
    b="$(ls "$STATE/selfupdate" 2>/dev/null | wc -l)"
    why=""
    "$CS" self-update --wheel "$GATE1" --yes >"$TMP/su1.out" 2>&1 && why="V+gate1 was accepted again; "
    "$CS" self-update --wheel "$WHEEL" --yes >"$TMP/su2.out" 2>&1 && why="${why}the lower V was accepted; "
    info "$(tail -n 1 "$TMP/su1.out")"
    info "$(tail -n 1 "$TMP/su2.out")"
    [ "$(cur_venv)" = "$a" ] || why="${why}current moved; "
    [ "$(ls "$STATE/selfupdate" 2>/dev/null | wc -l)" = "$b" ] || why="${why}a result file was added; "
    verdict cv.selfupdate_not_higher "$why"

    # 11 cv.selfupdate_forced_rollback: the new version can never start; the drop-in is removed right after
    a="$(act_count rolled_back)"
    mkdir -p "$DROPIN_DIR"
    printf '[Service]\nExecStartPre=/bin/sh -c '"'"'! readlink -f %s/current | grep -q +gate2'"'"'\n' "$OPT" >"$DROPIN"
    DROPIN_ACTIVE=1
    systemctl daemon-reload
    out="$("$CS" self-update --wheel "$GATE2" --yes 2>&1)" r1=$?
    cleanup_phase
    info "$(printf '%s' "$out" | tail -n 1)"
    why=""
    [ "$r1" -ne 0 ] && printf '%s' "$out" | grep -q 'rolled_back' && printf '%s' "$out" | grep -Eqi 'unit.?failed' || why="not a rolled_back / unit failed result (exit ${r1}); "
    wait_health "$V1" 90 || why="${why}health does not report ${V1}; "
    [ "$(cur_venv)" = "venv-${V1}" ] || why="${why}current is $(cur_venv); "
    [ -e "$OPT/venv-${V2}" ] && why="${why}venv-${V2} is still there; "
    b="$(ls -t "$STATE"/selfupdate/*.json 2>/dev/null | head -n 1)"
    [ -n "$b" ] && [ "$(stat -c %a "$b")" = 600 ] || why="${why}the result file is missing or not 0600; "
    "$CS" status --json >/dev/null 2>&1 || why="${why}cs status --json fails; "
    wait_act rolled_back $((a + 1)) && [ "$(act_count rolled_back)" = $((a + 1)) ] || why="${why}no single new rolled_back activity row; "
    verdict cv.selfupdate_forced_rollback "$why"

    # 12 cv.selfupdate_retry
    a="$(act_count ok)"
    out="$("$CS" self-update --wheel "$GATE2" --yes 2>&1)" r1=$?
    info "$(printf '%s' "$out" | tail -n 1)"
    why=""
    [ "$r1" -eq 0 ] && printf '%s' "$out" | grep -q 'self-update ok' || why="result is not ok (exit ${r1}); "
    wait_health "$V2" 90 || why="${why}health does not report ${V2}; "
    [ "$(venv_set)" = "venv-${V1} venv-${V2}" ] || why="${why}venvs are: $(venv_set); "
    wait_act ok $((a + 1)) || why="${why}no new ok activity row; "
    verdict cv.selfupdate_retry "$why"

    # 13 cv.uninstall_purge_refused
    why=""
    "$CS" uninstall --purge-state --yes >"$TMP/un.out" 2>&1 && why="--purge-state without the phrase exited 0; "
    info "$(tail -n 1 "$TMP/un.out")"
    systemctl is-active --quiet "$SVC" || why="${why}the unit is not active; "
    for i in "$OPT" "$ETC" "$STATE" "$CS"; do [ -e "$i" ] || why="${why}${i} was removed; "; done
    verdict cv.uninstall_purge_refused "$why"

    # 14 cv.uninstall_default
    out="$("$CS" uninstall --yes 2>&1)" r1=$?
    info "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    why=""
    [ "$r1" -eq 0 ] || why="exit ${r1}; "
    exists_any "$UNIT_FILE" "$CS" "$OPT" && why="${why}the unit file, ${CS} or ${OPT} is still there; "
    [ -d "$STATE" ] && [ -d "$ETC" ] || why="${why}the state or config dir was removed; "
    printf '%s' "$out" | grep -F "$STATE" | grep -qF "$ETC" || why="${why}the output does not list both kept dirs; "
    verdict cv.uninstall_default "$why"

    # 15 cv.reinstall_keeps_state
    run_install "$GATE2" --yes
    show_install
    why=""
    [ "$IRC" -eq 0 ] || why="exit ${IRC}; "
    wait_health "$V2" 90 || why="${why}health is not ok at ${V2}; "
    shred_rm "$TMP/install.out"
    tok_header || true
    [ "$(act_count ok)" -ge 2 ] && [ "$(act_count rolled_back)" -ge 1 ] || why="${why}the activity rows of checks 9-12 are gone; "
    verdict cv.reinstall_keeps_state "$why"

    # 16 cv.uninstall_purge
    out="$("$CS" uninstall --purge-state --yes --confirm "purge state" 2>&1)" r1=$?
    info "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    why=""
    [ "$r1" -eq 0 ] || why="exit ${r1}; "
    exists_any "$STATE" "$ETC" && why="${why}the state or config dir remains; "
    [ "$(docker ps -a --format '{{.ID}} {{.Names}}' | sort)" = "$pre_ps" ] || why="${why}docker ps -a differs from before the gate; "
    [ "$(docker network ls --format '{{.ID}} {{.Name}}' | sort)" = "$pre_net" ] || why="${why}docker network ls differs from before the gate; "
    verdict cv.uninstall_purge "$why"
}

# --- phase isolation (host B): checks 17-25 ----------------------------------------------------------

# Bind-mount sources of the v1 containers (paths are never printed; only their mount type and rw/ro are).
v1_bind_sources() {
    docker ps -a --filter "label=${V1_LABEL}" -q 2>/dev/null \
        | xargs -r docker inspect --format '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}{{"\n"}}{{end}}{{end}}' 2>/dev/null | sort -u
}

tcp_blocked() { # <host:port>: succeeds when the connect fails (from the host)
    ! timeout 8 bash -c "exec 3<>/dev/tcp/${1%:*}/${1##*:}" 2>/dev/null
}
http_reachable() { # <url>: succeeds on any HTTP answer from the host
    local c
    c="$(curl -sS -o /dev/null --max-time 15 -w '%{http_code}' "$1" 2>/dev/null)"
    [ -n "$c" ] && [ "$c" != 000 ]
}
box() { docker run --rm --network "$V1_NET" "$BUSYBOX_IMAGE" "$@" </dev/null >/dev/null 2>&1; }

phase_isolation() {
    local why src fstype opts n=0 bad_rw=0 seen="" nxt secs delta
    rm -f "$WORK"/*.result "$WORK/gate-failed"
    [ -n "$DOMAIN" ] && [[ "$BLOCKED_PROBE" == *:* ]] && [ -n "$ALLOWED_PROBE" ] || {
        bad isolation.arguments "--domain, --blocked-probe <host:port> and --allowed-probe <url> are required" || true
        return
    }
    state_put DOMAIN "$DOMAIN"

    ask iso.not_production "Checklist 1: this VM is a clone, and the production homeserver is a different machine, still running untouched?"
    verdict iso.not_production "$([ "$ANS" = y ] || echo "not attested")"
    ask iso.first_boot_isolated "Checklist 2: isolation was in place BEFORE the clone's first boot (it never ran on the production network or with the production export mounted)?"
    verdict iso.first_boot_isolated "$([ "$ANS" = y ] || echo "not attested")"

    why=""
    while IFS= read -r src; do
        [ -n "$src" ] || continue
        n=$((n + 1))
        fstype="$(findmnt -n -o FSTYPE --target "$src" 2>/dev/null | head -n 1)"
        opts="$(findmnt -n -o OPTIONS --target "$src" 2>/dev/null | head -n 1)"
        case ",${opts}," in *,rw,*) ;; *) bad_rw=$((bad_rw + 1)) ;; esac
        case " $seen " in *" ${fstype:-unknown} "*) ;; *) seen="${seen}${fstype:-unknown} " ;; esac
    done < <(v1_bind_sources)
    info "v1 bind sources: ${n}; filesystem types: ${seen:-none}; not read-write: ${bad_rw}"
    [ "$n" -gt 0 ] || why="no v1 bind mounts found to check; "
    [ "$bad_rw" -eq 0 ] || why="${why}${bad_rw} bind sources are not mounted rw; "
    ask iso.storage_copy "Checklist 3: the storage and config roots are a writable copy or snapshot clone, the production export is not mounted (not even read-only), and a root chown works (no root squash)?"
    [ "$ANS" = y ] || why="${why}not attested; "
    verdict iso.storage_copy "$why"

    ask iso.network_segment "Checklist 4: the NIC is only on the isolated switch (its only other member is the router VM), nothing points at the clone, and it keeps the host's addresses?"
    nxt="$ANS"
    ask iso.nic_change "Record only: did the MAC or the addresses change on this clone?"
    state_put NIC_CHANGED "$ANS"
    info "recorded: MAC or address change = ${ANS}"
    verdict iso.network_segment "$([ "$nxt" = y ] || echo "not attested")"

    why=""
    ask iso.egress_allowlist "Checklist 5 and 7: the router VM allows only the allowlisted names (registries, package index, uv hosts, the doctor's IPv6 probe), and no ACME token or DNS credential was added?"
    [ "$ANS" = y ] || why="not attested"
    verdict iso.egress_allowlist "$why"

    why=""
    tcp_blocked "$BLOCKED_PROBE" && info "blocked probe from the host: blocked" || why="the blocked probe is reachable from the host; "
    if http_reachable "$ALLOWED_PROBE"; then info "allowed probe from the host: reachable"; else why="${why}the allowed probe is blocked from the host; "; fi
    if docker network inspect "$V1_NET" >/dev/null 2>&1; then
        if box nc -w 5 "${BLOCKED_PROBE%:*}" "${BLOCKED_PROBE##*:}"; then why="${why}the blocked probe is reachable from the v1 network; "; else info "blocked probe from the v1 network: blocked"; fi
        if box wget -q -T 10 -O /dev/null "$ALLOWED_PROBE"; then info "allowed probe from the v1 network: reachable"; else why="${why}the allowed probe is blocked from the v1 network; "; fi
    else
        why="${why}the v1 network does not exist; "
    fi
    verdict iso.egress_probe "$why"

    why=""
    [ -n "$(ip -6 route show default 2>/dev/null)" ] || why="no IPv6 default route; "
    ask iso.ipv6_route "Checklist 6: the clone has an IPv6 default route through the switch (the router VM's gateway, NAT66)?"
    [ "$ANS" = y ] || why="${why}not attested; "
    verdict iso.ipv6_route "$why"

    why=""
    systemctl list-timers cognitivesystems-update.timer --no-pager 2>&1 | sed 's/^/     /'
    nxt="$(systemctl show cognitivesystems-update.timer -p NextElapseUSecRealtime --value 2>/dev/null)"
    if [ -z "$nxt" ] || [ "$nxt" = n/a ]; then
        info "the v1 update timer has no next run"
    else
        secs="$(date -d "$nxt" +%s 2>/dev/null || echo 0)"
        delta=$((secs - $(date +%s)))
        info "the v1 update timer's next run is in $((delta / 3600)) h"
        [ "$delta" -gt 21600 ] || why="the next v1 update run is less than 6 h away; "
    fi
    ask iso.timer_window "Checklist 8: the v1 update timer's next run is more than 6 h away?"
    [ "$ANS" = y ] || why="${why}not attested; "
    verdict iso.timer_window "$why"

    ask iso.snapshot "Checklist 9: a pre-rehearsal checkpoint of this clone exists (booted on the isolated switch, NIC fixed, no gate command run)?"
    verdict iso.snapshot "$([ "$ANS" = y ] || echo "not attested")"
}

# --- snapshots of host B's v1 state (WP-41b) ---------------------------------------------------------------
# Files in the work dir (0600), written as <prefix>.<name> with prefix base (baseline), boot (check 32) or dry
# (checks 36 and later). WP-41c's apply.v1_stable, rb.* and V6 re-run snap_inv/snap_apps/snap_edge with a new prefix
# and compare against base.*:
#   <p>.inventory      text, one record per line: `C name image imageid cfg` (v1 containers; cfg = sha256/12 of the
#                      container's Config, HostConfig and Mounts, never printed in clear), `V`
#                      volume, `I` image, `N` network fingerprint, `L` listener (`ss -lntuH`, the panel port left out
#                      when INV_SKIP is set), `U` unit/enabled/active, `CMD`/`REAL` (command -v stackhull and its
#                      readlink -f), `TREE` (sha256 of the v1 state root's `find -printf '%P %s %T@'`)
#   <p>.states         `S name status health restartcount startedat` per v1 container: the volatile run state,
#                      kept out of the inventory so a restart-looping v1 container does not read as a write; compared
#                      with INV_PY cmp (a start without a restart-policy count is a failure, the rest a warning)
#   <p>.ids            `P name puid pgid` per v1 container (INV_PY ids); check 82 holds a restored v1 to base.ids
#   <p>.torrents.tsv   hash, save_path, content_path, progress, state (qbit WebUI API); compare with TORRCMP_PY
#   <p>.arr-names.tsv  app, kind, name for the *arr notification, downloadclient, indexer (and prowlarr applications,
#                      indexerProxy: a cf-solver takeover rename that is not undone fails rb.links_restored, WP-139)
#   <p>.hashes         `plex_sha256`, `crossseed_sha256`, `stalwart_trusted_networks` (the value, JSON),
#                      `mailcfg_sha256` (Stalwart's configure-managed keys, hashed; rb.certs_served, WP-138)
#   <p>.edge           `E host serial class redirect-host|-` per v1 router host, `K app port serial|none` per cert consumer port
# Single files: base.dashboard (state.env V1_DASH, V1_IPV6), dry.report.json (the dry-run report), dry.paths.tsv
# (container, path, present|missing|unknown), dry.summary.txt (check 39), timings.tsv (label, seconds), state.env
# (WHEEL, SUMS_FILE, PORT, DOMAIN).

EDGE_ADDR="127.0.0.1"
EDGE_PORT=443
INV_SKIP=""
SNAP_WHY=""

v1_cid() { # <service>: the v1 container id, by compose service label, else by image repository name
    local id
    id="$(docker ps -a -q --filter "label=${V1_LABEL}" --filter "label=com.docker.compose.service=$1" 2>/dev/null | head -n 1)"
    [ -n "$id" ] || id="$(docker ps -a --filter "label=${V1_LABEL}" --format '{{.ID}} {{.Image}}' 2>/dev/null \
        | awk -v s="$1" '$2 ~ ("(^|/)" s "(:|@|$)") {print $1; exit}')"
    [ -n "$id" ] || id="$(app_cid "$1")" # migrated (WP-41c)
    printf '%s' "$id"
}
v1_ip() { # <service>: its address on the v1 network (through the container whose netns it joins, if any)
    local id nm
    id="$(v1_cid "$1")"
    [ -n "$id" ] || return 1
    nm="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$id" 2>/dev/null)"
    case "$nm" in container:*) id="${nm#container:}" ;; esac
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$id" 2>/dev/null | awk '{print $1}'
}
v1_mount() { # <service> <destination>: the host path bind-mounted there
    docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{.Source}}{{end}}{{end}}" "$(v1_cid "$1")" 2>/dev/null
}
v1_state_root() { # the dirname of the update unit's --state argument, else $HOME/cognitivesystems/state
    local p
    p="$(systemctl show cognitivesystems-update.service -p ExecStart --value 2>/dev/null | sed -n 's/.*--state[ =]\([^ ;]*\).*/\1/p' | head -n 1)"
    dirname -- "${p:-${HOME:-/root}/cognitivesystems/state/state.json}"
}
dashboard_kind() { # none | unit | process | container, from the listener on 8800
    local line pid cg
    line="$(ss -lntpH 'sport = :8800' 2>/dev/null | head -n 1)"
    [ -n "$line" ] || { echo none; return; }
    pid="$(printf '%s' "$line" | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' | head -n 1)"
    case "$(cat "/proc/${pid:-0}/comm" 2>/dev/null)" in docker-proxy) echo container; return ;; esac
    cg="$(cat "/proc/${pid:-0}/cgroup" 2>/dev/null)"
    case "$cg" in *.service*) echo unit ;; *) echo process ;; esac
}

v1_inspect() { # `docker inspect` JSON of the v1 containers ([] when none)
    local ids
    ids="$(docker ps -a -q --filter "label=${V1_LABEL}" 2>/dev/null | sort)"
    # shellcheck disable=SC2086  # container ids are word-split on purpose
    if [ -n "$ids" ]; then docker inspect $ids 2>/dev/null || echo '[]'; else echo '[]'; fi
}
inventory() { # deterministic text on stdout; see the file list above
    v1_inspect | pyrun "$INV_PY" inv | LC_ALL=C sort
    docker volume ls -q --filter "label=${V1_LABEL}" 2>/dev/null | LC_ALL=C sort | sed 's/^/V /'
    docker image ls --digests --format 'I {{.Repository}}:{{.Tag}} {{.Digest}} {{.ID}}' 2>/dev/null | LC_ALL=C sort
    docker network inspect "$V1_NET" --format 'N {{.Id}} {{json .Labels}} {{json .IPAM.Config}} {{.EnableIPv6}}' 2>/dev/null
    ss -lntuH 2>/dev/null | awk '{print "L", $1, $5}' | { if [ -n "$INV_SKIP" ]; then grep -v -F " 127.0.0.1:${INV_SKIP}"; else cat; fi; } | LC_ALL=C sort
    local u
    for u in $(systemctl list-unit-files 'cognitivesystems-*' --no-legend 2>/dev/null | awk '{print $1}'); do
        printf 'U %s %s %s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null)" "$(systemctl is-active "$u" 2>/dev/null)"
    done
    printf 'CMD %s\nREAL %s\n' "$(command -v stackhull)" "$(readlink -f "$(command -v stackhull)" 2>/dev/null)"
    printf 'TREE %s\n' "$(find "$(v1_state_root)" -printf '%P %s %T@\n' 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1)"
}
snap_inv() { # <prefix>: the inventory, the run states and the v1 PUID/PGID
    inventory >"$WORK/$1.inventory"
    v1_inspect | pyrun "$INV_PY" state | LC_ALL=C sort >"$WORK/$1.states"
    v1_inspect | pyrun "$INV_PY" ids | LC_ALL=C sort >"$WORK/$1.ids"
}
states_cmp() { # <a> <b>: prints `BAD ...` / `WARN ...` lines for the v1 run-state changes between two snapshots
    pyrun "$INV_PY" cmp "$WORK/$1.states" "$WORK/$2.states" 2>&1
}

qb_login() { # leaves QB_BASE and the cookie jar; 1 no qbit, 2 no credentials in the environment, 3 refused
    local ip out end
    ip="$(v1_ip qbittorrent)"
    [ -n "$ip" ] || return 1
    [ -n "${CS_GATE_QBIT_USER:-}" ] && [ -n "${CS_GATE_QBIT_PASSWORD:-}" ] || return 2
    QB_BASE="http://${ip}:8080"
    printf '%s' "$CS_GATE_QBIT_USER" >"$TMP/qb.user"
    printf '%s' "$CS_GATE_QBIT_PASSWORD" >"$TMP/qb.pw"
    # WP-186: right after a (re)start v1 CrossSeed floods the WebUI past its connection limit for ~2 min, so a
    # timeout/5xx is retried until CS_GATE_QBIT_SETTLE (default 240 s); a real refusal ("Fails.", 403 ban) is not
    end=$(( $(date +%s) + ${CS_GATE_QBIT_SETTLE:-240} ))
    while :; do
        # qBittorrent 5.x answers 204 with no body; 4.x answers 200 "Ok." (a refusal is 200 "Fails.")
        out="$(curl -sS --max-time 20 -c "$TMP/qb.jar" -H "Referer: ${QB_BASE}" --data-urlencode "username@$TMP/qb.user" \
            --data-urlencode "password@$TMP/qb.pw" -o "$TMP/qb.out" -w '%{http_code}' "${QB_BASE}/api/v2/auth/login" 2>/dev/null)"
        { [ "$out" = 204 ] || { [ "$out" = 200 ] && grep -q '^Ok' "$TMP/qb.out"; }; } && break
        { [ "$out" = 200 ] || [ "$out" = 403 ] || [ "$(date +%s)" -ge "$end" ]; } && { shred_rm "$TMP/qb.user" "$TMP/qb.pw"; return 3; }
        sleep 10
    done
    shred_rm "$TMP/qb.user" "$TMP/qb.pw"
}
arr_key() { # <app>: the ApiKey of its config.xml as a curl header file (0600), never echoed
    local src k
    src="$(v1_mount "$1" /config)"
    [ -f "$src/config.xml" ] || return 1
    k="$(sed -n 's/.*<ApiKey>\([^<]*\)<\/ApiKey>.*/\1/p' "$src/config.xml" | head -n 1)"
    [ -n "$k" ] || return 1
    printf 'X-Api-Key: %s\n' "$k" >"$TMP/key.$1"
}
arr_names() { # tsv lines for every deployed *arr; non-zero when one cannot be read
    local app ip port base kind kinds
    for app in sonarr radarr whisparr prowlarr; do
        [ -n "$(v1_cid "$app")" ] || continue
        case "$app" in
            sonarr) port=8989 base=/api/v3 ;; radarr) port=7878 base=/api/v3 ;;
            whisparr) port=6969 base=/api/v3 ;; *) port=9696 base=/api/v1 ;;
        esac
        kinds="notification downloadclient indexer"
        [ "$app" = prowlarr ] && kinds="$kinds applications indexerProxy" # the cf-solver takeover (WP-139)
        ip="$(v1_ip "$app")"
        arr_key "$app" && [ -n "$ip" ] || { SNAP_WHY="${SNAP_WHY}${app}: no API key or address; "; return 1; }
        for kind in $kinds; do
            curl -fsS --max-time 30 -H "@$TMP/key.$app" "http://${ip}:${port}${base}/${kind}" 2>/dev/null | pyrun "$NAMES_PY" "$app" "$kind" \
                || { SNAP_WHY="${SNAP_WHY}${app}: ${kind} unreadable; "; return 1; }
        done
    done
}
plex_sha() { # sha256 of the MachineIdentifier from /identity (the identifier itself is never kept)
    local ip id
    ip="$(v1_ip plex)"
    [ -n "$ip" ] || { echo none; return; }
    id="$(curl -fsS --max-time 20 "http://${ip}:32400/identity" 2>/dev/null | sed -n 's/.*machineIdentifier="\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -n "$id" ]; then printf '%s' "$id" | sha256sum | cut -d' ' -f1; else echo unreadable; fi
}
crossseed_sha() {
    local src
    src="$(v1_mount crossseed /config)"
    if [ -z "$src" ]; then echo none; elif [ -f "$src/config.js" ]; then sha256sum <"$src/config.js" | cut -d' ' -f1; else echo unreadable; fi
}
cs_stalwart_gen() { # 0 (tag 0.15.x), 1 (tag 1.x) or unknown, from the active deployment of CS's Stalwart
    local t
    t="$("${CS:-cs}" status stalwart --json 2>/dev/null </dev/null | "$PY3" -I -c 'import json,sys
try:
    print(((json.load(sys.stdin).get("deployment") or {}).get("images") or {}).get("main", {}).get("tag", ""))
except ValueError:
    print("")')"
    case "$t" in v0.15.* | 0.15.*) echo 0 ;; v1.* | 1.*) echo 1 ;; *) echo unknown ;; esac
}
stalwart_cfg() { # <python helper>: run it on the config.toml under any of v1 Stalwart's bind mounts
    local cid src cfg=""
    cid="$(v1_cid stalwart)"
    [ -n "$cid" ] || { echo none; return; }
    for src in $(docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$cid" 2>/dev/null); do
        [ -n "$cfg" ] || cfg="$(find "$src" -maxdepth 3 -name config.toml 2>/dev/null | head -n 1)"
    done
    if [ -n "$cfg" ]; then pyrun "$1" "$cfg" 2>/dev/null || echo unreadable; else echo unreadable; fi
}
stalwart_nets() { stalwart_cfg "$STALWART_PY"; } # proxy.trusted-networks
mailcfg_sha() { stalwart_cfg "$MAILCFG_PY"; } # the keys configure manages, hashed (WP-138)
snap_apps() { # <prefix>: torrents, *arr names, hashes; SNAP_WHY says why it failed
    local p="$WORK/$1" rc
    SNAP_WHY=""
    : >"$p.torrents.tsv"
    qb_login
    rc=$?
    case "$rc" in
        0) curl -fsS --max-time 60 --retry 6 --retry-delay 10 --retry-connrefused -b "$TMP/qb.jar" -H "Referer: ${QB_BASE}" "${QB_BASE}/api/v2/torrents/info" 2>/dev/null | pyrun "$TORR_PY" >"$p.torrents.tsv" \
            || SNAP_WHY="${SNAP_WHY}the torrent list is unreadable; " ;;
        1) SNAP_WHY="${SNAP_WHY}no qbittorrent container; " ;;
        2) SNAP_WHY="${SNAP_WHY}CS_GATE_QBIT_USER and CS_GATE_QBIT_PASSWORD are not both set; " ;;
        *) SNAP_WHY="${SNAP_WHY}qbit refused the login; " ;;
    esac
    arr_names >"$p.arr-names.tsv" || true
    printf 'plex_sha256 %s\ncrossseed_sha256 %s\nstalwart_trusted_networks %s\nmailcfg_sha256 %s\n' \
        "$(plex_sha)" "$(crossseed_sha)" "$(stalwart_nets)" "$(mailcfg_sha)" >"$p.hashes"
    ! grep -q ' unreadable$' "$p.hashes" || SNAP_WHY="${SNAP_WHY}a Plex, crossseed or Stalwart value is unreadable; "
    [ -z "$SNAP_WHY" ]
}
serial_at() { # <host> <port> <sni>
    timeout 20 openssl s_client -connect "$1:$2" -servername "$3" </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null
}
snap_edge() { # <prefix>: the router hosts' serial and status class, then the consumer ports; SNAP_WHY lists missing serials
    local p="$WORK/$1.edge" h hosts sn c e app port ip loc
    SNAP_WHY=""
    : >"$p"
    if [ "$1" = base ]; then hosts="$(docker ps -a -q --filter "label=${V1_LABEL}" | xargs -r docker inspect 2>/dev/null | pyrun "$ROUTERS_PY")"
    else hosts="$(awk '$1 == "E" {print $2}' "$WORK/base.edge" 2>/dev/null)"; fi # after the apply the baseline names the hosts
    for h in $hosts; do
        sn="$(serial_at "$EDGE_ADDR" "$EDGE_PORT" "$h")"
        c="$(curl -sk -o /dev/null --max-time 15 -w '%{http_code} %{redirect_url}' --resolve "${h}:${EDGE_PORT}:${EDGE_ADDR}" "https://${h}:${EDGE_PORT}/" 2>/dev/null)"
        loc="${c#* }"; loc="${loc#*://}"; loc="${loc%%[:/]*}"; c="${c%% *}" # the redirect's host only (V16), `-` for none
        printf 'E %s %s %s %s\n' "$h" "${sn:-none}" "${c%??}xx" "${loc:--}" >>"$p"
        [ -n "$sn" ] || SNAP_WHY="${SNAP_WHY}no handshake for a router host; "
    done
    # WP-215f: every Stalwart value read here is v1's own config.toml (a v1 product file, not a CS generation) or a
    # TLS serial on 465/993, which both CS generations serve; the CS generation is recorded for the evidence only
    info "cs stalwart generation: $(cs_stalwart_gen)" >&2
    # the cert consumer ports (certs.verify_ports of plex and stalwart), on the container address: V14 holds a
    # migrated consumer to the edge's imported leaf, and a restored v1 (rollback) to the baseline serial
    for e in "plex 32400" "stalwart 465" "stalwart 993"; do
        read -r app port <<<"$e"
        ip="$(v1_ip "$app")"
        sn="$([ -n "$ip" ] && serial_at "$ip" "$port" "${app}.${DOMAIN}")"
        printf 'K %s %s %s\n' "$app" "$port" "${sn:-none}" >>"$p"
    done
    [ -s "$p" ] && [ -z "$SNAP_WHY" ]
}
differs() { # <a> <b>: succeeds when the files differ; prints up to four differing lines (inventory text only)
    cmp -s "$1" "$2" && return 1
    diff "$1" "$2" | grep '^[<>]' | cut -c1-90 | head -n 4 | tr '\n' '|'
    return 0
}

# --- phase baseline (host B): checks 26-28 -----------------------------------------------------------------

phase_baseline() {
    interlock baseline;
    local why n h dash
    # 26 base.v1_inventory
    why=""
    snap_inv base
    n="$(grep -c '^C ' "$WORK/base.inventory")"
    [ "$n" -gt 0 ] || why="no container carries the label ${V1_LABEL}; "
    h="$(awk '$1 == "S" && $4 != "-" && $4 != "healthy" {print $2 ":" $4}' "$WORK/base.states" | tr '\n' ' ')"
    [ -z "$h" ] || why="${why}not healthy: ${h}; "
    h="$(awk '$1 == "S" && $3 != "running" {print $2 ":" $3}' "$WORK/base.states" | tr '\n' ' ')"
    [ -z "$h" ] || info "WARN v1 containers not running at baseline (v1's own state; their run state is compared as a warning only): ${h}"
    dash="$(dashboard_kind)"
    state_put V1_DASH "$dash"
    state_put V1_IPV6 "$(docker network inspect "$V1_NET" -f '{{.EnableIPv6}}' 2>/dev/null)"
    [ "$dash" != process ] || why="${why}the v1 dashboard on 8800 runs as a bare process, not a unit; "
    info "v1 containers: ${n}; volumes: $(grep -c '^V ' "$WORK/base.inventory"); listeners: $(grep -c '^L ' "$WORK/base.inventory"); dashboard: ${dash}; state tree $(sed -n 's/^TREE \(............\).*/\1/p' "$WORK/base.inventory")"
    verdict base.v1_inventory "$why"

    # 27 base.apps_state: counts only
    snap_apps base
    why="$SNAP_WHY"
    info "torrents: $(wc -l <"$WORK/base.torrents.tsv"); *arr names: $(wc -l <"$WORK/base.arr-names.tsv"); plex $(sed -n 's/^plex_sha256 \(............\).*/\1/p' "$WORK/base.hashes")"
    verdict base.apps_state "$why"

    # 28 base.edge
    snap_edge base
    why="$SNAP_WHY"
    info "router hosts: $(grep -c '^E ' "$WORK/base.edge"); consumer ports answering: $(grep -c '^K .* [^ n]' "$WORK/base.edge")"
    verdict base.edge "$why"
}

# --- phase bootstrap (host B): checks 29-32 ----------------------------------------------------------------

phase_bootstrap() {
    interlock bootstrap;
    local V why="" out tok r P="$PORT_ARG"
    V="$(wheel_version "$WHEEL")"
    [ -f "$INSTALL_SH" ] || why="install.sh not found next to the script or in the cwd; "
    [ -n "$V" ] && [ -f "$WHEEL" ] || why="${why}--wheel must be a stackhull-<V>-py3-none-any.whl file; "
    [ -n "$V" ] && [ "$(sha256sum "$WHEEL" 2>/dev/null | cut -d' ' -f1)" = "$(want_sha "$WHEEL")" ] || why="${why}the wheel does not match SHA256SUMS; "
    case "$P" in '' | *[!0-9]*) why="${why}--port <free port> is required; " ;; *) [ -z "$(ss -Hltn "sport = :${P}")" ] || why="${why}port ${P} is in use; " ;; esac
    exists_any "$OPT" "$ETC" "$STATE" "$UNIT_FILE" "$CS" && why="${why}a Stackhull path exists already; "
    if [ -n "$why" ]; then
        bad boot.prerequisites "$why" || true
        return
    fi
    state_put WHEEL "$(readlink -f "$WHEEL")"
    state_put SUMS_FILE "$(readlink -f "$(sums_file)")"
    state_put PORT "$P"

    # 29 boot.port_conflict: when v1 holds 8800 the default port must be refused before anything is written;
    # with no v1 dashboard (baseline V1_DASH none) 8800 is free and the preflight must pass
    out="$(bash "$INSTALL_SH" --preflight-only --wheel "$WHEEL" 2>&1)" r=$?
    why=""
    if [ "$(state_get V1_DASH)" = none ]; then
        [ "$r" -eq 0 ] || why="the preflight exited ${r} although 8800 is free (no v1 dashboard); "
    else
        [ "$r" -ne 0 ] || why="the preflight exited 0 although v1 holds 8800; "
        printf '%s' "$out" | grep -q 8800 && printf '%s' "$out" | grep -q -e '--port' || why="${why}the message does not name 8800 and --port; "
    fi
    exists_any "$OPT" "$ETC" "$STATE" "$UNIT_FILE" "$CS" && why="${why}a path was created; "
    info "$(printf '%s' "$out" | tail -n 1)"
    verdict boot.port_conflict "$why"

    # 30 boot.install: the setup token goes to the terminal only, never to stdout, a log or a file that survives
    run_install "$WHEEL" --port "$P" --yes
    show_install
    why=""
    [ "$IRC" -eq 0 ] || why="exit ${IRC}; "
    grep -q "^wheel sha256: $(want_sha "$WHEEL")\$" "$TMP/install.out" || why="${why}the printed sha256 differs from SHA256SUMS; "
    PORT="$P"
    wait_health "$V" 90 || why="${why}health is not ok at ${V} on port ${P}; "
    [ "$(cfg_port)" = "$P" ] || why="${why}cs.toml does not hold port ${P}; "
    ss -Hltn "sport = :${P}" | grep -q "127.0.0.1:${P}" || why="${why}nothing listens on 127.0.0.1:${P}; "
    [ "$(token_lines)" = 1 ] || why="${why}$(token_lines) setup-token lines, want 1; "
    tok="$(token_value)"
    if [ "${#tok}" -lt 16 ]; then
        why="${why}no setup token captured; "
    elif { : >/dev/tty; } 2>/dev/null; then
        printf '\nOne-time setup token for the wizard (not logged): %s\n' "$tok" >/dev/tty
    else
        why="${why}no terminal to show the setup token on; "
    fi
    tok=""
    shred_rm "$TMP/install.out"
    verdict boot.install "$why"

    # 31 boot.no_shadow
    why=""
    INV_SKIP="$P" snap_inv boot
    [ "$(grep -E '^(CMD|REAL) ' "$WORK/base.inventory")" = "$(grep -E '^(CMD|REAL) ' "$WORK/boot.inventory")" ] || why="command -v stackhull changed; "
    [ -x "$CS" ] || why="${why}${CS} does not exist; "
    verdict boot.no_shadow "$why"

    # 32 boot.v1_untouched: the baseline plus the new panel listener, which snap_inv leaves out via INV_SKIP
    why="$(differs "$WORK/base.inventory" "$WORK/boot.inventory")"
    [ -z "$why" ] || why="the v1 inventory changed: ${why}"
    verdict boot.v1_untouched "$why"
}

# --- phase dryrun (host B): checks 33-39 -------------------------------------------------------------------

phase_dryrun() {
    interlock dryrun;
    local V why out rep="$WORK/dry.report.json" t0 a b dash ipv6 c p r
    restore_state
    dash="$DASH"
    ipv6="$IPV6"

    # 33 dry.v1_branch
    ask dry.v1_branch "After the admin step, did the wizard report the v1 install and route to System -> Migration, skipping storage, network, domain and apps?"
    verdict dry.v1_branch "$([ "$ANS" = y ] || echo "not attested")"

    # 34 dry.rerun_no_token
    a="$(systemctl show "$SVC" -p ActiveEnterTimestamp --value)"
    b="$(sha256sum "$UNIT_FILE" "$ETC/cs.toml" | cut -d' ' -f1 | tr '\n' ' ')"
    run_install "$WHEEL" --port "$PORT" --yes
    why=""
    [ "$IRC" -eq 0 ] || why="exit ${IRC}; "
    [ "$(token_lines)" = 0 ] || why="${why}the re-run printed a setup-token line; "
    [ "$(systemctl show "$SVC" -p ActiveEnterTimestamp --value)" = "$a" ] || why="${why}the service restarted; "
    [ "$(sha256sum "$UNIT_FILE" "$ETC/cs.toml" | cut -d' ' -f1 | tr '\n' ' ')" = "$b" ] || why="${why}the unit file or cs.toml changed; "
    shred_rm "$TMP/install.out"
    verdict dry.rerun_no_token "$why"

    # 35 dry.report: counts only on stdout, the report itself stays in the work dir
    t0=$SECONDS
    "$CS" migrate --dry-run --json >"$rep" 2>"$TMP/dry.err"
    r=$?
    tm dryrun.report $((SECONDS - t0))
    why=""
    [ "$r" -eq 0 ] || why="exit ${r}: $(tail -n 1 "$TMP/dry.err"); "
    out="$(pyrun "$DRYRPT_PY" check "$rep" "${ipv6:-false}" "${dash:-none}" 2>&1)" || out="BAD the report is unreadable"
    printf '%s\n' "$out" | sed -n 's/^INFO /     /p'
    why="${why}$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"
    verdict dry.report "$why"

    # 36 dry.read_only: the dry-run wrote nothing the baseline can see
    why=""
    snap_inv dry
    snap_apps dry || why="${SNAP_WHY}"
    c="$(differs "$WORK/base.inventory" "$WORK/dry.inventory")"
    [ -z "$c" ] || why="${why}the v1 inventory changed: ${c}; "
    c="$(states_cmp base dry)"
    printf '%s\n' "$c" | sed -n 's/^WARN /WARN /p' | while IFS= read -r l; do info "$l"; done
    c="$(printf '%s\n' "$c" | sed -n 's/^BAD //p' | tr '\n' ' ')"
    [ -z "$c" ] || why="${why}a v1 container was started outside its restart policy: ${c}; "
    why="${why}$(app_diff names base dry)$(app_diff hash base dry)$(app_diff torrents base dry)"
    verdict dry.read_only "$why"

    # 37 dry.paths_baseline: a path already missing under v1 is recorded, not failed
    why=""
    pyrun "$DRYRPT_PY" paths "$rep" >"$TMP/paths.tsv" 2>/dev/null || why="the report is unreadable; "
    : >"$WORK/dry.paths.tsv"
    while IFS=$'\t' read -r c p; do
        [ -n "$c" ] || continue
        docker exec "$c" test -e "$p" >/dev/null 2>&1
        case $? in 0) r=present ;; 1) r=missing ;; *) r=unknown ;; esac
        printf '%s\t%s\t%s\n' "$c" "$p" "$r" >>"$WORK/dry.paths.tsv"
    done <"$TMP/paths.tsv"
    [ -s "$WORK/dry.paths.tsv" ] || why="${why}the report lists no section 3 paths; "
    info "paths: $(wc -l <"$WORK/dry.paths.tsv"); present: $(grep -c 'present$' "$WORK/dry.paths.tsv"); missing: $(grep -c 'missing$' "$WORK/dry.paths.tsv"); unknown: $(grep -c 'unknown$' "$WORK/dry.paths.tsv")"
    verdict dry.paths_baseline "$why"

    # 38 dry.reviewed
    ask dry.reviewed "Reviewed the report in System -> Migration (mapping, removals, takeovers, ownership counts, downtime estimate), and Apply opened the re-auth dialog?"
    verdict dry.reviewed "$([ "$ANS" = y ] || echo "not attested")"

    # 39 dry.summary: names and counts only; the evidence phase includes this file
    pyrun "$DRYRPT_PY" summary "$rep" >"$WORK/dry.summary.txt" 2>/dev/null || echo "(no report to summarise)" >"$WORK/dry.summary.txt"
    sed 's/^/     /' "$WORK/dry.summary.txt"
    ok dry.summary
}

# --- WP-41c shared: the migrated-state readers and the V1-V24 battery --------------------------------------
# The battery is written once. `battery <phase>` takes the snapshots, then runs every item as `<phase>.V<n>`;
# `vone <check> <name>` runs one item for the checks that name a subset (fin.*, pr.*, rb.*). An item leaves its
# reason in W (empty passes) and reads the snapshots named by SP. It never prints a secret.

OWN=911 # D19: the planned owner uid and gid of every chowned root
PFILT=':8800$' # V10: the baseline listener the v1 dashboard held, which a migrated host no longer has; v_ports
# drops the manager's new :$PORT listener from the migrated side with it, and '' (rb.ports) drops neither
V="" DASH="" IPV6="" REP="" CFG_ROOT="" DATA_ROOT="" V1_ROOT="" SP="" W="" SA_WHY="" SE_WHY="" MRC=0
VNAMES=(apps_healthy doctor links links_resync_zero_write aliases paths ownership network_unchanged static_ips ports
    qbit_torrents plex_identity stalwart_trusted certs_served certs_no_issue edge_routes edge_downtime r14_v1_project
    kept_data v1_frozen links_names state_perms secrets_leak projects_digests)

restore_state() { # the part b settings every later phase needs, and the report tables the checks read
    local m
    [ -n "$WHEEL" ] || WHEEL="$(state_get WHEEL)"
    [ -n "$SUMS" ] || SUMS="$(state_get SUMS_FILE)"
    [ -n "$PORT_ARG" ] || PORT_ARG="$(state_get PORT)"
    set_port
    INV_SKIP="$PORT"
    V="$(wheel_version "$WHEEL")"
    DASH="$(state_get V1_DASH)"
    IPV6="$(state_get V1_IPV6)"
    REP="$WORK/dry.report.json"
    for m in map roots ips images sideimages kept takeovers; do pyrun "$DRYRPT_PY" "$m" "$REP" >"$TMP/$m.tsv" 2>/dev/null || true; done
    IFS=$'\t' read -r CFG_ROOT DATA_ROOT V1_ROOT < <(pyrun "$DRYRPT_PY" settings "$REP" 2>/dev/null) || true
}
mig() { "$CS" migrate --status --json </dev/null 2>/dev/null | pyrun "$MIG_PY" "$@"; }
mig_do() { # <timing label> <verb> <phrase>: the documented command; sets MRC, keeps the output in $TMP/<verb>.out
    local t0=$SECONDS
    "$CS" migrate "--$2" --confirm "$3" </dev/null >"$TMP/$2.out" 2>&1
    MRC=$?
    tm "$1" $((SECONDS - t0))
    tail -n 3 "$TMP/$2.out" | sed 's/^/     /'
}
mig_ok() { # <state> <run>: the reasons a run did not end in the state, with every step done (apply) or not
    local s
    s="$(mig state)"
    [ "$MRC" -eq 0 ] || printf 'exit %s; ' "$MRC"
    [ "$s" = "$1" ] || printf 'run state is %s, want %s; ' "$s" "$1"
    [ "$2" != steps ] || mig steps | sed -n 's/^BAD //p' | tr '\n' ';'
}
app_cid() { # <app id>: its main container (service label = the app id, ARCH section 6); a sidecar shares the app label
    local id
    id="$(docker ps -a -q --filter "label=io.stackhull.service=$1" 2>/dev/null | head -n 1)"
    [ -n "$id" ] || id="$(docker ps -a -q --filter "label=io.stackhull.app=$1" 2>/dev/null | head -n 1)"
    printf '%s' "$id"
}
manifest_facts() { # the MANI_PY lines for the migrated apps, once per phase (non-zero when the cs venv cannot read them)
    local py
    [ -s "$TMP/mani.txt" ] && return 0
    py="$(dirname "$(readlink -f "$CS" 2>/dev/null)")/python"
    [ -x "$py" ] || { : >"$TMP/mani.txt"; return 1; }
    "$py" -I -c "$MANI_PY" $(cut -f2 "$TMP/map.tsv" 2>/dev/null) </dev/null >"$TMP/mani.txt" 2>/dev/null || { : >"$TMP/mani.txt"; return 1; }
}
helper_ref() { # <name>: the HELPER_IMAGES pin from the cs venv (docker/images.py)
    local py
    py="$(dirname "$(readlink -f "$CS" 2>/dev/null)")/python"
    [ -x "$py" ] && "$py" -I -c 'import sys
from stackhull.docker.images import helper_image
print(helper_image(sys.argv[1]))' "$1" </dev/null 2>/dev/null
}
links_sync() { # `cs links sync --json` through LNK_PY: the JSON is read whatever the exit (1 = an auto link is not ok, by design)
    "$CS" links sync --json </dev/null >"$TMP/sync.json" 2>/dev/null
    pyrun "$LNK_PY" sync <"$TMP/sync.json" 2>&1
}
net_ip() { docker inspect -f "{{with index .NetworkSettings.Networks \"${V1_NET}\"}}{{.IPAddress}}{{end}}" "$1" 2>/dev/null; }
alias_ok() { box sh -c "nslookup '$1' 2>/dev/null | grep -qF '$2'"; } # <name> <ip>
starts() { docker ps -q --filter label=io.stackhull.managed 2>/dev/null | xargs -r docker inspect -f '{{.Name}} {{.State.StartedAt}}' | LC_ALL=C sort; }
lines() { grep "^$2 " "$WORK/$1.inventory" 2>/dev/null; } # <prefix> <type>
difftxt() { grep '^[<>]' | cut -c1-90 | head -n 4 | tr '\n' '|'; }
inv_diff() { # <type> <prefix> [base pattern] [prefix pattern]: the baseline's lines of the type (minus the base
    # pattern) against the prefix's (minus the prefix pattern)
    local pat="${3-}" now="${4-}"
    [ -n "$pat" ] || pat='^$'
    [ -n "$now" ] || now='^$'
    diff <(lines base "$1" | grep -v -e "$pat") <(lines "$2" "$1" | grep -v -e "$now") | difftxt
}
edge_diff() { diff <(awk "$1" "$WORK/base.edge") <(awk "$1" "$WORK/$2.edge") | difftxt; } # <awk program> <prefix>
unit_lines() { awk 'NR == FNR { if ($1 == "U") b[$2] = 1; next } $1 == "U" && ($2 in b)' "$WORK/base.inventory" "$WORK/$1.inventory"; }
cset() { lines "$1" C | awk '{print $2, $3, $4}' | LC_ALL=C sort; } # <prefix>: container names, images and image ids
app_diff() { # <torrents|names|hash[:key]> <a> <b>: why two app snapshots differ
    local k
    case "$1" in
        torrents) pyrun "$TORRCMP_PY" "$WORK/$2.torrents.tsv" "$WORK/$3.torrents.tsv" 2>&1 | tr '\n' ';' ;;
        names) cmp -s "$WORK/$2.arr-names.tsv" "$WORK/$3.arr-names.tsv" || echo "the *arr names changed; " ;;
        *) k="${1#hash}"; k="${k#:}"
            cmp -s <(grep "^${k}" "$WORK/$2.hashes") <(grep "^${k}" "$WORK/$3.hashes") || echo "a ${k:-Plex, crossseed or Stalwart} value changed; " ;;
    esac
}
snap_all() { # <prefix>: the inventory, app state and edge snapshots the battery compares with the baseline
    SP="$1"
    snap_inv "$SP"
    snap_apps "$SP" || true
    SA_WHY="$SNAP_WHY"
    snap_edge "$SP" || true
    SE_WHY="$SNAP_WHY"
}
vone() { # <check> <battery name>
    W=""
    "v_$2"
    verdict "$1" "$W"
}
battery() { # <phase prefix>
    local i=0 n
    snap_all "$1"
    for n in "${VNAMES[@]}"; do
        i=$((i + 1))
        vone "$1.V${i}" "$n"
    done
}

app_states() { # <app id>: `status/health` of each of its containers, space separated
    docker ps -a -q --filter "label=io.stackhull.app=$1" | xargs -r docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}' | tr '\n' ' '
}
apps_settle() { # <max s>: wait while an app's container is still running/starting, then let V1 judge (run-5 gate timing,
    # WP-138: a healthcheck interval longer than the time since boot). Any other bad state returns at once, so V1 fails
    # it with no wait; past <max> V1 judges what is there.
    local t0="$SECONDS" id x busy
    while :; do
        busy=""
        while IFS=$'\t' read -r _ id; do
            [ -n "$id" ] || continue
            for x in $(app_states "$id"); do
                case "$x" in running/starting) busy="${busy}${id} " ;; running/- | running/healthy) ;; *) return 0 ;; esac
            done
        done <"$TMP/map.tsv"
        [ -n "$busy" ] || return 0
        [ $((SECONDS - t0)) -lt "$1" ] || { info "apps still starting after ${1} s: ${busy}"; return 0; }
        sleep 5
    done
}
v_apps_healthy() { # V1
    local id s x
    "$CS" status --json </dev/null >/dev/null 2>&1 || W="cs status --json failed; "
    while IFS=$'\t' read -r _ id; do
        [ -n "$id" ] || continue
        s="$(app_states "$id")"
        [ -n "$s" ] || W="${W}${id}: no container; "
        for x in $s; do
            case "$x" in running/- | running/healthy) ;; *) W="${W}${id}: ${x}; " ;; esac
        done
    done <"$TMP/map.tsv"
}
v_doctor() { # V2
    local out
    "$CS" doctor --json </dev/null >"$TMP/doctor.json" 2>/dev/null
    out="$(pyrun "$DOCFAIL_PY" probe <"$TMP/doctor.json" 2>&1)" || { W="the doctor output is unreadable; "; return; }
    printf '%s\n' "$out" | sed -n 's/^INFO /     /p'
    W="$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"
}
v_links() { # V3
    local out
    out="$("$CS" links list --json </dev/null 2>/dev/null | pyrun "$LNK_PY" list 2>&1)" || { W="cs links list --json is unreadable; "; return; }
    printf '%s\n' "$out" | sed -n 's/^INFO /     /p'
    W="$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"
}
v_links_resync_zero_write() { # V4
    local before out
    before="$(starts)"
    out="$(links_sync)" || { W="cs links sync --json is unreadable; "; return; }
    printf '%s\n' "$out" | sed -n 's/^INFO /     /p'
    W="$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"
    [ "$(printf '%s\n' "$out" | sed -n 's/^WRITES //p')" = 0 ] || W="${W}the sync reported writes; "
    [ "$(starts)" = "$before" ] || W="${W}a container restarted; "
}
v_aliases() { # V5
    local n id ip a
    while IFS=$'\t' read -r n id; do
        [ -n "$id" ] || continue
        ip="$(net_ip "$(app_cid "$id")")"
        [ -n "$ip" ] || { W="${W}${id}: no address on ${V1_NET}; "; continue; }
        for a in $(printf '%s\n' "$n" "${n,,}" | sort -u); do alias_ok "$a" "$ip" || W="${W}${a} does not resolve to ${id}; "; done
    done <"$TMP/map.tsv"
}
v_paths() { # V6: check 37's test -e list, in the new containers
    local c p want r id n=0 bad=0
    while IFS=$'\t' read -r c p want; do
        id="$(awk -F'\t' -v c="$c" '$1 == c {print $2; exit}' "$TMP/map.tsv")"
        [ -n "$id" ] || continue
        docker exec "$(app_cid "$id")" test -e "$p" </dev/null >/dev/null 2>&1
        case $? in 0) r=present ;; 1) r=missing ;; *) r=unknown ;; esac
        n=$((n + 1))
        [ "$r" = "$want" ] || bad=$((bad + 1))
    done <"$WORK/dry.paths.tsv"
    [ "$bad" = 0 ] || W="${bad} of ${n} paths differ from check 37; "
    [ "$n" -gt 0 ] || W="${W}no path was compared; "
}
v2_sources() { # the resolved bind-mount sources of the cs app containers (main and sidecars), sorted; 1 when none run
    local ids s
    ids="$(docker ps -a -q --filter label=io.stackhull.app 2>/dev/null)"
    [ -n "$ids" ] || return 1
    # shellcheck disable=SC2086  # container ids are word-split on purpose
    docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' $ids 2>/dev/null |
        while IFS= read -r s; do [ -z "$s" ] || readlink -f -- "$s" 2>/dev/null || printf '%s\n' "$s"; done | LC_ALL=C sort -u
}
own_scope() { # <root> <sources file>: the paths of the root V7 holds to 911: the root itself when a bind source holds
    # it, else each bind source inside it, without one below another (D19 chowns the trees the v2 apps mount, WP-131)
    awk -v r="${1%/}" '{ s = $0; sub(/\/$/, "", s) } s == r || index(r "/", s "/") == 1 { print r; next } index(s, r "/") == 1 { print s }' "$2" |
        LC_ALL=C sort -u | awk '{ for (i = 1; i <= n; i++) if (index($0, k[i] "/") == 1) next; k[++n] = $0; print }'
}
v_ownership() { # V7: only the paths at or below a v2 container's bind source (own_scope): an intermediate dir between
    # config_root and a mounted dir, or a v1-only file beside it, keeps its v1 owner by design (MIGRATION section 5
    # step 7, WP-131). data_root's top dir keeps the operator's owner (s07a operator_tops, WP-115); an app whose main
    # does not run as 911 (MANI_PY RUNAS: ADR-052 image default, WP-116 v1 cutover user) is not held to 911 in its root
    local l root top r n depth sec
    [ -s "$TMP/roots.tsv" ] || W="the report lists no ownership roots; "
    manifest_facts || W="${W}the cs venv cannot read the manifests' runs_as; "
    v2_sources >"$TMP/own.sources" || W="${W}no cs app container to read the bind sources from; "
    while IFS=$'\t' read -r l root _; do
        [ -d "$root" ] || { W="${W}${l}: the root is not a directory; "; continue; }
        if grep -qx "RUNAS ${l}" "$TMP/mani.txt" 2>/dev/null; then info "${l}: runs as its image or v1 user, not held to ${OWN}"; continue; fi
        top="$(readlink -f -- "$root" 2>/dev/null)" || top="$root"
        own_scope "$top" "$TMP/own.sources" >"$TMP/own.scope"
        [ -s "$TMP/own.scope" ] || info "${l}: no v2 container mounts a path in the root, nothing to hold to ${OWN}"
        while IFS= read -r r; do
            depth=0
            [ "$l" != data ] || [ "$r" != "$top" ] || depth=1
            # a CS-managed secret file (WP-74: hookctx Files.render secret=True, e.g. CrossSeed's config.js) is
            # root:<pgid> 0640 by design, so it is reported, not counted; root:root files and every dir still count
            sec=(-type f -user 0 -group "$OWN" -perm 0640)
            n="$(find "$r" -mindepth "$depth" "${sec[@]}" 2>/dev/null | head -n 1000 | wc -l)"
            [ "$n" = 0 ] || info "${l}: ${n} CS-managed secret files are root:${OWN} 0640"
            n="$(find "$r" -mindepth "$depth" ! \( "${sec[@]}" \) \( ! -user "$OWN" -o ! -group "$OWN" \) 2>/dev/null |
                head -n 1000 | wc -l)"
            [ "$n" = 0 ] || W="${W}${l}: ${n} paths are not owned ${OWN}:${OWN}; "
        done <"$TMP/own.scope"
    done <"$TMP/roots.tsv"
}
v_network_unchanged() { # V8
    W="$(inv_diff N "$SP")"
    [ -z "$W" ] || W="the v1 network changed: ${W}"
    lines "$SP" N | grep -q 'com.docker.compose.project":"cognitivesystems"' || W="${W}the v1 project label is gone; "
    lines "$SP" N | grep -q ' true$' || W="${W}EnableIPv6 is not true; "
}
v_static_ips() { # V9
    local id n f a ips
    while IFS=$'\t' read -r id n f a; do
        ips="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}} {{end}}' "$(app_cid "$id")" 2>/dev/null)"
        case " $ips " in *" $a "*) ;; *) W="${W}${id}: the pinned ${f} address on ${n} is gone; " ;; esac
    done <"$TMP/ips.tsv"
    info "pinned addresses checked: $(wc -l <"$TMP/ips.tsv")"
}
v_ports() { # V10: a migrated host also listens on v1's bridge gateway on the panel port (WP-122, MIGRATION section 5
    # step 2 and section 6), so a new listener on :$PORT, any address, is expected (WP-131). PFILT empty (rb.ports)
    # compares both sides as they are: after a rollback only loopback is left, which INV_SKIP drops already
    local now=''
    [ -z "$PFILT" ] || now=":${PORT}\$"
    W="$(inv_diff L "$SP" "$PFILT" "$now")"
    [ -z "$W" ] || W="the listener set changed: ${W}"
    ss -Hltn "sport = :${PORT}" | grep -q "127.0.0.1:${PORT}" || W="${W}nothing listens on 127.0.0.1:${PORT}; "
}
v_qbit_torrents() { W="${SA_WHY}$(app_diff torrents base "$SP")"; } # V11
v_plex_identity() { W="$(app_diff hash:plex_sha256 base "$SP")"; } # V12
v_stalwart_trusted() { W="$(app_diff hash:stalwart base "$SP")"; } # V13
v_certs_served() { # V14: the router hosts serve the baseline serials (the imported leaf is v1's cert). A cert consumer
    # port (K) of a migrated host serves the edge's imported leaf (D5, s6 restarts the consumers onto it), the edge serial
    # of its own host or the one serial every router host serves; a restored v1 (rb) serves its baseline serials again.
    W="${SE_WHY}$(edge_diff '$1 == "E" {print $1, $2, $3}' "$SP")"
    if [ "$SP" = rb ]; then W="${W}$(edge_diff '$1 == "K" {print $1, $2, $3, $4}' "$SP")"; return; fi
    W="${W}$(awk -v dom="$DOMAIN" '
        NR == FNR { if ($1 == "K") b[$2 " " $3] = $4; next }
        $1 == "E" { e[tolower($2)] = $3; if ($3 != "none") s[$3] = 1 }
        $1 == "K" { k[$2 " " $3] = $4 }
        END {
            for (x in s) { n++; one = x }
            for (key in k) {
                split(key, f, " ")
                want = e[tolower(f[1] "." dom)]
                if (want == "" || want == "none") want = (n == 1 ? one : "")
                if (k[key] == "none") { if ((key in b) && b[key] != "none") printf "%s no longer serves TLS; ", key; continue }
                if (want == "") printf "%s: no edge serial to compare with; ", key
                else if (k[key] != want) printf "%s does not serve the imported leaf the edge serves; ", key
            }
        }' "$WORK/base.edge" "$WORK/$SP.edge")"
}
v_certs_no_issue() { # V15
    local vers prev
    vers="$("$CS" cert status --json </dev/null 2>/dev/null | pyrun 'import json, sys
for r in json.load(sys.stdin):
    print(r["name"], r.get("version"), "err" if r.get("last_error") else "ok")' 2>/dev/null)" || vers=""
    [ -n "$vers" ] || { W="no certificate row; "; return; }
    ! grep -q ' err$' <<<"$vers" || W="a certificate carries an error; "
    prev="$(state_get CERT_VERS)"
    if [ -z "$prev" ]; then state_put CERT_VERS "$(tr '\n' ',' <<<"$vers")"; elif [ "$prev" != "$(tr '\n' ',' <<<"$vers")" ]; then W="${W}a certificate version changed since the first battery; "; fi
}
v_edge_routes() { # V16: the baseline classes, except that a migrated app whose manifest auth default has sso answers
    # with a 3xx to the panel host (D12 forwardAuth, ADR-020). A restored v1 (rb) answers as at the baseline.
    local out panel
    if [ "$SP" = rb ]; then
        W="${SE_WHY}$(edge_diff '$1 == "E" {print $2, $4}' "$SP")"
    else
        manifest_facts || W="the cs venv cannot read the manifests' auth defaults; "
        panel="$(awk '/^\[/ {s = ($0 == "[edge]")} s && /^panel_host[[:space:]]*=/ {sub(/^[^=]*=[[:space:]]*"/, ""); sub(/".*/, ""); print; exit}' "$ETC/cs.toml" 2>/dev/null)"
        out="$(awk -v dom="$DOMAIN" -v panel="${panel:-cs}.${DOMAIN}" '
            FILENAME == ARGV[1] { if ($1 == "SSO") for (i = 3; i <= NF; i++) sso[tolower($i "." dom)] = 1; next }
            FILENAME == ARGV[2] { if ($1 == "E") bc[$2] = $4; next }
            $1 == "E" && $4 != bc[$2] {
                if ($4 == "3xx" && tolower($5) == tolower(panel) && (tolower($2) in sso)) { n++; next }
                printf "BAD %s %s -> %s\n", $2, bc[$2], $4
            }
            END { print "INFO routes behind the panel SSO: " n + 0 }' "$TMP/mani.txt" "$WORK/base.edge" "$WORK/$SP.edge")"
        printf '%s\n' "$out" | sed -n 's/^INFO /     /p'
        W="${SE_WHY}${W}$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | head -n 4 | tr '\n' '|')"
    fi
    ! awk '$1 == "E" && $4 ~ /^5/ {f = 1} END {exit !f}' "$WORK/$SP.edge" || W="${W}Traefik answers 5xx; "
}
v_edge_downtime() { # V17
    local s
    s="$(mig downtime)"
    case "$s" in '' | *[!0-9.]*) W="no edge downtime is recorded; "; return ;; esac
    info "edge downtime: ${s} s"
    awk -v s="$s" 'BEGIN { exit !(s < 60) }' || W="the edge downtime ${s} s is not under 60; "
}
v_r14_v1_project() { # V18
    local t
    [ -z "$(lines "$SP" C)" ] || W="v1 project containers remain: $(lines "$SP" C | awk '{print $2}' | tr '\n' ' '); "
    lines "$SP" N | grep -q . || W="${W}the ${V1_NET} network is gone; "
    for t in V I; do
        [ -z "$(comm -23 <(lines base "$t" | sort) <(lines "$SP" "$t" | sort))" ] || W="${W}entries of the baseline ${t} set are gone; "
    done
}
kept_scratch() { # <dir>: 0 for a scratch dir its app empties on its own (Plex transcode), so only its presence counts (WP-186)
    case "${1##*/}" in [Tt]ranscode | [Tt]ranscodes) return 0 ;; esac
    return 1
}
v_kept_data() { # V19
    local d n want
    mig kept "$CFG_ROOT" >"$TMP/kept.now"
    [ -s "$WORK/kept.counts" ] && [ ! -s "$TMP/kept.now" ] && W="the status lists no kept data; "
    while IFS= read -r d; do
        [ -n "$d" ] || continue
        [ -e "$d" ] || { W="${W}${d##*/} is gone; "; continue; }
        kept_scratch "$d" && continue
        n="$(find "$d" 2>/dev/null | wc -l)"
        want="$(awk -F'\t' -v d="$d" '$1 == d {print $2}' "$WORK/kept.counts" 2>/dev/null)"
        [ -z "$want" ] || [ "$want" = "$n" ] || W="${W}${d##*/}: ${n} entries, was ${want}; "
    done <"$TMP/kept.now"
}
v_v1_frozen() { # V20
    local u
    u="$(unit_lines "$SP" | awk '$3 == "enabled" || $4 == "active" {print $2}' | tr '\n' ' ')"
    [ -z "$u" ] || W="v1 units are still enabled or active: ${u}; "
    [ "$(lines base TREE)" = "$(lines "$SP" TREE)" ] || W="${W}the v1 state root tree hash changed; "
}
v_links_names() { # V21
    W="${SA_WHY}$(pyrun "$LNAMES_PY" "$WORK/base.arr-names.tsv" "$WORK/$SP.arr-names.tsv" "$TMP/takeovers.tsv" 2>&1 | tr '\n' ';')"
}
v_state_perms() { # V22
    local out
    out="$(pyrun "$PERMS_PY" "$STATE" "$(stat -c %g "$STATE/certs" 2>/dev/null || echo 0)" 2>&1)"
    W="$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | head -n 8 | tr '\n' ';')"
    printf '%s\n' "$out" | sed -n 's/^CHECKED /     state paths checked: /p'
    ls -d "$STATE"/migration/*/ >/dev/null 2>&1 || W="${W}no migration run dir; "
}
v_secrets_leak() { # V23
    local loaded f c hits=0
    loaded="$(pyrun "$SECVALS_PY" "$STATE/secrets" "$TMP/secret-values" 2>/dev/null | sed -n 's/^loaded //p')"
    case "$loaded" in '' | *[!0-9]*) W="the secrets-store value collector failed; "; return ;; esac
    journalctl -u "$SVC" --no-pager >"$TMP/journal.txt" 2>/dev/null
    "$CS" migrate --status --json </dev/null >"$TMP/status.json" 2>/dev/null
    for f in "$STATE"/jobs/*.log "$STATE"/migration/*/ledger.json "$STATE"/stacks/*/compose.yml "$REP" "$TMP/journal.txt" "$TMP/status.json"; do
        [ -f "$f" ] || continue
        c="$(grep -c -F -f "$TMP/secret-values" "$f" 2>/dev/null)"
        [ "${c:-0}" = 0 ] || W="${W}${f##*/}: ${c} lines; "
        hits=$((hits + ${c:-0}))
    done
    info "secret values loaded: ${loaded}, matching lines: ${hits}"
    [ "$loaded" -ge 1 ] || W="${W}no secrets-store values loaded; "
    shred_rm "$TMP/secret-values"
}
v_projects_digests() { # V24: only main is pinned to the replaced v1 container's digest; a sidecar runs its manifest image (WP-40)
    local id want img c svc
    docker compose ls -a --format json 2>/dev/null | pyrun 'import json, sys
print("\n".join(sorted(p["Name"] for p in json.load(sys.stdin))))' >"$TMP/projects.txt" 2>/dev/null || true
    while IFS=$'\t' read -r id want; do
        grep -qx "cs-${id}" "$TMP/projects.txt" || W="${W}no project cs-${id}; "
        # the built-in edge is replaced, not taken over (s05 skips EDGE; s6 apply_edge runs the HELPER_IMAGES pin)
        if [ "$id" = traefik ]; then want="$(helper_ref traefik)"; [ -n "$want" ] || W="${W}traefik: the helper-image pin is unreadable; "; fi
        for c in $(docker ps -a -q --filter "label=io.stackhull.app=${id}"); do
            read -r svc img < <(docker inspect -f '{{index .Config.Labels "io.stackhull.service"}} {{.Config.Image}}' "$c" 2>/dev/null)
            case "$img" in *@sha256:*) ;; *) W="${W}${id}: the image is not pinned by digest; " ;; esac
            [ -z "$want" ] || [ "${svc:-$id}" != "$id" ] || [ "${img##*@}" = "${want##*@}" ] || W="${W}${id}: the digest differs from the replaced v1 container; "
            # information only: a sidecar on another image than its v1 container may change data the v1 rollback reads
            [ "${svc:-$id}" = "$id" ] || awk -F'\t' -v a="$id" -v d="${img##*@}" '$1 == a {n++} $1 == a && index($3, "@" d) {f = 1} END {exit !(f || !n)}' "$TMP/sideimages.tsv" 2>/dev/null \
                || info "WARN ${svc}: runs an image no v1 sidecar of ${id} ran (the manifest image)"
        done
    done <"$TMP/images.tsv"
}

# --- phases of WP-41c: checks 40-123 --------------------------------------------------------------------------
# The only commands here that change v1 are the documented `cs migrate --apply / --rollback / --finalize`
# (RISKS R14); the probes of check 82 write and remove one file each. Output shows names and counts only.

phase_apply() {
    interlock apply;
    local why id0 d rc
    restore_state
    state_put CERT_VERS ""
    # 40 apply.refused_without_phrase
    id0="$(mig runid)"
    "$CS" migrate --apply --yes </dev/null >/dev/null 2>&1
    rc=$?
    why=""
    [ "$rc" -ne 0 ] || why="exit 0 without the typed phrase; "
    [ "$(mig runid)" = "$id0" ] || why="${why}a new migration run appeared; "
    verdict apply.refused_without_phrase "$why"

    # 41 apply.v1_stable: v1 must be as the baseline recorded it, or the rehearsal is void
    snap_inv pre
    why="$(differs "$WORK/base.inventory" "$WORK/pre.inventory")"
    [ -z "$why" ] || why="v1 changed under the rehearsal: ${why}"
    verdict apply.v1_stable "$why"
    if [ -n "$why" ]; then
        info "not applying: the v1 stack changed since the baseline"
        return
    fi
    : >"$WORK/kept.counts"
    while IFS= read -r d; do [ -z "$d" ] || printf '%s\t%s\n' "$d" "$(find "$d" 2>/dev/null | wc -l)" >>"$WORK/kept.counts"; done <"$TMP/kept.tsv"

    # 42 apply.run
    mig_do apply.run apply "migrate stackhull"
    why="$(mig_ok applied steps)"
    mig summary | sed -n 's/^INFO /     /p'
    verdict apply.run "$why"
    battery apply # 43-66
}

phase_rollback() {
    interlock rollback;
    local why c id0 l rc
    restore_state
    # 67 rb.run
    mig_do rollback.run rollback "roll back migration"
    verdict rb.run "$(mig_ok rolled_back none)"
    snap_all rb

    # 68 rb.v1_containers
    why="$(diff <(cset base) <(cset rb) | difftxt)"
    [ -z "$why" ] || why="names or digests differ: ${why}"
    # a container that was running (and healthy) at baseline must be so again; one already down at baseline is v1's own
    c="$(awk 'NR == FNR { if ($1 == "S" && $3 == "running" && ($4 == "-" || $4 == "healthy")) up[$2] = 1; next }
        $1 == "S" && ($2 in up) && ($3 != "running" || ($4 != "-" && $4 != "healthy")) {print $2}' "$WORK/base.states" "$WORK/rb.states" | tr '\n' ' ')"
    verdict rb.v1_containers "${why}${c:+not running or healthy: ${c}}"

    # 69 rb.v1_units
    why="$(diff <(unit_lines base) <(unit_lines rb) | difftxt)"
    [ -z "$why" ] || why="the v1 units differ: ${why}"
    [ "$DASH" != unit ] || http_reachable "http://127.0.0.1:8800/" || why="${why}the dashboard on 8800 does not answer; "
    verdict rb.v1_units "$why"

    # 70 rb.cs_gone
    why=""
    [ -z "$(docker ps -q --filter label=io.stackhull.app)" ] || why="a cs app container runs: $(docker ps --filter label=io.stackhull.app --format '{{.Names}}' | tr '\n' ' '); "
    ! docker compose ls -a --format json 2>/dev/null | grep -q '"Name":"cs-' || why="${why}a cs-<id> compose project is left; "
    c="$("$CS" list --json </dev/null 2>/dev/null | pyrun 'import json, sys
ids = set(sys.argv[1:])
print(" ".join(a["id"] for a in json.load(sys.stdin)["apps"] if a["id"] in ids and a.get("state") != "absent"))' $(cut -f2 "$TMP/map.tsv") 2>&1)"
    verdict rb.cs_gone "${why}${c:+migrated apps still listed: ${c}}"

    # 71 rb.manager_quiet
    why=""
    c="$(links_sync)" || why="cs links sync --json is unreadable; "
    [ "$(printf '%s\n' "$c" | sed -n 's/^WRITES //p')" = 0 ] || why="${why}the sync reported writes; "
    snap_apps rbq || why="${why}${SNAP_WHY}"
    verdict rb.manager_quiet "${why}$(app_diff names rb rbq)$(app_diff hash rb rbq)$(app_diff torrents rb rbq)"

    # 72 rb.links_restored
    verdict rb.links_restored "${SA_WHY}$(app_diff names base rb)$(app_diff hash:crossseed base rb)"

    # 73 rb.aliases: each v1 name resolves to the v1 container's address again
    why=""
    while IFS=$'\t' read -r c l; do
        [ -n "$l" ] || continue
        id0="$(net_ip "$c")"
        [ -n "$id0" ] || { why="${why}${c}: no address; "; continue; }
        for l in $(printf '%s\n' "$c" "${c,,}" | sort -u); do alias_ok "$l" "$id0" || why="${why}${l} does not resolve to ${c}; "; done
    done <"$TMP/map.tsv"
    verdict rb.aliases "$why"

    vone rb.network_unchanged network_unchanged # 74
    PFILT='' vone rb.ports ports # 75: v1 holds 8800 again
    vone rb.qbit_torrents qbit_torrents # 76
    vone rb.plex_identity plex_identity # 77
    # 78: plus v1 Stalwart's cert, fallback-admin and PROXY keys back to the baseline (rollback restores them, WP-138)
    v_certs_served
    verdict rb.certs_served "${W}$(app_diff hash:mailcfg base rb)"
    vone rb.edge_routes edge_routes # 79
    verdict rb.v1_state_root "$([ "$(lines base TREE)" = "$(lines rb TREE)" ] || echo "the v1 state root tree hash changed")" # 80

    # 81 rb.apply_needs_fresh_report: the stale report must be refused (a refusal leaves no new run)
    id0="$(mig runid)"
    "$CS" migrate --apply --confirm "migrate stackhull" </dev/null >/dev/null 2>&1
    rc=$?
    why=""
    [ "$rc" -ne 0 ] || why="the apply ran on a stale report; "
    [ "$(mig runid)" = "$id0" ] && [ "$(mig state)" = rolled_back ] || why="${why}a new run started; "
    verdict rb.apply_needs_fresh_report "$why"

    # 82 rb.v1_works_on_911: v1 reads and writes over the files D19 chowned (MIGRATION section 6)
    rb_v1_works
    verdict rb.v1_works_on_911 "${RBW}${SA_WHY}"
}

rb_owned() { # <ownership-paths.jsonl.gz>: appends to RBW why a listed path is neither 911:911 nor at its recorded
    # previous owner (a v1 entrypoint re-chowns its own config dir on restart: lsio PUID 0, BetterDesk root, Wizarr 1000)
    local out
    [ -f "$1" ] || { RBW="${RBW}no ownership path list in the run dir; "; return; }
    out="$(pyrun "$RBOWN_PY" "$1" "${OWN}:${OWN}" "$(mig owned)" 2>&1)" || { RBW="${RBW}the ownership path list check failed; "; return; }
    printf '%s\n' "$out" | sed -n 's/^INFO /     /p'
    RBW="${RBW}$(printf '%s\n' "$out" | sed -n 's/^BAD \(.*\)/\1; /p' | tr -d '\n')"
}
rb_v1_user() { # <v1 container>: why it does not run as the PUID/PGID base.ids recorded before the apply (Wizarr: 1000)
    local was now
    was="$(awk -v n="$1" '$1 == "P" && $2 == n' "$WORK/base.ids" 2>/dev/null | head -n 1)"
    now="$(docker inspect "$1" 2>/dev/null | pyrun "$INV_PY" ids 2>/dev/null | head -n 1)"
    [ -n "$now" ] || now="P $1 unknown"
    if [ -z "$was" ]; then printf '%s: no baseline PUID/PGID; ' "$1"
    elif [ "$now" != "$was" ]; then printf '%s runs as PUID/PGID %s, the baseline had %s; ' "$1" "${now#"P $1 "}" "${was#"P $1 "}"; fi
}
rb_v1_works() { # check 82 into RBW: the ownership list, then per restored v1 container a write probe and its PUID/PGID
    local c l d
    RBW=""
    rb_owned "$STATE/migration/$(mig runid)/ownership-paths.jsonl.gz"
    while IFS=$'\t' read -r c l; do
        [ -n "$l" ] || continue
        # /config and the first other rw bind; a read-only bind (CrossSeed's /torrents) is skipped (WP-131)
        while IFS= read -r d; do
            [ -n "$d" ] && docker exec "$c" test -d "$d" </dev/null >/dev/null 2>&1 || continue
            docker exec "$c" sh -c 'f="$1/.m5-probe.$$"; echo ok >"$f" && [ "$(cat "$f")" = ok ] && rm -f "$f"' sh "$d" </dev/null >/dev/null 2>&1 \
                || RBW="${RBW}${c}: the probe under ${d} failed; "
        done < <(docker inspect "$c" 2>/dev/null | pyrun "$INV_PY" probes 2>/dev/null)
        RBW="${RBW}$(rb_v1_user "$c")"
    done <"$TMP/map.tsv"
}

phase_reapply() {
    interlock reapply;
    local why id0 m a b
    restore_state
    id0="$(mig runid)"
    # 83 re.dryrun
    "$CS" migrate --dry-run --json >"$TMP/re.report.json" 2>/dev/null </dev/null
    why="$([ $? -eq 0 ] || echo "the dry-run failed; ")"
    why="${why}$(pyrun "$DRYRPT_PY" check "$TMP/re.report.json" "${IPV6:-false}" "${DASH:-none}" 2>&1 | sed -n 's/^BAD //p' | tr '\n' ';')"
    for m in map takeovers kept; do
        a="$(pyrun "$DRYRPT_PY" "$m" "$REP" 2>&1)"
        b="$(pyrun "$DRYRPT_PY" "$m" "$TMP/re.report.json" 2>&1)"
        [ "$a" = "$b" ] || why="${why}the ${m} table differs from check 35's; "
    done
    verdict re.dryrun "$why"

    # 84 re.run: as check 42, in a new run
    mig_do reapply.run apply "migrate stackhull"
    why="$(mig_ok applied steps)"
    [ "$(mig runid)" != "$id0" ] || why="${why}no new run dir; "
    mig summary | sed -n 's/^INFO /     /p'
    verdict re.run "$why"
    battery reapply # 85-108
}

phase_finalize() {
    interlock finalize;
    local why u p n
    restore_state
    # 109 fin.run: non-interactive, so the panel stays on its port (the move is offered, not taken)
    mig_do finalize.run finalize "finalize migration"
    n="$("$CS" backup list --json </dev/null 2>/dev/null | pyrun 'import json, sys
print(sum(1 for r in json.load(sys.stdin) if r.get("pinned")))' 2>/dev/null)"
    why="$(mig_ok finalized none)"
    [ "${n:-0}" -ge 1 ] || why="${why}no pinned pre-finalize backup; "
    verdict fin.run "$why"

    # 110 fin.v1_removed
    why=""
    for u in $(lines base U | awk '{print $2}'); do
        ! systemctl list-unit-files "$u" --no-legend 2>/dev/null | grep -q . || why="${why}${u} is still installed; "
    done
    IFS=$'\t' read -r _ p < <(pyrun "$DRYRPT_PY" venv "$REP" 2>/dev/null) || p=""
    if [ -n "$p" ] && [ -e "$p" ]; then grep -qF "$p" "$TMP/finalize.out" || why="${why}the v1 install is left and the output does not list it; "; fi
    u="$(lines base REAL | awk '{print $2}')"
    [ -z "$u" ] || ! pgrep -f -- "$u" >/dev/null 2>&1 || why="${why}a v1 process runs; "
    verdict fin.v1_removed "$why"

    # 111 fin.kept
    why=""
    for u in "$V1_ROOT" "$CFG_ROOT" "$DATA_ROOT"; do [ -n "$u" ] && [ -e "$u" ] || why="${why}a kept root is missing; "; done
    grep -qF "$V1_ROOT" "$TMP/finalize.out" || why="${why}the output does not list the v1 state root; "
    ! ls -d "$STATE"/migration/*/v1 >/dev/null 2>&1 || why="${why}the run's v1 snapshot dir is still there; "
    verdict fin.kept "$why"

    # 112 fin.cli_link
    why=""
    [ "$(readlink -f "$(command -v stackhull)" 2>/dev/null)" = "$(readlink -f "$CS")" ] || why="stackhull does not resolve to cs; "
    for u in stackhull cs; do "$u" --version </dev/null 2>&1 | grep -qF "$V" || why="${why}${u} --version does not report ${V}; "; done
    grep -q 8800 "$TMP/finalize.out" || why="${why}the output did not offer the move to 8800; "
    [ "$(cfg_port)" = "$(state_get PORT)" ] || why="${why}the panel port changed; "
    verdict fin.cli_link "$why"

    # 113 fin.rollback_refused
    "$CS" migrate --rollback --confirm "roll back migration" </dev/null >/dev/null 2>&1
    why="$([ $? -ne 0 ] || echo "the rollback ran after finalize; ")"
    [ "$(mig state)" = finalized ] || why="${why}the run state is no longer finalized; "
    verdict fin.rollback_refused "$why"

    snap_all fin
    vone fin.apps_healthy apps_healthy # 114
    vone fin.doctor doctor # 115
}

phase_post_reboot() {
    interlock post-reboot;
    local why="" up
    restore_state
    # 116 pr.manager_up
    [ "$(date -d "$(uptime -s)" +%s)" -gt "$(stat -c %Y "$WORK/finalize.result" 2>/dev/null || echo 0)" ] || why="the host has not rebooted since finalize; "
    [ "$(systemctl is-active "$SVC")" = active ] || why="${why}${SVC} is not active; "
    wait_health "$V" 180 || why="${why}health is not ok at ${V}; "
    up="$(awk '{print int($1)}' /proc/uptime)"
    tm pr.boot_to_health "$up"
    info "boot to health answer: ${up} s"
    verdict pr.manager_up "$why"

    snap_all pr
    apps_settle 300 # run-5 gate timing (WP-138): a healthcheck may not have run yet this soon after boot
    vone pr.apps_healthy apps_healthy # 117
    vone pr.doctor doctor # 118
    vone pr.links links # 119
    vone pr.network_unchanged network_unchanged # 120
    vone pr.ports ports # 121
    vone pr.certs_served certs_served # 122

    # 123 pr.no_v1_return
    why=""
    for up in $(lines base U | awk '{print $2}'); do
        ! systemctl list-unit-files "$up" --no-legend 2>/dev/null | grep -q . || why="${why}${up} came back; "
    done
    [ -z "$(docker ps -a -q --filter "label=${V1_LABEL}")" ] || why="${why}a v1 project container came back; "
    verdict pr.no_v1_return "$why"
}

# --- phase evidence (check 124) ----------------------------------------------------------------------------
# `--phase evidence > m5-evidence.md`: stdout is the document, so the body is only printed once the counts are clean.

phase_evidence() {
    interlock evidence;
    local ev="$TMP/evidence.md" p f counts loaded hits why=""
    {
        printf '# M5 gate evidence\n\nMasked: public IPs, the domain and the host names are replaced.\n\n## Timings (seconds)\n\n'
        sed 's/^/    /' "$WORK/timings.tsv" 2>/dev/null || echo "    (none)"
        printf '\n## Check 39: dry-run summary\n\n'
        sed 's/^/    /' "$WORK/dry.summary.txt" 2>/dev/null || echo "    (missing)"
        printf '\n## Phase logs\n'
        for p in "${PHASES[@]}"; do
            [ "$p" = evidence ] && continue
            f="${LOGS_DIR}/m5-${p}.log"
            printf '\n### %s\n\n' "$p"
            if [ -r "$f" ]; then sed 's/^/    /' "$f"; else echo "    (log not found: m5-${p}.log)"; fi
        done
    } | mask >"$ev"
    counts="$(GATE_MASK_DOMAIN="$DOMAIN" GATE_MASK_HOST="$(hostname -s 2>/dev/null) $(hostname -f 2>/dev/null)" pyrun "$EVCOUNT_PY" "$ev" 2>&1)"
    loaded="$(pyrun "$SECVALS_PY" "$STATE/secrets" "$TMP/secret-values" 2>/dev/null | sed -n 's/^loaded //p')"
    hits="$(grep -c -F -f "$TMP/secret-values" "$ev" 2>/dev/null)"
    case "$loaded" in '' | *[!0-9]*) why="the secrets-store value collector failed; "; loaded=0 ;; esac
    [ "$loaded" -ge 1 ] || why="${why}no secrets-store values loaded; "
    [ "${hits:-0}" = 0 ] || why="${why}${hits} lines hold a secrets-store value; "
    [ "$counts" = "domain=0 hosts=0 ipv4=0 ipv6=0" ] || why="${why}leaks found (${counts}); "
    shred_rm "$TMP/secret-values"
    if [ -z "$why" ]; then
        cat "$ev"
        printf '\n## Leak counts\n\n'
        info "${counts}; secrets-store values: ${loaded}, matching lines: ${hits}"
    fi
    verdict evidence.masked "$why"
}

run_phase() {
    trap cleanup_phase EXIT
    trap 'exit 130' INT TERM
    "phase_${PHASE//-/_}"
    finish_phase "$PHASE"
}

# --- main ----------------------------------------------------------------------------------------------

if [ "$(id -u)" != 0 ]; then
    echo "run this as root" >&2
    exit 2
fi
case "$BUSYBOX_IMAGE" in *@sha256:*) ;; *) echo "refusing to start: ${BUSYBOX_IMAGE} is not pinned by digest" >&2; exit 2 ;; esac
PY3="$(command -v python3 2>/dev/null || true)"
[ -n "$PY3" ] || { echo "python3 not found" >&2; exit 2; }
mkdir -p "$WORK" && chmod 700 "$WORK"
[ -n "$DOMAIN" ] || DOMAIN="$(state_get DOMAIN)"
TMP="$(mktemp -d /tmp/m5gate.XXXXXX)"
chmod 700 "$TMP"
trap cleanup_main EXIT
trap 'exit 130' INT TERM
run_phase 2>&1 | (trap '' INT; mask)
exit "${PIPESTATUS[0]}"
