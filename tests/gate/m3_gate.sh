#!/usr/bin/env bash
# The M3 gate, run as root on the remote sandbox VM from a snapshot `base` after the setup wizard
# (see the M3 gate notes). Two modes:
#   m3_gate.sh            checks 1-34 plus H1 (the human attests the LAN reach at a prompt on /dev/tty).
#   m3_gate.sh --cleanup  undoes everything the gate set up; idempotent.
# Inputs (environment): CS_GATE_DOMAIN (the test domain), CS_GATE_MACVLAN_PARENT, CS_GATE_MACVLAN_SUBNET,
# CS_GATE_MACVLAN_GATEWAY, CS_GATE_MACVLAN_IP (an unused address outside the LAN's DHCP pool), and
# optionally CS_GATE_CERT_NAME (default: default).
# Prints one `PASS <n> <check>` or `FAIL <n> <check>: <reason>` line per check, then `<passed>/<total>
# passed`; exits non-zero when any check fails. A failing check never aborts the rest: a check that needs
# the state of a failed one prints `FAIL <n> <check>: blocked by <m>`, and independent sections still run.
# All output, stderr included, goes through the mask: public IPv4/IPv6 addresses, the gate domain and the
# VM hostname are replaced; 2001:db8::/32, RFC 1918 and loopback stay. No secret value is printed, and
# check 33 prints counts only. Secrets reach curl through 0600 header files (curl -H @file) in a 0700 temp
# dir that the EXIT trap removes; never through argv. `set -x` is never used.
set -uo pipefail
umask 077

MODE="${1:-run}"
CS="${CS_GATE_CS:-cs}"
DOMAIN="${CS_GATE_DOMAIN:-}"
CERT_NAME="${CS_GATE_CERT_NAME:-default}"
MAC_PARENT="${CS_GATE_MACVLAN_PARENT:-}"
MAC_SUBNET="${CS_GATE_MACVLAN_SUBNET:-}"
MAC_GW="${CS_GATE_MACVLAN_GATEWAY:-}"
MAC_IP="${CS_GATE_MACVLAN_IP:-}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
UNIT="stackhull.service"
NET="stackhull"
GATE_HOME="/root/cs-gate"
FIX_APPS="${GATE_HOME}/fixtures/apps"
TOML_ORIG="${GATE_HOME}/cs.toml.orig"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIXTURES="${SCRIPT_DIR}/fixtures"
REG_NAME="cs-gate-registry"
REG_ADDR="127.0.0.1:5000"
IMG="${REG_ADDR}/cs-gate/tls-echo"
LAN_NET="cs-gate-lan"
SENTINEL_NAME="cs-gate-sentinel.bin"
SENTINEL_BYTES=52428800
LISTEN_PORT=42070

# Pinned images (digest-pinned; the script refuses to start without @sha256:).
REG_IMAGE="docker.io/library/registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
BASE_IMAGE="docker.io/library/python:3.13-alpine@sha256:2d9aefe2fef018a7eb2c13064c89c71929800fd2e5dccdbf52ea5da5bb8d929a"
BUSYBOX_IMAGE="docker.io/library/busybox:1.37@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e"
MANIFEST_ACCEPT="application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

EXPECTED=35
PY3="python3"
HULLPY=""
TMP=""
TOKH=""
PORT=8800
TOTAL=0
PASSED=0
RC=0
GATE_START_ISO=""
LISTENER_PID=""
declare -A RES=()

# filled in by the checks
D1="" DBAD="" D2=""
CONFIG_ROOT="/srv/stackhull/config"
DATA_ROOT="/srv/stackhull/data"
BACKUP_TARGET=""
MEDIA_PGID=911
HEI_V4="" HEI_V6="" HEI_NET=""
HASH_DC="" HASH_APP=""
SET_ID="" SET_PATH=""
OLD_SERIAL="" OLD_VER="" OLD_STARTED="" OLD_COMPOSE=""
BK_STARTED=""
CERTS=""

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

# argv: expected|links; stdin: GET /api/links. Prints `BAD <reason>` lines.
read -r -d '' LINKS_PY <<'PYEOF' || true
import json
import sys

rows = json.load(sys.stdin)
bad = []
for cons, prov, cap in (("sonarr", "qbittorrent", "torrent-client"), ("prowlarr", "sonarr", "arr:tv")):
    m = [r for r in rows if r.get("consumer") == cons and r.get("provider") == prov and r.get("capability") == cap]
    if not m:
        bad.append("no %s <- %s (%s) link" % (cons, prov, cap))
        continue
    r = m[0]
    if r.get("mode") != "auto":
        bad.append("%s <- %s mode is %r, want auto" % (cons, prov, r.get("mode")))
    if r.get("status") != "ok":
        bad.append("%s <- %s status is %r, want ok" % (cons, prov, r.get("status")))
bad += ["link %s is in error" % r.get("id") for r in rows if r.get("status") == "error"]
for b in bad:
    print("BAD " + b)
PYEOF

# argv: check dc|app | entry NAME OUTFILE | id NAME | hash; stdin: a Servarr list.
read -r -d '' SERVARR_PY <<'PYEOF' || true
import hashlib
import json
import os
import sys

mode = sys.argv[1]
data = json.load(sys.stdin)


def fields(e):
    return {f.get("name"): f.get("value") for f in e.get("fields") or []}


def named(name):
    return [e for e in data if e.get("name") == name]


if mode == "check":
    kind = sys.argv[2]
    name = "Qbittorrent (CS)" if kind == "dc" else "Sonarr (CS)"
    m = named(name)
    if len(m) != 1:
        print("BAD %d entries named %s, want exactly 1" % (len(m), name))
        sys.exit(0)
    f = fields(m[0])
    want = {"host": "qbittorrent", "port": 8080, "tvCategory": "tv-sonarr"} if kind == "dc" else {
        "baseUrl": "http://sonarr:8989", "prowlarrUrl": "http://prowlarr:9696"}
    for k, v in want.items():
        if f.get(k) != v:
            print("BAD %s: field %s is %r, want %r" % (name, k, f.get(k), v))
elif mode == "entry":
    m = named(sys.argv[2])
    if len(m) != 1:
        print("BAD %d entries named %s" % (len(m), sys.argv[2]))
        sys.exit(0)
    fd = os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(m[0]))
elif mode == "id":
    m = named(sys.argv[2])
    print(m[0]["id"] if len(m) == 1 else "")
elif mode == "hash":
    print(hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest())
PYEOF

# argv: app, a file with the `docker network inspect` JSON of the app's home network, that network's
# name; stdin: GET /api/network/addresses. Prints `V4 <addr>` / `V6 <addr>` for the app on that network
# and `BAD` lines.
read -r -d '' ADDR_PY <<'PYEOF' || true
import ipaddress
import json
import sys

app, net = sys.argv[1], sys.argv[3]
rows = [r for r in json.load(sys.stdin)["addresses"] if r.get("app_id") == app and r.get("network") == net]
got = {}
for r in rows:
    got[ipaddress.ip_address(r["address"]).version] = r["address"]
for v in (4, 6):
    if v not in got:
        print("BAD no v%d address row for %s on %s" % (v, app, net))
if 4 in got:
    a = ipaddress.ip_address(got[4])
    print("V4 " + got[4])
    if not (a.is_private and not a.is_loopback and not a.is_link_local):
        print("BAD the v4 address is not RFC 1918")
if 6 in got:
    a = ipaddress.ip_address(got[6])
    print("V6 " + got[6])
    nets = []
    for n in json.load(open(sys.argv[2], encoding="utf-8")):
        for c in (n.get("IPAM") or {}).get("Config") or []:
            nets.append(ipaddress.ip_network(c["Subnet"], strict=False))
    if not any(a.version == n.version and a in n for n in nets if n.version == 6):
        print("BAD the v6 address is not inside a subnet of %s" % net)
PYEOF

# argv: v4 v6 (the app's expected bridge addresses), then optional `forbid=<ip>`; stdin: `nslookup <name>`
# output. Prints `BAD` lines.
read -r -d '' DNS_PY <<'PYEOF' || true
import ipaddress
import re
import sys

want = [ipaddress.ip_address(a) for a in sys.argv[1:3] if a not in ("", "-")]
forbid = [ipaddress.ip_address(a[len("forbid="):]) for a in sys.argv[3:] if a.startswith("forbid=")]
text = sys.stdin.read()
body = text[text.find("Name:"):] if "Name:" in text else ""
got = set()
for tok in re.findall(r"Address(?: \d+)?:\s*(\S+)", body):
    try:
        got.add(ipaddress.ip_address(tok))
    except ValueError:
        pass
for w in want:
    if w not in got:
        print("BAD %s is not in the answer" % w)
for f in forbid:
    if f in got:
        print("BAD the answer holds %s" % f)
if not got:
    print("BAD the name did not resolve")
PYEOF

# argv: port; stdin: `ss -Hl... 'sport = :PORT'`. Prints `v4` and/or `v6` for each family that listens
# (a `*` wildcard counts for both).
read -r -d '' SS_PY <<'PYEOF' || true
import sys

port = sys.argv[1]
fam = set()
for line in sys.stdin:
    f = line.split()
    if len(f) < 4 or f[3].rsplit(":", 1)[-1] != port:
        continue
    a = f[3].rsplit(":", 1)[0]
    if a == "*":
        fam |= {"v4", "v6"}
    elif a.startswith("[") or ":" in a:
        fam.add("v6")
    else:
        fam.add("v4")
print(" ".join(sorted(fam)))
PYEOF

# argv: host port. Prints connected | refused | error:<type>.
read -r -d '' CONN_PY <<'PYEOF' || true
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), timeout=4)
    s.close()
    print("connected")
except ConnectionRefusedError:
    print("refused")
except OSError as exc:
    print("error:" + type(exc).__name__)
PYEOF

# argv: port. Listens on 0.0.0.0:port until killed.
read -r -d '' LISTEN_PY <<'PYEOF' || true
import socket
import sys
import time

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))  # nosec B104 - a throwaway listener of the gate
s.listen(4)
while True:
    time.sleep(1)
PYEOF

# argv: route file (`ip -4 route show default`), addr file (`ip -4 -o addr show`), the gateway, the IP that
# must sit on the default route's interface. Prints `BAD` lines.
read -r -d '' ROUTE_PY <<'PYEOF' || true
import sys

routes = [ln.split() for ln in open(sys.argv[1], encoding="utf-8") if ln.startswith("default")]
iface = None
for ln in open(sys.argv[2], encoding="utf-8"):
    f = ln.split()
    if len(f) >= 4 and f[2] == "inet" and f[3].split("/")[0] == sys.argv[4]:
        iface = f[1].split("@")[0]
if iface is None:
    print("BAD %s is on no interface of the container" % sys.argv[4])
elif len(routes) != 1:
    print("BAD %d default routes, want 1" % len(routes))
else:
    r = routes[0]
    via = r[r.index("via") + 1] if "via" in r else None
    dev = r[r.index("dev") + 1] if "dev" in r else None
    if via != sys.argv[3]:
        print("BAD the default route is via %s, want %s" % (via, sys.argv[3]))
    if dev != iface:
        print("BAD the default route is on %s, want %s" % (dev, iface))
PYEOF

# argv: state dir, then a query name and its argument. Read-only (mode=ro, query_only), fixed SQL only.
# deps APP -> [{rev,status,digest}]; upd APP -> [{container,available_digest,current_digest,last_result}];
# apps -> installed ids; autoupd APP -> 0/1.
read -r -d '' DB_PY <<'PYEOF' || true
import json
import sqlite3
import sys

state, q = sys.argv[1], sys.argv[2]
arg = sys.argv[3] if len(sys.argv) > 3 else ""
db = sqlite3.connect("file:%s/cs.db?mode=ro" % state, uri=True, timeout=10)
db.execute("PRAGMA query_only = ON")
if q == "deps":
    out = []
    for rev, status, refs in db.execute(
        "SELECT rev, status, image_refs_json FROM deployments WHERE app_id = ? ORDER BY rev", (arg,)
    ):
        main = (json.loads(refs) or {}).get("main") or {}
        out.append({"rev": rev, "status": status, "digest": main.get("digest")})
elif q == "upd":
    out = [
        {"container": c, "available_digest": a, "current_digest": d, "last_result": r}
        for c, a, d, r in db.execute(
            "SELECT container, available_digest, current_digest, last_result FROM updates "
            "WHERE app_id = ? ORDER BY container", (arg,))
    ]
elif q == "apps":
    out = [r[0] for r in db.execute("SELECT id FROM apps WHERE installed = 1 ORDER BY id")]
elif q == "autoupd":
    row = db.execute("SELECT auto_update FROM apps WHERE id = ?", (arg,)).fetchone()
    out = None if row is None else row[0]
else:
    sys.exit(2)
print(json.dumps(out))
PYEOF

# argv: ACTION-SUFFIX [TARGET|-] [TEXT]; stdin: GET /api/activity. Prints the number of matching rows.
read -r -d '' ACT_PY <<'PYEOF' || true
import json
import sys

suffix = sys.argv[1]
target = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] != "-" else None
text = sys.argv[3] if len(sys.argv) > 3 else None
n = 0
for it in json.load(sys.stdin)["items"]:
    if not str(it.get("action", "")).endswith(suffix):
        continue
    if target is not None and it.get("target") != target:
        continue
    if text is not None and text not in json.dumps(it.get("detail")):
        continue
    n += 1
print(n)
PYEOF

# argv: prefix [exclude]; stdin: GET /api/jobs. Prints the id of the newest job whose kind starts with prefix.
read -r -d '' JOB_PY <<'PYEOF' || true
import json
import sys

prefix = sys.argv[1]
excl = sys.argv[2] if len(sys.argv) > 2 else None
for j in json.load(sys.stdin)["jobs"]:
    if j["kind"].startswith(prefix) and (excl is None or j["kind"] != excl):
        print(j["id"])
        break
PYEOF

# argv: the installed app ids (comma separated); stdin: `cs backup list --json`. Prints `SET <id> <path>`
# for the newest set and `BAD` lines.
read -r -d '' BK_PY <<'PYEOF' || true
import json
import sys

rows = json.load(sys.stdin)
if not rows:
    print("BAD no backup set")
    sys.exit(0)
new = max(rows, key=lambda r: r["started_at"])
print("SET %s %s" % (new["id"], new["path"]))
if new["status"] != "ok":
    print("BAD the newest set %s is %r, want ok" % (new["id"], new["status"]))
have = set(new.get("apps") or [])
miss = sorted(set(a for a in sys.argv[1].split(",") if a) - have)
if miss:
    print("BAD the set lacks installed apps: " + ",".join(miss))
PYEOF

# argv: set | qc, set dir [, out file]. `set`: index.json hashes, size, archive contents (S17).
# `qc`: extract tls-echo's app.db (to the out file) and run PRAGMA quick_check.
read -r -d '' SET_PY <<'PYEOF' || true
import hashlib
import json
import os
import re
import sqlite3
import sys
import tarfile

mode, root = sys.argv[1], sys.argv[2]


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def names(path):
    with tarfile.open(path, "r:gz") as tf:
        return [m.name for m in tf.getmembers()]


bad = []
if mode == "set":
    idx = json.load(open(os.path.join(root, "index.json"), encoding="utf-8"))
    if idx.get("encrypted"):
        print("BAD the set is encrypted: the script reads plain archives only (follow-up is manual)")
        sys.exit(0)
    files = idx.get("files") or []
    if isinstance(files, dict):
        files = [dict(v, file=k) for k, v in files.items()]
    if not files:
        bad.append("index.json lists no files")
    for ent in files:
        p = os.path.join(root, ent["file"])
        if not os.path.isfile(p):
            bad.append("%s is listed but missing" % ent["file"])
        elif sha(p) != ent["sha256"]:
            bad.append("%s: sha256 differs from index.json" % ent["file"])
    total = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(root) for f in fs)
    print("INFO set size %d bytes, %d listed files" % (total, len(files)))
    if total >= 50 * 1024 * 1024:
        bad.append("the set is %d bytes, want less than 50 MiB (data_root leaked in?)" % total)
    arcs = sorted(
        os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs if f.endswith((".tar.gz", ".tgz"))
    )
    if not arcs:
        bad.append("no archive in the set")
    for a in arcs:
        rel = os.path.relpath(a, root).replace(os.sep, "/")
        try:
            ns = names(a)
        except (tarfile.TarError, OSError) as exc:
            bad.append("%s cannot be listed (%s)" % (rel, type(exc).__name__))
            continue
        if any("cs-gate-sentinel" in n for n in ns):
            bad.append("%s lists the sentinel" % rel)
        if rel.endswith("tls-echo.tar.gz") and any(re.search(r"(^|/)cache(/|$)", n) for n in ns):
            bad.append("%s has a cache/ entry" % rel)
        if rel == "manager.tar.gz":
            hit = sorted({m.group(2) for n in ns for m in [re.search(r"(^|/)(local-token|docker-config|snapshots)(/|$)", n)] if m})
            if hit:
                bad.append("manager.tar.gz holds " + ",".join(hit))
elif mode == "qc":
    arc = os.path.join(root, "apps", "tls-echo.tar.gz")
    with tarfile.open(arc, "r:gz") as tf:
        mem = [m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) == "app.db"]
        if len(mem) != 1:
            print("BAD %d app.db members in the archive" % len(mem))
            sys.exit(0)
        data = tf.extractfile(mem[0]).read()
    fd = os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    res = sqlite3.connect(sys.argv[3]).execute("PRAGMA quick_check").fetchall()
    if res != [("ok",)]:
        bad.append("quick_check on the extracted app.db: %r" % (res[:2],))
for b in bad:
    print("BAD " + b)
PYEOF

# argv: secrets dir, out file. Writes every secret value of 8+ characters (single-line, UTF-8) to the 0600
# out file, one per line, and prints `loaded <n>`.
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

# argv: image refs of the Docker network inspect JSON on stdin: the bridge's gateway for the subnet of argv[1].
read -r -d '' GW_PY <<'PYEOF' || true
import ipaddress
import json
import sys

ip = ipaddress.ip_address(sys.argv[1])
for n in json.load(sys.stdin):
    for c in (n.get("IPAM") or {}).get("Config") or []:
        if ip in ipaddress.ip_network(c["Subnet"], strict=False) and c.get("Gateway"):
            print(c["Gateway"])
            sys.exit(0)
PYEOF

# argv: macvlan network checks: parent subnet; stdin: `docker network inspect`. Prints `BAD` lines.
read -r -d '' MACNET_PY <<'PYEOF' || true
import ipaddress
import json
import sys

parent, subnet = sys.argv[1], ipaddress.ip_network(sys.argv[2], strict=False)
net = json.load(sys.stdin)[0]
if net.get("Driver") != "macvlan":
    print("BAD driver is %r, want macvlan" % net.get("Driver"))
if (net.get("Options") or {}).get("parent") != parent:
    print("BAD the parent option is %r, want %s" % ((net.get("Options") or {}).get("parent"), parent))
cfg = (net.get("IPAM") or {}).get("Config") or []
if not any(ipaddress.ip_network(c["Subnet"], strict=False) == subnet for c in cfg):
    print("BAD no IPAM subnet matches %s" % subnet)
if any(c.get("IPRange") for c in cfg):
    print("BAD the network has an ip_range (every gate attachment is static)")
PYEOF

# argv: the lan network name, bridge name, expected lan ip, expected bridge ip; stdin: the container's
# `.NetworkSettings.Networks` JSON. Prints `BAD` lines.
read -r -d '' ATTACH_PY <<'PYEOF' || true
import json
import sys

lan, br, lan_ip, br_ip = sys.argv[1:5]
nets = json.load(sys.stdin) or {}
for name, want in ((lan, lan_ip), (br, br_ip)):
    n = nets.get(name)
    if n is None:
        print("BAD not attached to %s" % name)
    elif n.get("IPAddress") != want:
        print("BAD %s address is %r, want %s" % (name, n.get("IPAddress"), want))
PYEOF

# argv: ids to add or drop: `add|drop APP`; stdin: GET /api/settings. Prints the PUT /api/settings/certs body.
read -r -d '' CONSUMERS_PY <<'PYEOF' || true
import json
import sys

cur = list(json.load(sys.stdin)["certs"]["values"].get("consumers") or [])
if sys.argv[1] == "add" and sys.argv[2] not in cur:
    cur.append(sys.argv[2])
if sys.argv[1] == "drop":
    cur = [c for c in cur if c != sys.argv[2]]
print(json.dumps({"consumers": cur}))
PYEOF

# argv: doctor|links; stdin: the CLI --json document. doctor: `BAD` for a fail, `INFO` for the dev warn.
# links: prints writes_total and `BAD` when a link is not ok.
read -r -d '' DOC_PY <<'PYEOF' || true
import json
import sys

doc = json.load(sys.stdin)
if sys.argv[1] == "doctor":
    checks = {c["id"]: c for c in doc["checks"]}
    for c in doc["checks"]:
        if c["status"] == "fail":
            print("BAD doctor fails %s: %s" % (c["id"], c.get("summary") or ""))
    fx = checks.get("dev.fixture_apps")
    if sys.argv[2:3] == ["want"]:
        if fx is None or fx["status"] != "warn":
            print("BAD dev.fixture_apps is %s, want warn" % (fx["status"] if fx else "absent"))
    elif sys.argv[2:3] == ["absent"] and fx is not None:
        print("BAD dev.fixture_apps is still listed (%s)" % fx["status"])
else:
    bad = [str(r["id"]) for r in doc["links"] if r["mode"] == "auto" and r["status"] != "ok"]
    print("TOTAL %s" % doc.get("writes_total"))
    for b in bad:
        print("BAD link %s is not ok" % b)
PYEOF

# --- helpers ---------------------------------------------------------------------------------------

mask() { GATE_MASK_DOMAIN="$DOMAIN" GATE_MASK_HOST="$(hostname -s 2>/dev/null) $(hostname -f 2>/dev/null)" "$PY3" -I -c "$MASK_PY"; }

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

info() { printf '     %s\n' "$*" >&2; }

# Succeeds (and prints the FAIL line) when a dependency did not pass.
blocked() { # <n> <check> <dep>...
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

reason_of() { # <helper output>: INFO lines to stderr, BAD lines and anything unexpected become the reason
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
cleanup() {
    [ -n "$LISTENER_PID" ] && kill "$LISTENER_PID" 2>/dev/null
    [ -n "$TMP" ] && rm -rf -- "$TMP"
}

find_python() {
    local cs_bin
    PY3="$(command -v python3 2>/dev/null || true)"
    cs_bin="$(readlink -f "$(command -v "$CS" 2>/dev/null)" 2>/dev/null || true)"
    if [ -n "$cs_bin" ] && [ -x "$(dirname "$cs_bin")/python" ]; then
        HULLPY="$(dirname "$cs_bin")/python"
    fi
    if [ -z "$PY3" ]; then
        echo "FAIL 1 prerequisites: python3 not found" >&2
        exit 2
    fi
}

# cs with a timeout: stdout -> $TMP/out, stderr -> $TMP/err, exit status in RC.
hullx() {
    timeout "${HULLX_TIMEOUT:-1800}" "$CS" "$@" >"$TMP/out" 2>"$TMP/err" </dev/null
    RC=$?
}

allout() { cat "$TMP/out" "$TMP/err"; }

init_api() {
    local p
    p="$(sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CS_TOML" 2>/dev/null | head -n 1)"
    PORT="${p:-8800}"
    TOKH="$TMP/token.h"
    [ -r "$STATE_DIR/local-token" ] || return 1
    printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$STATE_DIR/local-token")" >"$TOKH"
}

# cs_api METHOD PATH [JSON]: prints the body; returns 0 for a 2xx answer.
cs_api() {
    local m="$1" p="$2" code args
    args=(-sS --max-time 90 -X "$m" -H "@${TOKH}" -H 'Accept: application/json' -o "$TMP/api.body" -w '%{http_code}')
    if [ $# -ge 3 ]; then args+=(-H 'Content-Type: application/json' --data-binary "$3"); fi
    code="$(curl "${args[@]}" "http://127.0.0.1:${PORT}${p}" 2>"$TMP/api.err")"
    cat "$TMP/api.body" 2>/dev/null
    case "$code" in 2??) return 0 ;; *) return 1 ;; esac
}

wait_health() { # up to 90 s
    for _ in $(seq 1 45); do
        curl -fsS -o /dev/null --max-time 3 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null && return 0
        sleep 2
    done
    return 1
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

wait_idle() { # up to 15 minutes: no job queued or running (the wizard's install/cert jobs)
    for _ in $(seq 1 300); do
        cs_api GET '/api/jobs?limit=100' | pyrun 'import json,sys
sys.exit(1 if any(j["status"] in ("queued","running") for j in json.load(sys.stdin)["jobs"]) else 0)' && return 0
        sleep 3
    done
    return 1
}

latest_job() { # <kind prefix> [excluded kind]: the newest matching job id
    cs_api GET '/api/jobs?limit=100' | pyrun "$JOB_PY" "$@"
}

job_log() { cat "$STATE_DIR/jobs/$1.log" 2>/dev/null; }

dinspect() { docker inspect -f "$2" "cs-$1" 2>/dev/null; }

started() { dinspect "$1" '{{.State.StartedAt}}'; }

# The app's home network: its stack network (cs-<group>) when attached, else the core bridge.
# NETSEG (v1.7.1) moved every stack app off the one bridge; a custom/stackless app stays on core,
# which is what stack_net.home() returns. The group comes from GET /api/apps.
declare -A APP_GROUP=()
app_group() { # <app>: its group, from the apps API (cached)
    local out
    if [ "${#APP_GROUP[@]}" -eq 0 ]; then
        out="$(cs_api GET /api/apps 2>/dev/null)" || return 1
        while read -r id g; do
            [ -n "$id" ] && APP_GROUP[$id]="$g"
        done < <(printf '%s' "$out" | pyrun 'import json,sys
for a in json.load(sys.stdin).get("apps", []):
    print(a.get("id", ""), a.get("group", ""))')
    fi
    printf '%s' "${APP_GROUP[$1]:-}"
}

app_nets() { # <app>: the networks its container is attached to, one per line
    docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "cs-$1" 2>/dev/null
}

home_net() { # <app>: cs-<group> when attached, else the core bridge (stack_net.home())
    local app="$1" g n nets
    nets="$(app_nets "$app")"
    [ -n "$nets" ] || { echo "$NET"; return; }
    g="$(app_group "$app")"
    if [ -n "$g" ] && printf '%s\n' "$nets" | grep -qx "cs-${g}"; then echo "cs-${g}"; return; fi
    for n in $nets; do
        case "$n" in
            cs-observe | cs-vpn-gluetun | cs-edge | "$NET") ;;
            cs-*) echo "$n"; return ;;
        esac
    done
    echo "$NET"
}

brip() { # <app>: its v4 address on the app's home network
    local net
    net="$(home_net "$1")"
    docker inspect -f "{{(index .NetworkSettings.Networks \"${net}\").IPAddress}}" "cs-$1" 2>/dev/null
}

hei_addrs() { # prints "<v4> <v6>" of cs-heimdall on its home network
    local net
    net="$(home_net heimdall)"
    docker inspect -f "{{(index .NetworkSettings.Networks \"${net}\").IPAddress}} {{(index .NetworkSettings.Networks \"${net}\").GlobalIPv6Address}}" cs-heimdall 2>/dev/null
}

sha_of() { sha256sum <"$1" 2>/dev/null | cut -d' ' -f1; }

tree_hash() { # <dir> [find args]: hash of file names and contents; empty tree hashes too
    (cd "$1" 2>/dev/null && find . "${@:2}" -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
}

serial_at() { # <host> <port> <sni>
    openssl s_client -connect "$1:$2" -servername "$3" </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null
}

file_serial() { openssl x509 -in "$1" -noout -serial 2>/dev/null; }

reg_digest() { # the registry's own digest of the `gate` tag
    curl -sSI --max-time 15 -H "Accept: ${MANIFEST_ACCEPT}" "http://${REG_ADDR}/v2/cs-gate/tls-echo/manifests/gate" 2>/dev/null |
        tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: *//p' | head -n 1
}

push_variant() { # <good|bad|good2>
    docker tag "${IMG}:$1" "${IMG}:gate" && docker push "${IMG}:gate" >"$TMP/push.$1.log" 2>&1
}

# servarr APP METHOD PATH [DATAFILE]: prints the body; returns 0 for a 2xx answer.
servarr() {
    local app="$1" m="$2" p="$3" ip port base code args
    ip="$(brip "$app")"
    [ -n "$ip" ] || return 1
    case "$app" in
        sonarr) port=8989 base=/api/v3 ;;
        prowlarr) port=9696 base=/api/v1 ;;
        *) return 1 ;;
    esac
    args=(-sS --max-time 60 -X "$m" -H "@${TMP}/key.${app}" -H 'Accept: application/json' -o "$TMP/sv.body" -w '%{http_code}')
    if [ -n "${4:-}" ]; then args+=(-H 'Content-Type: application/json' --data-binary "@$4"); fi
    code="$(curl "${args[@]}" "http://${ip}:${port}${base}${p}" 2>/dev/null)"
    cat "$TMP/sv.body" 2>/dev/null
    case "$code" in 2??) return 0 ;; *) return 1 ;; esac
}

servarr_key() { # <app>: writes the 0600 header file from the secrets file; returns non-zero without a key
    local f
    f="$(find "$STATE_DIR/secrets" -maxdepth 2 -type f -name "${1}*api*key*" 2>/dev/null | head -n 1)"
    [ -n "$f" ] || return 1
    printf 'X-Api-Key: %s\n' "$(tr -d '\r\n' <"$f")" >"$TMP/key.$1"
}

ss_fams() { # <tcp|udp> <port>
    local flag=-Hltn
    [ "$1" = udp ] && flag=-Hlun
    ss "$flag" "sport = :$2" 2>/dev/null | pyrun "$SS_PY" "$2"
}

wait_fams() { # <proto> <port> <want families, space separated> (up to 60 s)
    local got
    for _ in $(seq 1 30); do
        got="$(ss_fams "$1" "$2")"
        [ "$got" = "$3" ] && return 0
        sleep 2
    done
    return 1
}

conn() { pyrun "$CONN_PY" "$1" "$2"; }

http_code() { curl -g -sS -o /dev/null -w '%{http_code}' --max-time 10 "$1" 2>/dev/null; }

# --- check 1: preflight and setup ------------------------------------------------------------------

check_1() {
    local n="bundle and registry" reason="" t missing="" v want ref d
    for t in curl openssl ss nsenter ip sha256sum docker "$CS" python3 tar find stat systemctl journalctl; do
        command -v "$t" >/dev/null 2>&1 || missing="${missing}${t} "
    done
    if [ -n "$missing" ]; then bad 1 "$n" "missing tools: ${missing}"; return; fi
    for ref in "$REG_IMAGE" "$BASE_IMAGE" "$BUSYBOX_IMAGE"; do
        case "$ref" in *@sha256:????????????????????????????????????????????????????????????????) ;; *) reason="${reason}an image constant lacks @sha256; " ;; esac
    done
    [ -z "$DOMAIN" ] && reason="${reason}CS_GATE_DOMAIN is not set; "
    grep -q "^FROM ${BASE_IMAGE}\$" "$FIXTURES/images/tls-echo/Dockerfile" 2>/dev/null ||
        reason="${reason}the fixture Dockerfile FROM is not the pinned base; "
    if [ -n "$reason" ]; then bad 1 "$n" "$reason"; return; fi
    v="$("$CS" --version 2>&1 | head -n 1)"
    if [ -n "$HULLPY" ]; then
        want="$("$HULLPY" -I -c 'from importlib.metadata import version; print(version("stackhull"))' 2>/dev/null)"
        case "$v" in *"$want"*) ;; *) reason="${reason}cs --version '${v}' lacks the installed package version '${want}'; " ;; esac
    fi
    info "cs: ${v}; docker $(docker version --format '{{.Server.Version}}' 2>/dev/null); compose $(docker compose version --short 2>/dev/null)"
    systemctl is-active --quiet "$UNIT" || reason="${reason}${UNIT} is not active; "
    init_api || reason="${reason}the local token is unreadable; "
    wait_health || reason="${reason}/api/health does not answer; "
    if [ -n "$reason" ]; then bad 1 "$n" "$reason"; return; fi
    wait_idle || { bad 1 "$n" "jobs were still queued or running after 15 minutes"; return; }
    # registry
    if docker inspect "$REG_NAME" >/dev/null 2>&1; then
        docker start "$REG_NAME" >/dev/null 2>&1
    else
        docker run -d --name "$REG_NAME" -p "${REG_ADDR}:5000" "$REG_IMAGE" >"$TMP/reg.log" 2>&1 ||
            { bad 1 "$n" "docker run of the registry failed: $(tail -n 2 "$TMP/reg.log")"; return; }
    fi
    for _ in $(seq 1 30); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://${REG_ADDR}/v2/" 2>/dev/null)" = 200 ] && break
        sleep 1
    done
    [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://${REG_ADDR}/v2/" 2>/dev/null)" = 200 ] ||
        { bad 1 "$n" "the registry did not answer 200 on ${REG_ADDR}"; return; }
    # images
    for v in good bad good2; do
        docker build --build-arg "VARIANT=${v}" -t "${IMG}:${v}" "$FIXTURES/images/tls-echo" >"$TMP/build.$v.log" 2>&1 ||
            { bad 1 "$n" "docker build of ${v} failed: $(tail -n 2 "$TMP/build.$v.log")"; return; }
    done
    push_variant good || { bad 1 "$n" "docker push of good failed: $(tail -n 2 "$TMP/push.good.log")"; return; }
    D1="$(reg_digest)"
    case "$D1" in sha256:????????????????????????????????????????????????????????????????) ;; *) bad 1 "$n" "no digest for ${IMG}:gate"; return ;; esac
    # fixture dir + cs.toml
    mkdir -p "$FIX_APPS" || { bad 1 "$n" "cannot create ${FIX_APPS}"; return; }
    rm -rf -- "${FIX_APPS:?}/tls-echo"
    cp -r "$FIXTURES/apps/tls-echo" "$FIX_APPS/" || { bad 1 "$n" "cannot copy the fixture app"; return; }
    chown -R root:root "$GATE_HOME" && chmod -R go-w "$GATE_HOME"
    [ -f "$TOML_ORIG" ] || cp -p "$CS_TOML" "$TOML_ORIG" || { bad 1 "$n" "cannot save cs.toml"; return; }
    if ! grep -q 'fixture_apps_dir' "$CS_TOML"; then
        if grep -q '^\[dev\]' "$CS_TOML"; then bad 1 "$n" "cs.toml already has a [dev] table; not guessing"; return; fi
        printf '\n[dev]\nfixture_apps_dir = "%s"\n' "$FIX_APPS" >>"$CS_TOML"
    fi
    systemctl restart "$UNIT"
    wait_health || { bad 1 "$n" "the unit did not come back after the cs.toml change"; return; }
    # heimdall
    if ! "$CS" list --json 2>/dev/null | pyrun 'import json,sys
sys.exit(0 if any(a["id"]=="heimdall" and a["installed"] for a in json.load(sys.stdin)["apps"]) else 1)'; then
        hullx install heimdall --yes
        [ "$RC" = 0 ] || { bad 1 "$n" "cs install heimdall failed: $(tail -n 2 "$TMP/err")"; return; }
    fi
    ok 1 "$n"
}

load_paths() {
    local s
    s="$(cs_api GET /api/settings)" || return 0
    d="$(printf '%s' "$s" | jget paths.values.config_root)"; [ -n "$d" ] && [ "$d" != null ] && CONFIG_ROOT="$d"
    d="$(printf '%s' "$s" | jget paths.values.data_root)"; [ -n "$d" ] && [ "$d" != null ] && DATA_ROOT="$d"
    d="$(printf '%s' "$s" | jget paths.values.backup_target)"
    if [ -n "$d" ] && [ "$d" != null ]; then BACKUP_TARGET="$d"; else BACKUP_TARGET="${STATE_DIR}/backups"; fi
    d="$(printf '%s' "$s" | jget media.values.pgid)"
    case "$d" in '' | *[!0-9]*) ;; *) MEDIA_PGID="$d" ;; esac
    CERTS="$STATE_DIR/certs/$CERT_NAME"
}

# --- checks 2-8: fixture, links ---------------------------------------------------------------------

check_2() {
    local n="fixture loaded" reason="" apps src doc act
    blocked 2 "$n" 1 && return
    apps="$(cs_api GET /api/apps)"
    src="$(printf '%s' "$apps" | pyrun 'import json,sys
print(next((a.get("source") for a in json.load(sys.stdin)["apps"] if a["id"]=="tls-echo"), "absent"))')"
    [ "$src" = fixture ] || reason="tls-echo source is '${src}', want fixture; "
    hullx doctor --json
    doc="$(pyrun "$DOC_PY" doctor want <"$TMP/out" 2>&1)"
    reason="${reason}$(reason_of "$doc")"
    act="$(cs_api GET '/api/activity?limit=200' | pyrun "$ACT_PY" dev.fixture_apps_loaded)"
    [ "${act:-0}" -ge 1 ] 2>/dev/null || reason="${reason}no dev.fixture_apps_loaded activity row; "
    verdict 2 "$n" "$reason"
}

check_3() {
    local n="trio installs" reason="" app
    blocked 3 "$n" 1 && return
    for app in qbittorrent sonarr prowlarr; do
        hullx install "$app" --yes
        [ "$RC" = 0 ] || reason="${reason}${app} exit ${RC}: $(tail -n 1 "$TMP/err" | cut -c1-120); "
        allout | grep -q 'health gate passed' || reason="${reason}${app}: no 'health gate passed' in the job log; "
    done
    verdict 3 "$n" "$reason"
}

check_4() {
    local n="auto-linked" out=""
    blocked 4 "$n" 3 && return
    for _ in $(seq 1 10); do
        out="$(cs_api GET /api/links | pyrun "$LINKS_PY" 2>&1)"
        [ -z "$out" ] && break
        sleep 3
    done
    verdict 4 "$n" "$(reason_of "$out")"
}

check_5() {
    local n="app-side entries" reason="" a
    blocked 5 "$n" 3 && return
    for a in sonarr prowlarr; do servarr_key "$a" || reason="${reason}no ${a} API key file; "; done
    if [ -n "$reason" ]; then bad 5 "$n" "$reason"; return; fi
    servarr sonarr GET /downloadclient >"$TMP/dc.list" || reason="${reason}sonarr GET /downloadclient failed; "
    servarr prowlarr GET /applications >"$TMP/app.list" || reason="${reason}prowlarr GET /applications failed; "
    if [ -z "$reason" ]; then
        reason="$(reason_of "$(pyrun "$SERVARR_PY" check dc <"$TMP/dc.list" 2>&1)")$(reason_of "$(pyrun "$SERVARR_PY" check app <"$TMP/app.list" 2>&1)")"
        HASH_DC="$(pyrun "$SERVARR_PY" hash <"$TMP/dc.list")"
        HASH_APP="$(pyrun "$SERVARR_PY" hash <"$TMP/app.list")"
    fi
    verdict 5 "$n" "$reason"
}

check_6() {
    local n="links work" reason="" a
    blocked 6 "$n" 5 && return
    pyrun "$SERVARR_PY" entry 'Qbittorrent (CS)' "$TMP/dc.entry" <"$TMP/dc.list" >/dev/null
    pyrun "$SERVARR_PY" entry 'Sonarr (CS)' "$TMP/app.entry" <"$TMP/app.list" >/dev/null
    a="$(servarr sonarr POST /downloadclient/test "$TMP/dc.entry")" || reason="sonarr downloadclient/test failed: $(printf '%s' "$a" | cut -c1-150); "
    a="$(servarr prowlarr POST /applications/test "$TMP/app.entry")" || reason="${reason}prowlarr applications/test failed: $(printf '%s' "$a" | cut -c1-150); "
    verdict 6 "$n" "$reason"
}

check_7() {
    local n="zero-write second sync" reason="" h
    blocked 7 "$n" 5 && return
    hullx links sync --json
    [ "$RC" = 0 ] || reason="cs links sync exit ${RC}; "
    reason="${reason}$(reason_of "$(pyrun "$DOC_PY" links <"$TMP/out" 2>&1 | grep -v '^TOTAL 0$')")"
    servarr sonarr GET /downloadclient | pyrun "$SERVARR_PY" hash >"$TMP/h1" 2>/dev/null
    servarr prowlarr GET /applications | pyrun "$SERVARR_PY" hash >"$TMP/h2" 2>/dev/null
    h="$(cat "$TMP/h1")"; [ "$h" = "$HASH_DC" ] || reason="${reason}the sonarr download client list changed; "
    h="$(cat "$TMP/h2")"; [ "$h" = "$HASH_APP" ] || reason="${reason}the prowlarr applications list changed; "
    verdict 7 "$n" "$reason"
}

check_8() {
    local n="drift repair" reason="" id before after
    blocked 8 "$n" 5 && return
    before="$(cs_api GET '/api/activity?limit=200' | pyrun "$ACT_PY" link.recreated - 'Qbittorrent (CS)')"
    id="$(servarr sonarr GET /downloadclient | pyrun "$SERVARR_PY" id 'Qbittorrent (CS)')"
    [ -n "$id" ] || { bad 8 "$n" "no Qbittorrent (CS) entry to delete"; return; }
    servarr sonarr DELETE "/downloadclient/${id}" >/dev/null || { bad 8 "$n" "DELETE of the entry failed"; return; }
    hullx links sync sonarr --json
    [ "$RC" = 0 ] || reason="first sync exit ${RC}; "
    case "$(pyrun "$DOC_PY" links <"$TMP/out" 2>&1 | sed -n 's/^TOTAL //p')" in
        '' | 0 | None) reason="${reason}the first sync wrote 0, want at least 1; " ;;
    esac
    servarr sonarr GET /downloadclient | pyrun "$SERVARR_PY" id 'Qbittorrent (CS)' >"$TMP/id.new"
    [ -n "$(cat "$TMP/id.new")" ] || reason="${reason}the entry was not re-created; "
    after="$(cs_api GET '/api/activity?limit=200' | pyrun "$ACT_PY" link.recreated - 'Qbittorrent (CS)')"
    [ "${after:-0}" -gt "${before:-0}" ] 2>/dev/null || reason="${reason}no link.recreated activity row; "
    hullx links sync sonarr --json
    [ "$(pyrun "$DOC_PY" links <"$TMP/out" 2>&1 | sed -n 's/^TOTAL //p')" = 0 ] || reason="${reason}the second sync did not write 0; "
    verdict 8 "$n" "$reason"
}

# --- checks 9-13: static addresses, binds -----------------------------------------------------------

check_9() {
    local n="static v4 and v6" reason="" out a
    blocked 9 "$n" 1 && return
    hullx network set-ip heimdall --v4 auto --v6 auto --yes
    [ "$RC" = 0 ] || { bad 9 "$n" "set-ip exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' ')"; return; }
    HEI_NET="$(home_net heimdall)"
    docker network inspect "$HEI_NET" >"$TMP/net.json" 2>/dev/null
    out="$(cs_api GET /api/network/addresses | pyrun "$ADDR_PY" heimdall "$TMP/net.json" "$HEI_NET" 2>&1)"
    HEI_V4="$(printf '%s\n' "$out" | sed -n 's/^V4 //p')"
    HEI_V6="$(printf '%s\n' "$out" | sed -n 's/^V6 //p')"
    reason="$(printf '%s\n' "$out" | grep -v '^V[46] ' | sed -n 's/^BAD //p' | tr '\n' ';')"
    for _ in $(seq 1 30); do
        a="$(hei_addrs)"
        [ "$a" = "${HEI_V4} ${HEI_V6}" ] && break
        sleep 2
    done
    [ "$a" = "${HEI_V4} ${HEI_V6}" ] || reason="${reason}docker inspect shows '${a}', want the allocated pair; "
    out="$(docker run --rm --network "$HEI_NET" "$BUSYBOX_IMAGE" nslookup heimdall 2>&1)"
    reason="${reason}$(reason_of "$(printf '%s\n' "$out" | pyrun "$DNS_PY" "$HEI_V4" "$HEI_V6" 2>&1)")"
    verdict 9 "$n" "$reason"
}

check_10() {
    local n="static survives restart, redeploy, manager restart" reason="" a id st
    blocked 10 "$n" 9 && return
    hullx restart heimdall
    [ "$RC" = 0 ] || reason="restart exit ${RC}; "
    a="$(hei_addrs)"; [ "$a" = "${HEI_V4} ${HEI_V6}" ] || reason="${reason}addresses after restart: '${a}'; "
    id="$(cs_api POST /api/apps/heimdall/redeploy | jget job_id)"
    st="$(wait_job "$id")"
    [ "$st" = succeeded ] || reason="${reason}redeploy job ${st}; "
    job_log "$id" | grep -q 'no changes' || reason="${reason}the redeploy log lacks 'no changes'; "
    a="$(hei_addrs)"; [ "$a" = "${HEI_V4} ${HEI_V6}" ] || reason="${reason}addresses after redeploy: '${a}'; "
    systemctl restart "$UNIT" && wait_health || reason="${reason}the unit did not come back; "
    a="$(hei_addrs)"; [ "$a" = "${HEI_V4} ${HEI_V6}" ] || reason="${reason}addresses after the manager restart: '${a}'; "
    for _ in $(seq 1 30); do
        [ "$(http_code "http://${HEI_V4}/")" = 200 ] && break
        sleep 2
    done
    st="$(http_code "http://${HEI_V4}/")"; [ "$st" = 200 ] || reason="${reason}GET http://<v4>/ returned ${st}; "
    st="$(http_code "http://[${HEI_V6}]/")"; [ "$st" = 200 ] || reason="${reason}GET http://[<v6>]/ returned ${st}; "
    verdict 10 "$n" "$reason"
}

check_11() {
    local n="address conflict refused" reason="" s0 t0 s1 t1 out son_net son_v4
    blocked 11 "$n" 9 3 && return
    # a conflict is per home network (the addresses table is keyed by it): sonarr is prowlarr's stack peer
    son_net="$(home_net sonarr)"
    # both families: ADDR_PY asserts the dual-stack allocation on the home net (same pair check 9 sees for heimdall)
    hullx network set-ip sonarr --v4 auto --v6 auto --yes
    [ "$RC" = 0 ] || reason="sonarr set-ip exit ${RC}; "
    docker network inspect "$son_net" >"$TMP/net.son.json" 2>/dev/null
    out="$(cs_api GET /api/network/addresses | pyrun "$ADDR_PY" sonarr "$TMP/net.son.json" "$son_net" 2>&1)"
    reason="${reason}$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"
    son_v4="$(printf '%s\n' "$out" | sed -n 's/^V4 //p')"
    [ -n "$son_v4" ] || { bad 11 "$n" "${reason}no sonarr v4 address on ${son_net}"; return; }
    s0="$(sha_of "$STATE_DIR/stacks/prowlarr/compose.yml")"
    t0="$(started prowlarr)"
    hullx network set-ip prowlarr --v4 "$son_v4" --yes
    [ "$RC" != 0 ] || reason="${reason}the conflicting set-ip exited 0; "
    allout | grep -qi sonarr || reason="${reason}the output does not name sonarr; "
    s1="$(sha_of "$STATE_DIR/stacks/prowlarr/compose.yml")"
    t1="$(started prowlarr)"
    [ "$s0" = "$s1" ] || reason="${reason}prowlarr's compose.yml changed; "
    [ "$t0" = "$t1" ] || reason="${reason}prowlarr was restarted; "
    verdict 11 "$n" "$reason"
}

bind_wait_conn() { # <port> <expect v4|both>: tcp listeners on the port and connects
    local want="v4" c4 c6
    [ "$2" = both ] && want="v4 v6"
    wait_fams tcp "$1" "$want" || return 1
    c4="$(conn 127.0.0.1 "$1")"; c6="$(conn ::1 "$1")"
    if [ "$2" = both ]; then
        [ "$c4" = connected ] && [ "$c6" = connected ] || { echo "connects v4=${c4} v6=${c6}, want both connected"; return 1; }
    else
        [ "$c4" = connected ] && [ "$c6" = refused ] || { echo "connects v4=${c4} v6=${c6}, want connected and refused"; return 1; }
    fi
}

check_12() {
    local n="per-family binds" reason="" r q0 q1 cport=53 hport=15353
    blocked 12 "$n" 3 && return
    # a legal non-p2p declared port pair: adguard declares 53/tcp and 53/udp (both opt-in, default_host null)
    if ! cs_api GET /api/apps 2>/dev/null | pyrun 'import json,sys
sys.exit(0 if any(a["id"] == "adguard" and a["installed"] for a in json.load(sys.stdin)["apps"]) else 1)'; then
        hullx install adguard --yes
        [ "$RC" = 0 ] || reason="adguard install exit ${RC}: $(tail -n 1 "$TMP/err" | cut -c1-120); "
        # --cleanup removes adguard only when this run installed it (marker read by cleanup_run)
        [ "$RC" = 0 ] && mkdir -p "$GATE_HOME" && : >"$GATE_HOME/adguard-gate-install"
    fi
    hullx network bind adguard "${cport}/tcp" --host-port "$hport" --family v4 --yes
    [ "$RC" = 0 ] || reason="${reason}bind v4 exit ${RC}; "
    r="$(bind_wait_conn "$hport" v4)" || reason="${reason}v4 only: listeners '$(ss_fams tcp "$hport")' ${r}; "
    hullx network bind adguard "${cport}/tcp" --host-port "$hport" --family both --yes
    [ "$RC" = 0 ] || reason="${reason}bind both exit ${RC}; "
    r="$(bind_wait_conn "$hport" both)" || reason="${reason}both: listeners '$(ss_fams tcp "$hport")' ${r}; "
    hullx network bind adguard "${cport}/tcp" --remove --yes
    [ "$RC" = 0 ] || reason="${reason}bind --remove exit ${RC}; "
    # the same per-family host bind for UDP (no connect probe exists for UDP; the listener families are asserted)
    hullx network bind adguard "${cport}/udp" --host-port "$hport" --family v4 --yes
    [ "$RC" = 0 ] || reason="${reason}udp bind v4 exit ${RC}; "
    wait_fams udp "$hport" v4 || reason="${reason}udp v4 only: listeners '$(ss_fams udp "$hport")', want v4; "
    hullx network bind adguard "${cport}/udp" --host-port "$hport" --family both --yes
    [ "$RC" = 0 ] || reason="${reason}udp bind both exit ${RC}; "
    wait_fams udp "$hport" "v4 v6" || reason="${reason}udp both: listeners '$(ss_fams udp "$hport")', want v4 and v6; "
    hullx network bind adguard "${cport}/udp" --remove --yes
    [ "$RC" = 0 ] || reason="${reason}udp bind --remove exit ${RC}; "
    # the p2p rule: a torrent port rides the VPN's forwarded port, never a host bind
    q0="$(sha_of "$STATE_DIR/stacks/qbittorrent/compose.yml")"
    hullx network bind qbittorrent 42069/tcp --host-port 42071 --family v4 --yes
    [ "$RC" != 0 ] || reason="${reason}the p2p bind exited 0; "
    allout | grep -qi 'p2p' || reason="${reason}the refusal does not name the p2p rule; "
    q1="$(sha_of "$STATE_DIR/stacks/qbittorrent/compose.yml")"
    [ "$q0" = "$q1" ] || reason="${reason}qbittorrent's compose.yml changed; "
    verdict 12 "$n" "$reason"
}

check_13() {
    local n="host-listener conflict" reason="" s0 s1
    blocked 13 "$n" 12 && return
    "$PY3" -I -c "$LISTEN_PY" "$LISTEN_PORT" &
    LISTENER_PID=$!
    for _ in $(seq 1 10); do
        ss_fams tcp "$LISTEN_PORT" | grep -q v4 && break
        sleep 1
    done
    ss_fams tcp "$LISTEN_PORT" | grep -q v4 || reason="the throwaway listener did not start; "
    s0="$(sha_of "$STATE_DIR/stacks/adguard/compose.yml")"
    hullx network ports --check "${LISTEN_PORT}/tcp" --family v4
    [ "$RC" != 0 ] || reason="${reason}ports --check exited 0; "
    allout | grep -qi 'held by' || reason="${reason}the check output does not name the host listener; "
    hullx network bind adguard 53/tcp --host-port "$LISTEN_PORT" --family v4 --yes
    [ "$RC" != 0 ] || reason="${reason}the conflicting bind exited 0; "
    s1="$(sha_of "$STATE_DIR/stacks/adguard/compose.yml")"
    [ "$s0" = "$s1" ] || reason="${reason}adguard's compose.yml changed; "
    kill "$LISTENER_PID" 2>/dev/null
    LISTENER_PID=""
    verdict 13 "$n" "$reason"
}

# --- checks 14-17, H1: macvlan ----------------------------------------------------------------------

mac_inputs() {
    local m=""
    [ -n "$MAC_PARENT" ] || m="${m}CS_GATE_MACVLAN_PARENT "
    [ -n "$MAC_SUBNET" ] || m="${m}CS_GATE_MACVLAN_SUBNET "
    [ -n "$MAC_GW" ] || m="${m}CS_GATE_MACVLAN_GATEWAY "
    [ -n "$MAC_IP" ] || m="${m}CS_GATE_MACVLAN_IP "
    printf '%s' "$m"
}

route_check() { # <expected gateway> <expected ip>
    local pid
    pid="$(dinspect heimdall '{{.State.Pid}}')"
    case "$pid" in '' | 0 | *[!0-9]*) echo "BAD heimdall has no pid"; return ;; esac
    nsenter -t "$pid" -n ip -4 route show default >"$TMP/route" 2>&1
    nsenter -t "$pid" -n ip -4 -o addr show >"$TMP/addr" 2>&1
    pyrun "$ROUTE_PY" "$TMP/route" "$TMP/addr" "$1" "$2" 2>&1
}

check_14() {
    local n="macvlan network" reason m
    blocked 14 "$n" 1 && return
    m="$(mac_inputs)"
    [ -z "$m" ] || { bad 14 "$n" "unset: ${m}"; return; }
    hullx network extra add "$LAN_NET" --driver macvlan --parent "$MAC_PARENT" --v4-subnet "$MAC_SUBNET" \
        --v4-gateway "$MAC_GW" --yes
    [ "$RC" = 0 ] || { bad 14 "$n" "extra add exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' ')"; return; }
    reason="$(reason_of "$(docker network inspect "$LAN_NET" 2>&1 | pyrun "$MACNET_PY" "$MAC_PARENT" "$MAC_SUBNET" 2>&1)")"
    verdict 14 "$n" "$reason"
}

check_15() {
    local n="gw_priority route" reason out
    blocked 15 "$n" 9 14 && return
    hullx network attach heimdall "$LAN_NET" --gw-priority 1 --v4 "$MAC_IP" --yes
    [ "$RC" = 0 ] || { bad 15 "$n" "attach exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' ')"; return; }
    reason="$(reason_of "$(dinspect heimdall '{{json .NetworkSettings.Networks}}' | pyrun "$ATTACH_PY" "$LAN_NET" "$HEI_NET" "$MAC_IP" "$HEI_V4" 2>&1)")"
    out="$(route_check "$MAC_GW" "$MAC_IP")"
    verdict 15 "$n" "${reason}$(reason_of "$out")"
}

check_h1() {
    local ans=""
    blocked H1 "macvlan-lan-reachable" 15 && return
    if ! { : </dev/tty; } 2>/dev/null; then
        bad H1 "macvlan-lan-reachable" "no controlling terminal to read the human's answer; run the gate in an SSH session with a tty"
        return
    fi
    {
        printf '\nH1 (human): on a second host on the same L2 segment as this VM run\n'
        printf "    curl -fsS -o /dev/null -w '%%{http_code}\\\\n' http://%s/\n" "$MAC_IP"
        printf 'Did it print 200? [y/n]: '
    } >/dev/tty
    for _ in 1 2 3; do
        IFS= read -r -t 900 ans </dev/tty || { bad H1 "macvlan-lan-reachable" "no answer from the human"; return; }
        case "$ans" in
            y | Y | yes) ok H1 "macvlan-lan-reachable (human-attested)"; return ;;
            n | N | no) bad H1 "macvlan-lan-reachable" "the human reported the LAN host could not reach ${MAC_IP}"; return ;;
        esac
        printf 'Please answer y or n: ' >/dev/tty
    done
    bad H1 "macvlan-lan-reachable" "no valid answer (y/n)"
}

check_16() {
    local n="bridge alias kept" out
    blocked 16 "$n" 15 && return
    out="$(docker run --rm --network "$HEI_NET" "$BUSYBOX_IMAGE" nslookup heimdall 2>&1)"
    verdict 16 "$n" "$(reason_of "$(printf '%s\n' "$out" | pyrun "$DNS_PY" "$HEI_V4" - "forbid=${MAC_IP}" 2>&1)")"
}

check_17() {
    local n="priority flip" reason="" gw nets
    blocked 17 "$n" 15 && return
    hullx network detach heimdall "$LAN_NET" --yes
    [ "$RC" = 0 ] || reason="detach exit ${RC}; "
    hullx network attach heimdall "$LAN_NET" --gw-priority -1 --v4 "$MAC_IP" --yes
    [ "$RC" = 0 ] || reason="${reason}attach exit ${RC}; "
    gw="$(docker network inspect "$HEI_NET" 2>/dev/null | pyrun "$GW_PY" "$HEI_V4")"
    [ -n "$gw" ] || { bad 17 "$n" "${reason}no gateway found for ${HEI_V4} on ${HEI_NET}"; return; }
    reason="${reason}$(reason_of "$(route_check "$gw" "$HEI_V4")")"
    nets="$(dinspect heimdall '{{json .NetworkSettings.Networks}}')"
    reason="${reason}$(reason_of "$(printf '%s' "$nets" | pyrun "$ATTACH_PY" "$LAN_NET" "$HEI_NET" "$MAC_IP" "$HEI_V4" 2>&1)")"
    verdict 17 "$n" "$reason"
}

# --- checks 18-22: cert renewal restart -------------------------------------------------------------

check_18() {
    local n="cert consumer installed" reason="" body img s served want
    blocked 18 "$n" 1 2 && return
    body="$(cs_api GET /api/settings | pyrun "$CONSUMERS_PY" add tls-echo)"
    cs_api PUT /api/settings/certs "$body" >/dev/null || { bad 18 "$n" "PUT /api/settings/certs failed"; return; }
    # the fixture lands on its manifest default `internal`, so the install needs the risk acknowledged
    # (an internal landing publishes no host ports) and the consumer is probed on its stack address
    hullx install tls-echo --yes --yes-risk
    [ "$RC" = 0 ] || reason="install exit ${RC}; "
    allout | grep -q 'health gate passed' || reason="${reason}no 'health gate passed'; "
    img="$(dinspect tls-echo '{{.Config.Image}}')"
    [ "$img" = "${IMG}@${D1}" ] || reason="${reason}image is '${img}', want ${IMG}@<D1>; "
    want="$(file_serial "$CERTS/current/fullchain.pem")"
    for _ in $(seq 1 15); do
        served="$(serial_at "$(brip tls-echo)" 8443 tls-echo)"
        [ -n "$served" ] && break
        sleep 2
    done
    s="$served"
    [ -n "$want" ] && [ "$s" = "$want" ] || reason="${reason}:8443 serves '${s}', the current file has '${want}'; "
    verdict 18 "$n" "$reason"
}

check_19() {
    local n="forced staging renewal" reason="" v
    blocked 19 "$n" 18 && return
    v="$(readlink "$CERTS/current" 2>/dev/null)"
    OLD_VER="${v%/}"; OLD_VER="${OLD_VER#v}"
    OLD_SERIAL="$(serial_at 127.0.0.1 443 "heimdall.${DOMAIN}")"
    OLD_STARTED="$(started tls-echo)"
    OLD_COMPOSE="$(sha_of "$STATE_DIR/stacks/tls-echo/compose.yml")"
    case "$OLD_VER" in '' | *[!0-9]*) bad 19 "$n" "cannot read the current version link"; return ;; esac
    hullx cert renew "$CERT_NAME" --force
    [ "$RC" = 0 ] || reason="cert renew exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' '); "
    v="$(readlink "$CERTS/current" 2>/dev/null)"; v="${v%/}"
    [ "$v" = "v$((OLD_VER + 1))" ] || reason="${reason}current is '${v}', want v$((OLD_VER + 1)); "
    verdict 19 "$n" "$reason"
}

check_20() {
    local n="edge serves the new cert" new now=""
    blocked 20 "$n" 19 && return
    new="$(file_serial "$CERTS/current/fullchain.pem")"
    for _ in $(seq 1 30); do
        now="$(serial_at 127.0.0.1 443 "heimdall.${DOMAIN}")"
        [ "$now" = "$new" ] && break
        sleep 2
    done
    if [ -z "$new" ] || [ "$new" = "$OLD_SERIAL" ]; then bad 20 "$n" "the new file serial is '${new}' (old '${OLD_SERIAL}')"; return; fi
    if [ "$now" = "$new" ]; then ok 20 "$n"; else bad 20 "$n" ":443 serves '${now}', want the new file serial"; fi
}

check_21() {
    local n="consumer really restarted" reason="" new now=""
    blocked 21 "$n" 19 && return
    new="$(file_serial "$CERTS/current/fullchain.pem")"
    [ "$(started tls-echo)" != "$OLD_STARTED" ] || reason="StartedAt is unchanged; "
    for _ in $(seq 1 30); do
        now="$(serial_at "$(brip tls-echo)" 8443 tls-echo)"
        [ "$now" = "$new" ] && break
        sleep 2
    done
    [ "$now" = "$new" ] || reason="${reason}:8443 serves '${now}', want the new serial; "
    [ "$(sha_of "$STATE_DIR/stacks/tls-echo/compose.yml")" = "$OLD_COMPOSE" ] || reason="${reason}tls-echo's compose.yml changed; "
    verdict 21 "$n" "$reason"
}

check_22() {
    local n="versions pruned" reason="" cnt link act
    blocked 22 "$n" 19 && return
    cnt="$(find "$CERTS" -mindepth 1 -maxdepth 1 -type d -name 'v*' | wc -l)"
    [ "$cnt" -le 2 ] || reason="${cnt} version dirs, want at most 2; "
    link="$(readlink "$CERTS/current")"; link="${link%/}"
    case "$link" in /*) reason="${reason}current is an absolute link; " ;; esac
    [ "$link" = "v$((OLD_VER + 1))" ] || reason="${reason}current is '${link}'; "
    act="$(cs_api GET '/api/activity?limit=200' | pyrun "$ACT_PY" cert.swapped)"
    [ "${act:-0}" -ge 1 ] 2>/dev/null || reason="${reason}no cert.swapped activity row; "
    verdict 22 "$n" "$reason"
}

# --- checks 23-27: update and rollback --------------------------------------------------------------

config_hash() { tree_hash "$CONFIG_ROOT/TlsEcho" -path ./cache -prune -o ! -name 'app.db*'; }

healthy_main() { # <app>: the bridge address answers /health
    local ip
    ip="$(brip "$1")"
    [ -n "$ip" ] && [ "$(http_code "http://${ip}:8080/health")" = 200 ]
}

check_23() {
    local n="update detected" avail
    blocked 23 "$n" 18 && return
    push_variant bad || { bad 23 "$n" "docker push of bad failed"; return; }
    DBAD="$(reg_digest)"
    hullx update --check tls-echo --json
    avail="$(pyrun 'import json,sys
print(next((r["available_digest"] for r in json.load(sys.stdin) if r["app"]=="tls-echo" and r["container"]=="main"), ""))' <"$TMP/out" 2>&1)"
    if [ -n "$DBAD" ] && [ "$avail" = "$DBAD" ]; then ok 23 "$n"; else bad 23 "$n" "available_digest '${avail}', want the bad digest '${DBAD}'"; fi
}

check_24() {
    local n="injected failure rolls back" reason="" h0 s0 h1 s1 jid log img
    blocked 24 "$n" 23 21 && return
    h0="$(config_hash)"; s0="$(tree_hash "$STATE_DIR/stacks/tls-echo")"
    hullx update tls-echo --yes   # the tls-echo fixture app
    [ "$RC" != 0 ] || reason="cs update exited 0 for the failing version; "
    img="$(dinspect tls-echo '{{.Config.Image}}')"
    [ "$img" = "${IMG}@${D1}" ] || reason="${reason}tls-echo runs '${img}', want D1; "
    for _ in $(seq 1 20); do healthy_main tls-echo && break; sleep 2; done
    healthy_main tls-echo || reason="${reason}tls-echo is not healthy; "
    [ "$(cat "$CONFIG_ROOT/TlsEcho/version" 2>/dev/null)" = 1 ] || reason="${reason}/config/version is not 1; "
    [ ! -e "$CONFIG_ROOT/TlsEcho/MIGRATED_V2" ] || reason="${reason}MIGRATED_V2 is still there; "
    h1="$(config_hash)"; s1="$(tree_hash "$STATE_DIR/stacks/tls-echo")"
    [ "$h0" = "$h1" ] || reason="${reason}the config tree hash changed; "
    [ "$s0" = "$s1" ] || reason="${reason}the stack dir hash changed; "
    jid="$(latest_job update. update.check)"
    log="$(job_log "$jid")"
    printf '%s\n' "$log" | awk '/rolling back/ {r=1} r && /health gate passed/ {ok=1} END {exit !ok}' ||
        reason="${reason}the job log lacks 'rolling back' followed by 'health gate passed'; "
    verdict 24 "$n" "$reason"
}

check_25() {
    local n="rows and events" reason="" deps upd act bad_act
    blocked 25 "$n" 24 && return
    deps="$(pyrun "$DB_PY" "$STATE_DIR" deps tls-echo 2>&1)"
    reason="$(printf '%s' "$deps" | pyrun 'import json,sys
rows=json.load(sys.stdin); d1,db=sys.argv[1],sys.argv[2]
bad=[]
if not any(r["digest"]==db and r["status"]=="rolled_back" for r in rows): bad.append("no rolled_back row for the bad digest")
if any(r["digest"]==db and r["status"]!="rolled_back" for r in rows): bad.append("a bad-digest row is not rolled_back")
if not any(r["digest"]==d1 and r["status"]=="active" for r in rows): bad.append("no active row for D1")
print("; ".join(bad))' "$D1" "$DBAD" 2>&1)"
    [ -z "$reason" ] || reason="${reason}; "
    upd="$(pyrun "$DB_PY" "$STATE_DIR" upd tls-echo 2>&1)"
    reason="${reason}$(printf '%s' "$upd" | pyrun 'import json,sys
rows=[r for r in json.load(sys.stdin) if r["container"]=="main"]
r=rows[0] if rows else {}
bad=[]
if r.get("available_digest")!=sys.argv[1]: bad.append("updates.available_digest is not the bad digest")
if r.get("last_result")!="error:health": bad.append("updates.last_result is %r, want error:health" % r.get("last_result"))
print("; ".join(bad))' "$DBAD" 2>&1)"
    act="$(cs_api GET '/api/activity?limit=200' | pyrun "$ACT_PY" update.rolled_back tls-echo)"
    [ "${act:-0}" -ge 1 ] 2>/dev/null || reason="${reason}; no update.rolled_back activity row"
    bad_act="$(cs_api GET '/api/activity?limit=200' | pyrun "$ACT_PY" update.rollback_failed tls-echo)"
    [ "${bad_act:-0}" = 0 ] || reason="${reason}; an update.rollback_failed row exists"
    verdict 25 "$n" "$(printf '%s' "$reason" | sed 's/^; //')"
}

check_26() {
    local n="good update applies" reason="" img st0
    blocked 26 "$n" 25 && return
    push_variant good2 || { bad 26 "$n" "docker push of good2 failed"; return; }
    D2="$(reg_digest)"
    st0="$(started tls-echo)"
    hullx update tls-echo --yes   # the tls-echo fixture app
    [ "$RC" = 0 ] || reason="cs update exit ${RC}; "
    img="$(dinspect tls-echo '{{.Config.Image}}')"
    [ "$img" = "${IMG}@${D2}" ] || reason="${reason}tls-echo runs '${img}', want D2; "
    [ "$(started tls-echo)" != "$st0" ] || reason="${reason}StartedAt is unchanged; "
    [ "$(cat "$CONFIG_ROOT/TlsEcho/version" 2>/dev/null)" = 2 ] || reason="${reason}/config/version is not 2; "
    reason="${reason}$(pyrun "$DB_PY" "$STATE_DIR" deps tls-echo | pyrun 'import json,sys
rows=json.load(sys.stdin); d1,d2=sys.argv[1],sys.argv[2]
bad=[]
if not any(r["digest"]==d2 and r["status"]=="active" for r in rows): bad.append("D2 is not active")
if any(r["digest"]==d1 and r["status"]=="active" for r in rows): bad.append("a D1 row is still active")
if not any(r["digest"]==d1 and r["status"]=="superseded" for r in rows): bad.append("no superseded D1 row")
print("; ".join(bad))' "$D1" "$D2" 2>&1)"
    docker image inspect "${IMG}@${D1}" >/dev/null 2>&1 || reason="${reason}; the D1 image is gone from disk"
    verdict 26 "$n" "$(printf '%s' "$reason" | sed 's/^; //')"
}

check_27() {
    local n="rollback to previous" reason="" st0 short
    blocked 27 "$n" 26 && return
    st0="$(started tls-echo)"
    hullx update tls-echo --rollback --dry-run   # the tls-echo fixture app
    [ "$RC" = 0 ] || reason="dry-run exit ${RC}; "
    short="${D1#sha256:}"; short="${short:0:12}"
    allout | grep -q "$short" || reason="${reason}the dry-run does not name D1; "
    allout | grep -qi snapshot || reason="${reason}the dry-run does not name the snapshot; "
    [ "$(started tls-echo)" = "$st0" ] || reason="${reason}the dry-run restarted tls-echo; "
    hullx update tls-echo --rollback --yes   # the tls-echo fixture app
    [ "$RC" = 0 ] || reason="${reason}rollback exit ${RC}; "
    [ "$(dinspect tls-echo '{{.Config.Image}}')" = "${IMG}@${D1}" ] || reason="${reason}tls-echo does not run D1; "
    [ "$(cat "$CONFIG_ROOT/TlsEcho/version" 2>/dev/null)" = 1 ] || reason="${reason}/config/version is not 1; "
    reason="${reason}$(pyrun "$DB_PY" "$STATE_DIR" deps tls-echo | pyrun 'import json,sys
rows=json.load(sys.stdin); d1,d2=sys.argv[1],sys.argv[2]
bad=[]
if not any(r["digest"]==d1 and r["status"]=="active" for r in rows): bad.append("no active D1 row")
if any(r["digest"]==d2 and r["status"]!="rolled_back" for r in rows): bad.append("a D2 row is not rolled_back")
print("; ".join(bad))' "$D1" "$D2" 2>&1)"
    verdict 27 "$n" "$reason"
}

# --- checks 28-32: backup and restore ---------------------------------------------------------------

check_28() {
    local n="backup runs" reason="" ids out
    blocked 28 "$n" 3 18 && return
    [ -d "$DATA_ROOT/torrents" ] || { bad 28 "$n" "${DATA_ROOT}/torrents does not exist (not creating it)"; return; }
    head -c "$SENTINEL_BYTES" /dev/urandom >"$DATA_ROOT/torrents/$SENTINEL_NAME" || { bad 28 "$n" "cannot write the sentinel"; return; }
    BK_STARTED="$(started tls-echo)"
    # checks 29-30 open the set's archives directly (S17), so the set is produced with encryption off
    hullx backup encryption off
    [ "$RC" = 0 ] || reason="backup encryption off exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' '); "
    hullx backup run
    [ "$RC" = 0 ] || reason="backup run exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' '); "
    # a builtin (traefik) has no config dir: the set has no apps/ part for it, its files ride in the manager part
    ids="$(cs_api GET /api/apps | pyrun 'import json,sys
print(",".join(a["id"] for a in json.load(sys.stdin)["apps"] if a["installed"] and a["group"] != "builtin"))')"
    hullx backup list --json
    out="$(pyrun "$BK_PY" "$ids" <"$TMP/out" 2>&1)"
    SET_ID="$(printf '%s\n' "$out" | awk '/^SET /{print $2}')"
    SET_PATH="$(printf '%s\n' "$out" | awk '/^SET /{print $3}')"
    reason="${reason}$(reason_of "$(printf '%s\n' "$out" | grep -v '^SET ')")"
    [ -d "$SET_PATH" ] || reason="${reason}the set path '${SET_PATH}' is not a directory; "
    verdict 28 "$n" "$reason"
}

check_29() {
    local n="set modes and contents" reason="" found
    blocked 29 "$n" 28 && return
    found="$(find "$SET_PATH" \( \( -type d ! -perm 700 \) -o \( -type f ! -perm 600 \) -o ! -user root \) -print 2>&1 | head -n 5 | tr '\n' ' ')"
    [ -z "$found" ] || reason="entries with wrong mode or owner: ${found}; "
    reason="${reason}$(reason_of "$(pyrun "$SET_PY" set "$SET_PATH" 2>&1)")"
    verdict 29 "$n" "$reason"
}

check_30() {
    local n="online SQLite copy" reason="" jid
    blocked 30 "$n" 28 && return
    jid="$(latest_job backup.)"
    job_log "$jid" | grep -Eq 'sqlite [^ ]*[Tt]ls-?[Ee]cho app\.db: method=online quick_check=ok' ||
        reason="the backup log lacks 'sqlite tls-echo app.db: method=online quick_check=ok'; "
    [ "$(started tls-echo)" = "$BK_STARTED" ] || reason="${reason}tls-echo was restarted by the backup; "
    reason="${reason}$(reason_of "$(pyrun "$SET_PY" qc "$SET_PATH" "$TMP/app.db.extracted" 2>&1)")"
    verdict 30 "$n" "$reason"
}

check_31() {
    local n="app restore (sonarr)" reason="" cfg marker st0 chk bad_own
    blocked 31 "$n" 28 3 && return
    cfg="$CONFIG_ROOT/Sonarr"
    marker="$cfg/cs-gate-marker"
    printf 'post-backup\n' >"$marker" || { bad 31 "$n" "cannot write the marker"; return; }
    st0="$(started sonarr)"
    hullx backup restore "$SET_ID" --app sonarr --dry-run
    [ "$RC" = 0 ] || reason="dry-run exit ${RC}; "
    { [ -e "$marker" ] && [ "$(started sonarr)" = "$st0" ]; } || reason="${reason}the dry-run changed sonarr; "
    hullx backup restore "$SET_ID" --app sonarr --yes
    [ "$RC" = 0 ] || reason="${reason}restore exit ${RC}; "
    allout | grep -q 'health gate passed' || reason="${reason}no 'health gate passed'; "
    [ ! -e "$marker" ] || reason="${reason}the post-backup marker survived the restore; "
    chk="$("$PY3" -I -c 'import sqlite3,sys
c=sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=10)
print(c.execute("PRAGMA integrity_check").fetchone()[0])' "$cfg/config/sonarr.db" 2>&1)"
    [ "$chk" = ok ] || reason="${reason}sonarr.db integrity_check: ${chk}; "
    bad_own="$(find "$cfg" \( ! -user 911 -o ! -group 911 \) -print 2>/dev/null | head -n 3 | tr '\n' ' ')"
    [ -z "$bad_own" ] || reason="${reason}not owned by 911:911: ${bad_own}; "
    hullx links sync sonarr --json
    [ "$RC" = 0 ] || reason="${reason}links sync exit ${RC}; "
    reason="${reason}$(reason_of "$(pyrun "$DOC_PY" links <"$TMP/out" 2>&1 | grep -v '^TOTAL 0$')")"
    verdict 31 "$n" "$reason"
}

check_32() {
    local n="manager restore" reason="" v0 flip tok0 apps0 apps1 now doc
    blocked 32 "$n" 28 && return
    v0="$(pyrun "$DB_PY" "$STATE_DIR" autoupd heimdall)"
    case "$v0" in 0) flip=true ;; 1) flip=false ;; *) bad 32 "$n" "cannot read heimdall's update toggle ('${v0}')"; return ;; esac
    apps0="$(pyrun "$DB_PY" "$STATE_DIR" apps)"
    tok0="$(sha_of "$STATE_DIR/local-token")"
    cs_api PUT /api/updates/policy/heimdall "{\"auto_update\": ${flip}}" >/dev/null || { bad 32 "$n" "flipping the toggle failed"; return; }
    hullx backup restore "$SET_ID" --manager --dry-run
    [ "$RC" = 0 ] || reason="dry-run exit ${RC}; "
    allout | grep -qi 'integrity ok' || reason="${reason}the dry-run shows no 'integrity ok'; "
    now="$(pyrun "$DB_PY" "$STATE_DIR" autoupd heimdall)"
    [ "$now" != "$v0" ] || reason="${reason}the dry-run changed the toggle; "
    hullx backup restore "$SET_ID" --manager --yes
    [ "$RC" = 0 ] || reason="${reason}restore exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' '); "
    wait_health || reason="${reason}/api/health does not answer; "
    now="$(pyrun "$DB_PY" "$STATE_DIR" autoupd heimdall)"
    [ "$now" = "$v0" ] || reason="${reason}the toggle is '${now}', want '${v0}'; "
    apps1="$(pyrun "$DB_PY" "$STATE_DIR" apps)"
    [ "$apps0" = "$apps1" ] || reason="${reason}the installed app ids changed; "
    # the drift report is inconclusive for an app whose lock is busy right after the restore (timeout=0),
    # and sonarr may drift by design: check 31 redeployed it after the backup. Anything else is a bad restore.
    drift="$(allout | sed -n '/^drift report /,/^[^ ]/p' | sed '1d')"
    [ -n "$drift" ] || reason="${reason}the restore printed no drift report; "
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        case "$line" in
            "  no drift") ;;
            "  "*": skipped (busy)") ;;
            "  sonarr ("*")") ;;
            *) reason="${reason}the drift report line '${line#  }' is unexpected; " ;;
        esac
    done <<<"$drift"
    [ "$(sha_of "$STATE_DIR/local-token")" = "$tok0" ] || reason="${reason}local-token changed; "
    hullx doctor --json
    doc="$(pyrun "$DOC_PY" doctor <"$TMP/out" 2>&1)"
    reason="${reason}$(reason_of "$doc")"
    verdict 32 "$n" "$reason"
}

# --- checks 33-34: secrets and modes ----------------------------------------------------------------

check_33() {
    local n="no secret leaks" loaded vals="$TMP/secret-values" hits=0 f c
    blocked 33 "$n" 1 && return
    loaded="$(pyrun "$SECVALS_PY" "$STATE_DIR/secrets" "$vals" 2>&1 | sed -n 's/^loaded //p')"
    case "$loaded" in '' | *[!0-9]*) bad 33 "$n" "the value collector failed"; return ;; esac
    journalctl -u stackhull --since "$GATE_START_ISO" --no-pager >"$TMP/journal.txt" 2>/dev/null
    cs_api GET '/api/activity?limit=200' >"$TMP/activity.txt" 2>/dev/null
    for f in "$STATE_DIR"/jobs/*.log "$TMP/run.log" "$TMP/journal.txt" "$TMP/activity.txt"; do
        [ -f "$f" ] || continue
        c="$(grep -c -F -f "$vals" "$f" 2>/dev/null)"
        hits=$((hits + ${c:-0}))
    done
    info "secret values loaded: ${loaded}, matching lines: ${hits}"
    if [ "$loaded" -lt 3 ]; then bad 33 "$n" "only ${loaded} secret values loaded, want at least 3"; return; fi
    verdict 33 "$n" "$([ "$hits" = 0 ] || echo "${hits} lines contain a secret value")"
}

check_34() {
    local n="state and backup modes" reason="" f found s p
    blocked 34 "$n" 1 && return
    # a manager restore keeps the state it replaced in .pre-restore-<ts>/; each moved part keeps its rule
    p="$STATE_DIR/.pre-restore-*"
    found="$(find "$STATE_DIR" \( -path "$STATE_DIR/certs" -o -path "$STATE_DIR/acme/webroot" -o -path "$STATE_DIR/stacks/*/files" \
        -o -path "$STATE_DIR/snapshots/*/*/stack/files" -o -path "$p/certs" -o -path "$p/acme/webroot" -o -path "$p/stacks/*/files" \
        -o -path "$p/snapshots/*/*/stack/files" \) -prune -o ! -type l -perm /077 -print 2>&1 | head -n 5 | tr '\n' ' ')"
    [ -z "$found" ] || reason="state entries open to group or other: ${found}; "
    # the S2 exceptions pruned above, each held to its own rule (SECURITY S2)
    for f in "$STATE_DIR/acme/webroot" "$STATE_DIR"/.pre-restore-*/acme/webroot; do
        [ -d "$f" ] || continue
        found="$(find "$f" -type d \( ! -perm 755 -o ! -user 65534 \) -print 2>&1 | head -n 5 | tr '\n' ' ')"
        [ -z "$found" ] || reason="${reason}acme/webroot dirs not 0755 owner 65534: ${found}; "
    done
    # an update snapshot copies stacks/<app>/ verbatim, files/ included (SECURITY S2)
    for f in "$STATE_DIR"/stacks/*/files "$STATE_DIR"/snapshots/*/*/stack/files "$STATE_DIR"/.pre-restore-*/stacks/*/files \
        "$STATE_DIR"/.pre-restore-*/snapshots/*/*/stack/files; do
        [ -d "$f" ] || continue
        found="$(find "$f" ! -type l \( -type d ! -perm 750 -o -type f ! -perm 640 ! -perm 750 -o ! -user 0 -o ! -group "$MEDIA_PGID" \) \
            -print 2>&1 | head -n 5 | tr '\n' ' ')"
        [ -z "$found" ] || reason="${reason}files/ entries not 0750/0640 root:${MEDIA_PGID}: ${found}; "
    done
    # the target dir is created by the first backup run (backups/run.py _probe), never assume it pre-exists
    if [ ! -d "$BACKUP_TARGET" ]; then
        hullx backup run
        [ "$RC" = 0 ] || reason="${reason}backup run exit ${RC}: $(tail -n 2 "$TMP/err" | tr '\n' ' '); "
    fi
    if [ -d "$BACKUP_TARGET" ]; then
        found="$(find "$BACKUP_TARGET" ! -type l -perm /077 -print 2>&1 | head -n 5 | tr '\n' ' ')"
        [ -z "$found" ] || reason="${reason}backup entries open to group or other: ${found}; "
    else
        reason="${reason}the backup target '${BACKUP_TARGET}' does not exist after a backup run; "
    fi
    for f in fullchain.pem privkey.pem; do
        s="$(stat -c '%u %g %a' "$CERTS/current/$f" 2>&1)"
        [ "$s" = "0 ${MEDIA_PGID} 640" ] || reason="${reason}${f}: owner/group/mode '${s}', want '0 ${MEDIA_PGID} 640'; "
    done
    verdict 34 "$n" "$reason"
}

# --- run --------------------------------------------------------------------------------------------

main_run() {
    GATE_START_ISO="$(date '+%Y-%m-%d %H:%M:%S')"
    case "$(date +%H%M)" in 03[2-5]? | 0400) info "warning: the nightly edge.reconcile runs around 03:40; do not run the gate across it" ;; esac
    check_1
    [ "${RES[1]:-}" = ok ] && load_paths
    check_2; check_3; check_4; check_5; check_6; check_7; check_8
    check_9; check_10; check_11; check_12; check_13
    check_14; check_15; check_h1; check_16; check_17
    check_18; check_19; check_20; check_21; check_22
    check_23; check_24; check_25; check_26; check_27
    check_28; check_29; check_30; check_31; check_32
    check_33; check_34
}

# --- cleanup ----------------------------------------------------------------------------------------

CLEAN_FAIL=0
step() { # <description> <command...>: runs it, never aborts
    local d="$1" rc
    shift
    "$@" >"$TMP/step.out" 2>&1
    rc=$?
    if [ "$rc" = 0 ]; then printf 'done %s\n' "$d"; else printf 'skip %s (exit %s: %s)\n' "$d" "$rc" "$(tail -n 1 "$TMP/step.out" | cut -c1-160)"; fi
    return 0
}

step_must() { # like step, but a failure fails the cleanup
    local d="$1" rc
    shift
    "$@" >"$TMP/step.out" 2>&1
    rc=$?
    if [ "$rc" = 0 ]; then
        printf 'done %s\n' "$d"
    else
        printf 'FAIL %s (exit %s: %s)\n' "$d" "$rc" "$(tail -n 1 "$TMP/step.out" | cut -c1-160)"
        CLEAN_FAIL=1
    fi
}

# shellcheck disable=SC2329  # invoked through step_must
restore_toml() {
    [ -f "$TOML_ORIG" ] || { echo "no saved cs.toml; nothing to restore"; return 0; }
    cp -p "$TOML_ORIG" "$CS_TOML" || return 1
    [ "$(sha_of "$TOML_ORIG")" = "$(sha_of "$CS_TOML")" ] || { echo "sha256 differs after the restore"; return 1; }
    systemctl restart "$UNIT"
}

cleanup_run() {
    local body d
    init_api || echo "note: the local token is unreadable; API steps will be skipped"
    load_paths
    step "detach heimdall from ${LAN_NET}" "$CS" network detach heimdall "$LAN_NET" --yes
    step "remove the ${LAN_NET} network" "$CS" network extra rm "$LAN_NET" --yes
    step "clear heimdall's static addresses" "$CS" network set-ip heimdall --v4 none --v6 none --yes
    step "clear sonarr's static addresses" "$CS" network set-ip sonarr --v4 none --v6 none --yes
    step "drop the qbittorrent tcp bind" "$CS" network bind qbittorrent 42069/tcp --remove --yes
    step "drop the qbittorrent udp bind" "$CS" network bind qbittorrent 42069/udp --remove --yes
    step "drop the adguard bind" "$CS" network bind adguard 53/tcp --remove --yes
    step "drop the adguard udp bind" "$CS" network bind adguard 53/udp --remove --yes
    if [ -f "$GATE_HOME/adguard-gate-install" ]; then
        step "remove adguard (check 12 installed it)" "$CS" remove adguard --yes
    else
        echo "left in place: adguard (it pre-existed this gate's check 12)"
    fi
    step "remove tls-echo" "$CS" remove tls-echo --yes
    body="$(cs_api GET /api/settings 2>/dev/null | pyrun "$CONSUMERS_PY" drop tls-echo 2>/dev/null)"
    if [ -n "$body" ]; then step "drop tls-echo from certs.consumers" cs_api PUT /api/settings/certs "$body"; fi
    step "delete tls-echo's config dir" rm -rf -- "${CONFIG_ROOT:?}/TlsEcho"
    step "delete tls-echo's snapshots" rm -rf -- "${STATE_DIR:?}/snapshots/tls-echo"
    step "stop and remove the registry" docker rm -f "$REG_NAME"
    for d in good bad good2 gate; do step "remove image ${IMG}:${d}" docker rmi "${IMG}:${d}"; done
    for d in $(docker image ls --digests --format '{{.Digest}}' "$IMG" 2>/dev/null); do
        step "remove image ${IMG}@${d}" docker rmi "${IMG}@${d}"
    done
    for d in "$REG_IMAGE" "$BASE_IMAGE" "$BUSYBOX_IMAGE"; do step "remove image ${d%%@*}" docker rmi "$d"; done
    step "remove the sentinel" rm -f -- "${DATA_ROOT:?}/torrents/${SENTINEL_NAME}"
    step_must "restore cs.toml and restart the unit" restore_toml
    wait_health || { echo "FAIL the unit does not answer after the restore"; CLEAN_FAIL=1; }
    init_api
    "$CS" doctor --json >"$TMP/doctor.json" 2>/dev/null
    if pyrun "$DOC_PY" doctor absent <"$TMP/doctor.json" | grep -q '^BAD'; then
        pyrun "$DOC_PY" doctor absent <"$TMP/doctor.json" | sed 's/^BAD /FAIL /'
        CLEAN_FAIL=1
    else
        echo "done cs doctor --json lists no dev.fixture_apps entry"
    fi
    step "remove ${GATE_HOME}" rm -rf -- "${GATE_HOME:?}"
    echo "left in place: the pilot trio, heimdall and the gate's backup sets (sandbox only)"
    return "$CLEAN_FAIL"
}

# --- entry ------------------------------------------------------------------------------------------

case "$MODE" in
    run | --cleanup) ;;
    *) echo "usage: m3_gate.sh [--cleanup]" >&2; exit 2 ;;
esac

find_python
TMP="$(mktemp -d /tmp/m3gate.XXXXXX)" || exit 2
chmod 700 "$TMP"
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "$MODE" = "--cleanup" ]; then
    { cleanup_run; echo "cleanup finished with status $?"; } 2>&1 | mask
    exit "${PIPESTATUS[0]}"
fi

{
    main_run
    printf '%s/%s passed\n' "$PASSED" "$TOTAL"
    [ "$TOTAL" -eq "$EXPECTED" ] || printf 'note: %s checks reported, %s expected\n' "$TOTAL" "$EXPECTED"
    [ "$PASSED" -eq "$EXPECTED" ] && [ "$TOTAL" -eq "$EXPECTED" ]
} 2>&1 | mask | tee "$TMP/run.log"
exit "${PIPESTATUS[0]}"
