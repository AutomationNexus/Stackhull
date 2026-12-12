#!/usr/bin/env bash
# M4 gate, run as root on the local sandbox VM after the setup wizard and the operator inputs.
# The behaviour is documented in this header and in the script itself. Two modes:
#   m4_gate.sh [flags]    checks 1-27: 25 single checks plus one probe.<app> and one probe_down.<app> line
#                         per registry app (check 5 and 6): 25 + 2 x N lines, N derived from the registry
#                         (every src/stackhull/apps/*/app.yml, 35 when this gate was written, so 95 lines;
#                         the list is never hardcoded). Plex is tested unclaimed: Plex-dependent link checks
#                         print an INFO "SKIP ... plex is unclaimed" reason and never fail.
#                         The forward-notice and AdGuard auto-DoT checks (ADR-082) live in forwards_gate.sh.
#   m4_gate.sh --cleanup  removes only what this script created: the gate torrent and its content, the
#                         test mailbox, helper containers, temp files; and puts sonarr's host config and
#                         every app's login mode back from the copies saved at the start of checks 25-27.
# Flags:
#   --domain <domain>      the gate domain (default: $CS_GATE_DOMAIN)
#   --sink-app <id>|none   the private app whose torrent-client link (check 8) and webhook delivery (check 11)
#                          are cross-checked against its own release channel, and whose digest pin check 19 reads
#                          (default: $M4_SINK_APP, else none). Checks 8 and 11 run without it, minus the sink's
#                          own assertions; check 19 prints SKIP. The id is deliberately not written in this file.
#   --vpn-app <id>|none    the VPN-routed app (default: prowlarr); `none` when the operator runs no VPN:
#                          checks 13-16 then print SKIP and count as not run, never as passed
#                          The app is routed through the shared tunnel cs-vpn-gluetun (ADR-074; D22 removed
#                          the per-app sidecar mode); checks 13-16 test that tunnel and
#                          check 15 brings it back through POST /api/vpn/redeploy
#   --gpu dri|nvidia|none  the host GPU, none on the sandbox VM (default: none)
#   --egress-url <url>     an IP-echo URL that answers over IPv4 and IPv6
#   --e2e-dir <path>       the bundled frontend/ directory (default: ./frontend next to tests/)
#   --staging              accept a staging-CA certificate in the TLS checks
#   --tunnel-v4-shares-host  the tunnel's IPv4 exit is the host's own public IPv4 (a peer NATed out through the
#                          same uplink): IPv6 becomes the proof family, so check 13 wants v6 `differs` and
#                          accepts any v4 answer, and check 14 waits for v6 to come back. Kill-switch checks
#                          (v4 and v6 blocked with the tunnel down) are unchanged
#   --answer-file <path>   delegated answers for the two human prompts, written by an external poller that
#                          does the real check first; one line per prompt: `<tag> <y|n> <who>`, tags
#                          `notify.delivery` and `login.notify`. The script only reads it.
# Environment: CS_E2E_ADMIN_USER and CS_E2E_ADMIN_PASSWORD (check 24, passed to docker by name only).
# Prints one `PASS <n> <check>`, `FAIL <n> <check>: <reason>` or `SKIP <n> <check>: <reason>` line per check,
# then `<passed>/<total> passed[, <k> skipped]`; exits non-zero when any check fails. A failing check never aborts the rest: a check that needs
# the state of a failed one prints `FAIL <n> <check>: blocked by <m>`, and independent checks still run.
# All output, stderr included, goes through the mask: public IPv4/IPv6 addresses, the gate domain and the
# VM hostname are replaced; 2001:db8::/32, RFC 1918 and loopback stay. No secret value is printed. Secrets
# reach curl through 0600 files (curl -H @file, curl -K file) in a 0700 temp dir that the EXIT trap
# removes; never through argv. `set -x` is never used.
set -uo pipefail
umask 077

MODE=run
DOMAIN="${CS_GATE_DOMAIN:-}"
SINK_APP="${M4_SINK_APP:-none}"
VPN_APP="prowlarr"
GPU="none"
EGRESS_URL=""
E2E_DIR=""
STAGING=0
ANSWER_FILE=""
PROOF_FAM=4
usage() { sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p' | sed '$d' >&2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --domain | --sink-app | --vpn-app | --gpu | --egress-url | --e2e-dir | --answer-file)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
            case "$1" in
                --domain) DOMAIN="$2" ;;
                --sink-app) SINK_APP="$2" ;;
                --vpn-app) VPN_APP="$2" ;;
                --gpu) GPU="$2" ;;
                --egress-url) EGRESS_URL="$2" ;;
                --e2e-dir) E2E_DIR="$2" ;;
                --answer-file) ANSWER_FILE="$2" ;;
            esac
            shift 2
            ;;
        --staging) STAGING=1; shift ;;
        --tunnel-v4-shares-host) PROOF_FAM=6; shift ;;
        --cleanup) MODE=cleanup; shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done
case "$GPU" in dri | nvidia | none) ;; *) echo "--gpu must be dri, nvidia or none" >&2; exit 2 ;; esac
# The gluetun whose namespace the VPN-routed app shares: the shared tunnel (ADR-074).
GLUETUN_C="cs-vpn-gluetun"

CS="${CS_GATE_CS:-cs}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
NET="stackhull"
GATE_HOME="/root/m4-gate"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -n "$E2E_DIR" ] || E2E_DIR="${SCRIPT_DIR}/../../frontend"
PROBE_NAME="m4gate-probe"
GATE_MAILBOX="m4gate"
GATE_TORRENT_DIR="cs-gate"
LISTEN_PORT=42071

# Pinned helper images (digest-pinned; the script refuses to start without @sha256:). busybox is the M3
# gate's pin. Playwright: the tag must equal @playwright/test in frontend/package-lock.json (check 24); the
# digest is the registry's manifest list for that tag. There is no official openssl image: every TLS
# check uses the host's openssl, and the IMAP check uses the host's python.
BUSYBOX_IMAGE="docker.io/library/busybox:1.37@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e"
PLAYWRIGHT_TAG="v1.60.0"
PLAYWRIGHT_IMAGE="mcr.microsoft.com/playwright:${PLAYWRIGHT_TAG}@sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948"

# The tunnel stop endpoint of the pinned gluetun (docker.io/qmcgaw/gluetun:v3.41.3) control server; it is
# reached from inside the gluetun network namespace (nsenter with the host's python).
GLUETUN_STATUS_PATH="/v1/vpn/status"
GLUETUN_CTL="127.0.0.1:8000" # the default; gluetun_ctl reads the moved one (ADR-077)

EXPECTED=0
PY3="python3"
CSPY=""
TMP=""
TOKH=""
PORT=8800
TOTAL=0
PASSED=0
SKIPPED=0
RC=0
GATE_START_ISO=""
LISTENER_PID=""
declare -A RES=()
declare -A STATE=()   # app id -> running|partial|stopped|absent (cs list --json)
declare -A PROBE_OK=()
declare -A A_AUTH=()  # app id -> auth_mode (cs.db)
IDS=()
CUSTOM_IDS=()  # installed custom apps (cs custom list --json); check 3 only, never in IDS
CURL_K=()
[ "$STAGING" = 1 ] && CURL_K=(-k)

CONFIG_ROOT="/srv/stackhull/config"
HTTPS_PORT=443
PANEL_HOST="cs"
ANS="" WHO=""
QB_URL=""
EDGE_DOMAIN=""
LISTEN_GW=""
GATE_HASH=""
CROSS_OUT_BEFORE=""


# --- embedded python helpers shared in shape with the M3 gate ---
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

# stdout: one line per app (APP/ICON/PROBE/SIDE/VPNPORT/CERTMNT/CERT) from the bundled registry; run with the cs venv
# python.
# VPNPORT <app> <from> <to>: one per vpn_shared.ports move (ADR-077); only a live shared member uses it (vpn_port).
read -r -d '' REG_PY <<'PYEOF' || true
import os
import sys

import stackhull.apps as apps_pkg
from stackhull.apps.registry import Registry


def dash(v):
    return v if v not in (None, "") else "-"


def probe(p):
    kind = type(p).__name__
    if kind == "HttpProbe":
        return "http", p.port, p.path or "/", dash(",".join(str(e) for e in p.expect))
    if kind == "TcpProbe":
        return "tcp", p.port, "-", "-"
    return "other", 0, "-", "-"


base = os.path.dirname(apps_pkg.__file__)
for m in sorted(Registry.load()._apps.values(), key=lambda a: a.id):
    lc = getattr(m, "login_check", None)
    lcp = lce = "-"
    if lc is not None and not isinstance(lc, str):
        lcp = dash(getattr(lc, "path", None))
        lce = dash(",".join(str(e) for e in getattr(lc, "expect", ()) or ()))
    elif isinstance(lc, str):
        lcp = lc
    host = getattr(m, "http_host", None) or m.id
    extra = ",".join(getattr(getattr(getattr(m, "routes", None), "http", None), "additional_hosts", None) or ())
    print("APP", m.id, dash(m.name.replace(" ", "_")), m.group, m.exposure.default, m.auth.default,
          int(bool(m.has_login_toggle)), dash(",".join(m.auth_allowed)), host, int(bool(m.own_login)),
          dash(extra), lcp, lce)
    print("ICON", m.id, int(os.path.exists(os.path.join(base, m.id, "icon.svg"))))
    print("PROBE", m.id, m.id, *probe(m.health.probe()))
    for key, s in m.sidecars.items():
        if s.health:
            print("SIDE", m.id, key, "%s-%s" % (m.id, key), *probe(s.health.probe()))
    for src, dst in sorted((m.vpn_shared.ports if m.vpn_shared else {}).items()):
        print("VPNPORT", m.id, src, dst)
    for c in (m.containers.main,):
        for mt in c.mounts:
            if getattr(mt, "kind", "") == "certs":
                print("CERTMNT", m.id, mt.target)
    if m.certs:
        sni = "mail" if "mail" in extra.split(",") else host
        for port in m.certs.verify_ports:
            print("CERT", m.id, port, sni)
PYEOF


# --- embedded python helpers (run with `python3 -I -c`, so they never import from the cwd) -----------------

# argv: state dir, query; prints rows from a read-only open of cs.db.
#   modes   `<id> <exposure> <auth_mode>` per installed app
read -r -d '' DB_PY <<'PYEOF' || true
import json
import sqlite3
import sys

state, q = sys.argv[1], sys.argv[2]
db = sqlite3.connect("file:%s/cs.db?mode=ro" % state, uri=True, timeout=10)
db.execute("PRAGMA query_only = ON")
if q == "modes":
    for i, e, a in db.execute("SELECT id, exposure, auth_mode FROM apps WHERE installed = 1 ORDER BY id"):
        print(i, e, a)
else:
    sys.exit(2)
PYEOF

# stdin: `cs doctor --json`. argv: check1 <gpu> | row <id> <fail|warn|absent> [app-substring]
# Prints `BAD <reason>` lines (and `INFO` lines).
read -r -d '' DOC_PY <<'PYEOF' || true
import json
import sys

doc = json.load(sys.stdin)
rows = {c["id"]: c for c in doc["checks"]}
mode = sys.argv[1]
if mode == "check1":
    gpu = sys.argv[2]
    s = doc.get("summary") or {}
    print("INFO doctor summary ok=%s warn=%s fail=%s" % (s.get("ok"), s.get("warn"), s.get("fail")))
    for c in doc["checks"]:
        if c["status"] == "fail":
            print("BAD doctor fails %s: %s" % (c["id"], c.get("summary") or ""))
    for libc in ("musl", "glibc"):
        r = rows.get("ipv6.probe." + libc)
        if r is None:
            print("BAD ipv6.probe.%s is not listed" % libc)
            continue
        d = r.get("data") or {}
        print("INFO ipv6.probe.%s status=%s egress=%s first_family=%s image_digest=%s"
              % (libc, r["status"], d.get("egress"), d.get("first_family"), d.get("image_digest")))
        if r["status"] != "ok" or not d.get("egress") or d.get("first_family") != "v6":
            print("BAD ipv6.probe.%s is %s, egress=%s, first family=%s, want ok / egress / v6"
                  % (libc, r["status"], d.get("egress"), d.get("first_family")))
    vpn = sys.argv[3] if len(sys.argv) > 3 else "prowlarr"
    r = rows.get("vpn.tun")
    if vpn != "none":
        if r is None or r["status"] != "ok":
            print("BAD vpn.tun is %s, want ok" % (r["status"] if r else "not listed"))
    elif r is not None and r["status"] != "ok":
        # --vpn-app none: no tunnel row expected, but a listed tunnel must still be healthy
        print("BAD vpn.tun is %s (a tunnel exists but is unhealthy)" % r["status"])
    if gpu != "none":
        r = rows.get("gpu." + gpu)
        if r is None or r["status"] != "ok":
            print("BAD gpu.%s is %s, want ok" % (gpu, r["status"] if r else "not listed"))
    if "vpn.namespace_stale" in rows and rows["vpn.namespace_stale"]["status"] != "ok":
        print("BAD vpn.namespace_stale is listed (%s)" % rows["vpn.namespace_stale"]["status"])
    if "dev.fixture_apps" in rows:
        print("BAD dev.fixture_apps is listed; the fixture dir must be unset for this gate")
else:
    rid, want = sys.argv[2], sys.argv[3]
    app = sys.argv[4] if len(sys.argv) > 4 else None
    r = rows.get(rid)
    st = "absent" if r is None or r["status"] == "ok" else r["status"]
    named = r is not None and (app is None or app in json.dumps(r.get("data")) + str(r.get("summary")))
    if want == "absent":
        if st != "absent" and named:
            print("BAD %s is %s%s" % (rid, st, " and names %s" % app if app else ""))
    elif st != want or not named:
        print("BAD %s is %s%s, want %s" % (rid, st, "" if named else " (does not name %s)" % app, want))
PYEOF

# stdin: `cs links list --json` (a bare list) or `cs links sync --json`. argv: list | sync, and the sink app id
# (empty for none). Prints `BAD` lines, `INFO` lines, `WRITES <n>` (sync) and `UPL <status>` for the sink app's
# torrent-client link when one is named.
read -r -d '' LINKS_PY <<'PYEOF' || true
import collections
import json
import sys

doc = json.load(sys.stdin)
rows = doc["links"] if isinstance(doc, dict) else doc
sink = sys.argv[2] if len(sys.argv) > 2 else ""
SEC8 = {"plex-signin", "plex-setup", "qbit-connection"}  # LINKS section 8: the operator's manual steps
cnt = collections.Counter()
for r in rows:
    mode, st = r.get("mode"), r.get("status")
    cnt["%s/%s" % (mode, st)] += 1
    name = "%s->%s %s" % (r.get("consumer"), r.get("provider"), r.get("capability"))
    if "plex" in (r.get("consumer"), r.get("provider")) and st not in ("ok", "conflict", "exists-unmanaged"):
        # Plex is tested unclaimed (WP-175): a link that needs the claimed server is skipped, never failed.
        print("INFO SKIP link %s is %s (plex is unclaimed in this run; needs the operator's claim)" % (name, st))
    elif st in ("error", "conflict", "exists-unmanaged"):
        print("BAD link %s is %s" % (name, st))
    elif mode == "auto" and st == "checklist" and r.get("error") in SEC8:
        print("INFO link %s is checklist %s (a manual step)" % (name, r.get("error")))
    elif mode == "auto" and st != "ok":
        print("BAD link %s (auto) is %s, want ok" % (name, st))
    elif mode != "auto" and st not in ("ok", "checklist"):
        print("BAD link %s (%s) is %s" % (name, mode, st))
    if sink and r.get("consumer") == sink and r.get("capability") == "torrent-client":
        print("UPL %s" % st)
print("INFO links: %d, %s" % (len(rows), ", ".join("%s=%d" % kv for kv in sorted(cnt.items()))))
if sys.argv[1] == "sync":
    print("WRITES %s" % doc.get("writes_total"))
PYEOF

# argv: path of crossseed's config.js; stdin unused. Prints the text hash outside the CS managed block and
# counts and key classes of the block. Never a URL, key or password (the entries embed them).
read -r -d '' CROSS_PY <<'PYEOF' || true
import hashlib
import json
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"/\* BEGIN CS MANAGED \*/(.*?)/\* END CS MANAGED \*/", text, re.S)
if not m:
    print("BAD no CS managed block in config.js")
    sys.exit(0)
outside = text[:m.start()] + text[m.end():]
print("OUT %s" % hashlib.sha256(outside.encode()).hexdigest())
body = m.group(1).strip()
try:
    blk = json.loads("{" + body.rstrip(",") + "}") if not body.startswith("{") else json.loads(body)
except ValueError:
    print("BAD the managed block is not strict JSON")
    sys.exit(0)
counts = {k: len(blk.get(k) or []) for k in ("torrentClients", "sonarr", "radarr", "torznab")}
print("COUNTS " + " ".join("%s=%d" % kv for kv in counts.items()))
print("ACTION %s" % blk.get("action"))
print("LINKDIRS %s" % json.dumps(blk.get("linkDirs")))
print("LINKTYPE %s" % blk.get("linkType"))
print("TORRENTDIR %s" % json.dumps(blk.get("torrentDir")))
print("USECLIENT %s" % json.dumps(blk.get("useClientTorrents")))
print("APIKEY %s" % ("set" if blk.get("apiKey") else "empty"))
PYEOF

# argv: dir holding the copied config.db, qbittorrent password file, and the sink app's api key file.
# Prints `PW match|mismatch`, `API match|mismatch` and `KEYS <key paths>` (names only).
read -r -d '' UPL_PY <<'PYEOF' || true
import sqlite3
import sys

d = sys.argv[1]
want_pw = open(sys.argv[2], encoding="utf-8").read().strip()
want_api = open(sys.argv[3], encoding="utf-8").read().strip()
db = sqlite3.connect("file:%s/config.db?mode=ro" % d, uri=True, timeout=10)
db.execute("PRAGMA query_only = ON")
rows = {k: v for k, v in db.execute("SELECT key_path, raw_value FROM config")}
print("PW %s" % ("match" if rows.get("qbittorrent.password") == want_pw and want_pw else "mismatch"))
print("API %s" % ("match" if rows.get("system.api") == want_api and want_api else "mismatch"))
print("KEYS " + " ".join(sorted(k for k in rows if k.startswith("qbittorrent."))))
PYEOF

# argv: out dir for the content, announce URL, content dir name; writes m4gate.bin and m4gate.torrent in
# argv[1] and prints the info hash. Single file, private=1, 2 KiB of random content, 16 KiB pieces.
read -r -d '' TORRENT_PY <<'PYEOF' || true
import hashlib
import os
import sys


def benc(v):
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, bytes):
        return b"%d:%s" % (len(v), v)
    if isinstance(v, str):
        return benc(v.encode())
    if isinstance(v, list):
        return b"l" + b"".join(benc(x) for x in v) + b"e"
    return b"d" + b"".join(benc(k) + benc(v[k]) for k in sorted(v)) + b"e"


out, announce = sys.argv[1], sys.argv[2]
data = os.urandom(2048)
fd = os.open(os.path.join(out, "m4gate.bin"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o666)
with os.fdopen(fd, "wb") as fh:
    fh.write(data)
os.chmod(os.path.join(out, "m4gate.bin"), 0o666)
info = {"length": len(data), "name": "m4gate.bin", "piece length": 16384,
        "pieces": hashlib.sha1(data).digest(), "private": 1}
meta = {"announce": announce, "info": info, "created by": "cs m4 gate"}
tfd = os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(tfd, "wb") as fh:
    fh.write(benc(meta))
print(hashlib.sha1(benc(info)).hexdigest())
PYEOF

# argv: bind address, port, log file. A tracker stand-in: answers every announce with an empty peer list
# and logs `ANNOUNCE ipv6=<value|-> hash=<info_hash hex>` per request (R6: the ipv6= parameter).
read -r -d '' LISTEN_PY <<'PYEOF' || true
import http.server
import socketserver
import sys
import urllib.parse

log = sys.argv[3]


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.urlsplit(self.path).query
        raw = urllib.parse.parse_qs(q, encoding="latin-1")
        ih = urllib.parse.unquote_to_bytes(q.split("info_hash=")[1].split("&")[0]).hex() if "info_hash=" in q else "-"
        v6 = (raw.get("ipv6") or ["-"])[0]
        with open(log, "a", encoding="utf-8") as fh:
            fh.write("ANNOUNCE ipv6=%s hash=%s\n" % (v6, ih))
        body = b"d8:intervali1800e5:peers0:e"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYEOF

# argv: state dir, pgid. Walks the state dir like `state.perms` (S2) with its own copy of the rule table and
# prints `BAD` lines, `EXC <class> <count>` per exception class found and `CHECKED <n>`.
read -r -d '' PERMS_PY <<'PYEOF' || true
import collections
import os
import re
import stat
import sys

root, pgid = sys.argv[1], int(sys.argv[2])
RESTORE = re.compile(r"^\.(?:pre-)?restore-\d{8}T\d{6}Z$")
exc = collections.Counter()
bad = []


def rule(p, is_dir):
    if len(p) >= 3 and p[0] == "stacks" and p[2] == "files":
        return "stacks-files", ((0o750,) if is_dir else (0o640, 0o750)), pgid, None
    if len(p) >= 5 and p[0] == "snapshots" and p[3:5] == ("stack", "files"):
        return "snapshot-files", ((0o750,) if is_dir else (0o640, 0o750)), pgid, None
    if p and p[0] == "certs":
        return "certs", ((0o750,) if is_dir else (0o640,)), pgid, None
    if p[:2] == ("acme", "webroot"):
        return "acme-webroot", (0o755,), None, 65534
    if p[:2] == ("acme", "lego"):
        return "acme-lego", ((0o700,) if is_dir else (0o600,)), None, 65534
    if len(p) >= 3 and p[:2] == ("acme", "run"):
        return "acme-run", ((0o700,) if is_dir else (0o400, 0o600)), None, 65534
    return None, ((0o700,) if is_dir else (0o600,)), None, 0


checked = 0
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
        else:
            exc["certs-current-symlink"] += 1
        continue
    checked += 1
    is_dir = stat.S_ISDIR(st.st_mode)
    cls, modes, gid, owner = rule(rp, is_dir)
    mode = stat.S_IMODE(st.st_mode)
    if cls:
        exc[cls] += 1
    if mode not in modes or st.st_uid != owner and owner is not None or (gid is not None and st.st_gid != gid):
        bad.append("%s is %04o %d:%d" % (rel, mode, st.st_uid, st.st_gid))
    if cls is None and st.st_uid != 0:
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
for k, v in sorted(exc.items()):
    print("EXC %s %d" % (k, v))
print("CHECKED %d" % checked)
PYEOF

# stdin: `docker inspect` JSON of every managed container. argv: bundled app ids (comma separated).
# Prints `SOCK <app> <container>` per socket mount, `BAD` lines and INFO lines for custom apps.
read -r -d '' SOCK_PY <<'PYEOF' || true
import json
import sys

bundled = set(sys.argv[1].split(","))
SOCKS = ("/var/run/docker.sock", "/run/docker.sock")
holders = set()
for c in json.load(sys.stdin):
    app = (c.get("Config", {}).get("Labels") or {}).get("io.stackhull.app", "")
    name = c["Name"].lstrip("/")
    hit = any(m.get("Source") in SOCKS or m.get("Destination") in SOCKS for m in c.get("Mounts") or [])
    hit = hit or any(b.split(":")[0] in SOCKS for b in (c.get("HostConfig", {}).get("Binds") or []))
    if not hit:
        continue
    if app in bundled:
        holders.add((app, name))
    else:
        print("INFO custom: %s (%s) mounts the docker socket" % (app or "unlabelled", name))
for app, name in sorted(holders):
    print("SOCK %s %s" % (app, name))
    if app != "portainer":
        print("BAD %s mounts the docker socket" % name)
if ("portainer", "cs-portainer") not in holders:
    print("BAD cs-portainer does not mount the docker socket (its docker_socket field)")
PYEOF

# stdin: flattened `docker exec cat etc/config.toml`. argv: <file> and the expected keys. Prints `BAD` lines.
read -r -d '' TOML_PY <<'PYEOF' || true
import sys
import tomllib


def flat(d, pre=""):
    for k, v in d.items():
        key = pre + k
        if isinstance(v, dict):
            yield from flat(v, key + ".")
        else:
            yield key, v


with open(sys.argv[1], "rb") as fh:
    cfg = dict(flat(tomllib.load(fh)))
for want in sys.argv[2:]:
    if want not in cfg:
        print("BAD config.toml has no %s" % want)
sec = cfg.get("authentication.fallback-admin.secret")
if sec is not None and sec != "%{env:CS_FALLBACK_ADMIN_HASH}%":
    print("BAD the fallback admin secret is not the %{env:}% reference")
print("INFO config.toml keys: %d, fallback-admin user=%s" % (len(cfg), cfg.get("authentication.fallback-admin.user")))
PYEOF

# argv: out file, then key value pairs; a value starting with @ is read from that file (stripped).
# Writes a 0600 JSON object. Used for every request body that holds a password.
read -r -d '' JSONF_PY <<'PYEOF' || true
import json
import os
import sys

obj = {}
a = sys.argv[2:]
for k, v in zip(a[::2], a[1::2]):
    if v.startswith("@"):
        v = open(v[1:], encoding="utf-8").read().strip()
    if v.startswith("[") and v.endswith("]") and "@" not in v[:1]:
        v = json.loads(v) if not v.startswith("[@") else [open(v[2:-1], encoding="utf-8").read().strip()]
    obj[k] = v
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(obj, fh)
PYEOF

# argv: out file, qbittorrent username file, password file. Writes the urlencoded login form, 0600.
read -r -d '' QBLOGIN_PY <<'PYEOF' || true
import os
import sys
import urllib.parse

u = open(sys.argv[2], encoding="utf-8").read().strip()
p = open(sys.argv[3], encoding="utf-8").read().strip()
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(urllib.parse.urlencode({"username": u, "password": p}))
PYEOF

# argv: out file, password file (an existing file is kept), user name. Writes a random password, 0600,
# and an Authorization-free curl config (`user = "admin:..."`) is made by BASICCFG_PY.
read -r -d '' RANDPW_PY <<'PYEOF' || true
import os
import secrets
import sys

fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(secrets.token_urlsafe(18))
PYEOF

# argv: out file, user, password file. Writes a 0600 curl config (`curl -K`) with the basic-auth pair.
read -r -d '' BASICCFG_PY <<'PYEOF' || true
import os
import sys

pw = open(sys.argv[3], encoding="utf-8").read().strip()
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write('user = "%s:%s"\n' % (sys.argv[2], pw))
PYEOF

# argv: host port user password-file. STARTTLS then LOGIN; prints OK or NO.
read -r -d '' IMAP_PY <<'PYEOF' || true
import imaplib
import ssl
import sys

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
pw = open(sys.argv[4], encoding="utf-8").read().strip()
try:
    c = imaplib.IMAP4(sys.argv[1], int(sys.argv[2]), timeout=15)
    c.starttls(ssl_context=ctx)
    typ, _ = c.login(sys.argv[3], pw)
    c.logout()
    print("OK" if typ == "OK" else "NO")
except Exception as e:  # prints the class only, never the message (it may echo the login)
    print("NO %s" % type(e).__name__)
PYEOF

# argv: METHOD PATH BODY; run inside the gluetun network namespace by nsenter. Prints the HTTP status.
read -r -d '' CTL_PY <<'PYEOF' || true
import http.client
import sys

host, _, port = sys.argv[4].partition(":")
c = http.client.HTTPConnection(host, int(port), timeout=10)
try:
    c.request(sys.argv[1], sys.argv[2], sys.argv[3], {"Content-Type": "application/json"})
    print(c.getresponse().status)
except OSError as e:
    print("error %s" % type(e).__name__)
PYEOF

# stdin: sonarr GET /api/v3/config/host. argv: show | mod <out file> <allowed hosts>. `show` prints the value classes only.
read -r -d '' HOSTCFG_PY <<'PYEOF' || true
import json
import os
import sys

d = json.load(sys.stdin)
if sys.argv[1] == "show":
    print("%s %s" % (d.get("authenticationMethod"), d.get("authenticationRequired")))
else:
    d["authenticationRequired"] = "disabledForLocalAddresses"
    d["allowedHosts"] = d.get("allowedHosts") or sys.argv[3]  # required unless authenticationRequired is enabled
    fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(d, fh)
PYEOF

# stdin: a JSON document. argv: a python expression over `d` printed with print(). Never used on secrets.
read -r -d '' JEXPR_PY <<'PYEOF' || true
import json
import sys

d = json.load(sys.stdin)
print(eval(sys.argv[1], {"d": d}))
PYEOF

# stdin: GET /api/v2/torrents/info. argv: pick <field> | summary. Prints classes only.
read -r -d '' QBT_PY <<'PYEOF' || true
import json
import sys

rows = json.load(sys.stdin)
if sys.argv[1] == "count":
    print(len(rows))
elif sys.argv[1] == "progress":
    print(rows[0]["progress"] if rows else "none")
elif sys.argv[1] == "hashes":
    print(" ".join(r["hash"] for r in rows))
elif sys.argv[1] == "tails":
    print(" ".join(sorted({"/".join((r.get("save_path") or "").rstrip("/").split("/")[-2:]) for r in rows})))
PYEOF

# stdin: cs custom list --json (the product's own custom-app record). Prints the installed ids, space-separated.
read -r -d '' CUSTOM_PY <<'PYEOF' || true
import json
import re
import sys

rows = json.load(sys.stdin)
print(" ".join(sorted(r["id"] for r in rows if r.get("installed") is True and re.fullmatch(r"[a-z0-9][a-z0-9-]*", r["id"]))))
PYEOF

UNIT="stackhull.service"
declare -A R_EXPO=() R_TOGGLE=() R_ALLOWED=() R_HOST=() R_ICON=() R_GROUP=() MAINP=() SIDEP=() CERTMNT=() VPNP=()
CERTP=()
VPN_MEMBERS=""  # the apps GET /api/vpn records deployed (load_vpn_members)
E_CODE="" E_LOC="" PROBE_MSG=""
MEDIA_PGID=911
QB_COOKIE=""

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

skip() { # <n> <check> <reason>: an operator-declared gap (only --vpn-app none), reported as not run
    SKIPPED=$((SKIPPED + 1))
    TOTAL=$((TOTAL + 1))
    RES[$1]=skip
    printf 'SKIP %s %s: %s\n' "$1" "$2" "$3"
}

no_vpn() { # <n> <check>: true (and prints SKIP) when the operator runs no VPN
    [ "$VPN_APP" = none ] || return 1
    skip "$1" "$2" "no VPN on this host (--vpn-app none, operator decision)"
}

info() { printf '     %s\n' "$*" >&2; }

# Succeeds (and prints the FAIL/SKIP line) when a dependency did not pass. A skipped dependency is
# inherited as a SKIP: a missing prerequisite is not this check's failure.
blocked() { # <n> <check> <dep>...
    local n="$1" name="$2" d dep=""
    shift 2
    for d in "$@"; do
        case "${RES[$d]:-}" in
            ok) ;;
            skip) skip "$n" "$name" "skipped with ${d}"; return 0 ;;
            *) dep="$d"; break ;;
        esac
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

jx() { "$PY3" -I -c "$JEXPR_PY" "$1"; } # stdin JSON as d; prints the expression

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
    if [ -n "$TMP" ] && [ -s "$TMP/run.log" ]; then # the masked log is the gate evidence: keep it
        local keep
        keep="$GATE_HOME/run-$(date -u +%Y%m%dT%H%M%SZ).log"
        cp -- "$TMP/run.log" "$keep" && chmod 600 "$keep" && echo "masked log kept: ${keep}" >&2
    fi
    [ -n "$TMP" ] && rm -rf -- "$TMP"
}

find_python() {
    local cs_bin
    PY3="$(command -v python3 2>/dev/null || true)"
    cs_bin="$(readlink -f "$(command -v "$CS" 2>/dev/null)" 2>/dev/null || true)"
    if [ -n "$cs_bin" ] && [ -x "$(dirname "$cs_bin")/python" ]; then
        CSPY="$(dirname "$cs_bin")/python"
    fi
    if [ -z "$PY3" ]; then
        echo "FAIL 1 prerequisites: python3 not found" >&2
        exit 2
    fi
}

# cs with a timeout: stdout -> $TMP/out, stderr -> $TMP/err, exit status in RC.
csx() {
    timeout "${CSX_TIMEOUT:-1800}" "$CS" "$@" >"$TMP/out" 2>"$TMP/err" </dev/null
    RC=$?
}

init_api() {
    local p
    p="$(sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CS_TOML" 2>/dev/null | head -n 1)"
    PORT="${p:-8800}"
    TOKH="$TMP/token.h"
    [ -r "$STATE_DIR/local-token" ] || return 1
    printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$STATE_DIR/local-token")" >"$TOKH"
}

# cs_api METHOD PATH [JSON]: prints the body; returns 0 for a 2xx answer; the status is left in API_CODE and in
# $TMP/api.code. Read it with last_code: a call inside $(...) runs in a subshell, so API_CODE never reaches the caller.
API_CODE=""
last_code() { cat "$TMP/api.code" 2>/dev/null || printf '%s' "$API_CODE"; }
cs_api() {
    local m="$1" p="$2" args
    args=(-sS --max-time 90 -X "$m" -H "@${TOKH}" -H 'Accept: application/json' -o "$TMP/api.body" -w '%{http_code}')
    if [ $# -ge 3 ]; then args+=(-H 'Content-Type: application/json' --data-binary "$3"); fi
    API_CODE="$(curl "${args[@]}" "http://127.0.0.1:${PORT}${p}" 2>"$TMP/api.err")"
    printf '%s' "$API_CODE" >"$TMP/api.code"
    cat "$TMP/api.body" 2>/dev/null
    case "$API_CODE" in 2??) return 0 ;; *) return 1 ;; esac
}

# cs_api_f METHOD PATH FILE: the body comes from a 0600 file (a request that carries a password).
cs_api_f() {
    local m="$1" p="$2"
    API_CODE="$(curl -sS --max-time 90 -X "$m" -H "@${TOKH}" -H 'Content-Type: application/json' --data-binary "@$3" \
        -o "$TMP/api.body" -w '%{http_code}' "http://127.0.0.1:${PORT}${p}" 2>"$TMP/api.err")"
    printf '%s' "$API_CODE" >"$TMP/api.code"
    case "$API_CODE" in 2??) return 0 ;; *) return 1 ;; esac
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

wait_idle() { # up to 15 minutes: no job queued or running
    for _ in $(seq 1 300); do
        cs_api GET '/api/jobs?limit=100' | pyrun 'import json,sys
sys.exit(1 if any(j["status"] in ("queued","running") for j in json.load(sys.stdin)["jobs"]) else 0)' && return 0
        sleep 3
    done
    return 1
}

dinspect() { docker inspect -f "$2" "$1" 2>/dev/null; } # <container> <go template>

# The control server address of a gluetun: its HTTP_CONTROL_SERVER_ADDRESS (moved off 8000 when an app in its
# namespace listens on a reserved port, ADR-077), else the default GLUETUN_CTL.
gluetun_ctl() {
    local addr
    addr="$(dinspect "$1" '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^HTTP_CONTROL_SERVER_ADDRESS=//p' | tail -n 1)"
    printf '%s\n' "${addr:-$GLUETUN_CTL}"
}

# The container whose network namespace an app answers in: the container its main container's
# `network_mode: container:<ref>` names (a shared-VPN member: cs-vpn-gluetun, ADR-074), else cs-<app>.
ns_of() { # <app>
    local nm ref
    nm="$(dinspect "cs-$1" '{{.HostConfig.NetworkMode}}')"
    case "$nm" in
        container:?*)
            ref="$(dinspect "${nm#container:}" '{{.Name}}')"  # the daemon may store an ID; the name is /<name>
            [ -n "$ref" ] && { echo "${ref#/}"; return; }
            ;;
    esac
    echo "cs-$1"
}

# The app's home network: the stack network cs-<group> when the answering container is attached there,
# else the core bridge (stack_net.home(); NETSEG, v1.7.1). A VPN-routed app answers in its gluetun's
# namespace, so the networks read are that container's (the group still picks the member's own net).
home_net() { # <app>
    local c g nets n
    c="$(ns_of "$1")"
    g="${R_GROUP[$1]:-}"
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

# The bridge IP of an app; a VPN-routed app shares its gluetun's namespace, so that is where it answers (run 6).
brip() {
    local c net
    c="$(ns_of "$1")"
    net="$(home_net "$1")"
    docker inspect -f "{{(index .NetworkSettings.Networks \"${net}\").IPAddress}}" "$c" 2>/dev/null
}

sha_of() { sha256sum <"$1" 2>/dev/null | cut -d' ' -f1; }

serial_at() { # <host> <port> <sni>
    openssl s_client -connect "$1:$2" -servername "$3" </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null
}

file_serial() { openssl x509 -in "$1" -noout -serial 2>/dev/null; }

secret_file() { printf '%s/secrets/%s.%s' "$STATE_DIR" "$1" "$2"; } # <app> <name>

# The host path of a container path: the longest mount destination that prefixes it.
host_path() { # <container> <path>
    docker inspect "$1" 2>/dev/null | pyrun 'import json,sys
best=("","")
for m in json.load(sys.stdin)[0].get("Mounts") or []:
    d=m["Destination"]
    if (sys.argv[1]==d or sys.argv[1].startswith(d.rstrip("/")+"/")) and len(d)>len(best[0]):
        best=(d,m.get("Source",""))
if best[0]:
    print(best[1].rstrip("/")+sys.argv[1][len(best[0].rstrip("/")):])' "$2"
}

# A human (or delegated) answer: sets ANS (y or n) and WHO (`human` or `attested:<who>`). Fails without an answer.
ask() { # <tag> <question>
    local tag="$1" line buf="" chunk rc t0 w tty=0 a
    shift
    ANS="" WHO=""
    { : </dev/tty; } 2>/dev/null && tty=1
    [ "$tty" = 1 ] || [ -n "$ANSWER_FILE" ] || return 1
    [ "$tty" = 1 ] && printf '\n%s (%s) [y/N]: ' "$*" "$tag" >/dev/tty
    t0=$SECONDS
    while [ $((SECONDS - t0)) -lt 900 ]; do
        if [ -n "$ANSWER_FILE" ] && [ -r "$ANSWER_FILE" ] && [ "$ANSWER_FILE" -nt "$TMP/start.mark" ]; then
            line="$(grep -E "^${tag} " "$ANSWER_FILE" 2>/dev/null | tail -n 1)"
            if [ -n "$line" ]; then
                read -r _ a w <<<"$line"
                case "$a" in y | Y | yes) ANS=y ;; *) ANS=n ;; esac
                WHO="attested:$(printf '%s' "${w:-unknown}" | tr -cd 'A-Za-z0-9._@-')"
                break
            fi
        fi
        if [ "$tty" = 1 ]; then
            IFS= read -r -t 5 chunk </dev/tty
            rc=$?
            buf="${buf}${chunk}"
            if [ "$rc" = 0 ]; then
                case "$buf" in y | Y | yes | YES | Yes) ANS=y ;; *) ANS=n ;; esac
                WHO=human
                break
            fi
        else
            sleep 5
        fi
    done
    [ -n "$ANS" ]
}

# --- registry (derived at run time from the installed package; nothing is hard-coded per app) --------

load_registry() {
    local tag a b c d e f g h i raw
    [ -n "$CSPY" ] || return 1
    raw="$("$CSPY" -I -c "$REG_PY" 2>"$TMP/reg.err")" || return 1
    while read -r tag a b c d e f g h i _; do
        case "$tag" in
            APP)
                IDS+=("$a")
                R_EXPO[$a]="$d" R_TOGGLE[$a]="$f" R_ALLOWED[$a]="$g" R_HOST[$a]="$h" R_GROUP[$a]="$c"
                ;;
            ICON) R_ICON[$a]="$b" ;;
            PROBE) MAINP[$a]="$b $c $d $e $f" ;;
            SIDE) SIDEP[$a]="${SIDEP[$a]:-}$b $c $d $e $f $g;" ;;
            VPNPORT) VPNP[$a]="${VPNP[$a]:-}$b:$c " ;;
            CERTMNT) CERTMNT[$a]="$b" ;;
            CERT) CERTP+=("$a $b $c") ;;
        esac
    done <<<"$raw"
    [ "${#IDS[@]}" -gt 0 ] || return 1
    EXPECTED=$((25 + 2 * ${#IDS[@]}))
}

load_settings() {
    local s d
    s="$(cs_api GET /api/settings)" || return 0
    d="$(printf '%s' "$s" | jget paths.values.config_root)"; [ -n "$d" ] && [ "$d" != null ] && CONFIG_ROOT="$d"
    d="$(printf '%s' "$s" | jget media.values.pgid)"
    case "$d" in '' | *[!0-9]*) ;; *) MEDIA_PGID="$d" ;; esac
    d="$(printf '%s' "$s" | jget edge.values.https_port)"
    case "$d" in '' | *[!0-9]*) ;; *) HTTPS_PORT="$d" ;; esac
    d="$(printf '%s' "$s" | jget edge.values.panel_host)"; [ -n "$d" ] && [ "$d" != null ] && PANEL_HOST="$d"
    EDGE_DOMAIN="$(printf '%s' "$s" | jget edge.values.domain)"
}

# --- probes -----------------------------------------------------------------------------------------

probe_host() { # <app> <alias>: the gluetun container when the app is VPN-routed (shared tunnel), else the alias
    local c
    c="$(ns_of "$1")"
    if [ "$c" != "cs-$1" ]; then echo "$c"; else echo "$2"; fi
}

load_vpn_members() { # VPN_MEMBERS from GET /api/vpn `deployed`
    VPN_MEMBERS=""
    VPN_MEMBERS="$(cs_api GET /api/vpn | pyrun 'import json, sys
print(" ".join(json.load(sys.stdin).get("deployed") or []))' 2>/dev/null)"
    info "shared VPN members (GET /api/vpn deployed): ${VPN_MEMBERS:-none}"
}

# A main-container port as the app listens on it: a live shared member's vpn_shared.ports move (ADR-077, the
# product's effective manifest), else the manifest port. Non-members are never mapped.
vpn_port() { # <app> <port>
    local mv
    if [[ " ${VPN_MEMBERS} " == *" $1 "* ]]; then
        for mv in ${VPNP[$1]:-}; do
            [ "${mv%%:*}" = "$2" ] && { echo "${mv#*:}"; return; }
        done
    fi
    echo "$2"
}

# One probe from the pinned busybox on the default network: 0 when it matches. A reason is left in PROBE_MSG.
# busybox wget dials only the first address of a name (IPv6 first on a dual-stack network) and never falls back, so a
# server bound to 0.0.0.0 only looks dead. Real clients fall back, so with no answer the probe retries the name's
# IPv4 once and says so (byparr, run 3). -T 20: byparr's /health solves a test page in a headless browser,
# ~8 s and more under load (run 6).
# shellcheck disable=SC2016 # expanded by the busybox sh, not here
PROBE_WGET='o="$(wget -S -T 20 -O /dev/null "http://$1:$2$3" 2>&1)"; printf "%s\n" "$o"; case "$o" in *HTTP/*) exit 0 ;; esac
a="$(nslookup -type=a "$1" 2>/dev/null | sed -n "s/^Address:[[:space:]]*\([0-9.]*\)$/\1/p" | tail -n 1)"
[ -n "$a" ] || exit 1; echo "probe: ipv4 fallback"; wget -S -T 20 -O /dev/null "http://$a:$2$3" 2>&1'
probe_once() { # <kind> <host> <port> <path> <expect>
    local kind="$1" host="$2" port="$3" path="$4" expect="$5" out code nm="${PROBE_NAME}-$$-${RANDOM}"
    PROBE_MSG=""
    if [ "$kind" = tcp ]; then
        docker run --rm --name "$nm" --network "${PROBE_NET:-$NET}" "$BUSYBOX_IMAGE" nc -z -w 5 "$host" "$port" >/dev/null 2>&1 && return 0
        PROBE_MSG="tcp ${host}:${port} refused"
        return 1
    fi
    [ "$kind" = http ] || { PROBE_MSG="unsupported probe kind ${kind}"; return 1; }
    out="$(docker run --rm --name "$nm" --network "${PROBE_NET:-$NET}" "$BUSYBOX_IMAGE" sh -c "$PROBE_WGET" _ "$host" "$port" "$path" 2>&1)"
    code="$(printf '%s\n' "$out" | sed -n 's/^ *HTTP\/[0-9.]* \([0-9]*\).*/\1/p' | head -n 1)"
    [ -n "$code" ] || { PROBE_MSG="no http answer from ${host}:${port}"; return 1; }
    case "$out" in *"probe: ipv4 fallback"*) info "${host}:${port} answers on IPv4 only (busybox wget does not fall back)" ;; esac
    case ",${expect}," in *",${code},"*) return 0 ;; esac
    case "$code" in
        2??) case ",${expect}," in *",2xx,"*) return 0 ;; esac ;;
        3??) case ",${expect}," in *",3xx,"*) return 0 ;; esac ;;
    esac
    PROBE_MSG="${host}:${port}${path} answered ${code}, want ${expect}"
    return 1
}

# The network a sidecar answers on: the default network when it is attached there, else its own network.
# A VPN-routed app keeps its sidecars on the private cs-<app>-vpn network that only gluetun also joins
# (WP-150), so a probe from the default network can never reach them (1.1.6rc1 run, paperless and trawl).
side_net() { # <alias>
    local nets n
    nets="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "cs-$1" 2>/dev/null)"
    if [ -z "$nets" ] || printf '%s\n' "$nets" | grep -qx "$NET"; then echo "$NET"; return; fi
    for n in $nets; do
        case "$n" in cs-observe | cs-vpn-gluetun | cs-edge) ;; cs-*) echo "$n"; return ;; esac
    done
    printf '%s\n' "$nets" | head -n 1
}

# All probes of one app (the main one, then each sidecar in key order). Failures are named in PROBE_MSG.
probe_app() { # <app>
    local app="$1" alias kind port path expect host key s fails=""
    read -r alias kind port path expect <<<"${MAINP[$app]:-}"
    [ -n "${alias:-}" ] || { PROBE_MSG="no manifest probe"; return 1; }
    host="$(probe_host "$app" "$alias")"
    port="$(vpn_port "$app" "$port")"  # sidecars never join the shared namespace: their probes keep the port
    [ "$path" = "-" ] && path=""
    [ "$expect" = "-" ] && expect="200"
    # the alias resolves only inside the app's own stack network (NETSEG); a VPN member's gluetun sits on core
    PROBE_NET="$(home_net "$app")"
    probe_once "$kind" "$host" "$port" "$path" "$expect" || fails="main (${PROBE_MSG}); "
    PROBE_NET=""
    while IFS= read -r s; do
        [ -n "$s" ] || continue
        read -r key alias kind port path expect <<<"$s"
        [ "$path" = "-" ] && path=""
        [ "$expect" = "-" ] && expect="200"
        PROBE_NET="$(side_net "$alias")"
        probe_once "$kind" "$alias" "$port" "$path" "$expect" || fails="${fails}sidecar ${key} (${PROBE_MSG}); "
        PROBE_NET=""
    done < <(printf '%s' "${SIDEP[$app]:-}" | tr ';' '\n')
    PROBE_MSG="$fails"
    [ -z "$fails" ]
}

app_healthy() { # <id>
    [ "$(cs_api GET "/api/apps/$1" | jx 'bool(d["containers"]) and all(c["state"] == "running" and c["health"] in (None, "", "none", "healthy") for c in d["containers"])' 2>/dev/null)" = True ]
}

wait_healthy() { # <id> [seconds]
    local i
    for i in $(seq 1 $((${2:-300} / 3))); do
        app_healthy "$1" && return 0
        sleep 3
    done
    return 1
}

app_verb() { # <verb> <id>: queues the job through the API and waits; 0 when it succeeded
    local jid st
    jid="$(cs_api POST "/api/apps/$2/$1" | jget job_id)"
    case "$jid" in '' | null | *[!0-9]*) return 1 ;; esac
    st="$(wait_job "$jid")"
    [ "$st" = succeeded ]
}

# --- edge and bridge requests -----------------------------------------------------------------------

edge_req() { # <host> [path]: leaves E_CODE and E_LOC
    local host="$1" path="${2:-/}" port="$HTTPS_PORT" url
    url="https://${host}.${DOMAIN}"
    [ "$port" != 443 ] && url="${url}:${port}"
    E_CODE="$(curl -sS ${CURL_K[@]+"${CURL_K[@]}"} -o /dev/null -D "$TMP/edge.h" -w '%{http_code}' --max-time 15 \
        --resolve "${host}.${DOMAIN}:${port}:127.0.0.1" "${url}${path}" 2>"$TMP/edge.err")"
    E_LOC="$(tr -d '\r' <"$TMP/edge.h" 2>/dev/null | sed -n 's/^[Ll]ocation: *//p' | head -n 1)"
}

to_panel() { case "$E_LOC" in "https://${PANEL_HOST}.${DOMAIN}"*) return 0 ;; *) return 1 ;; esac; }

# servarr APP METHOD PATH [DATAFILE]: the body goes to $TMP/sv.body and stdout; 0 for a 2xx answer.
servarr() {
    local app="$1" m="$2" p="$3" ip port base args
    ip="$(brip "$app")"
    [ -n "$ip" ] || return 1
    case "$app" in
        sonarr) port=8989 base=/api/v3 ;;
        prowlarr) port=9696 base=/api/v1 ;;
        whisparr) port=6969 base=/api/v3 ;;
        *) return 1 ;;
    esac
    args=(-sS --max-time 60 -X "$m" -H "@${TMP}/key.${app}" -H 'Accept: application/json' -o "$TMP/sv.body" -w '%{http_code}')
    if [ -n "${4:-}" ]; then args+=(-H 'Content-Type: application/json' --data-binary "@$4"); fi
    API_CODE="$(curl "${args[@]}" "http://${ip}:${port}${base}${p}" 2>/dev/null)"
    printf '%s' "$API_CODE" >"$TMP/api.code"
    cat "$TMP/sv.body" 2>/dev/null
    case "$API_CODE" in 2??) return 0 ;; *) return 1 ;; esac
}

servarr_key() { # <app>: the 0600 header file from the secrets file
    local f
    f="$(secret_file "$1" api_key)"
    [ -r "$f" ] || return 1
    printf 'X-Api-Key: %s\n' "$(tr -d '\r\n' <"$f")" >"$TMP/key.$1"
}

doctor_json() { "$CS" doctor --json >"$TMP/doctor.json" 2>"$TMP/doctor.err" </dev/null; [ -s "$TMP/doctor.json" ]; }

# --- qbittorrent -----------------------------------------------------------------------------------

qb_login() { # leaves QB_URL and the cookie jar; 0 when logged in
    local ip
    ip="$(brip qbittorrent)"
    [ -n "$ip" ] || return 1
    QB_URL="http://${ip}:8080"
    QB_COOKIE="$TMP/qb.cookies"
    pyrun "$QBLOGIN_PY" "$TMP/qb.login" "$(secret_file qbittorrent webui_username)" "$(secret_file qbittorrent webui_password)" 2>/dev/null || return 1
    local code
    code="$(curl -sS -o "$TMP/qb.login.out" -w '%{http_code}' --max-time 20 -c "$QB_COOKIE" -H "Referer: ${QB_URL}" -H "Origin: ${QB_URL}" \
        --data-binary "@$TMP/qb.login" "${QB_URL}/api/v2/auth/login" 2>/dev/null)"
    # 5.x answers 204 with no body, before 5.0 it was 200 "Ok." (as the qbittorrent hooks accept); the session is the proof
    { [ "$code" = 204 ] || { [ "$code" = 200 ] && grep -q '^Ok' "$TMP/qb.login.out"; }; } || return 1
    [ "$(qb_get_code /api/v2/app/version)" = 200 ]
}

qb_get_code() { curl -sS -o /dev/null -w '%{http_code}' --max-time 20 -b "$QB_COOKIE" -H "Referer: ${QB_URL}" "${QB_URL}$1" 2>/dev/null; }

qb_get() { curl -sS --max-time 30 -b "$QB_COOKIE" -H "Referer: ${QB_URL}" "${QB_URL}$1"; }

# --- check 1: doctor --------------------------------------------------------------------------------

check_1() {
    local n="doctor" reason="" t missing="" ref v want
    for t in curl openssl ss nsenter ip sha256sum docker "$CS" python3 find stat systemctl journalctl timeout grep; do
        command -v "$t" >/dev/null 2>&1 || missing="${missing}${t} "
    done
    [ -z "$missing" ] || reason="${reason}missing tools: ${missing}; "
    for ref in "$BUSYBOX_IMAGE" "$PLAYWRIGHT_IMAGE"; do
        case "$ref" in *@sha256:????????????????????????????????????????????????????????????????) ;; *) reason="${reason}an image constant lacks @sha256; " ;; esac
    done
    [ -n "$DOMAIN" ] || reason="${reason}--domain (or CS_GATE_DOMAIN) is not set; "
    [ -n "$CSPY" ] || reason="${reason}the cs entry point's python was not found; "
    [ -n "$EGRESS_URL" ] || reason="${reason}--egress-url is not set; "
    if [ -n "$reason" ]; then bad 1 "$n" "$reason"; return; fi
    v="$("$CS" --version 2>&1 | head -n 1)"
    want="$("$CSPY" -I -c 'from importlib.metadata import version; print(version("stackhull"))' 2>/dev/null)"
    case "$v" in *"$want"*) ;; *) reason="${reason}cs --version '${v}' lacks the installed package version '${want}'; " ;; esac
    info "cs: ${v}; docker $(docker version --format '{{.Server.Version}}' 2>/dev/null); compose $(docker compose version --short 2>/dev/null)"
    info "helper images: busybox ${BUSYBOX_IMAGE##*@}; playwright ${PLAYWRIGHT_IMAGE##*@}"
    systemctl is-active --quiet "$UNIT" || reason="${reason}${UNIT} is not active; "
    init_api || reason="${reason}the local token is unreadable; "
    wait_health || reason="${reason}/api/health does not answer; "
    if [ -n "$reason" ]; then bad 1 "$n" "$reason"; return; fi
    load_settings
    if [ -n "${EDGE_DOMAIN:-}" ] && [ "$EDGE_DOMAIN" != null ] && [ "${EDGE_DOMAIN,,}" != "${DOMAIN,,}" ]; then
        bad 1 "$n" "--domain differs from the panel's edge domain"
        return
    fi
    load_registry || { bad 1 "$n" "cannot read the bundled registry: $(tail -n 1 "$TMP/reg.err")"; return; }
    wait_idle || { bad 1 "$n" "jobs were still queued or running after 15 minutes"; return; }
    doctor_json || { bad 1 "$n" "cs doctor --json printed nothing"; return; }
    reason="$(reason_of "$(pyrun "$DOC_PY" check1 "$GPU" "$VPN_APP" <"$TMP/doctor.json" 2>&1)")"
    verdict 1 "$n" "$reason"
}

# --- check 2: apps installed (and icons) --------------------------------------------------------------

check_2() {
    local n="apps.installed" reason="" apps id want have unhealthy="" code hdr have_media=0
    blocked 2 "$n" 1 && return
    apps="$(cs_api GET /api/apps)" || { bad 2 "$n" "GET /api/apps failed ($(last_code))"; return; }
    want="$(printf '%s\n' "${IDS[@]}" | sort | tr '\n' ' ')"
    have="$(printf '%s' "$apps" | jx '" ".join(sorted(a["id"] for a in d["apps"] if a["installed"] and a.get("source", "bundled") == "bundled")) + " "')"
    have="$(printf '%s' "$have" | tr ' ' '\n' | sed '/^$/d' | tr '\n' ' ')"
    # a bare host: the media stack is a prerequisite of this gate, not a defect of the product.
    # `builtin` apps (traefik, installed by every setup) do not count — only a non-builtin install does.
    have_media=0
    for id in "${IDS[@]}"; do
        [ "${R_GROUP[$id]}" = builtin ] && continue
        case " ${have} " in *" ${id} "*) have_media=1; break ;; esac
    done
    if [ "$have_media" = 0 ]; then
        skip 2 "$n" "the media stack is not installed on this host (no gate-registry app is installed)"
        return
    fi
    if [ "$want" != "$have" ]; then
        reason="${reason}installed ids differ from the registry: missing [$(comm -23 <(tr ' ' '\n' <<<"$want" | sed '/^$/d') <(tr ' ' '\n' <<<"$have" | sed '/^$/d') | tr '\n' ' ')] extra [$(comm -13 <(tr ' ' '\n' <<<"$want" | sed '/^$/d') <(tr ' ' '\n' <<<"$have" | sed '/^$/d') | tr '\n' ' ')]; "
    fi
    for id in "${IDS[@]}"; do
        [ "$(printf '%s' "$apps" | jx "next((a['state'] for a in d['apps'] if a['id'] == '${id}'), 'absent')")" = running ] || unhealthy="${unhealthy}${id} "
        STATE[$id]=running
    done
    [ -z "$unhealthy" ] || reason="${reason}not running: ${unhealthy}; "
    unhealthy=""
    for id in "${IDS[@]}"; do app_healthy "$id" || unhealthy="${unhealthy}${id} "; done
    [ -z "$unhealthy" ] || reason="${reason}containers not healthy: ${unhealthy}; "
    csx list --json
    [ "$RC" = 0 ] || reason="${reason}cs list --json exited ${RC}; "
    csx status --json
    [ "$RC" = 0 ] || reason="${reason}cs status --json exited ${RC}; "
    # icons: has_icon matches the file, and the icon is served with nosniff and a CSP
    for id in "${IDS[@]}"; do
        have="$(printf '%s' "$apps" | jx "next((a.get('has_icon') for a in d['apps'] if a['id'] == '${id}'), None)")"
        if [ "${R_ICON[$id]:-0}" = 1 ]; then
            [ "$have" = True ] || { reason="${reason}${id} has an icon file but has_icon is ${have}; "; continue; }
            code="$(curl -sS -o /dev/null -D "$TMP/icon.h" -w '%{http_code}' --max-time 15 -H "@${TOKH}" "http://127.0.0.1:${PORT}/api/apps/${id}/icon" 2>/dev/null)"
            hdr="$(tr -d '\r' <"$TMP/icon.h" | tr 'A-Z' 'a-z')"
            [ "$code" = 200 ] || reason="${reason}${id} icon answered ${code}; "
            grep -q '^x-content-type-options: *nosniff' <<<"$hdr" || reason="${reason}${id} icon lacks nosniff; "
            grep -q '^content-security-policy:' <<<"$hdr" || reason="${reason}${id} icon lacks a CSP; "
        else
            [ "$have" = False ] || reason="${reason}${id} has no icon file but has_icon is ${have}; "
        fi
    done
    verdict 2 "$n" "$reason"
}

# --- check 3: digest pins and labels -----------------------------------------------------------------

check_3() {
    local n="apps.digest_labels" reason="" names c img app cnt=0 want custom body shared=""
    blocked 3 "$n" 2 && return
    names="$(docker ps -a --filter label=io.stackhull.managed --format '{{.Names}}' 2>/dev/null)"
    [ -n "$names" ] || { bad 3 "$n" "no managed container found"; return; }
    # a custom app's container passes the label half only when the product records the app installed
    # (never on its own io.stackhull.custom label); the digest-pin half applies to it unchanged
    CUSTOM_IDS=()
    csx custom list --json
    if [ "$RC" != 0 ]; then
        reason="${reason}cs custom list --json exited ${RC}; "
    elif custom="$(pyrun "$CUSTOM_PY" <"$TMP/out" 2>/dev/null)"; then
        read -r -a CUSTOM_IDS <<<"$custom"
    else
        reason="${reason}cs custom list --json printed no readable list; "
    fi
    info "installed custom apps: ${CUSTOM_IDS[*]:-none}"
    # the shared tunnel's container (label vpn, ADR-074; never an installed app) passes the label half only while
    # the product records the tunnel deployed (GET /api/vpn: "deployed" non-empty), never on its label alone
    if body="$(cs_api GET /api/vpn)"; then
        if printf '%s' "$body" | pyrun 'import json, sys
sys.exit(0 if json.load(sys.stdin).get("deployed") else 1)' 2>/dev/null; then shared=vpn; fi
    else
        reason="${reason}GET /api/vpn answered $(last_code); "
    fi
    info "shared VPN tunnel deployed: ${shared:-no}"
    want=" ${IDS[*]} ${CUSTOM_IDS[*]} ${shared} "
    for c in $names; do
        cnt=$((cnt + 1))
        img="$(dinspect "$c" '{{.Config.Image}}')"
        app="$(dinspect "$c" '{{index .Config.Labels "io.stackhull.app"}}')"
        case "$img" in *@sha256:????????????????????????????????????????????????????????????????) ;; *) reason="${reason}${c} image is not digest-pinned; " ;; esac
        case "$want" in *" ${app} "*) ;; *) reason="${reason}${c} label names '${app}', not an installed app; " ;; esac
        info "${c} -> ${img##*@}"
    done
    info "${cnt} managed containers"
    verdict 3 "$n" "$reason"
}

# --- check 4: compose projects -------------------------------------------------------------------------

check_4() {
    local n="apps.projects" reason="" ls id
    blocked 4 "$n" 2 && return
    ls="$(docker compose ls -a --format json 2>/dev/null | pyrun 'import json,sys
print(" ".join(sorted(p["Name"] for p in json.load(sys.stdin))))')"
    for id in "${IDS[@]}"; do
        case " $ls " in *" cs-${id} "*) ;; *) reason="${reason}no compose project cs-${id}; " ;; esac
    done
    case " $ls " in *" stackhull "*) reason="${reason}a compose project named stackhull exists; " ;; esac
    info "compose projects: ${ls}"
    verdict 4 "$n" "$reason"
}

# --- check 5: manifest probes on the real images -----------------------------------------------------

probe_app_settled() { # <app>: up to 3 tries 15 s apart (run 4: byparr, a single-worker app, missed one -T 5 probe)
    local try
    for try in 1 2 3; do
        probe_app "$1" && return 0
        [ "$try" = 3 ] || { info "probe.${1} try ${try}: ${PROBE_MSG}; retrying in 15 s"; sleep 15; }
    done
    return 1
}

check_5() {
    local id nm failed=0 passed=0 skipped=0
    for id in "${IDS[@]}"; do
        nm="probe.${id}"
        if [ "${RES[2]:-}" != ok ] || [ "${STATE[$id]:-absent}" != running ]; then
            skip 5 "$nm" "skipped: ${id} is not installed and running (see check 2)"
            skipped=$((skipped + 1))
            continue
        fi
        if probe_app_settled "$id"; then
            PROBE_OK[$id]=1
            ok 5 "$nm"
            passed=$((passed + 1))
        else
            PROBE_OK[$id]=0
            bad 5 "$nm" "$PROBE_MSG" || true
            failed=$((failed + 1))
        fi
    done
    if [ "$failed" != 0 ]; then RES[5]=fail; elif [ "$passed" = 0 ] && [ "$skipped" != 0 ]; then RES[5]=skip; else RES[5]=ok; fi
}

# --- check 6: the probes fail while the app is stopped ------------------------------------------------

check_6() {
    local id nm failed=0 passed=0 skipped=0 reason
    for id in "${IDS[@]}"; do
        nm="probe_down.${id}"
        if [ "${PROBE_OK[$id]:-0}" != 1 ]; then
            skip 6 "$nm" "skipped: probe.${id} did not run or did not pass (see check 5)"
            skipped=$((skipped + 1))
            continue
        fi
        reason=""
        printf '%s\n' "$id" >"$GATE_HOME/app.stopped"
        if ! app_verb stop "$id"; then
            reason="the stop job did not succeed"
        elif probe_app "$id"; then
            reason="the probe still passes while the app is stopped (a vacuous probe)"
        fi
        if ! app_verb start "$id"; then
            reason="${reason}; the start job did not succeed"
        elif ! wait_healthy "$id" 300; then
            reason="${reason}; the app is not healthy again 5 minutes after start"
        else
            rm -f -- "$GATE_HOME/app.stopped"
        fi
        reason="${reason#; }"
        if [ -z "$reason" ]; then ok 6 "$nm"; passed=$((passed + 1)); else bad 6 "$nm" "$reason" || true; failed=$((failed + 1)); fi
    done
    if [ "$failed" != 0 ]; then RES[6]=fail; elif [ "$passed" = 0 ] && [ "$skipped" != 0 ]; then RES[6]=skip; else RES[6]=ok; fi
    wait_idle || true # stop/start re-reconciles the links of its neighbours
}

# --- check 7: edge routes --------------------------------------------------------------------------------

check_7() {
    local n="edge.routes" reason="" id host mode cnt=0 page asset
    blocked 7 "$n" 2 && return
    while read -r id expo mode; do
        [ "$expo" = domain ] || continue
        host="${R_HOST[$id]:-$id}"
        edge_req "$host" /
        cnt=$((cnt + 1))
        case "$E_CODE" in
            404 | 5?? | 000) reason="${reason}${id} answered ${E_CODE}; "; continue ;;
        esac
        case "$mode" in
            sso)
                case "$E_CODE" in 30?) to_panel || reason="${reason}${id} redirects, but not to the panel login; " ;; *) reason="${reason}${id} (sso) answered ${E_CODE}, want a redirect to the panel; " ;; esac
                ;;
            *)
                case "$E_CODE" in 200 | 30? | 401) ;; *) reason="${reason}${id} (${mode}) answered ${E_CODE}; " ;; esac
                ;;
        esac
    done < <("$PY3" -I -c "$DB_PY" "$STATE_DIR" modes)
    info "${cnt} domain apps checked at the edge"
    # heimdall's unstyled page (M2): the asset URLs seen from the bridge, and one asset through the edge
    host="$(brip heimdall)"
    if [ -n "$host" ]; then
        page="$(curl -sS --max-time 15 "http://${host}/" 2>/dev/null)"
        info "heimdall page: $(printf '%s' "$page" | grep -o -E '(src|href)="http://[^"]+"' | wc -l) absolute http:// asset URLs"
        asset="$(printf '%s' "$page" | grep -o -E '(src|href)="[^"]*\.(css|js)[^"]*"' | head -n 1 | sed -E 's/^(src|href)="//; s/"$//')"
        if [ -n "$asset" ]; then
            case "$asset" in http://* | https://*) asset="/${asset#*://*/}" ;; /*) ;; *) asset="/${asset}" ;; esac
            info "heimdall asset ${asset%%\?*}: bridge $(curl -sS -o /dev/null -w '%{http_code} %{content_type}' --max-time 10 "http://${host}${asset}" 2>/dev/null)"
            edge_req heimdall "$asset"
            info "heimdall asset through the edge: ${E_CODE} (a redirect is the panel login; the asset needs a session)"
        fi
    fi
    verdict 7 "$n" "$reason"
}

# --- check 8: links ---------------------------------------------------------------------------------------

check_8() {
    local n="links.matrix" reason="" out cdb f pw_f api_f res
    blocked 8 "$n" 2 && return
    csx links list --json
    [ "$RC" = 0 ] || { bad 8 "$n" "cs links list --json exited ${RC}"; return; }
    out="$(pyrun "$LINKS_PY" list "$([ "$SINK_APP" = none ] && echo "" || echo "$SINK_APP")" <"$TMP/out" 2>&1)"
    res="$(printf '%s\n' "$out" | sed -n 's/^UPL //p' | head -n 1)"
    reason="$(reason_of "$(printf '%s\n' "$out" | grep -v '^UPL ')")"
    if [ "$SINK_APP" = none ]; then
        info "no private sink app configured (--sink-app, or M4_SINK_APP); its credential cross-check is skipped"
    else
        # the sink's qbittorrent credentials, compared in memory from a read-only copy of its config.db
        cdb="$(find "$CONFIG_ROOT" -maxdepth 4 -path '*/databases/config.db' -ipath "*${SINK_APP}*" 2>/dev/null | head -n 1)"
        pw_f="$(secret_file qbittorrent webui_password)"
        api_f="$(secret_file "$SINK_APP" api_key)"
        [ -r "$api_f" ] || { : >"$TMP/empty"; api_f="$TMP/empty"; }
        if [ -z "$cdb" ]; then
            reason="${reason}the sink app's databases/config.db was not found; "
        elif [ ! -r "$pw_f" ]; then
            reason="${reason}qbittorrent's webui_password secret is unreadable; "
        else
            cp -- "$cdb" "$TMP/up.config.db" && [ -f "${cdb}-wal" ] && cp -- "${cdb}-wal" "$TMP/up.config.db-wal"
            mkdir -p "$TMP/upl" && cp -- "$TMP/up.config.db" "$TMP/upl/config.db"
            out="$(pyrun "$UPL_PY" "$TMP/upl" "$pw_f" "$api_f" 2>&1)"
            info "${SINK_APP} link status: ${res:-none}; password comparison: $(printf '%s\n' "$out" | sed -n 's/^PW //p'); api key comparison: $(printf '%s\n' "$out" | sed -n 's/^API //p'); keys: $(printf '%s\n' "$out" | sed -n 's/^KEYS //p')"
            grep -q '^PW match$' <<<"$out" || reason="${reason}the ${SINK_APP}/qbittorrent password comparison is not a match (link ${res:-none}); "
        fi
    fi
    info "autobrr, profilarr and every other link are covered by the matrix above; their upstream form fields are not observable here"
    verdict 8 "$n" "$reason"
}

# --- check 9: a second sync writes nothing -----------------------------------------------------------

snap_state() { # <out file>: StartedAt of every managed container and the hash of every rendered file
    {
        docker ps -a --filter label=io.stackhull.managed --format '{{.Names}}' | sort | while read -r c; do
            printf 'started %s %s\n' "$c" "$(dinspect "$c" '{{.State.StartedAt}}')"
        done
        (cd "$STATE_DIR/stacks" 2>/dev/null && find . -path '*/files/*' -type f -print0 | sort -z | xargs -0 -r sha256sum)
    } >"$1"
}

check_9() {
    local n="links.resync_zero_write" reason="" out w crossf
    blocked 9 "$n" 8 && return
    wait_idle || { bad 9 "$n" "jobs still running before the sync"; return; }
    crossf="$(host_path cs-crossseed /config/config.js 2>/dev/null)"
    [ -n "$crossf" ] && [ -r "$crossf" ] && CROSS_OUT_BEFORE="$("$PY3" -I -c "$CROSS_PY" "$crossf" 2>/dev/null | sed -n 's/^OUT //p')"
    snap_state "$TMP/snap.before"
    csx links sync --json
    cp "$TMP/out" "$TMP/sync.json"
    snap_state "$TMP/snap.after"
    out="$(pyrun "$LINKS_PY" sync <"$TMP/sync.json" 2>&1)"
    # The sync exits 1 while any auto link is not ok, so LINKS section 8 checklists alone give 1 (run 6):
    # rc 1 passes only when LINKS_PY finds no BAD link and the JSON parsed (it printed WRITES).
    case "$RC" in
        0) ;;
        1) grep -q "^WRITES " <<<"$out" && ! grep -q "^BAD" <<<"$out" ||
            { bad 9 "$n" "cs links sync --json exited 1: $(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"; return; } ;;
        *) bad 9 "$n" "cs links sync --json exited ${RC}"; return ;;
    esac
    w="$(printf '%s\n' "$out" | sed -n 's/^WRITES //p')"
    [ "$w" = 0 ] || reason="${reason}the sync reported ${w:-?} writes, want 0; "
    cmp -s "$TMP/snap.before" "$TMP/snap.after" || reason="${reason}a StartedAt or a rendered-file hash changed: $(diff "$TMP/snap.before" "$TMP/snap.after" | grep -c '^[<>]') lines differ; "
    info "state snapshot lines: $(wc -l <"$TMP/snap.before")"
    verdict 9 "$n" "$reason"
}

# --- check 10: crossseed -------------------------------------------------------------------------------------

check_10() {
    local n="crossseed.links" reason="" cf out indexers mnt rw ld
    blocked 10 "$n" 8 && return
    cf="$(host_path cs-crossseed /config/config.js 2>/dev/null)"
    [ -n "$cf" ] && [ -r "$cf" ] || { bad 10 "$n" "crossseed's config.js was not found"; return; }
    out="$("$PY3" -I -c "$CROSS_PY" "$cf" 2>&1)"
    printf '%s\n' "$out" | grep '^BAD' | sed 's/^BAD /     /' >&2
    grep -q '^BAD' <<<"$out" && reason="${reason}$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | tr '\n' ';')"
    info "crossseed: $(printf '%s\n' "$out" | grep -E '^(COUNTS|ACTION|LINKTYPE|TORRENTDIR|USECLIENT|APIKEY) ' | tr '\n' ' ')"
    local tc sn rd tz
    tc="$(printf '%s\n' "$out" | sed -n 's/^COUNTS .*torrentClients=\([0-9]*\).*/\1/p')"
    sn="$(printf '%s\n' "$out" | sed -n 's/^COUNTS .*sonarr=\([0-9]*\).*/\1/p')"
    rd="$(printf '%s\n' "$out" | sed -n 's/^COUNTS .*radarr=\([0-9]*\).*/\1/p')"
    tz="$(printf '%s\n' "$out" | sed -n 's/^COUNTS .*torznab=\([0-9]*\).*/\1/p')"
    [ "${tc:-0}" -ge 1 ] || reason="${reason}no torrentClients entry; "
    # ADR-054: with qBittorrent linked, crossseed reads torrents through the client, never the BT_backup dir
    if [ "${tc:-0}" -ge 1 ]; then
        [ "$(printf '%s\n' "$out" | sed -n 's/^USECLIENT //p')" = true ] || reason="${reason}useClientTorrents is not true with a client linked; "
        [ "$(printf '%s\n' "$out" | sed -n 's/^TORRENTDIR //p')" = null ] || reason="${reason}torrentDir is not null with a client linked; "
    fi
    [ "${sn:-0}" -ge 1 ] || reason="${reason}no sonarr entry; "
    [ "${rd:-0}" -ge 1 ] || reason="${reason}no radarr entry; "
    if servarr_key prowlarr && indexers="$(servarr prowlarr GET /indexer | jx 'sum(1 for i in d if i.get("enable") and i.get("protocol") == "torrent")')"; then
        info "enabled prowlarr torrent indexers: ${indexers}; torznab entries: ${tz:-0}"
        [ "${tz:-0}" -eq "$indexers" ] || reason="${reason}torznab entries (${tz:-0}) differ from the enabled prowlarr torrent indexers (${indexers}); "
        [ "$indexers" -ge 1 ] || info "no enabled prowlarr torrent indexer (the human's test indexer is missing)"
    else
        reason="${reason}prowlarr's indexer list could not be read; "
    fi
    ld="$(printf '%s\n' "$out" | sed -n 's/^LINKDIRS //p')"
    case "$(printf '%s\n' "$out" | sed -n 's/^ACTION //p')" in
        inject) [ "$ld" != null ] && [ -n "$ld" ] || reason="${reason}action is inject but linkDirs is not set; " ;;
    esac
    mnt="$(docker inspect cs-crossseed 2>/dev/null | pyrun 'import json,sys
for m in json.load(sys.stdin)[0].get("Mounts") or []:
    if "BT_backup" in m["Destination"]:
        print(m["Destination"], m["RW"])')"
    if [ -n "$mnt" ]; then
        rw="${mnt##* }"
        [ "$rw" = False ] || reason="${reason}the BT_backup mount is read-write; "
        info "BT_backup mount: ${mnt}"
    else
        info "crossseed has no BT_backup mount (the form without it)"
    fi
    local now
    now="$("$PY3" -I -c "$CROSS_PY" "$cf" 2>/dev/null | sed -n 's/^OUT //p')"
    info "config.js outside the managed block, sha256 before the sync ${CROSS_OUT_BEFORE:-unknown}, now ${now}"
    [ -z "$CROSS_OUT_BEFORE" ] || [ "$CROSS_OUT_BEFORE" = "$now" ] || reason="${reason}the user part of config.js changed during the resync; "
    csx links list crossseed --json
    [ "$RC" = 0 ] || reason="${reason}cs links list crossseed --json exited ${RC}; "
    reason="${reason}$(reason_of "$(pyrun "$LINKS_PY" list <"$TMP/out" 2>&1 | grep -v '^UPL ')")"
    info "crossseed log lines matching error since the gate started: $(docker logs --since "$GATE_START_ISO" cs-crossseed 2>&1 | grep -c -i -E 'error|exception')"
    verdict 10 "$n" "$reason"
}

# --- check 11: qbittorrent webhooks ---------------------------------------------------------------------

start_listener() { # binds the gateway of qBittorrent's home network; the log is $TMP/announce.log
    local gw net
    net="$(home_net qbittorrent)"
    gw="$(docker network inspect "$net" 2>/dev/null | pyrun 'import json,sys
for n in json.load(sys.stdin):
    for c in (n.get("IPAM") or {}).get("Config") or []:
        if ":" not in c["Subnet"] and c.get("Gateway"):
            print(c["Gateway"]); sys.exit(0)')"
    [ -n "$gw" ] || return 1
    LISTEN_GW="$gw"
    : >"$TMP/announce.log"
    "$PY3" -I -c "$LISTEN_PY" "$gw" "$LISTEN_PORT" "$TMP/announce.log" >/dev/null 2>"$TMP/listener.err" &
    LISTENER_PID=$!
    sleep 1
    kill -0 "$LISTENER_PID" 2>/dev/null
}

check_11() {
    local n="qbit.webhooks" reason="" save host_dir ts t0 i cs_n up_n prog hash probe="cs-gate-probe"
    blocked 11 "$n" 8 && return
    qb_login || { bad 11 "$n" "cannot log in to qBittorrent with the harvested credentials"; return; }
    start_listener || { bad 11 "$n" "cannot start the tracker listener on the bridge gateway: $(tail -n 1 "$TMP/listener.err")"; return; }
    save="$(qb_get /api/v2/app/preferences | jget save_path)"
    [ -n "$save" ] && [ "$save" != null ] || { bad 11 "$n" "qBittorrent's save_path is unknown"; return; }
    save="${save%/}/${GATE_TORRENT_DIR}"
    host_dir="$(host_path cs-qbittorrent "$save")"
    [ -n "$host_dir" ] || { bad 11 "$n" "qBittorrent's save path has no host mount"; return; }
    mkdir -p "$host_dir" && chmod 777 "$host_dir"
    printf '%s\n' "$host_dir" >"$GATE_HOME/gate.dir"
    hash="$("$PY3" -I -c "$TORRENT_PY" "$host_dir" "http://${LISTEN_GW}:${LISTEN_PORT}/announce" "$TMP/gate.torrent")" ||
        { bad 11 "$n" "cannot build the gate torrent"; return; }
    GATE_HASH="$hash"; printf '%s\n' "$hash" >"$GATE_HOME/gate.hash"
    info "gate torrent hash ${GATE_HASH}"
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    cs_n=0 up_n=0
    # A category, so that the real autorun reaches every sink app (ext_webhooks.sh skips one for an empty category, WP-47).
    # qBittorrent creates the category on add; autoTMM=false keeps the explicit savepath although the
    # qbittorrent hooks turn automatic torrent management on.
    [ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -b "$QB_COOKIE" -H "Referer: ${QB_URL}" \
        -F "torrents=@${TMP}/gate.torrent" -F "savepath=${save}" -F "category=${probe}" -F "autoTMM=false" \
        -F "paused=false" "${QB_URL}/api/v2/torrents/add" 2>/dev/null)" = 200 ] ||
        { bad 11 "$n" "qBittorrent refused the gate torrent"; return; }
    t0=$SECONDS
    prog=""
    while [ $((SECONDS - t0)) -lt 180 ]; do
        prog="$(qb_get "/api/v2/torrents/info?hashes=${GATE_HASH}" | pyrun "$QBT_PY" progress)"
        [ "$prog" = 1 ] || [ "$prog" = 1.0 ] && break
        sleep 3
    done
    case "$prog" in 1 | 1.0) ;; *) reason="${reason}the gate torrent did not complete (progress ${prog}); " ;; esac
    # The torrent's category (the probe) and its own %F %N %T %Z, for the no-category run further down
    local meta=()
    mapfile -t meta < <(qb_get "/api/v2/torrents/info?hashes=${GATE_HASH}" | pyrun 'import json,sys
r=(json.load(sys.stdin) or [{}])[0]
for k in ("category","content_path","name","tracker","total_size"): print(r.get(k,""))' 2>/dev/null)
    info "gate torrent category: ${meta[0]:-none} (added with ${probe})"
    [ "${meta[0]:-}" = "$probe" ] || reason="${reason}the gate torrent is not in the ${probe} category; "
    # crossseed logs the infoHash cut to 8 characters (run 6). The sink app never logs the hash: its access
    # log shows the POST. Run 6 added the torrent without a category and the sink answered 400; WP-47's guard
    # now skips the sink for that, so the torrent carries the probe category, which is not one of the sink's
    # enabled categories: the sink checks the key first (a bad key is 401), then answers 400 "Category not
    # accepted" -- delivered and authenticated, and it never starts an upload.
    local ups="" sink_c="cs-${SINK_APP}"
    [ "$SINK_APP" = none ] && sink_c=""
    for i in $(seq 1 40); do
        cs_n="$(docker logs --since "$ts" cs-crossseed 2>&1 | grep -c -i "${GATE_HASH:0:8}")"
        if [ -n "$sink_c" ]; then
            ups="$(docker logs --since "$ts" "$sink_c" 2>&1 | sed -n 's/.*"POST \/api\/webhook HTTP[^"]*" \([0-9]*\).*/\1/p' | tr '\n' ' ')"
            up_n="$(printf '%s\n' $ups | grep -c -E '^(200|202|400)$')"
            [ "$cs_n" -ge 1 ] && [ -n "$ups" ] && break
        else
            [ "$cs_n" -ge 1 ] && break
        fi
        sleep 3
    done
    info "category ${probe} (autorun): crossseed log lines naming the gate hash: ${cs_n}; sink POST /api/webhook statuses: ${ups:-none}"
    [ "$cs_n" -ge 1 ] || reason="${reason}crossseed's log shows no webhook for the gate torrent; "
    [ "$SINK_APP" = none ] || [ "${up_n:-0}" -ge 1 ] || reason="${reason}the sink got no authenticated webhook (statuses: ${ups:-none}); "
    local failed
    failed="$(docker logs --since "$ts" cs-qbittorrent 2>&1 | sed -n 's/.*cs-webhook: \([a-z0-9-]*\) failed.*/\1/p' | sort -u)"
    # the sink's expected 400 for the probe category makes ext_webhooks.sh report it as failed
    [ "$SINK_APP" != none ] && [ "${up_n:-0}" -ge 1 ] && failed="$(printf '%s\n' "$failed" | grep -vx "$SINK_APP")"
    [ -z "$failed" ] || reason="${reason}ext_webhooks.sh reported a failed sink: $(printf '%s\n' "$failed" | tr '\n' ' '); "
    # No category (WP-47): the rendered script, run in its own container with its own webhooks.env, the gate
    # torrent's values and an empty <L>. Only its skip/failed lines and the sinks' logs are read, never a key.
    local ts2 rc skip_n fails up2 cs2=0
    ts2="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
    docker exec cs-qbittorrent /scripts/ext_webhooks.sh "${meta[1]:-}" "" "${meta[2]:-}" "${meta[3]:-}" "$GATE_HASH" \
        "${meta[4]:-}" >/dev/null 2>"$TMP/nocat.err"
    rc=$?
    skip_n="$(grep -c -F -x "cs-webhook: ${SINK_APP} skipped (no category)" "$TMP/nocat.err" 2>/dev/null)"
    fails="$(sed -n 's/^cs-webhook: \([a-z0-9-]*\) failed$/\1/p' "$TMP/nocat.err" 2>/dev/null | tr '\n' ' ')"
    for i in $(seq 1 20); do # crossseed answers an already-known hash again and logs it again
        cs2="$(docker logs --since "$ts2" cs-crossseed 2>&1 | grep -c -i "${GATE_HASH:0:8}")"
        [ "$cs2" -ge 1 ] && break
        sleep 3
    done
    up2=0
    [ "$SINK_APP" = none ] || up2="$(docker logs --since "$ts2" "cs-${SINK_APP}" 2>&1 | grep -c 'POST /api/webhook')"
    info "no category (docker exec, empty <L>): exit ${rc}; sink skip lines: ${skip_n:-0}; failed sinks: ${fails:-none}; new sink POST /api/webhook: ${up2:-?}; crossseed log lines naming the gate hash: ${cs2}"
    [ "$rc" = 0 ] || reason="${reason}the no-category run of ext_webhooks.sh exited ${rc}; "
    [ "$SINK_APP" = none ] || [ "${skip_n:-0}" -ge 1 ] || reason="${reason}ext_webhooks.sh did not skip the sink for an empty category; "
    [ -z "$fails" ] || reason="${reason}ext_webhooks.sh reported a failed sink for an empty category: ${fails}; "
    [ "$SINK_APP" = none ] || [ "$up2" = 0 ] || reason="${reason}the sink got a webhook for an empty category (${up2:-?} POSTs); "
    [ "$cs2" -ge 1 ] || reason="${reason}crossseed's log shows no webhook for the no-category run; "
    local pr
    pr="$(qb_get /api/v2/app/preferences | pyrun 'import json,sys
p=json.load(sys.stdin); print(p.get("autorun_enabled"), "/scripts/" in (p.get("autorun_program") or ""))')"
    info "qbittorrent autorun enabled / runs /scripts: ${pr}"
    [ "$pr" = "True True" ] || reason="${reason}the autorun preference is not set to the managed script; "
    verdict 11 "$n" "$reason"
}

# --- check 12: R6, the announce request ---------------------------------------------------------------

check_12() {
    local n="r6.capture" line v6
    blocked 12 "$n" 11 && return
    line="$(grep -i "hash=${GATE_HASH}\$" "$TMP/announce.log" 2>/dev/null | head -n 1)"
    if [ -z "$line" ]; then
        bad 12 "$n" "the listener saw no announce for the gate torrent (qBittorrent did not reach ${LISTEN_GW}:${LISTEN_PORT})"
        return
    fi
    v6="$(printf '%s' "$line" | sed -n 's/^ANNOUNCE ipv6=\([^ ]*\) .*/\1/p')"
    info "announce ipv6= parameter: ${v6} (a documentation-prefix value means: the announce address needs a follow-up decision)"
    ok 12 "$n (ipv6=${v6})"
}

# --- VPN helpers ------------------------------------------------------------------------------------------

EG_HOST="" EG_PORT="" EG_IP4="" EG_IP6=""

resolve_egress() { # splits --egress-url and resolves each family on the host, so the app's netns needs no DNS
    local hp
    hp="$(pyrun 'import sys
from urllib.parse import urlsplit
u = urlsplit(sys.argv[1])
print(u.hostname or "", u.port or (443 if u.scheme == "https" else 80))' "$EGRESS_URL")"
    EG_HOST="${hp% *}" EG_PORT="${hp#* }"
    [ -n "$EG_HOST" ] || return 1
    EG_IP4="$(getent ahostsv4 "$EG_HOST" 2>/dev/null | awk 'NR==1{print $1}')"
    EG_IP6="$(getent ahostsv6 "$EG_HOST" 2>/dev/null | awk 'NR==1{print $1}')"
}

# The egress answer of the app's own network namespace (it shares gluetun's); empty when nothing came back.
vpn_get() { # <4|6>
    local pid ip
    pid="$(dinspect "cs-${VPN_APP}" '{{.State.Pid}}')"
    case "$pid" in '' | 0 | *[!0-9]*) return 1 ;; esac
    if [ "$1" = 4 ]; then ip="$EG_IP4"; else ip="$EG_IP6"; fi
    [ -n "$ip" ] || return 1
    nsenter -t "$pid" -n timeout 20 curl -sS "-$1" -m 12 --resolve "${EG_HOST}:${EG_PORT}:${ip}" "$EGRESS_URL" 2>/dev/null | tr -d '[:space:]'
}

host_get() { # <4|6>
    local ip
    if [ "$1" = 4 ]; then ip="$EG_IP4"; else ip="$EG_IP6"; fi
    [ -n "$ip" ] || return 1
    timeout 20 curl -sS "-$1" -m 12 --resolve "${EG_HOST}:${EG_PORT}:${ip}" "$EGRESS_URL" 2>/dev/null | tr -d '[:space:]'
}

# Each family's outcome as `differs`, `same`, `blocked` or `n/a`, never a value.
family_state() { # <4|6>
    local h v ip
    if [ "$1" = 4 ]; then ip="$EG_IP4"; else ip="$EG_IP6"; fi
    [ -n "$ip" ] || { echo "n/a"; return; }
    v="$(vpn_get "$1")"
    [ -n "$v" ] || { echo blocked; return; }
    h="$(host_get "$1")"
    if [ "$v" = "$h" ]; then echo same; else echo differs; fi
}

dns_fails() { # the external lookup from the app's namespace must fail
    ! docker run --rm --network "container:cs-${VPN_APP}" "$BUSYBOX_IMAGE" nslookup -timeout=5 example.org >/dev/null 2>&1
}

have_vpn_app() { # the shared gluetun exists and cs-vpn was last rendered with the app
    docker inspect "$GLUETUN_C" >/dev/null 2>&1 || return 1
    cs_api GET /api/vpn | pyrun 'import json, sys
sys.exit(0 if sys.argv[1] in (json.load(sys.stdin).get("deployed") or []) else 1)' "$VPN_APP"
}

# The stored group is an IPv4-only tunnel (an OpenVPN tunnel counts as one): the rule of ADR-064.
vpn_ipv4_only() { # the shared tunnel's settings (GET /api/vpn)
    cs_api GET /api/vpn | pyrun 'import json, sys
g = json.load(sys.stdin).get("options") or {}
if g.get("type") == "wireguard" and any(":" in a for a in g.get("wireguard_addresses") or []):
    sys.exit(1)'
}

# The sidecar's IPv6 off switch, read in its own network namespace (ADR-064).
ipv6_off() {
    local gpid
    gpid="$(dinspect "$GLUETUN_C" '{{.State.Pid}}')"
    case "$gpid" in '' | 0 | *[!0-9]*) return 1 ;; esac
    [ "$(nsenter -t "$gpid" -n cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null | tr -d '[:space:]')" = 1 ]
}

# The IPv6-off reason fragment for an IPv4-only tunnel ("" when it holds or the tunnel is dual-stack).
ipv6_reason() {
    vpn_ipv4_only || return 0
    ipv6_off && return 0
    printf 'the sidecar namespace does not have net.ipv6.conf.all.disable_ipv6=1; '
}

# --- check 13: VPN egress ---------------------------------------------------------------------------------

check_13() {
    local n="vpn.egress" reason="" s4 s6
    no_vpn 13 "$n" && return
    blocked 13 "$n" 2 && return
    # a configured VPN (--vpn-app names one) whose member was not rendered means the join failed: a
    # product defect, not a host precondition (a host without a VPN skips above via no_vpn)
    have_vpn_app || { bad 13 "$n" "${GLUETUN_C} does not exist or was not rendered with ${VPN_APP} (did it join the shared VPN?)"; return; }
    docker inspect "cs-${VPN_APP}-gluetun" >/dev/null 2>&1 && reason="${reason}cs-${VPN_APP}-gluetun still exists after the join; "
    resolve_egress || { bad 13 "$n" "cannot read --egress-url"; return; }
    s4="$(family_state 4)"
    s6="$(family_state 6)"
    info "egress through ${VPN_APP}: v4 ${s4}, v6 ${s6}"
    if [ "$PROOF_FAM" = 6 ]; then  # --tunnel-v4-shares-host: v4 exits the host's own address by design
        info "v4 egress is not judged (--tunnel-v4-shares-host); v6 must differ"
        vpn_ipv4_only && reason="${reason}--tunnel-v4-shares-host needs a dual-stack tunnel, but it is IPv4-only; "
        [ "$s6" = differs ] || reason="${reason}the app's v6 egress is ${s6}, want differs; "
    else
        [ "$s4" = differs ] || reason="${reason}the app's v4 egress is ${s4}, want differs; "
    fi
    if vpn_ipv4_only; then  # IPv6 is switched off in the namespace, so a v6 answer can only be a leak
        case "$s6" in blocked | n/a) ;; *) reason="${reason}the app's v6 egress is ${s6} on an IPv4-only tunnel, want blocked; " ;; esac
    else
        case "$s6" in differs | blocked | n/a) ;; *) reason="${reason}the app's v6 egress is ${s6} (a leak), want differs or blocked; " ;; esac
    fi
    reason="${reason}$(ipv6_reason)"
    verdict 13 "$n" "$reason"
}

# --- check 14: tunnel down ---------------------------------------------------------------------------------

check_14() {
    local n="vpn.killswitch.tunnel" reason="" gpid code s4 s6 i back=0
    no_vpn 14 "$n" && return
    blocked 14 "$n" 13 && return
    gpid="$(dinspect "$GLUETUN_C" '{{.State.Pid}}')"
    case "$gpid" in '' | 0 | *[!0-9]*) bad 14 "$n" "gluetun is not running"; return ;; esac
    flag_set tunnel.down
    code="$(nsenter -t "$gpid" -n "$PY3" -I -c "$CTL_PY" PUT "$GLUETUN_STATUS_PATH" '{"status":"stopped"}' "$(gluetun_ctl "$GLUETUN_C")" 2>/dev/null)"
    info "gluetun control server, stop: ${code}"
    if [ "$code" != 200 ]; then
        flag_clear tunnel.down
        bad 14 "$n" "the control server answered '${code}' to the stop request"
        return
    fi
    sleep 10
    s4="$(family_state 4)"
    s6="$(family_state 6)"
    info "with the tunnel down: v4 ${s4}, v6 ${s6}"
    [ "$s4" = blocked ] || reason="${reason}v4 egress is ${s4} with the tunnel down; "
    case "$s6" in blocked | n/a) ;; *) reason="${reason}v6 egress is ${s6} with the tunnel down; " ;; esac
    dns_fails || reason="${reason}an external name still resolved with the tunnel down; "
    code="$(nsenter -t "$gpid" -n "$PY3" -I -c "$CTL_PY" PUT "$GLUETUN_STATUS_PATH" '{"status":"running"}' "$(gluetun_ctl "$GLUETUN_C")" 2>/dev/null)"
    info "gluetun control server, start: ${code}"
    [ "$code" = 200 ] || reason="${reason}the control server answered '${code}' to the start request; "
    for i in $(seq 1 60); do
        sleep 3
        s4="$(family_state "$PROOF_FAM")"
        if [ "$s4" = differs ]; then back=1; break; fi
    done
    if [ "$back" = 1 ]; then flag_clear tunnel.down; else reason="${reason}egress did not return within 3 minutes of the tunnel start; "; fi
    reason="${reason}$(ipv6_reason)"
    verdict 14 "$n" "$reason"
}

vpn_redeploy() { # queues vpn.redeploy and waits; 0 when it succeeded
    local jid
    jid="$(cs_api POST /api/vpn/redeploy | jget job_id)"
    case "$jid" in '' | null | *[!0-9]*) return 1 ;; esac
    [ "$(wait_job "$jid")" = succeeded ]
}

# --- check 15: gluetun down --------------------------------------------------------------------------------

check_15() {
    local n="vpn.killswitch.gluetun" reason="" s4 s6
    no_vpn 15 "$n" && return
    blocked 15 "$n" 13 && return
    flag_set gluetun.down
    docker stop "$GLUETUN_C" >/dev/null 2>&1 || { bad 15 "$n" "docker stop ${GLUETUN_C} failed"; return; }
    sleep 5
    s4="$(family_state 4)"
    s6="$(family_state 6)"
    info "with gluetun stopped: v4 ${s4}, v6 ${s6}"
    [ "$s4" = blocked ] || reason="${reason}v4 egress is ${s4} with gluetun down; "
    case "$s6" in blocked | n/a) ;; *) reason="${reason}v6 egress is ${s6} with gluetun down; " ;; esac
    # the tunnel's own job: it brings cs-vpn up and restarts every member
    if vpn_redeploy; then flag_clear gluetun.down; else reason="${reason}the vpn.redeploy job did not succeed; "; fi
    wait_healthy "$VPN_APP" 300 || reason="${reason}${VPN_APP} is not healthy 5 minutes after the restart; "
    doctor_json && reason="${reason}$(reason_of "$(pyrun "$DOC_PY" row vpn.namespace_stale absent <"$TMP/doctor.json" 2>&1)")"
    reason="${reason}$(ipv6_reason)"
    verdict 15 "$n" "$reason"
}

# --- check 16: restore --------------------------------------------------------------------------------------

check_16() {
    local n="vpn.restore" reason="" mode
    no_vpn 16 "$n" && return
    blocked 16 "$n" 15 && return
    wait_idle || true
    app_healthy "$VPN_APP" || reason="${reason}${VPN_APP} is not healthy; "
    csx status "$VPN_APP" --json
    [ "$RC" = 0 ] || reason="${reason}cs status ${VPN_APP} exited ${RC}; "
    csx links list "$VPN_APP" --json
    [ "$RC" = 0 ] || reason="${reason}cs links list ${VPN_APP} exited ${RC}; "
    reason="${reason}$(reason_of "$(pyrun "$LINKS_PY" list <"$TMP/out" 2>&1 | grep -v '^UPL ')")"
    if [ "${R_EXPO[$VPN_APP]:-}" = domain ]; then
        mode="${A_AUTH[$VPN_APP]:-sso}"
        edge_req "${R_HOST[$VPN_APP]:-$VPN_APP}" /
        case "$E_CODE" in
            404 | 5?? | 000) reason="${reason}the route answers ${E_CODE}; " ;;
            30?) [ "$mode" != sso ] || to_panel || reason="${reason}the route redirects, but not to the panel login; " ;;
            200 | 401) [ "$mode" != sso ] || reason="${reason}an sso route answered ${E_CODE}, want a redirect; " ;;
            *) reason="${reason}the route answers ${E_CODE}; " ;;
        esac
    fi
    reason="${reason}$(ipv6_reason)"
    verdict 16 "$n" "$reason"
}

# --- check 17: GPU ------------------------------------------------------------------------------------------

check_17() {
    local n="gpu" reason="" c
    case "$GPU" in
        none) ok 17 "gpu: N/A (no GPU on host)"; return ;;
        dri)
            for c in cs-plex cs-stash; do
                docker exec "$c" ls /dev/dri >/dev/null 2>&1 || reason="${reason}/dev/dri is not visible in ${c}; "
            done
            ;;
        nvidia) docker exec cs-plex nvidia-smi -L >/dev/null 2>&1 || reason="${reason}nvidia-smi -L fails in cs-plex; " ;;
    esac
    verdict 17 "$n" "$reason"
}

# --- check 18: notification delivery ----------------------------------------------------------------------

check_18() {
    local n="notify.delivery" reason="" chs cid res code okv ec
    blocked 18 "$n" 1 && return
    chs="$(cs_api GET /api/notifications/channels)" || { bad 18 "$n" "listing the channels failed ($(last_code))"; return; }
    cid="$(printf '%s' "$chs" | jx "d[0]['id'] if d else ''")"
    [ -n "$cid" ] || { skip 18 "$n" "no notification channel is configured on this host"; return; }
    res="$(cs_api POST "/api/notifications/channels/${cid}/test")"
    code="$(last_code)"
    okv="$(printf '%s' "$res" | jx "d.get('ok')" 2>/dev/null)"
    ec="$(printf '%s' "$res" | jx "d.get('error_class')" 2>/dev/null)"
    info "channel ${cid} test: HTTP ${code}, ok=${okv}, error_class=${ec}"
    { [ "$code" = 200 ] && [ "$okv" = True ]; } || reason="${reason}the test answered HTTP ${code} ok=${okv} error_class=${ec}; "
    if ask notify.delivery "Did the test message arrive?"; then
        info "notify.delivery answered by ${WHO}"
        [ "$ANS" = y ] || reason="${reason}the answer was n (${WHO}); "
    else
        reason="${reason}no answer within 15 minutes; "
    fi
    verdict 18 "$n (${WHO:-none})" "$reason"
}

# --- check 19: private registry ---------------------------------------------------------------------------

check_19() {
    local n="registry.private" reason="" jid st rows img running
    blocked 19 "$n" 2 && return
    if [ "$SINK_APP" = none ]; then
        skip 19 "$n" "no private sink app configured (--sink-app, or M4_SINK_APP)"
        return
    fi
    case " ${IDS[*]} " in *" ${SINK_APP} "*) ;; *) bad 19 "$n" "${SINK_APP} is not installed"; return ;; esac
    jid="$(cs_api POST /api/updates/check "{\"app\":\"${SINK_APP}\"}" | jget job_id)"
    case "$jid" in '' | null | *[!0-9]*) bad 19 "$n" "the digest check was not queued ($(last_code))"; return ;; esac
    st="$(wait_job "$jid")"
    [ "$st" = succeeded ] || reason="${reason}the digest check job ended ${st}; "
    rows="$(cs_api GET /api/updates | jx "[(r['container'], r['last_result'], (r['current_digest'] or '-'), (r['available_digest'] or '-')) for r in d if r['app'] == '${SINK_APP}']")"
    info "${SINK_APP} update rows (container, result, current digest, available digest): ${rows}"
    [ -n "$rows" ] && [ "$rows" != "[]" ] || reason="${reason}no update row for ${SINK_APP}; "
    grep -q -i -E "error|auth" <<<"$rows" && reason="${reason}the digest check reports an error or an auth failure; "
    img="$(dinspect "cs-${SINK_APP}" '{{.Config.Image}}')"
    running="$(dinspect "cs-${SINK_APP}" '{{.Image}}')"
    info "running image ${img##*@} (image id ${running})"
    case "$img" in *@sha256:????????????????????????????????????????????????????????????????) ;; *) reason="${reason}the running image is not pinned by digest; " ;; esac
    verdict 19 "$n" "$reason"
}

# --- check 20: certificate consumers ----------------------------------------------------------------------

# argv: the apps to add, or `set` and a saved list; stdin: GET /api/settings. Prints the PUT /api/settings/certs body.
read -r -d '' CONSUMERS_PY <<'PYEOF' || true
import json
import sys

cur = list(json.load(sys.stdin)["certs"]["values"].get("consumers") or [])
if sys.argv[1] == "set":
    cur = json.loads(sys.argv[2])
elif sys.argv[1] == "show":
    print(json.dumps(cur))
    sys.exit(0)
else:
    cur += [a for a in sys.argv[1:] if a not in cur]
print(json.dumps({"consumers": cur}))
PYEOF

# certs.consumers is opt-in, so check 20 and stalwart's managed cert keys (check 27) need plex, stalwart and sftpgo in it
certs_optin() {
    local cur body
    cur="$(cs_api GET /api/settings | pyrun "$CONSUMERS_PY" show)" || { info "cert consumers: cannot read the settings"; return 1; }
    body="$(cs_api GET /api/settings | pyrun "$CONSUMERS_PY" plex stalwart sftpgo)"
    [ "$body" = "{\"consumers\": ${cur}}" ] && { info "cert consumers already ${cur}"; return 0; }
    [ -f "$GATE_HOME/consumers.saved" ] || printf '%s\n' "$cur" >"$GATE_HOME/consumers.saved"
    cs_api PUT /api/settings/certs "$body" >/dev/null || { info "cert consumers: PUT answered $(last_code)"; return 1; }
    wait_idle || info "cert consumers: jobs still running after 15 minutes"
    info "cert consumers: ${cur} -> plex, stalwart, sftpgo added"
}

r_consumers() {
    local body
    body="$(cs_api GET /api/settings | pyrun "$CONSUMERS_PY" set "$(cat "$GATE_HOME/consumers.saved")")" || return 1
    cs_api PUT /api/settings/certs "$body" >/dev/null || return 1
    wait_idle || true
    rm -f -- "$GATE_HOME/consumers.saved"
}

serial_settled() { # <host> <port> <sni>: a consumer that just restarted may not answer yet (up to 6 tries 10 s apart)
    local got try
    for try in 1 2 3 4 5 6; do
        got="$(serial_at "$@")"
        [ -n "$got" ] && [ "$got" = "$want" ] && break
        [ "$try" = 6 ] || sleep 10
    done
    printf '%s' "$got"
}

check_20() {
    local n="certs.consumers" reason="" cur want got e app port sni mnt vf hp at
    blocked 20 "$n" 2 && return
    cur="$STATE_DIR/certs/default/current/fullchain.pem"
    want="$(file_serial "$cur")"
    [ -n "$want" ] || { bad 20 "$n" "cannot read the current certificate's serial"; return; }
    info "current ${want}"
    for e in "${CERTP[@]}"; do
        read -r app port sni <<<"$e"
        # verify_ports are container ports: probe the app's published host port (plex: 32400 -> 64209, run 6),
        # else a host listener on the same port (stalwart 465/993 come through traefik's TCP passthrough and a
        # direct bridge connection is reset, run 7), else the bridge IP
        hp="$(docker port "cs-${app}" "${port}/tcp" 2>/dev/null | sed -n '1s/.*://p')"
        if [ -n "$hp" ]; then
            at="127.0.0.1 ${hp}"
        elif [ -n "$(ss -Hltn "sport = :${port}" 2>/dev/null)" ]; then
            at="127.0.0.1 ${port}"
        else
            at="$(brip "$app") ${port}"
        fi
        # shellcheck disable=SC2086  # host and port are word-split on purpose
        got="$(serial_settled $at "${sni}.${DOMAIN}")"
        info "${app}:${port} (at ${at}) sni ${sni}: ${got:-none}"
        [ "$got" = "$want" ] || reason="${reason}${app}:${port} serves '${got:-nothing}', want the current serial; "
    done
    mnt="${CERTMNT[sftpgo]:-}"
    if [ -n "$mnt" ]; then
        docker exec cs-sftpgo test -r "${mnt%/}/current/privkey.pem" >/dev/null 2>&1 || reason="${reason}sftpgo cannot read ${mnt%/}/current/privkey.pem; "
    else
        reason="${reason}sftpgo has no certs mount in the registry; "
    fi
    vf="$(cs_api GET /api/certs/default/verify | jx "' '.join(sorted({e['state'] for e in d}))" 2>/dev/null)"
    info "panel verify states: ${vf}"
    [ "$vf" = ok ] || reason="${reason}the panel's certificate verify reports: ${vf:-nothing}; "
    verdict 20 "$n" "$reason"
}

# --- check 21: docker socket --------------------------------------------------------------------------------

check_21() {
    local n="sock.exceptions" reason names
    blocked 21 "$n" 2 && return
    names="$(docker ps -aq --filter label=io.stackhull.managed 2>/dev/null)"
    [ -n "$names" ] || { bad 21 "$n" "no managed container found"; return; }
    # shellcheck disable=SC2086  # the ids are word-split on purpose
    reason="$(reason_of "$(docker inspect $names 2>/dev/null | pyrun "$SOCK_PY" "$(IFS=,; echo "${IDS[*]}")" 2>&1 | grep -v '^SOCK ')")"
    verdict 21 "$n" "$reason"
}

# --- check 22: state permissions -----------------------------------------------------------------------------

check_22() {
    local n="state.perms" out
    blocked 22 "$n" 1 && return
    out="$(pyrun "$PERMS_PY" "$STATE_DIR" "$MEDIA_PGID" 2>&1)"
    printf '%s\n' "$out" | sed -n 's/^\(EXC\|CHECKED\) /     \1 /p' >&2
    verdict 22 "$n" "$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | head -n 8 | tr '\n' ';')"
}

# --- check 23: secret leaks ----------------------------------------------------------------------------------

check_23() {
    local n="secrets.leak" loaded vals="$TMP/secret-values" f c hits=0 reason="" part
    blocked 23 "$n" 1 2 && return
    loaded="$(pyrun "$SECVALS_PY" "$STATE_DIR/secrets" "$vals" 2>&1 | sed -n 's/^loaded //p')"
    case "$loaded" in '' | *[!0-9]*) bad 23 "$n" "the value collector failed"; return ;; esac
    journalctl -u "$UNIT" --no-pager >"$TMP/journal.txt" 2>/dev/null
    cs_api GET '/api/activity?limit=200' >"$TMP/activity.txt" 2>/dev/null
    for f in "$STATE_DIR"/jobs/*.log "$STATE_DIR"/stacks/*/compose.yml "$TMP/journal.txt" "$TMP/activity.txt" "$TMP/run.log"; do
        [ -f "$f" ] || continue
        c="$(grep -c -F -f "$vals" "$f" 2>/dev/null)"
        part="${f##*/}"
        [ "${c:-0}" = 0 ] || reason="${reason}${part}: ${c} lines; "
        hits=$((hits + ${c:-0}))
    done
    info "secret values loaded: ${loaded}, matching lines: ${hits}"
    [ "$loaded" -ge 3 ] || reason="${reason}only ${loaded} secret values loaded, want at least 3; "
    if command -v shred >/dev/null 2>&1; then shred -u "$vals" 2>/dev/null; else rm -f -- "$vals"; fi
    verdict 23 "$n" "$reason"
}

# --- check 24: the Playwright suite against the VM ----------------------------------------------------------

check_24() {
    local n="e2e" reason="" ver dir rc line args
    blocked 24 "$n" 1 && return
    [ -f "$E2E_DIR/package-lock.json" ] || { skip 24 "$n" "no Playwright checkout: ${E2E_DIR}/package-lock.json not found (--e2e-dir)"; return; }
    grep -q 'CS_E2E_BASE_URL' "$E2E_DIR/playwright.config.ts" 2>/dev/null ||
        { skip 24 "$n" "no Playwright VM mode: frontend/playwright.config.ts has no CS_E2E_BASE_URL"; return; }
    [ -n "${CS_E2E_ADMIN_USER:-}" ] && [ -n "${CS_E2E_ADMIN_PASSWORD:-}" ] ||
        { skip 24 "$n" "no e2e credentials: CS_E2E_ADMIN_USER and CS_E2E_ADMIN_PASSWORD are not both set"; return; }
    ver="$(pyrun 'import json,sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d["packages"]["node_modules/@playwright/test"]["version"])' "$E2E_DIR/package-lock.json" 2>/dev/null)"
    info "@playwright/test in package-lock.json: ${ver}; image tag ${PLAYWRIGHT_TAG}; digest ${PLAYWRIGHT_IMAGE##*@}"
    [ "v${ver}" = "$PLAYWRIGHT_TAG" ] || { bad 24 "$n" "the pinned image tag ${PLAYWRIGHT_TAG} differs from @playwright/test ${ver}"; return; }
    dir="$TMP/e2e"
    mkdir -p "$dir"
    tar -C "$E2E_DIR" --exclude=./node_modules --exclude=./dist --exclude=./test-results --exclude=./playwright-report \
        --exclude=./e2e/.auth -cf - . | tar -C "$dir" -xf -
    args=(run --rm --network host --ipc host -v "${dir}:/work" -w /work
        -e "CS_E2E_BASE_URL=http://127.0.0.1:${PORT}" -e CS_E2E_ADMIN_USER -e CS_E2E_ADMIN_PASSWORD)
    [ "$STAGING" = 1 ] && args+=(-e CS_E2E_IGNORE_TLS=1)
    timeout 3600 docker "${args[@]}" "$PLAYWRIGHT_IMAGE" bash -c 'npm ci --no-audit --no-fund >/dev/null 2>&1 && npx playwright test --reporter=line' \
        >"$TMP/e2e.log" 2>&1 </dev/null
    rc=$?
    line="$(grep -E '^ *[0-9]+ (passed|skipped|failed|flaky|did not run)' "$TMP/e2e.log" | tr -s ' ' | tr '\n' ',')"
    info "playwright exit ${rc}; summary: ${line:-none}"
    [ "$rc" = 0 ] || reason="playwright exited ${rc}: $(sed 's/\x1b\[[0-9;]*[A-Za-z]//g' "$TMP/e2e.log" |
        sed -n -E 's/^ +[0-9]+\) \[[a-z]+\] › ([^ ]+) › (.*[^ ─])[ ─]*$/\1 \2;/p' | head -n 8 | tr '\n' ' ')"
    verdict 24 "$n" "$reason"
}

# --- login modes and the restore machinery (checks 25 and the cleanup) ---------------------------------------

load_modes() { # fills A_AUTH and, once, the snapshot the restore reads
    local id expo mode
    : >"$TMP/modes.now"
    while read -r id expo mode; do
        A_AUTH[$id]="$mode"
        printf '%s %s\n' "$id" "$mode" >>"$TMP/modes.now"
    done < <("$PY3" -I -c "$DB_PY" "$STATE_DIR" modes 2>/dev/null)
    [ -s "$TMP/modes.now" ] || return 1
    [ -f "$GATE_HOME/auth.snap" ] || cp "$TMP/modes.now" "$GATE_HOME/auth.snap"
}

db_mode() { "$PY3" -I -c "$DB_PY" "$STATE_DIR" modes 2>/dev/null | awk -v a="$1" '$1==a{print $3}'; }

set_mode() { cs_api PUT "/api/apps/$1/auth-mode" "{\"mode\":\"$2\"}" >/dev/null; } # status: last_code

doc_row() { # <id> <fail|warn|absent> [app]: a reason on stdout
    doctor_json || { echo "cs doctor --json printed nothing"; return; }
    reason_of "$(pyrun "$DOC_PY" row "$@" <"$TMP/doctor.json" 2>&1)"
}

# doc_row_api: the same, from the daemon's doctor (POST /api/system/doctor). edge.app_login_off reads the login
# guard's in-memory answers, so `cs doctor` from another process never sees them (ADR-026 (2), run 6).
doc_row_api() {
    local i
    for i in $(seq 1 10); do
        cs_api POST /api/system/doctor >"$TMP/doctor.json" && break
        [ "$(last_code)" = 409 ] || break # 409: a doctor run is already in progress
        sleep 3
    done
    { [ "$(last_code)" = 200 ] && [ -s "$TMP/doctor.json" ]; } || { echo "POST /api/system/doctor answered $(last_code)"; return; }
    reason_of "$(pyrun "$DOC_PY" row "$@" <"$TMP/doctor.json" 2>&1)"
}

act_n() { cs_api GET '/api/activity?action=app.auth_mode&target=sonarr&limit=200' | pyrun "$ACT_PY" app.auth_mode sonarr 2>/dev/null; }

# A fresh daemon process for check 25's guard step (WP-80). The daemon keeps app_login_off's per-app dedup in
# memory for one hour (notify/events.py, window=HOUR) and offers no way to read or clear it, so a run that
# starts within an hour of the last one would get no notification at all (run 4). A restart is the only
# product-supported reset; the queue is idle before it and after it. Prints a reason on stdout on failure.
restart_daemon() {
    wait_idle || true
    systemctl restart "$UNIT" 2>/dev/null || { echo "cannot restart ${UNIT} to clear the one-hour app_login_off dedup; "; return 1; }
    wait_health || { echo "/api/health does not answer after restarting ${UNIT}; "; return 1; }
    wait_idle || true
    info "restarted ${UNIT}: app_login_off is not deduplicated against an earlier run"
}

R25=""
sonarr_obs() { # <default|app>: appends every failed expectation to R25
    local st="$1" cfg try
    edge_req sonarr /
    # the edge reloads its routes a moment after a switch (run 7: to app; run 8: the restore), so a 30x
    # that still shows the previous mode is asked again, up to 6x5 s, before it is judged
    for try in 1 2 3 4 5 6; do
        case "${st}:${E_CODE}" in default:30?) to_panel && break ;; app:30?) to_panel || break ;; *) break ;; esac
        sleep 5
        edge_req sonarr /
    done
    if [ "$st" = default ]; then
        case "$E_CODE" in
            30?) to_panel || R25="${R25}[default] the root redirects, but not to the panel login; " ;;
            *) R25="${R25}[default] the root answered ${E_CODE}, want a redirect to the panel; " ;;
        esac
    else
        case "$E_CODE" in
            30?) to_panel && R25="${R25}[app] the root still redirects to the panel; " ;;
            404 | 5?? | 000) R25="${R25}[app] the root answered ${E_CODE}; " ;;
        esac
    fi
    probe_once http sonarr 8989 /api/v3/system/status 401 || R25="${R25}[${st}] the bridge request without a key: ${PROBE_MSG}; "
    cfg="$(servarr sonarr GET /config/host | pyrun "$HOSTCFG_PY" show 2>/dev/null)"
    info "sonarr [${st}]: root ${E_CODE}, host config '${cfg}'"
    [ "$cfg" = "forms enabled" ] || R25="${R25}[${st}] sonarr's own login is '${cfg}', want 'forms enabled'; "
}

check_25() {
    local n="login.modes" def a0 a1 a2 hid id i cur body bad_apps=""
    R25=""
    blocked 25 "$n" 2 && return
    case " ${IDS[*]} " in *" sonarr "*) ;; *) bad 25 "$n" "sonarr is not installed"; return ;; esac
    servarr_key sonarr || { bad 25 "$n" "sonarr's api key secret is unreadable"; return; }
    def="${A_AUTH[sonarr]:-}"
    { [ -n "$def" ] && [ "$def" != app ]; } || { bad 25 "$n" "sonarr's login mode is '${def}', want an sso mode to start"; return; }
    if [ ! -f "$GATE_HOME/sonarr.host.saved" ]; then
        servarr sonarr GET /config/host >/dev/null || { bad 25 "$n" "cannot read sonarr's host config ($(last_code))"; return; }
        cp -- "$TMP/sv.body" "$GATE_HOME/sonarr.host.saved"
    fi
    hid="$(jx "d['id']" <"$GATE_HOME/sonarr.host.saved")"

    # default mode, then "App login only", then back
    sonarr_obs default
    R25="${R25}$(doc_row edge.app_login_only absent sonarr)"
    a0="$(act_n)"
    set_mode sonarr app
    [ "$(last_code)" = 200 ] || R25="${R25}PUT auth-mode app answered $(last_code); "
    wait_idle || true
    wait_healthy sonarr 300 || R25="${R25}sonarr is not healthy in app mode; "
    sonarr_obs app
    R25="${R25}$(doc_row edge.app_login_only warn sonarr)"
    a1="$(act_n)"
    [ "${a1:-0}" -gt "${a0:-0}" ] || R25="${R25}no new app.auth_mode activity row for the switch to app; "
    set_mode sonarr "$def"
    [ "$(last_code)" = 200 ] || R25="${R25}the restore PUT answered $(last_code); "
    wait_idle || true
    wait_healthy sonarr 300 || R25="${R25}sonarr is not healthy after the restore; "
    sonarr_obs default
    R25="${R25}$(doc_row edge.app_login_only absent sonarr)"
    a2="$(act_n)"
    [ "${a2:-0}" -gt "${a1:-0}" ] || R25="${R25}no new app.auth_mode activity row for the restore; "
    csx links list sonarr --json
    R25="${R25}$(reason_of "$(pyrun "$LINKS_PY" list <"$TMP/out" 2>&1 | grep -v '^UPL ')")"

    # the guard step (ADR-009): sonarr's own login is turned off while it is in app mode. A fresh daemon
    # first, so the app_login_off notification never depends on when the gate last ran (WP-80)
    R25="${R25}$(restart_daemon)"
    set_mode sonarr app
    wait_idle || true
    servarr sonarr GET /config/host | pyrun "$HOSTCFG_PY" mod "$TMP/h.mod" "sonarr,sonarr.${DOMAIN},$(brip sonarr),localhost,127.0.0.1" 2>/dev/null
    if servarr sonarr PUT "/config/host/${hid}" "$TMP/h.mod" >/dev/null; then
        # the doctor learns that the login is off from the guard's own answer, so it is read after the guard ran
        for i in $(seq 1 32); do
            cur="$(db_mode sonarr)"
            [ "$cur" = "$def" ] && break
            sleep 30
        done
        info "guard: sonarr's mode after ${i} polls is '${cur}'"
        [ "$cur" = "$def" ] || R25="${R25}the login guard did not move sonarr back to ${def} within 16 minutes; "
        R25="${R25}$(doc_row_api edge.app_login_off fail sonarr)"
        body="$(cs_api GET '/api/activity?action=app.auth_mode&target=sonarr&limit=200')"
        [ "$(printf '%s' "$body" | jx "sum(1 for i in d['items'] if i['actor'] == 'system' and 'login_off' in str(i['detail']))")" -ge 1 ] 2>/dev/null ||
            R25="${R25}no app.auth_mode activity row with actor system and reason login_off; "
        if ask login.notify "Did the app_login_off notification arrive?"; then
            info "login.notify answered by ${WHO}"
            [ "$ANS" = y ] || R25="${R25}the app_login_off notification answer was n (${WHO}); "
        else
            R25="${R25}no answer to the app_login_off prompt; "
        fi
        body="$(cs_api PUT /api/apps/sonarr/auth-mode '{"mode":"app"}')"
        { [ "$(last_code)" = 409 ] && grep -q 'app_login_off' <<<"$body"; } || R25="${R25}the last PUT auth-mode answered $(last_code), want 409 app_login_off; "
        [ "$(db_mode sonarr)" = "$def" ] || R25="${R25}the refused PUT changed sonarr's mode; "
    else
        R25="${R25}cannot turn sonarr's own login off for the guard step ($(last_code)); "
    fi
    servarr sonarr PUT "/config/host/${hid}" "$GATE_HOME/sonarr.host.saved" >/dev/null || R25="${R25}cannot put sonarr's saved host config back ($(last_code)); "
    sonarr_obs_cfg_only
    wait_idle || true
    # the daemon keeps sonarr's last answer ("off") until it asks again; a switch to app asks (and now
    # succeeds, the login is back), so the doctor reads below see the current state (ADR-026)
    set_mode sonarr app
    [ "$(last_code)" = 200 ] || R25="${R25}PUT auth-mode app after the put-back answered $(last_code); "
    wait_idle || true
    set_mode sonarr "$def"
    [ "$(last_code)" = 200 ] || R25="${R25}restoring sonarr to ${def} answered $(last_code); "
    wait_idle || true

    # every other app with the toggle
    for id in "${IDS[@]}"; do
        [ "$id" != sonarr ] && [ "${R_TOGGLE[$id]:-0}" = 1 ] || continue
        case ",${R_ALLOWED[$id]:-}," in *,app,*) ;; *) continue ;; esac
        set_mode "$id" app
        [ "$(last_code)" = 200 ] || bad_apps="${bad_apps}${id}($(last_code)) "
        wait_idle || true
    done
    [ -z "$bad_apps" ] || R25="${R25}PUT auth-mode app refused or failed for: ${bad_apps}; "
    R25="${R25}$(doc_row_api edge.app_login_off absent)"
    for id in "${IDS[@]}"; do
        [ "$id" != sonarr ] && [ "${R_TOGGLE[$id]:-0}" = 1 ] || continue
        cur="${A_AUTH[$id]:-}"
        { [ -n "$cur" ] && [ "$cur" != app ] && [ "$(db_mode "$id")" != "$cur" ]; } || continue
        set_mode "$id" "$cur"
        [ "$(last_code)" = 200 ] || R25="${R25}restoring ${id} to ${cur} answered $(last_code); "
        wait_idle || true
    done
    R25="${R25}$(doc_row_api edge.app_login_off absent)"
    verdict 25 "login.modes (${WHO:-no prompt})" "$R25"
}

sonarr_obs_cfg_only() {
    local cfg
    cfg="$(servarr sonarr GET /config/host | pyrun "$HOSTCFG_PY" show 2>/dev/null)"
    [ "$cfg" = "forms enabled" ] || R25="${R25}after the put-back sonarr's own login is '${cfg}', want 'forms enabled'; "
}

# --- check 26: whisparr's download category ---------------------------------------------------------------

check_26() {
    local n="whisparr.grab" reason="" cnt tails
    blocked 26 "$n" 2 && return
    qb_login || { bad 26 "$n" "cannot log in to qBittorrent with the harvested credentials"; return; }
    cnt="$(qb_get '/api/v2/torrents/info?category=whisparr' | pyrun "$QBT_PY" count 2>/dev/null)"
    tails="$(qb_get '/api/v2/torrents/info?category=whisparr' | pyrun "$QBT_PY" tails 2>/dev/null)"
    info "whisparr category: ${cnt:-?} torrents, save path tail(s) ${tails:-none}"
    case "$cnt" in '' | 0 | *[!0-9]*) reason="${reason}no torrent in the whisparr category (the test grab is missing); " ;; esac
    [ -z "$reason" ] && [ "$tails" != "torrents/whisparr" ] && reason="${reason}save path tail is '${tails}', want torrents/whisparr; "
    verdict 26 "$n" "$reason"
}

# --- check 27: the pack extras ---------------------------------------------------------------------------------

st_api() { # METHOD PATH [DATAFILE]: stalwart's admin API as the fallback admin; the body goes to $TMP/st.body
    local ip args
    ip="$(brip stalwart)"
    [ -n "$ip" ] || return 1
    [ -s "$TMP/st.cfg" ] || pyrun "$BASICCFG_PY" "$TMP/st.cfg" admin "$(secret_file stalwart admin_password)" 2>/dev/null || return 1
    args=(-sS --max-time 30 -K "$TMP/st.cfg" -X "$1" -o "$TMP/st.body" -w '%{http_code}')
    [ -n "${3:-}" ] && args+=(-H 'Content-Type: application/json' --data-binary "@$3")
    API_CODE="$(curl "${args[@]}" "http://${ip}:8080$2" 2>/dev/null)"
    printf '%s' "$API_CODE" >"$TMP/api.code"
    case "$API_CODE" in 2??) ;; *) return 1 ;; esac
    ST_ERR="$(jx "d.get('error') or '' if isinstance(d, dict) else ''" <"$TMP/st.body" 2>/dev/null)"
    [ -z "$ST_ERR" ] || { printf '%s' "${API_CODE}:${ST_ERR}" >"$TMP/api.code"; return 1; }
}

# WP-215f: Stalwart has two generations (0.15.x with config.toml and /api/principal, 1.x with JMAP and no config.toml).
# The generation comes from the active deployment's main image tag in `cs status stalwart --json`.
st_gen() { # prints 0 (tag 0.15.x), 1 (tag 1.x) or unknown
    local t
    t="$("$CS" status stalwart --json 2>/dev/null </dev/null | jx "((d.get('deployment') or {}).get('images') or {}).get('main', {}).get('tag', '')")"
    case "$t" in v0.15.* | 0.15.*) echo 0 ;; v1.* | 1.*) echo 1 ;; *) echo unknown ;; esac
}

st_g1() { # OP [ARGS]: the generation-1 management reads over JMAP as the CS admin account (the password stays in its file)
    local ip
    ip="$(brip stalwart)"
    [ -n "$ip" ] || return 1
    "$PY3" -I "$SCRIPT_DIR/stalwart_g1.py" --url "http://${ip}:8080" --user "cs-admin@${DOMAIN}"         --pwfile "$(secret_file stalwart admin_password)" "$@" 2>/dev/null </dev/null
}

check_27() {
    local n="pack.extras" fails="" rw lan ip cfg body keys out
    blocked 27 "$n" 2 && return
    # stash: the data mount is read-only (ADR-021)
    rw="$(docker inspect cs-stash 2>/dev/null | pyrun 'import json,sys
for m in json.load(sys.stdin)[0].get("Mounts") or []:
    if m["Destination"] == "/homeserver/data":
        print(m["RW"])')"
    info "stash data mount RW: ${rw:-none}"
    [ "$rw" = False ] || fails="${fails}stash "
    # wizarr: every process runs as 911:911
    docker top cs-wizarr -o pid,uid,gid 2>/dev/null | tail -n +2 | awk '{ if ($2 != 911 || $3 != 911) bad = 1 } END { exit (bad || NR == 0) }' || fails="${fails}wizarr "
    # adguard: the 53/udp bind on the host answers
    lan="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)"
    if [ -n "$lan" ]; then
        : >"$GATE_HOME/adguard.bind"
        csx network bind adguard 53/udp --host-port 53 --host-ip-v4 "$lan" --family v4 --yes
        [ "$RC" = 0 ] || info "adguard 53/udp bind exited ${RC}"
        docker run --rm --network host "$BUSYBOX_IMAGE" nslookup example.com "$lan" >/dev/null 2>&1 || fails="${fails}adguard "
        r_adguard || info "adguard 53/udp bind: the removal failed"
    else
        fails="${fails}adguard "
    fi
    # portainer: the stored admin password logs in (the pass file is read as plaintext)
    ip="$(brip portainer)"
    pyrun "$JSONF_PY" "$TMP/pt.json" Username admin Password "@$(secret_file portainer admin_password)" 2>/dev/null
    if [ -n "$ip" ] && [ -s "$TMP/pt.json" ]; then
        body="$(curl -sS --max-time 20 -H 'Content-Type: application/json' --data-binary "@$TMP/pt.json" -o "$TMP/pt.out" -w '%{http_code}' "http://${ip}:$(vpn_port portainer 9000)/api/auth" 2>/dev/null)"
        { [ "$body" = 200 ] && [ "$(jx "bool(d.get('jwt'))" <"$TMP/pt.out" 2>/dev/null)" = True ]; } || fails="${fails}portainer "
    else
        fails="${fails}portainer "
    fi
    rm -f -- "$TMP/pt.json" "$TMP/pt.out"
    # stalwart: generation 1 has no config.toml and no /api/principal: the JMAP session, the six listeners and the
    # DKIM zone-file read stand in for them; generation 0 keeps every check below unchanged
    STGEN="$(st_gen)"
    info "stalwart generation: ${STGEN}"
    if [ "$STGEN" = 1 ]; then
        [ "$(st_g1 session)" = OK ] || fails="${fails}stalwart(jmap-session) "
        out="$(st_g1 listeners | tr '
' ' ')"
        for lst in smtp submissions submission imap imaps http; do
            case " $out " in *" $lst "*) ;; *) fails="${fails}stalwart(listener:${lst}) " ;; esac
        done
        st_g1 dkim "$DOMAIN" >/dev/null || fails="${fails}stalwart(dkim-read) "
    else
        # stalwart: the managed keys are in config.toml, no secret value is, and the admin API answers 200
        cfg="$(host_path cs-stalwart /opt/stalwart/etc/config.toml)"
        keys=(authentication.fallback-admin.user authentication.fallback-admin.secret server.http.use-x-forwarded
            server.listener.smtp.proxy.trusted-networks server.listener.submissions.proxy.trusted-networks
            server.listener.imaptls.proxy.trusted-networks certificate.cs.cert certificate.cs.private-key certificate.cs.default)
        if [ -n "$cfg" ] && [ -r "$cfg" ]; then
            pyrun "$SECVALS_PY" "$STATE_DIR/secrets" "$TMP/secret-values" >/dev/null 2>&1
            [ "$(grep -c -F -f "$TMP/secret-values" "$cfg" 2>/dev/null)" = 0 ] || fails="${fails}stalwart(secret-in-config) "
            rm -f -- "$TMP/secret-values"
            out="$(pyrun "$TOML_PY" "$cfg" "${keys[@]}" 2>&1 </dev/null)"
            [ -z "$(printf '%s\n' "$out" | grep '^BAD')" ] || { fails="${fails}stalwart(config) "; printf '%s\n' "$out" | sed -n 's/^BAD /     /p' >&2; }
        else
            fails="${fails}stalwart(config-unreadable) "
        fi
        st_api GET /api/principal || fails="${fails}stalwart(admin-api:$(last_code)) "
    fi
    # snappymail: IMAP STARTTLS and LOGIN as a test mailbox the script creates and deletes
    mailbox_login || fails="${fails}snappymail "
    mailbox_delete
    maildomain_delete
    info "pack extras: ${fails:-all six ok}"
    verdict 27 "$n" "$([ -z "$fails" ] || echo "failing items: ${fails}")"
}

mailbox_login() {
    local ip pwf="$TMP/mb.pw" res
    ip="$(brip stalwart)"
    [ -n "$ip" ] || return 1
    pyrun "$RANDPW_PY" "$pwf" "$pwf" mailbox >/dev/null 2>&1 || return 1
    if [ "${STGEN:-$(st_gen)}" = 1 ]; then # generation 1: the account goes in over JMAP
        : >"$GATE_HOME/mailbox"
        [ "$(st_g1 account-create "$GATE_MAILBOX" "$DOMAIN" "$pwf")" = OK ] || { info "test mailbox create (jmap) failed"; return 1; }
        res="$(pyrun "$IMAP_PY" "$ip" 143 "${GATE_MAILBOX}@${DOMAIN}" "$pwf" 2>&1)"
        info "imap starttls+login: ${res}"
        [ "$res" = OK ]
        return
    fi
    pyrun "$JSONF_PY" "$TMP/mb.json" type individual name "$GATE_MAILBOX" secrets "[@${pwf}]" emails "[\"${GATE_MAILBOX}@${DOMAIN}\"]" roles '["user"]' 2>/dev/null || return 1
    if ! st_api GET "/api/principal/${DOMAIN}"; then # the operator's own domain is left alone
        pyrun "$JSONF_PY" "$TMP/dom.json" type domain name "$DOMAIN" 2>/dev/null || return 1
        : >"$GATE_HOME/maildomain"
        st_api POST /api/principal "$TMP/dom.json" || { info "mail domain create: $(last_code)"; return 1; }
    fi
    : >"$GATE_HOME/mailbox"
    st_api POST /api/principal "$TMP/mb.json" || { info "test mailbox create: $(last_code)"; return 1; }
    res="$(pyrun "$IMAP_PY" "$ip" 143 "$GATE_MAILBOX" "$pwf" 2>&1)"
    info "imap starttls+login: ${res}"
    [ "$res" = OK ]
}

mailbox_delete() {
    [ -f "$GATE_HOME/mailbox" ] || return 0
    if [ "${STGEN:-$(st_gen)}" = 1 ]; then
        if [ "$(st_g1 account-delete "$GATE_MAILBOX" "$DOMAIN")" = OK ]; then
            rm -f -- "$GATE_HOME/mailbox" "$TMP/mb.pw" "$TMP/mb.json"
            return 0
        fi
        return 1
    fi
    if st_api DELETE "/api/principal/${GATE_MAILBOX}" || [ "$(last_code)" = 404 ]; then
        rm -f -- "$GATE_HOME/mailbox" "$TMP/mb.pw" "$TMP/mb.json"
        return 0
    fi
    return 1
}

maildomain_delete() {
    [ -f "$GATE_HOME/maildomain" ] || return 0
    if st_api DELETE "/api/principal/${DOMAIN}" || [ "$(last_code)" = 404 ]; then
        rm -f -- "$GATE_HOME/maildomain" "$TMP/dom.json"
        return 0
    fi
    return 1
}

# --- restore and cleanup -------------------------------------------------------------------------------------

CLEAN_FAIL=0
step() { # <label> <cmd...>: runs a restore action; the label says what happened
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then printf '  %s: done\n' "$label"; else printf '  %s: FAILED\n' "$label"; CLEAN_FAIL=1; fi
}

flag_set() { : >"$GATE_HOME/$1"; }
flag_clear() { rm -f -- "$GATE_HOME/$1"; }

r_tunnel() {
    local gpid
    gpid="$(dinspect "$GLUETUN_C" '{{.State.Pid}}')"
    case "$gpid" in '' | 0 | *[!0-9]*) return 1 ;; esac
    [ "$(nsenter -t "$gpid" -n "$PY3" -I -c "$CTL_PY" PUT "$GLUETUN_STATUS_PATH" '{"status":"running"}' "$(gluetun_ctl "$GLUETUN_C")" 2>/dev/null)" = 200 ] && flag_clear tunnel.down
}

r_gluetun() {
    vpn_redeploy || return 1
    flag_clear gluetun.down
}

r_app() { app_verb start "$(cat "$GATE_HOME/app.stopped")" && flag_clear app.stopped; }

r_sonarr() {
    local hid cur want
    servarr_key sonarr || return 1
    hid="$(jx "d['id']" <"$GATE_HOME/sonarr.host.saved")" || return 1
    cur="$(servarr sonarr GET /config/host | pyrun "$HOSTCFG_PY" show)"
    want="$(pyrun "$HOSTCFG_PY" show <"$GATE_HOME/sonarr.host.saved")"
    if [ "$cur" != "$want" ]; then
        servarr sonarr PUT "/config/host/${hid}" "$GATE_HOME/sonarr.host.saved" >/dev/null || return 1
    fi
    rm -f -- "$GATE_HOME/sonarr.host.saved"
}

r_modes() {
    local id mode fail=0
    while read -r id mode; do
        [ -n "$id" ] || continue
        if [ "$(db_mode "$id")" != "$mode" ]; then
            set_mode "$id" "$mode" || { fail=1; echo "  ${id}: PUT answered $(last_code)" >&2; }
        fi
    done <"$GATE_HOME/auth.snap"
    wait_idle || true
    [ "$fail" = 0 ] && rm -f -- "$GATE_HOME/auth.snap"
}

r_adguard() { "$CS" network bind adguard 53/udp --remove --yes >/dev/null 2>&1 </dev/null && rm -f -- "$GATE_HOME/adguard.bind"; }

r_torrent() {
    local h d
    h="$(cat "$GATE_HOME/gate.hash" 2>/dev/null)"
    d="$(cat "$GATE_HOME/gate.dir" 2>/dev/null)"
    if [ -n "$h" ]; then
        qb_login || return 1
        curl -sS -o /dev/null --max-time 20 -b "$QB_COOKIE" -H "Referer: ${QB_URL}" --data-urlencode "hashes=${h}" --data-urlencode "deleteFiles=true" "${QB_URL}/api/v2/torrents/delete" || return 1
    fi
    [ -z "$d" ] || rm -rf -- "$d"
    rm -f -- "$GATE_HOME/gate.hash" "$GATE_HOME/gate.dir"
}

# The restore that runs at the end of every run (also on failure or interrupt) and in --cleanup mode.
restore_all() {
    local any=0
    [ -n "$LISTENER_PID" ] && kill "$LISTENER_PID" 2>/dev/null
    init_api 2>/dev/null || true
    if [ -f "$GATE_HOME/tunnel.down" ]; then any=1; step "restart the VPN tunnel" r_tunnel; fi
    if [ -f "$GATE_HOME/gluetun.down" ]; then any=1; step "start ${GLUETUN_C}" r_gluetun; fi
    if [ -f "$GATE_HOME/app.stopped" ]; then any=1; step "start the app the probe stopped" r_app; fi
    if [ -f "$GATE_HOME/sonarr.host.saved" ]; then any=1; step "put sonarr's host config back" r_sonarr; fi
    if [ -f "$GATE_HOME/auth.snap" ]; then any=1; step "restore every app's login mode" r_modes; fi
    if [ -f "$GATE_HOME/mailbox" ]; then any=1; step "delete the test mailbox" mailbox_delete; fi
    if [ -f "$GATE_HOME/maildomain" ]; then any=1; step "delete the test mail domain" maildomain_delete; fi
    if [ -f "$GATE_HOME/adguard.bind" ]; then any=1; step "remove adguard's 53/udp bind" r_adguard; fi
    if [ -f "$GATE_HOME/consumers.saved" ]; then any=1; step "put certs.consumers back" r_consumers; fi
    if [ -f "$GATE_HOME/gate.hash" ] || [ -f "$GATE_HOME/gate.dir" ]; then any=1; step "remove the gate torrent and its content" r_torrent; fi
    [ "$any" = 1 ] || echo "  nothing to restore"
    docker ps -aq --filter "name=${PROBE_NAME}" 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1
    return "$CLEAN_FAIL"
}

cleanup_run() {
    local rc
    init_api || echo "  the local token is unreadable; API-based restores will fail"
    load_settings
    restore_all
    rc=$?
    echo "cleanup finished with status ${rc}"
    return "$rc"
}

# --- run ---------------------------------------------------------------------------------------------------------

main_run() {
    GATE_START_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    touch "$TMP/start.mark"
    check_1
    [ "${#IDS[@]}" -gt 0 ] && load_modes
    check_2
    check_3
    check_4
    load_vpn_members
    check_5
    check_6
    check_7
    check_8
    check_9
    check_10
    check_11
    check_12
    check_13
    check_14
    check_15
    check_16
    check_17
    check_18
    check_19
    certs_optin
    check_20
    check_21
    check_22
    check_23
    check_24
    check_25
    check_26
    check_27
}

run_checks() {
    trap restore_all EXIT # a pipeline subshell does not inherit the parent's traps
    trap 'exit 130' INT TERM
    main_run
    if [ "$SKIPPED" -gt 0 ]; then
        printf '%s/%s passed, %s skipped\n' "$PASSED" "$TOTAL" "$SKIPPED"
    else
        printf '%s/%s passed\n' "$PASSED" "$TOTAL"
    fi
    [ "$TOTAL" -eq "$EXPECTED" ] || printf 'note: expected %s lines (25 + 2 x %s apps), got %s\n' "$EXPECTED" "${#IDS[@]}" "$TOTAL"
    [ "$EXPECTED" -gt 0 ] && [ $((PASSED + SKIPPED)) -eq "$EXPECTED" ] && [ "$TOTAL" -eq "$EXPECTED" ]
}

if [ "$(id -u)" != 0 ]; then
    echo "run this as root on the sandbox VM" >&2
    exit 2
fi
for _img in "$BUSYBOX_IMAGE" "$PLAYWRIGHT_IMAGE"; do
    case "$_img" in *@sha256:*) ;; *) echo "refusing to start: ${_img} is not pinned by digest" >&2; exit 2 ;; esac
done
find_python
TMP="$(mktemp -d /tmp/m4gate.XXXXXX)"
chmod 700 "$TMP"
mkdir -p "$GATE_HOME"
chmod 700 "$GATE_HOME"
trap cleanup EXIT
trap 'exit 130' INT TERM
# Ctrl-C reaches every process of the pipeline. mask and tee ignore it, so the report of the restore the EXIT trap
# runs still reaches the terminal and the masked log (without this its report is lost).
if [ "$MODE" = cleanup ]; then
    cleanup_run 2>&1 | (trap '' INT; mask)
    exit "${PIPESTATUS[0]}"
fi
run_checks 2>&1 | (trap '' INT; mask) | (trap '' INT; exec tee "$TMP/run.log")
exit "${PIPESTATUS[0]}"
