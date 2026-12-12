#!/usr/bin/env bash
# WP-17 M2 gate, run as root on the remote sandbox VM. Two modes (see WP-17-m2-gate.md):
#   m2_gate.sh edge     checks 1-21; the human starts it after the wizard and types the admin
#                       password when asked. Needs CS_GATE_DOMAIN and CS_GATE_ADMIN.
#   m2_gate.sh dryrun   checks 22-30 on the v1 sandbox. Needs CS_GATE_CS (path of the side-venv `cs`);
#                       CS_GATE_DOMAIN is optional and only used for masking.
# Prints one `PASS <n> <check>` or `FAIL <n> <check>: <reason>` line per check, then `<passed>/<total>
# passed`; exits non-zero when any check fails. A failing check never aborts the rest (except 22, which
# stops the dryrun mode). All output, stderr included, goes through the mask: public IPv4/IPv6 addresses
# and the gate domain are replaced; 2001:db8::/32 and RFC 1918 stay. No secret value is printed.
# Credentials: the password is read once with `read -rs`, reaches curl through a pipe, and is never in
# argv, a child's environment or a file. Cookie values live only in 0600 files in a 0700 temp dir
# (curl -H @file), removed by the EXIT trap together with the echo backend.
set -uo pipefail

MODE="${1:-}"
CS="${CS_GATE_CS:-cs}"
DOMAIN="${CS_GATE_DOMAIN:-}"
ADMIN="${CS_GATE_ADMIN:-}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
NET="stackhull"
ECHO_NAME="cs-gate-echo"
ECHO_IMAGE="docker.io/traefik/whoami:v1.12.0@sha256:c4717a8d1f0134a7444e24f881160e033991f23027c6c5a9a3f8fd22e70d1d44"
ECHO_FILE="${STATE_DIR}/traefik/dynamic/zz-gate-echo.yml"
PY3="python3"
CSPY=""
TMP=""
ADMIN_PW=""
TOTAL=0
PASSED=0
HTTPS="" HTTP="" PANEL="" PORT_SFX="" HEIMDALL="" ECHO_SSO="" ECHO_APP=""

read -r -d '' MASK_PY <<'PYEOF' || true
import ipaddress
import os
import re
import sys

V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)")
V6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])")
DOM = os.environ.get("GATE_MASK_DOMAIN", "")
DOM_RE = re.compile(re.escape(DOM), re.I) if DOM else None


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
    sys.stdout.write(DOM_RE.sub("<domain>", line) if DOM_RE else line)
    sys.stdout.flush()
PYEOF

# stdin: the password; argv: username, rd (may be empty). Prints the login JSON body.
read -r -d '' LOGIN_PY <<'PYEOF' || true
import json
import sys

body = {"username": sys.argv[1], "password": sys.stdin.read()}
if sys.argv[2]:
    body["rd"] = sys.argv[2]
sys.stdout.write(json.dumps(body))
PYEOF

# argv: jar, out, then NAME (value from the jar) or key=value (literal). Writes `Cookie: a=b; c=d`
# (0600). Prints nothing but, on a missing name, the name.
read -r -d '' COOKIE_PY <<'PYEOF' || true
import os
import sys

jar, out, items = sys.argv[1], sys.argv[2], sys.argv[3:]
have = {}
for line in open(jar, encoding="utf-8"):
    line = line.rstrip("\n")
    if line.startswith("#HttpOnly_"):
        line = line[len("#HttpOnly_"):]
    elif line.startswith("#") or not line:
        continue
    f = line.split("\t")
    if len(f) == 7:
        have[f[5]] = f[6]
pairs = []
for it in items:
    if "=" in it:
        pairs.append(it)
    elif it in have:
        pairs.append(it + "=" + have[it])
    else:
        print("cookie " + it + " missing from the jar")
        sys.exit(3)
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("Cookie: " + "; ".join(pairs) + "\n")
PYEOF

# stdin: a response header dump; argv: the gate domain. Prints `INFO <cookie>: <attribute names>` and
# `BAD <reason>` lines. Never a cookie value, never an attribute value.
read -r -d '' ATTR_PY <<'PYEOF' || true
import sys

dom = sys.argv[1].lower()
seen = {}
for line in sys.stdin:
    if not line.lower().startswith("set-cookie:"):
        continue
    parts = [p.strip() for p in line.split(":", 1)[1].split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.lower()] = v
    seen[name] = attrs
bad = []
for name in ("cs_admin", "cs_csrf", "cs_sso"):
    a = seen.get(name)
    if a is None:
        bad.append(name + " not set")
        continue
    print("INFO " + name + ": " + " ".join(sorted(a)))
    if "secure" not in a:
        bad.append(name + " lacks Secure")
    if name != "cs_csrf" and "httponly" not in a:
        bad.append(name + " lacks HttpOnly")
    if name == "cs_sso":
        if "domain" not in a:
            bad.append("cs_sso carries no Domain")
        elif a["domain"].lstrip(".").lower() != dom:
            bad.append("cs_sso Domain is not the gate domain")
    elif "domain" in a:
        bad.append(name + " carries a Domain (must be host-only)")
for b in bad:
    print("BAD " + b)
PYEOF

# stdin: the whoami body; argv: `exact <value>` | `none`, then optional `nocs`. Prints `BAD <reason>`
# lines with cookie NAMES only, never values.
read -r -d '' ECHO_PY <<'PYEOF' || true
import sys

mode = sys.argv[1]
want = sys.argv[2] if mode == "exact" else None
nocs = "nocs" in sys.argv[2:]
lines = sys.stdin.read().splitlines()
cookies = [ln.split(":", 1)[1].strip() for ln in lines if ln.lower().startswith("cookie:")]
names = [p.split("=", 1)[0].strip() for c in cookies for p in c.split(";")]
bad = []
if mode == "none":
    if cookies:
        bad.append("the echo shows a Cookie line; names: " + ",".join(names))
else:
    if len(cookies) != 1:
        bad.append("expected one Cookie line, got %d" % len(cookies))
    elif cookies[0] != want:
        bad.append("the Cookie line is not exactly the expected one; names: " + ",".join(names))
if nocs and any("cs_" in ln for ln in lines):
    bad.append("an echoed line contains cs_")
for b in bad:
    print("BAD " + b)
PYEOF

# argv: ss output file, status json file. Prints `BAD <reason>`.
read -r -d '' LISTEN_PY <<'PYEOF' || true
import json
import sys

info = json.load(open(sys.argv[2], encoding="utf-8"))
ls = info.get("listeners") or {}
loop, bridge = ls.get("loopback"), ls.get("bridge")
if not loop or not bridge or not ls.get("bridge_up"):
    print("BAD the manager reports loopback=%s bridge=%s bridge_up=%s" % (loop, bridge, ls.get("bridge_up")))
    sys.exit(0)
port = loop.rsplit(":", 1)[1]
found = set()
for line in open(sys.argv[1], encoding="utf-8"):
    f = line.split()
    if len(f) >= 4 and f[3].rsplit(":", 1)[-1] == port:
        found.add(f[3])
want = {loop, bridge}
if found != want:
    print("BAD port %s is bound on %s, want exactly %s" % (port, sorted(found), sorted(want)))
PYEOF

# Counts queued or running edge.apply / edge.reconcile / cert.issue jobs; prints the number or ERR.
read -r -d '' JOBS_PY <<'PYEOF' || true
from stackhull.cli.client import LocalClient

KINDS = {"edge.apply", "edge.reconcile", "cert.issue"}
try:
    c = LocalClient.from_state()
    n = sum(
        1
        for st in ("queued", "running")
        for j in c.get("/api/jobs?status=" + st + "&limit=500")["jobs"]
        if j["kind"] in KINDS
    )
    print(n)
except Exception as exc:  # noqa: BLE001
    print("ERR " + type(exc).__name__)
PYEOF

# stdin: `docker events` lines; prints `BAD <type> <action> <name>` for every event that is not an
# exec_* or health_status of a container.
read -r -d '' EVENTS_PY <<'PYEOF' || true
import sys

OK = {"exec_create", "exec_start", "exec_die", "health_status"}
for line in sys.stdin:
    line = line.rstrip("\n")
    if not line:
        continue
    typ, _, rest = line.partition(" ")
    action = rest.split(":")[0].split(" ")[0]
    name = rest.rsplit(" ", 1)[-1]
    if not (typ == "container" and action in OK):
        print("BAD %s %s %s" % (typ, action, name))
PYEOF

# argv: containers|network; stdin: docker inspect JSON. Prints a canonical JSON of the fields that must
# not change.
read -r -d '' SNAP_PY <<'PYEOF' || true
import json
import sys

data = json.load(sys.stdin)
if sys.argv[1] == "containers":
    out = sorted(
        (
            {
                "Id": c.get("Id"), "Name": c.get("Name"), "Status": (c.get("State") or {}).get("Status"),
                "StartedAt": (c.get("State") or {}).get("StartedAt"), "RestartCount": c.get("RestartCount"),
                "Image": c.get("Image"),
            }
            for c in data
        ),
        key=lambda r: str(r["Id"]),
    )
else:
    out = [{"IPAM": n.get("IPAM"), "Containers": n.get("Containers")} for n in data]
print(json.dumps(out, sort_keys=True))
PYEOF

# argv: mode (basic|complete|classify|plan), report.json [, docker-names file]. Prints `BAD <reason>`
# lines and, for plan, an `INFO` line. Needs the stackhull package (the side venv's python).
read -r -d '' REPORT_PY <<'PYEOF' || true
import json
import os
import re
import sys

mode = sys.argv[1]
r = json.load(open(sys.argv[2], encoding="utf-8"))
secs = r.get("sections") or []
bad = []


def deferred(o, found):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "deferred_to" and v is not None:
                found.append(str(v))
            deferred(v, found)
    elif isinstance(o, list):
        for v in o:
            deferred(v, found)


if mode == "basic":
    if r.get("stored") is not False:
        bad.append("stored is not false")
    if r.get("v1_version") != "0.1.5":
        bad.append("v1_version is %r, want 0.1.5" % r.get("v1_version"))
elif mode == "complete":
    from stackhull.migrate.dryrun import SECTION_NAMES

    if [s.get("n") for s in secs] != list(range(1, 11)):
        bad.append("sections are not numbered 1..10 in order")
    if [s.get("name") for s in secs] != list(SECTION_NAMES):
        bad.append("section names/order differ from the report layout (SECTION_NAMES)")
    bad += ["section %s has status error" % s.get("n") for s in secs if s.get("status") == "error"]
    found = []
    deferred(secs, found)
    bad += ["deferred marker %r does not name a known stage" % d
            for d in found if not re.fullmatch(r"(?:WP-\d+|apply)", d)]
    codes = {b.get("code") for b in r.get("blockers") or []}
    if codes - {"manifest_missing"}:
        bad.append("blocker codes beyond manifest_missing: " + ",".join(sorted(codes - {"manifest_missing"})))
elif mode == "classify":
    names = {n.strip() for n in open(sys.argv[3], encoding="utf-8") if n.strip()}
    items = (secs[1].get("data") or {}).get("containers") if len(secs) > 1 else None
    if items is None:
        bad.append("section 2 has no container list")
        items = []
    got = {i["container"].lstrip("/") for i in items}
    if got != names:
        bad.append("docker has %s not in the report; the report has %s not in docker" % (
            sorted(names - got), sorted(got - names)))
    kinds = {"app", "sidecar", "out_of_set", "leftover", "foreign"}
    bad += ["%s has kind %r" % (i["container"], i.get("kind")) for i in items if i.get("kind") not in kinds]
elif mode == "plan":
    plan = r.get("plan") or {}
    apps = {a.get("app_id"): a for a in plan.get("apps") or []}
    warns = " ".join((secs[1].get("warnings") or []) if len(secs) > 1 else [])
    for app in ("heimdall", "qbittorrent", "sonarr"):
        a = apps.get(app)
        if a is None:
            bad.append(app + " is not mapped")
            continue
        if "@sha256:" not in str(a.get("image")) and not (
            a.get("image_pinned") is False and a.get("v1_container") and a["v1_container"] in warns
        ):
            bad.append(app + ": image is not digest-pinned and no warning names it")
        paths = list((a.get("config_mounts") or {}).values())
        if not paths:
            bad.append(app + ": no config path")
        bad += [app + ": config path " + p + " does not exist" for p in paths if not os.path.isdir(p)]
        if a.get("v1_container") not in (a.get("aliases") or []):
            bad.append(app + ": aliases lack the v1 container name")
    if not os.path.exists(str(plan.get("v1_state_path") or "")):
        bad.append("v1_state_path does not exist")
    q = ((secs[5].get("data") or {}).get("qbittorrent") or {}) if len(secs) > 5 else {}
    res = q.get("result")
    if res in (None, "error"):
        bad.append("section 6 qbittorrent result is %r" % res)
    else:
        print("INFO section 6 qbittorrent result: " + str(res))
for b in bad:
    print("BAD " + b)
PYEOF

# argv: v1 state file, report.json, out file (0600). Prints `loaded <n>`. Collects the values (8+ chars) of
# every secret-bearing v1 key (the package's own list), sonarr's ApiKey, qbittorrent's
# WebUI\Password_PBKDF2 and the .env values of secret-looking keys under the compose working directories.
read -r -d '' COLLECT_PY <<'PYEOF' || true
import ipaddress
import json
import os
import re
import sys

from stackhull.migrate.v1_reader import _OPAQUE

state, report, out = sys.argv[1:4]
SECRETISH = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|PRIVATE", re.I)
vals = set()


def leaves(o, acc):
    if isinstance(o, str):
        acc.append(o)
    elif isinstance(o, dict):
        for v in o.values():
            leaves(v, acc)
    elif isinstance(o, list):
        for v in o:
            leaves(v, acc)


def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in _OPAQUE:
                leaves(v, found)
            else:
                walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)


def files(root, name, depth=4):
    base = root.rstrip("/").count("/")
    for here, dirs, fs in os.walk(root):
        if here.count("/") - base >= depth:
            dirs[:] = []
        for f in fs:
            if f.lower() == name.lower():
                yield os.path.join(here, f)


found = []
walk(json.load(open(state, encoding="utf-8")))
vals.update(found)
plan = json.load(open(report, encoding="utf-8")).get("plan") or {}
wdirs = set()
for a in plan.get("apps") or []:
    for e in [a, *(a.get("sidecars") or [])]:
        if e.get("compose_working_dir"):
            wdirs.add(e["compose_working_dir"])
    cfgs = list((a.get("config_mounts") or {}).values())
    if a.get("app_id") == "sonarr":
        for c in cfgs:
            for p in files(c, "config.xml"):
                vals.update(re.findall(r"<ApiKey>([^<]+)</ApiKey>", open(p, encoding="utf-8", errors="replace").read()))
    if a.get("app_id") == "qbittorrent":
        for c in cfgs:
            for p in files(c, "qBittorrent.conf"):
                for ln in open(p, encoding="utf-8", errors="replace"):
                    if ln.startswith("WebUI\\Password_PBKDF2="):
                        v = ln.split("=", 1)[1].strip().strip('"')
                        vals.add(v)
                        m = re.fullmatch(r"@ByteArray\((.*)\)", v)
                        if m:
                            vals.add(m.group(1))
for d in wdirs:
    p = os.path.join(d, ".env")
    if os.path.isfile(p):
        for ln in open(p, encoding="utf-8", errors="replace"):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "=" in ln:
                k, v = ln.split("=", 1)
                if SECRETISH.search(k):  # keys like HOST_IP or PUID hold no secret and would only false-fail
                    vals.add(v.strip().strip("\"'"))


def plain(v):  # opaque blobs also hold non-secret leaves (bind address, ports, flags): skip those
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return v.isdigit() or v.lower() in ("true", "false", "none", "localhost")


vals = sorted(v for v in vals if len(v) >= 8 and "\n" not in v and not plain(v))
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("".join(v + "\n" for v in vals))
print("loaded %d" % len(vals))
PYEOF

# stdin: the whoami echo template with @DOMAIN@; writes the dynamic file.
read -r -d '' ECHO_YML <<'YMLEOF' || true
http:
  routers:
    gate-echo-sso:
      entryPoints: [websecure]
      rule: "Host(`echo-sso.@DOMAIN@`)"
      middlewares: [cs-sso@file]
      service: gate-echo
      priority: 100
      tls: {}
    gate-echo-bypass:
      entryPoints: [websecure]
      rule: "Host(`echo-sso.@DOMAIN@`) && (Path(`/public`) || PathPrefix(`/public/`))"
      middlewares: [cs-strip@file]
      service: gate-echo
      priority: 200
      tls: {}
    gate-echo-app:
      entryPoints: [websecure]
      rule: "Host(`echo-app.@DOMAIN@`)"
      middlewares: [cs-strip@file]
      service: gate-echo
      priority: 100
      tls: {}
  services:
    gate-echo:
      loadBalancer:
        servers:
          - url: "http://cs-gate-echo:8000"
YMLEOF

mask() { GATE_MASK_DOMAIN="$DOMAIN" "$PY3" -I -c "$MASK_PY"; }

ok() { # <n> <check>
    PASSED=$((PASSED + 1))
    printf 'PASS %s %s\n' "$1" "$2"
}

bad() { # <n> <check> <reason>
    printf 'FAIL %s %s: %s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n' ' ' | cut -c1-400)"
    return 1
}

# Turn a helper's output into a reason (empty when none). `INFO ...` lines are logged; `BAD ...` lines
# and anything unexpected (e.g. a traceback) fail the check, so a helper crash can never pass.
reason_of() { # <helper output>
    printf '%s\n' "$1" | sed -n 's/^INFO /     /p' >&2
    printf '%s\n' "$1" | sed -e '/^INFO /d' -e '/^$/d' -e 's/^BAD //' | tr '\n' ';'
}

verdict() { # <n> <check> <reason>
    if [ -z "$3" ]; then ok "$1" "$2"; else bad "$1" "$2" "$3"; fi
}

tail_of() { printf '%s' "$1" | tail -n 3; }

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
    [ "$MODE" = edge ] && {
        docker rm -f "$ECHO_NAME" >/dev/null 2>&1
        rm -f -- "$ECHO_FILE"
    }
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
        echo "FAIL 0 prerequisites: python3 not found" >&2
        exit 2
    fi
}

# --- edge mode helpers ------------------------------------------------------------------------------

# <cookie header file or -> <method> <host> <path> [curl args]; prints the HTTP code, headers in $TMP/h,
# body in $TMP/b. The cookie header file is passed with -H @file, never as a value.
hreq() {
    local cf="$1" m="$2" host="$3" path="$4" args
    shift 4
    args=(-sk --max-time 20 --path-as-is --resolve "${host}:${HTTPS}:127.0.0.1" -X "$m" -D "$TMP/h" -o "$TMP/b" -w '%{http_code}')
    [ "$cf" = - ] || args+=(-H "@${cf}")
    curl "${args[@]}" "$@" "https://${host}:${HTTPS}${path}"
}

hdr() { tr -d '\r' <"$TMP/h" | sed -n "s/^$1: *//Ip" | head -n 1; }

cookies() { # <out name> <jar> <items...>: writes $TMP/<out name>
    local out="$TMP/$1" jar="$2"
    shift 2
    pyrun "$COOKIE_PY" "$jar" "$out" "$@"
}

login() { # <rd or ""> <jar>; prints the HTTP code, headers in $TMP/lh, body in $TMP/lb
    printf '%s' "$ADMIN_PW" | pyrun "$LOGIN_PY" "$ADMIN" "$1" |
        curl -sk --max-time 20 --resolve "${PANEL}:${HTTPS}:127.0.0.1" -D "$TMP/lh" -o "$TMP/lb" -c "$2" \
            -H 'Content-Type: application/json' --data-binary @- -w '%{http_code}' \
            "https://${PANEL}:${HTTPS}/api/auth/login"
}

busy_jobs() {
    if [ -z "$CSPY" ]; then echo ERR; return; fi
    "$CSPY" -I -c "$JOBS_PY" 2>/dev/null
}

wait_idle() { # up to 5 minutes
    local n
    for _ in $(seq 1 60); do
        n="$(busy_jobs)"
        [ "$n" = 0 ] && return 0
        sleep 5
    done
    return 1
}

start_echo() {
    wait_idle || { echo "an edge.apply, edge.reconcile or cert.issue job is still queued or running (or unreadable)"; return 1; }
    docker rm -f "$ECHO_NAME" >/dev/null 2>&1
    docker run -d --name "$ECHO_NAME" --network "$NET" --read-only --cap-drop ALL \
        --security-opt no-new-privileges "$ECHO_IMAGE" --port 8000 >/dev/null 2>&1 ||
        { echo "docker run of the echo backend failed"; return 1; }
    (umask 077 && printf '%s\n' "$ECHO_YML" | sed "s/@DOMAIN@/${DOMAIN}/g" >"$ECHO_FILE") ||
        { echo "could not write the echo dynamic file"; return 1; }
    for _ in $(seq 1 10); do
        [ "$(hreq - GET "echo-app.${DOMAIN}" /)" = 200 ] && return 0
        sleep 1
    done
    echo "the echo routers did not answer within 10 s"
    return 1
}

# --- edge checks ------------------------------------------------------------------------------------

check_1() {
    local n="manager unit and listeners" unit reason
    unit="$(systemctl is-active stackhull.service 2>&1)"
    [ "$unit" = active ] || { bad 1 "$n" "stackhull.service is ${unit}"; return; }
    "$CS" status --json >"$TMP/status.json" 2>/dev/null || { bad 1 "$n" "cs status --json failed"; return; }
    ss -Htlnp >"$TMP/ss.txt" 2>&1
    reason="$(reason_of "$(pyrun "$LISTEN_PY" "$TMP/ss.txt" "$TMP/status.json" 2>&1)")"
    verdict 1 "$n" "$reason"
}

check_2() {
    local n="wizard completed setup" dom skipped state hs reason=""
    dom="$(printf '%s' "$EDGE_JSON" | jget edge.domain)"
    skipped="$(printf '%s' "$EDGE_JSON" | jget edge.domain_skipped)"
    [ "$dom" = "$DOMAIN" ] || reason="edge.domain is not CS_GATE_DOMAIN; "
    [ "$skipped" = false ] || reason="${reason}domain_skipped is ${skipped}; "
    state="$("$CS" list --json 2>/dev/null | pyrun 'import json,sys
for a in json.load(sys.stdin)["apps"]:
    if a["id"] == "heimdall":
        print(a["installed"], a["state"])')"
    [ "$state" = "True running" ] || reason="${reason}heimdall installed/state is '${state}'; "
    hs="$(docker inspect cs-heimdall --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' 2>&1)"
    case "$hs" in "running healthy" | "running none") ;; *) reason="${reason}cs-heimdall is '${hs}'; " ;; esac
    verdict 2 "$n" "$reason"
}

check_3() {
    local n="staging certificate served" name san issuer reason="" h
    for name in "$PANEL" "heimdall.${DOMAIN}"; do
        h="$name"
        openssl s_client -connect "127.0.0.1:${HTTPS}" -servername "$name" </dev/null 2>/dev/null |
            openssl x509 -out "$TMP/c.pem" 2>/dev/null || { reason="${reason}${h}: no certificate served; "; continue; }
        issuer="$(openssl x509 -in "$TMP/c.pem" -noout -issuer 2>&1)"
        case "$issuer" in *STAGING*) ;; *) reason="${reason}${h}: issuer is not a STAGING CA; " ;; esac
        san="$(openssl x509 -in "$TMP/c.pem" -noout -ext subjectAltName 2>&1)"
        case "$san" in
            *"DNS:${name}"* | *"DNS:*.${DOMAIN}"*) ;;
            *) reason="${reason}${h}: SAN does not cover the name; " ;;
        esac
        openssl x509 -in "$TMP/c.pem" -noout -checkend 0 >/dev/null 2>&1 || reason="${reason}${h}: notAfter is not in the future; "
    done
    verdict 3 "$n" "$reason"
}

check_4() {
    local n="cert store agrees" reason
    reason="$("$CS" cert status --json 2>&1 | pyrun 'import json,sys
rows = json.load(sys.stdin)
bad = []
if not rows:
    bad.append("no certificate row")
for r in rows:
    if r.get("staging") is not True:
        bad.append(r["name"] + " is not staging")
    if r.get("needs_issue") is not False:
        bad.append(r["name"] + " needs_issue")
    if r.get("status") != "active":
        bad.append(r["name"] + " status " + str(r.get("status")))
print("; ".join(bad))' 2>&1)"
    verdict 4 "$n" "$reason"
}

check_5() {
    local n="panel over HTTPS" reason="" code
    code="$(hreq - GET "$PANEL" /)"
    [ "$code" = 200 ] || reason="GET / returned ${code}; "
    grep -qiE '<!doctype html|<html' "$TMP/b" || reason="${reason}/ is not the SPA's HTML; "
    code="$(hreq - GET "$PANEL" /api/health)"
    [ "$code" = 200 ] || reason="${reason}/api/health returned ${code}; "
    verdict 5 "$n" "$reason"
}

check_6() {
    local n="login cookies" code
    code="$(login "" "$TMP/jar")"
    [ "$code" = 200 ] || { bad 6 "$n" "login returned ${code}"; return; }
    verdict 6 "$n" "$(reason_of "$(pyrun "$ATTR_PY" "$DOMAIN" <"$TMP/lh" 2>&1)")"
}

check_7() {
    local n="login rd safety" reason="" code got
    code="$(login "$HEIMDALL" "$TMP/jar7")"
    got="$(jget redirect <"$TMP/lb" 2>&1)"
    { [ "$code" = 200 ] && [ "$got" = "$HEIMDALL" ]; } || reason="same-domain rd: ${code}, redirect is not the heimdall URL; "
    code="$(login "https://evil.example.invalid/" "$TMP/jar7")"
    got="$(jget redirect <"$TMP/lb" 2>&1)"
    { [ "$code" = 200 ] && [ "$got" = null ]; } || reason="${reason}foreign rd: ${code}, redirect is not null; "
    verdict 7 "$n" "$reason"
}

check_8() {
    local n="SSO redirect" code loc reason="" rd
    code="$(hreq - GET "heimdall.${DOMAIN}" /)"
    loc="$(hdr location)"
    [ "$code" = 302 ] || reason="status ${code}, want 302; "
    case "$loc" in
        "https://${PANEL}${PORT_SFX}/login?rd="*) ;;
        *) reason="${reason}Location does not start with the panel login; " ;;
    esac
    rd="$(printf '%s' "${loc#*rd=}" | pyrun 'import sys,urllib.parse
print(urllib.parse.unquote(sys.stdin.read()))')"
    [ "$rd" = "$HEIMDALL" ] || reason="${reason}rd does not decode to the heimdall URL; "
    verdict 8 "$n" "$reason"
}

check_9() {
    local n="non-GET without a session" code
    code="$(hreq - POST "heimdall.${DOMAIN}" / -d '')"
    verdict 9 "$n" "$([ "$code" = 401 ] || echo "status ${code}, want 401")"
}

check_10() {
    local n="SSO pass-through" code
    cookies c_sso "$TMP/jar" cs_sso >/dev/null || { bad 10 "$n" "no cs_sso in the jar"; return; }
    code="$(hreq "$TMP/c_sso" GET "heimdall.${DOMAIN}" /)"
    verdict 10 "$n" "$([ "$code" = 200 ] || echo "status ${code}, want 200")"
}

echo_get() { # <host> <path> <cookie file or -> -> code; body in $TMP/b
    hreq "$3" GET "$1" "$2"
}

check_11() {
    local n="cookies stripped, sso mode" code reason
    cookies c_all "$TMP/jar" cs_sso cs_admin cs_csrf gate_keep=1 >/dev/null || { bad 11 "$n" "cookie files could not be built"; return; }
    code="$(echo_get "$ECHO_SSO" / "$TMP/c_all")"
    [ "$code" = 200 ] || { bad 11 "$n" "status ${code}, want 200"; return; }
    reason="$(reason_of "$(pyrun "$ECHO_PY" exact 'gate_keep=1' nocs <"$TMP/b" 2>&1)")"
    verdict 11 "$n" "$reason"
}

check_12() {
    local n="cookies stripped, app mode" code
    code="$(echo_get "$ECHO_APP" / "$TMP/c_all")"
    [ "$code" = 200 ] || { bad 12 "$n" "status ${code}, want 200"; return; }
    verdict 12 "$n" "$(reason_of "$(pyrun "$ECHO_PY" exact 'gate_keep=1' <"$TMP/b" 2>&1)")"
}

check_13() {
    local n="only cs_* cookies" code reason="" h
    cookies c_cs "$TMP/jar" cs_sso cs_admin cs_csrf >/dev/null || { bad 13 "$n" "cookie files could not be built"; return; }
    for h in "$ECHO_SSO" "$ECHO_APP"; do
        code="$(echo_get "$h" / "$TMP/c_cs")"
        [ "$code" = 200 ] || { reason="${reason}${h}: status ${code}; "; continue; }
        reason="${reason}$(reason_of "$(pyrun "$ECHO_PY" none <"$TMP/b" 2>&1)")"
    done
    verdict 13 "$n" "$reason"
}

check_14() {
    local n="bypass path" code reason="" p
    code="$(echo_get "$ECHO_SSO" /public -)"
    [ "$code" = 200 ] || reason="/public status ${code}; "
    cookies c_keep "$TMP/jar" cs_sso gate_keep=1 >/dev/null
    code="$(echo_get "$ECHO_SSO" /public/x "$TMP/c_keep")"
    if [ "$code" = 200 ]; then
        reason="${reason}$(reason_of "$(pyrun "$ECHO_PY" exact 'gate_keep=1' <"$TMP/b" 2>&1)")"
    else
        reason="${reason}/public/x status ${code}; "
    fi
    for p in /private /publicx; do
        code="$(echo_get "$ECHO_SSO" "$p" -)"
        { [ "$code" = 302 ] && case "$(hdr location)" in *"/login"*) true ;; *) false ;; esac; } ||
            reason="${reason}${p} status ${code}, not a login redirect; "
    done
    verdict 14 "$n" "$reason"
}

check_15() {
    local n="cookie scopes and CSRF" reason="" code
    code="$(hreq "$TMP/c_sso" GET "$PANEL" /api/apps)"
    [ "$code" = 401 ] || reason="cs_sso on the panel API: ${code}, want 401; "
    cookies c_admin "$TMP/jar" cs_admin >/dev/null
    code="$(hreq "$TMP/c_admin" GET "heimdall.${DOMAIN}" /)"
    { [ "$code" = 302 ] && case "$(hdr location)" in *"/login"*) true ;; *) false ;; esac; } ||
        reason="${reason}cs_admin on heimdall: ${code}, want a login redirect; "
    code="$(hreq "$TMP/c_admin" POST "$PANEL" /api/auth/logout -d '')"
    { [ "$code" = 403 ] && [ "$(jget code <"$TMP/b")" = csrf_failed ]; } ||
        reason="${reason}logout without X-CSRF-Token: ${code}, want 403 csrf_failed; "
    verdict 15 "$n" "$reason"
}

check_16() {
    local n="setup is closed" reason="" code out rc
    # a well-formed throwaway body: an empty one would be a 422 before the already_set_up check
    code="$(hreq - POST "$PANEL" /api/auth/setup -H 'Content-Type: application/json' \
        -d '{"token":"gate-probe","username":"gate-probe","password":"gate-probe-not-a-secret"}')"
    { [ "$code" = 409 ] && [ "$(jget code <"$TMP/b")" = already_set_up ]; } || reason="setup returned ${code}, want 409 already_set_up; "
    out="$("$CS" setup --issue-token 2>/dev/null)"
    rc=$?
    [ "$rc" -ne 0 ] || reason="${reason}cs setup --issue-token exited 0; "
    [ -z "$out" ] || reason="${reason}cs setup --issue-token printed to stdout; "
    verdict 16 "$n" "$reason"
}

check_17() {
    local n="no published app ports" out
    out="$(docker port cs-heimdall 2>&1)"
    verdict 17 "$n" "$([ -z "$out" ] || echo "cs-heimdall publishes: $(tail_of "$out")")"
}

check_18() {
    local n="Traefik hardening" reason="" img ports p listen
    img="$(docker inspect cs-traefik --format '{{.Config.Image}}' 2>&1)"
    case "$img" in *@sha256:*) ;; *) reason="the image is not digest-pinned; " ;; esac
    docker inspect cs-traefik --format '{{range .Mounts}}{{.Source}}{{println}}{{end}}' 2>&1 | grep -q 'docker\.sock' &&
        reason="${reason}docker.sock is mounted; "
    grep -nE '^[[:space:]]*api:' "${STATE_DIR}/traefik/static.yml" >/dev/null 2>&1 && reason="${reason}static.yml has an api key; "
    ports="$(docker port cs-traefik 2>&1 | sed 's/ ->.*//' | sort -u | tr '\n' ' ')"
    for p in $ports; do
        case "$p" in 80/tcp | 443/tcp) ;; *) reason="${reason}unexpected published port ${p}; " ;; esac
    done
    # sort -u puts 443/tcp before 80/tcp, so test each on its own
    case " $ports" in *" 80/tcp "*) ;; *) reason="${reason}80 is not published; " ;; esac
    case " $ports" in *" 443/tcp "*) ;; *) reason="${reason}443 is not published; " ;; esac
    listen="$(ss -Htln 'sport = :8080' 2>&1)"
    [ -z "$listen" ] || reason="${reason}something listens on 8080; "
    verdict 18 "$n" "$reason"
}

check_19() {
    local n="HTTP to HTTPS" code loc
    code="$(curl -sk --max-time 20 --resolve "heimdall.${DOMAIN}:${HTTP}:127.0.0.1" -D "$TMP/h" -o /dev/null -w '%{http_code}' \
        "http://heimdall.${DOMAIN}:${HTTP}/")"
    loc="$(hdr location)"
    case "$code" in 3??) ;; *) bad 19 "$n" "status ${code}, want 3xx"; return ;; esac
    case "$loc" in
        "https://heimdall.${DOMAIN}"*) ok 19 "$n" ;;
        *) bad 19 "$n" "Location does not start with https://heimdall.<domain>" ;;
    esac
}

check_20() {
    local n="ACME webroot" reason="" dir tok body code
    dir="${STATE_DIR}/acme/webroot/.well-known/acme-challenge"
    # never mkdir it: a root-owned challenge dir breaks lego (65534) HTTP-01 (WP-15a2, certs.lego.acme_dirs)
    [ -d "$dir" ] || { bad 20 "$n" "the challenge dir is missing (certs.lego.acme_dirs makes it)"; return; }
    tok="gate$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    body="content-${tok}"
    printf '%s' "$body" >"${dir}/${tok}"
    code="$(curl -s --max-time 20 --path-as-is --resolve "${PANEL}:${HTTP}:127.0.0.1" -o "$TMP/b" -w '%{http_code}' \
        "http://${PANEL}:${HTTP}/.well-known/acme-challenge/${tok}")"
    rm -f -- "${dir}/${tok}"
    { [ "$code" = 200 ] && [ "$(cat "$TMP/b")" = "$body" ]; } || reason="token fetch: ${code} or wrong content; "
    code="$(curl -s --max-time 20 --path-as-is --resolve "${PANEL}:${HTTP}:127.0.0.1" -o /dev/null -w '%{http_code}' \
        "http://${PANEL}:${HTTP}/.well-known/acme-challenge/..%2f..%2fcs.db")"
    [ "$code" = 404 ] || reason="${reason}traversal returned ${code}, want 404; "
    verdict 20 "$n" "$reason"
}

check_21() {
    local n="state perms" reason="" got gid pk found=0 loose
    gid="$("$CS" settings show media --json 2>/dev/null | jget media.pgid)"
    got="$(stat -c '%U:%G %a' "$STATE_DIR" 2>&1)"; [ "$got" = "root:root 700" ] || reason="state dir is ${got}; "
    got="$(stat -c '%a' "${STATE_DIR}/cs.db" 2>&1)"; [ "$got" = 600 ] || reason="${reason}cs.db is ${got}; "
    got="$(stat -c '%a' "${STATE_DIR}/traefik" 2>&1)"; [ "$got" = 700 ] || reason="${reason}traefik/ is ${got}; "
    got="$(stat -c '%U %g %a' "${STATE_DIR}/certs" 2>&1)"; [ "$got" = "root ${gid} 750" ] || reason="${reason}certs/ is ${got}, want root ${gid} 750; "
    for pk in "${STATE_DIR}"/certs/*/v*/privkey.pem; do
        [ -e "$pk" ] || continue
        found=$((found + 1))
        got="$(stat -c '%U %g %a' "$pk" 2>&1)"
        [ "$got" = "root ${gid} 640" ] || reason="${reason}a privkey.pem is ${got}, want root ${gid} 640; "
    done
    [ "$found" -gt 0 ] || reason="${reason}no privkey.pem found; "
    # a symlink's own 0777 mode is never used for access (the `current` link), so skip links
    loose="$(find "${STATE_DIR}/certs" ! -type l -perm -o+r 2>/dev/null | wc -l)"
    [ "$loose" = 0 ] || reason="${reason}${loose} entries under certs/ are world-readable; "
    verdict 21 "$n" "$reason"
}

main_edge() {
    local r
    TOTAL=21
    EDGE_JSON="$("$CS" settings show edge --json 2>/dev/null)"
    HTTPS="$(printf '%s' "$EDGE_JSON" | jget edge.https_port)"
    HTTP="$(printf '%s' "$EDGE_JSON" | jget edge.http_port)"
    PANEL="$(printf '%s' "$EDGE_JSON" | jget edge.panel_host).${DOMAIN}"
    case "${HTTPS}${HTTP}" in '' | *[!0-9]*) echo "FAIL 0 prerequisites: cs settings show edge --json gave no ports" >&2; return 1 ;; esac
    PORT_SFX=""; [ "$HTTPS" = 443 ] || PORT_SFX=":${HTTPS}"
    HEIMDALL="https://heimdall.${DOMAIN}${PORT_SFX}/"
    ECHO_SSO="echo-sso.${DOMAIN}"; ECHO_APP="echo-app.${DOMAIN}"
    check_1; check_2; check_3; check_4; check_5; check_6; check_7; check_8; check_9; check_10
    if r="$(start_echo)"; then
        check_11; check_12; check_13; check_14
    else
        for n in 11 12 13 14; do bad "$n" "echo backend" "$r"; done
    fi
    check_15; check_16; check_17; check_18; check_19; check_20; check_21
}

# --- dryrun mode ------------------------------------------------------------------------------------

REPORT_JSON="${PWD}/report.json"
REPORT_TXT="${PWD}/report.txt"

check_22() {
    local n="v1 sandbox preconditions" reason="" next secs p
    "$CS" --version >/dev/null 2>&1 || reason="${CS} does not run; "
    systemctl cat cognitivesystems-update.service >/dev/null 2>&1 || reason="${reason}no cognitivesystems-update.service; "
    systemctl cat cognitivesystems-update.timer >/dev/null 2>&1 || reason="${reason}no cognitivesystems-update.timer; "
    systemctl cat stackhull.service >/dev/null 2>&1 && reason="${reason}a stackhull.service exists; "
    for p in /var/lib/stackhull /etc/stackhull; do
        [ ! -e "$p" ] || reason="${reason}${p} exists; "
    done
    next="$(systemctl show cognitivesystems-update.timer --property=NextElapseUSecRealtime --value 2>/dev/null)"
    if [ -z "$next" ]; then # v1 installs a monotonic timer (OnBootSec/OnUnitActiveSec): no realtime next run
        next="$(LC_ALL=C systemctl list-timers --all --no-legend cognitivesystems-update.timer 2>/dev/null |
            awk '$2 ~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/ {print $2 " " $3; exit}')"
    fi
    secs="$(date -d "$next" +%s 2>/dev/null)"
    if [ -z "$secs" ]; then
        reason="${reason}the update timer has no readable next run ('${next}'); "
    elif [ "$secs" -le $(($(date +%s) + 1800)) ]; then
        reason="${reason}the update timer runs within 30 minutes; "
    fi
    verdict 22 "$n" "$reason"
}

snap() { # <dir>: one file per thing that must not change
    local d="$1" ids=() wd u
    mkdir -p "$d"
    mapfile -t ids < <(docker ps -aq 2>/dev/null)
    : >"$d/workdirs"
    if [ "${#ids[@]}" -gt 0 ]; then
        docker inspect "${ids[@]}" 2>/dev/null | pyrun "$SNAP_PY" containers >"$d/containers"
        docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "${ids[@]}" 2>/dev/null |
            sort -u >"$d/workdirs"
    else
        echo none >"$d/containers"
    fi
    docker network inspect "$NET" 2>/dev/null | pyrun "$SNAP_PY" network >"$d/network" 2>/dev/null || echo absent >"$d/network"
    systemctl list-units --all 'stackhull*' --no-legend --plain >"$d/units" 2>&1
    : >"$d/unitprops"
    while read -r u _; do
        systemctl show -p ActiveState -p UnitFileState "$u" >>"$d/unitprops" 2>&1
    done <"$d/units"
    iptables -S >"$d/iptables" 2>&1
    ip6tables -S >"$d/ip6tables" 2>&1
    if [ -n "${V1_STATE:-}" ] && [ -f "$V1_STATE" ]; then sha256sum "$V1_STATE" | cut -d' ' -f1 >"$d/v1state"; else echo none >"$d/v1state"; fi
    : >"$d/workfiles"
    while IFS= read -r wd; do
        [ -d "$wd" ] && find "$wd" -xdev -type f -print0 2>/dev/null | sort -z | xargs -0 -r sha256sum >>"$d/workfiles" 2>/dev/null
    done <"$d/workdirs"
}

check_23() {
    local n="dry-run runs without the manager" rc1 rc2 reason=""
    "$CS" migrate --dry-run --json >"$REPORT_JSON" 2>"$TMP/err.json"; rc1=$?
    "$CS" migrate --dry-run >"$REPORT_TXT" 2>"$TMP/err.txt"; rc2=$?
    case "$rc1" in 0 | 2) ;; *) reason="--json exited ${rc1}; " ;; esac
    case "$rc2" in 0 | 2) ;; *) reason="${reason}text run exited ${rc2}; " ;; esac
    reason="${reason}$(reason_of "$("$CSPY" -I -c "$REPORT_PY" basic "$REPORT_JSON" 2>&1)")"
    verdict 23 "$n" "$reason"
}

check_24() {
    verdict 24 "complete report" "$(reason_of "$("$CSPY" -I -c "$REPORT_PY" complete "$REPORT_JSON" 2>&1)")"
}

check_25() {
    docker ps -a --format '{{.Names}}' >"$TMP/names.txt" 2>/dev/null
    verdict 25 "every container classified" "$(reason_of "$("$CSPY" -I -c "$REPORT_PY" classify "$REPORT_JSON" "$TMP/names.txt" 2>&1)")"
}

check_26() {
    verdict 26 "plan sanity" "$(reason_of "$("$CSPY" -I -c "$REPORT_PY" plan "$REPORT_JSON" 2>&1)")"
}

check_27() {
    local n="v1 unchanged" f diff="" names=""
    snap "$TMP/after"
    for f in "$TMP"/before/*; do
        f="$(basename "$f")"
        names="${names}${f} "
        [ "$(sha256sum <"$TMP/before/$f")" = "$(sha256sum <"$TMP/after/$f" 2>/dev/null)" ] || diff="${diff}${f} "
    done
    printf '     compared: %s\n' "$names" >&2
    verdict 27 "$n" "$([ -z "$diff" ] || echo "changed: ${diff}")"
}

check_28() {
    local n="no mutating Docker event" out
    out="$(timeout 60 docker events --since "$T0" --until "$T1" --format '{{.Type}} {{.Action}} {{.Actor.Attributes.name}}' 2>&1 | pyrun "$EVENTS_PY" 2>&1)"
    verdict 28 "$n" "$(printf '%s\n' "$out" | sed -n 's/^BAD //p' | head -n 5 | tr '\n' ';')"
}

check_29() {
    local n="no manager state, no leftovers" reason="" p
    for p in /var/lib/stackhull /etc/stackhull; do
        [ ! -e "$p" ] || reason="${reason}${p} exists; "
    done
    compgen -G '/tmp/cs-dryrun-*' >/dev/null && reason="${reason}a /tmp/cs-dryrun-* directory is left; "
    verdict 29 "$n" "$reason"
}

check_30() {
    local n="no secret value in the output" loaded vals="$TMP/secret-values" hits=0 f c
    [ -n "$V1_STATE" ] || V1_STATE="$("$CSPY" -I -c 'import json,sys
print(json.load(open(sys.argv[1]))["plan"]["v1_state_path"])' "$REPORT_JSON" 2>/dev/null)"
    loaded="$("$CSPY" -I -c "$COLLECT_PY" "$V1_STATE" "$REPORT_JSON" "$vals" 2>&1 | sed -n 's/^loaded //p')"
    case "$loaded" in '' | *[!0-9]*) bad 30 "$n" "the value collector failed"; return ;; esac
    for f in "$REPORT_JSON" "$REPORT_TXT" "$TMP/err.json" "$TMP/err.txt"; do
        c="$(grep -c -F -f "$vals" "$f" 2>/dev/null)"
        hits=$((hits + ${c:-0}))
    done
    printf '     values loaded: %s, matches: %s\n' "$loaded" "$hits" >&2
    if [ "$loaded" -lt 3 ]; then bad 30 "$n" "only ${loaded} secret values loaded, want at least 3"; return; fi
    verdict 30 "$n" "$([ "$hits" = 0 ] || echo "${hits} output lines contain a secret value")"
}

main_dryrun() {
    TOTAL=9
    [ -n "$CSPY" ] || { echo "FAIL 0 prerequisites: no python next to ${CS} (set CS_GATE_CS to the side venv's cs)" >&2; return 1; }
    TOTAL=9
    if ! check_22; then printf '%s/%s passed (stopped at check 22)\n' "$PASSED" "$TOTAL"; return 1; fi
    V1_STATE="$("$CSPY" -I -c 'from stackhull.migrate.v1_reader import discover_state
p = discover_state()
print(p or "")' 2>/dev/null)"
    umask 077
    snap "$TMP/before"
    T0="$(date +%s)"
    check_23
    T1="$(date +%s)"
    check_24; check_25; check_26; check_27; check_28; check_29; check_30
}

# --- entry ------------------------------------------------------------------------------------------

usage() {
    echo "usage: m2_gate.sh edge|dryrun   (edge needs CS_GATE_DOMAIN and CS_GATE_ADMIN)" >&2
    exit 2
}

case "$MODE" in
    edge) [ -n "$DOMAIN" ] && [ -n "$ADMIN" ] || usage ;;
    dryrun) ;;
    *) usage ;;
esac

find_python
TMP="$(mktemp -d /tmp/m2gate.XXXXXX)" || exit 2
chmod 700 "$TMP"
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "$MODE" = edge ]; then
    printf 'Admin password for %s (not echoed): ' "$ADMIN" >&2
    read -rs ADMIN_PW || { echo "no password read (a terminal is needed)" >&2; exit 2; }
    echo >&2
fi

{
    if [ "$MODE" = edge ]; then main_edge; else main_dryrun; fi
    rc=$?
    printf '%s/%s passed\n' "$PASSED" "$TOTAL"
    [ "$rc" -eq 0 ] && [ "$PASSED" -eq "$TOTAL" ]
} 2>&1 | mask
exit "${PIPESTATUS[0]}"
