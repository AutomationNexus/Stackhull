#!/usr/bin/env bash
# The hardening gate, run as root on the DISPOSABLE sandbox VM only (never production).
# It turns every deferred runtime claim about exposure, listeners and container hardening into one scripted,
# repeatable run. Steps (selected by name in CS_GATE_STEPS; an unknown name exits 2), each ending PASS/FAIL, RECORD, SKIP or MANUAL:
#   baseline       doctor JSON and every installed app's exposure (RECORD)
#   listeners      every bundled app moved to `internal`; no public listener outside the edge
#   outside-scan   outside scan over v4 and v6: the manifest port list closed, 80/443 open (or MANUAL)
#   app-to-app     with every app internal, each still reaches its peers (sonarr/radarr -> prowlarr and qbittorrent,
#                  prowlarr -> flaresolverr/byparr, tautulli/seerr -> plex)
#   links-sync     links.sync succeeded (cs.db truth) and doctor not worse than the baseline
#   observability  Prometheus targets, Loki recent line, ntfy round trip (homepage is a RECORD)
#   reopen-ports   one app back on `lan` re-opens its ports; the Close ports / Move to LAN actions
#   peer-port      qbittorrent's peer port is not on the host address; the forwarded port (RECORD)
#   grant-overlap  a timed grant expires while a redeploy overlaps it; both jobs clean
#   vpn-self-heal  self-heal after a gluetun restart (needs CS_GATE_VPN_READY=1; or SKIP)
#   vpn-leak       vpn_leak.sh, then the ULA reachability check (or SKIP)
#   hardening      a redeploy with container hardening on, then the doctor hint
#   gluetun-caps   the gluetun capability bisection (MANUAL)
#   refusals       Traefik :8082 and the bridge listener refused from a stack net; panel login (MANUAL)
#   delegation     opt-in: stalwart_exchange_gate.sh, forwards_gate.sh, m1-m5
#   restore        the exact commands that put every app back on its baseline exposure (MANUAL);
#                  not selectable: it always runs last and prints nothing when the baseline step did not run
# Environment (no default for any host or secret; nothing secret is passed on argv):
#   CS_GATE_SANDBOX=1      required: confirms this is the disposable test VM
#   CS_GATE_CS             the cs binary
#   CS_STATE_DIR           the state dir (cs.db, local-token, traefik/static.yml live here)
#   CS_GATE_CS_TOML        cs.toml, for the manager's own port (default /etc/stackhull/cs.toml)
#   CS_GATE_PUBLIC_V4      the VM's own public address (outside-scan; unset -> the scan steps are MANUAL)
#   CS_GATE_PUBLIC_V6      the same over IPv6
#   CS_GATE_SCAN_CMD       a command prefix that runs nmap from a second machine, e.g. "ssh scanner"
#   CS_GATE_VPN_READY=1    the operator's VPN account is configured (vpn-self-heal/vpn-leak/peer-port records)
#   CS_GATE_LEAK_TARGET    a reachable internet TCP service (host:port) for vpn_leak.sh (vpn-leak; unset -> SKIP)
#   CS_GATE_LEAK_APPS      the apps on the shared VPN for vpn_leak.sh's --shared-apps (vpn-leak; default: its own)
#   CS_GATE_PY3            a python that imports the installed stackhull package (the facts steps);
#                          default python3 on PATH -- on an install.sh host point it at the install's venv python
#   CS_GATE_ULA_PEER       an in-LAN service URL a member may GET, for the ULA check
#   CS_GATE_STEPS          comma list (default: every step but delegation, which is opt-in)
# Prints PASS/FAIL/SKIP/RECORD/MANUAL lines and `<passed>/<total> passed`; exits non-zero on any FAIL.
# The driver never restores an exposure silently: the restore step prints the way back.
set -uo pipefail
umask 077

if [ "${CS_GATE_SANDBOX:-}" != 1 ]; then
    echo "refusing: set CS_GATE_SANDBOX=1 to confirm this is the disposable sandbox VM" >&2
    exit 2
fi

VALID_STEPS="baseline listeners outside-scan app-to-app links-sync observability reopen-ports peer-port grant-overlap vpn-self-heal vpn-leak hardening gluetun-caps refusals delegation"
unknown=""
IFS=',' read -r -a _req <<<"${CS_GATE_STEPS:-}"
for _s in "${_req[@]+"${_req[@]}"}"; do
    [ -z "$_s" ] && continue
    case ",${VALID_STEPS// /,}," in *",$_s,"*) ;; *) unknown="$unknown $_s" ;; esac
done
if [ -n "$unknown" ]; then
    echo "unknown step name(s) in CS_GATE_STEPS:$unknown" >&2
    echo "valid steps: ${VALID_STEPS// /,}" >&2
    exit 2
fi

CS="${CS_GATE_CS:?set CS_GATE_CS to the cs binary}"
STATE="${CS_STATE_DIR:?set CS_STATE_DIR to the manager state dir}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
PUB_V4="${CS_GATE_PUBLIC_V4:-}"
PUB_V6="${CS_GATE_PUBLIC_V6:-}"
SCAN="${CS_GATE_SCAN_CMD:-}"
VPN_READY="${CS_GATE_VPN_READY:-0}"
ULA_PEER="${CS_GATE_ULA_PEER:-}"
STEPS="${CS_GATE_STEPS:-baseline,listeners,outside-scan,app-to-app,links-sync,observability,reopen-ports,peer-port,grant-overlap,vpn-self-heal,vpn-leak,hardening,gluetun-caps,refusals}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROBE="$SCRIPT_DIR/hardening_probe.py"
PY3="${CS_GATE_PY3:-$(command -v python3 || true)}"
DB="$STATE/cs.db"
STATIC="$STATE/traefik/static.yml"
PASSED=0 TOTAL=0 FAILED=0
B0_OK=0 B0_WARN=0 B0_FAIL=0  # baseline defaults: CS_GATE_STEPS=links-sync alone must not trip set -u

if [ -z "$PY3" ]; then
    echo "python3 is required" >&2
    exit 2
fi

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT

pass() { TOTAL=$((TOTAL + 1)); PASSED=$((PASSED + 1)); echo "PASS $1 $2"; }
fail() { TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); echo "FAIL $1 $2: $3"; }
skip() { echo "SKIP $1 $2: $3"; }
record() { echo "RECORD $1 $2"; }
manual() { echo "MANUAL $1 $2"; }
verdict() { if [ -z "${3:-}" ]; then pass "$1" "$2"; else fail "$1" "$2" "$3"; fi; } # <id> <what> <reason or empty>
want() { case ",$STEPS," in *",$1,"*) return 0 ;; esac; return 1; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

PORT="$(sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CS_TOML" 2>/dev/null | head -n 1)"
PORT="${PORT:-8800}"
TOKH="$TMP/token.h"
: >"$TOKH"
if [ -r "$STATE/local-token" ]; then
    printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$STATE/local-token")" >"$TOKH"  # 0600, never argv
fi
api() { # METHOD PATH [JSON]
    local args=(-sS --max-time 60 -X "$1" -H "@${TOKH}" -H 'Accept: application/json')
    [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' --data-binary "$3")
    curl "${args[@]}" "http://127.0.0.1:${PORT}$2" 2>/dev/null
}
jx() { # <expression on d, the JSON document>
    "$PY3" -I -c 'import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    print("")
    raise SystemExit(0)
print(eval(sys.argv[1]))' "$1" 2>/dev/null
}
probe() { "$PY3" -I "$PROBE" "$@" 2>/dev/null; } # every untrusted-output parse runs isolated
probe_reason() { # <exit code> <probe output>: empty on a pass (exit 0 and a VERDICT line), else why
    local rc="$1" out="$2" why
    if [ "$rc" = 0 ] && printf '%s\n' "$out" | grep -qE '^VERDICT (PASS|FAIL)$'; then
        return 0
    fi
    why="$(printf '%s\n' "$out" | sed '/^VERDICT/d' | head -n 3 | tr '\n' ' ')"
    if [ "$rc" = 0 ]; then
        printf '%s' "${why:-no VERDICT line (probe exit 0)}"
    else
        printf '%s' "${why:-probe exit $rc}"
    fi
}

# Manifest facts, from the installed package's own registry (never a hard-coded port list).
facts() { # <installed ids...>: CONTAINER / PORT / OPTOUT / NOHEALTH / PAIR lines, or FACTFAIL
    "$PY3" -I - "$@" <<'PYFACT'
from __future__ import annotations
import sys

try:
    from stackhull.apps import dockerapi
    from stackhull.apps.manifest import DEFAULT_PIDS_LIMIT
    from stackhull.apps.registry import Registry
    from stackhull.apps.vpn import GLUETUN_PIDS_LIMIT
    from stackhull.lifecycle.health import container_name
    from stackhull.links.capabilities import providers_of

    apps = {m.id: m for m in Registry.load().all()}
    installed = set(sys.argv[1:])
    seen = set()
    for m in apps.values():
        for key, spec in m.all_containers.items():
            name = container_name(m.id, key)
            print(f"CONTAINER {name}")
            for p in spec.ports:
                if p.default_host is None or p.default_host in seen:
                    continue
                seen.add(p.default_host)
                print(f"PORT {p.default_host}")
            pids = "none" if spec.pids_limit is None else str(spec.pids_limit)
            if pids != str(DEFAULT_PIDS_LIMIT) or not spec.no_new_privileges:
                print(f"OPTOUT {name} {pids} {1 if spec.no_new_privileges else 0}")
            if spec.image_healthcheck == "disable":
                print(f"NOHEALTH {name}")
    PAIRS = [("sonarr", "indexer-manager"), ("radarr", "indexer-manager"),
             ("sonarr", "torrent-client"), ("radarr", "torrent-client"),
             ("prowlarr", "cf-solver"), ("tautulli", "media-server"), ("seerr", "media-server")]
    for consumer, cap in PAIRS:
        if consumer not in installed:
            continue
        for p in providers_of(cap, [a for i, a in apps.items() if i in installed], exclude=consumer)[:2]:
            path = next((x.path for x in apps[p.id].provides if x.capability == cap and x.port == p.port), None)
            alt = (apps[p.id].vpn_shared.ports.get(p.port) if apps[p.id].vpn_shared else None)
            print(f"PAIR {consumer} {p.alias} {p.port} {path or '/'} {alt or ''}".rstrip())
    # The two managed containers the manifests do not describe: both render their own fixed pids limit.
    print(f"OPTOUT cs-vpn-gluetun {GLUETUN_PIDS_LIMIT} 0")  # no no-new-privileges on the tunnel
    for m in apps.values():
        if dockerapi.enabled(m):
            print(f"OPTOUT cs-{dockerapi.service(m.id)} {dockerapi.PIDS_LIMIT} 1")
except Exception as exc:  # noqa: BLE001 - the driver only needs the class
    print(f"FACTFAIL {type(exc).__name__}")
PYFACT
}

hardening_hint() { # the doctor hint text, read from the installed package (drift.py HARDENING_HINT)
    "$PY3" -I -c 'from stackhull.lifecycle.drift import HARDENING_HINT
print(HARDENING_HINT)' 2>/dev/null
}

default_pids() { # the render default, read from the installed package (manifest.DEFAULT_PIDS_LIMIT)
    "$PY3" -I -c 'from stackhull.apps.manifest import DEFAULT_PIDS_LIMIT
print(DEFAULT_PIDS_LIMIT)' 2>/dev/null
}

app_state() { # <app>: "<exposure> <publish_legacy>"
    api GET "/api/apps/$1/exposure" | jx "' '.join([d.get('exposure', '?'), '1' if d.get('publish_legacy') else '0'])"
}

installed_apps() { api GET /api/apps | jx "' '.join(sorted(a['id'] for a in d.get('apps', []) if a.get('installed')))"; }

public_listeners() { ss -H -lntup 2>/dev/null; }

doctor_counts() { # "ok warn fail"
    local doc="$TMP/doctor.json"
    timeout 120 "$CS" doctor --json >"$doc" 2>/dev/null
    jx "d['summary']['ok'], d['summary']['warn'], d['summary']['fail']" <"$doc" | tr -d '(),' | sed 's/  */ /g'
}

health_state() { # healthy / unhealthy / starting (a HEALTHCHECK exists), none:<state> (none does; '' when absent)
    timeout 10 docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none:{{.State.Status}}{{end}}' "$1" 2>/dev/null
}
health_ok() { # the container serves: healthy, or no HEALTHCHECK at all and running (some manifests disable it)
    case "$(health_state "$1")" in healthy|none:running) return 0 ;; esac
    return 1
}

# --- baseline: doctor state and every app's exposure ---------------------------------------------------------------------------------------------------
if want baseline; then
    timeout 120 "$CS" doctor --json >"$TMP/b0.json" 2>/dev/null
    chmod 600 "$TMP/b0.json"
    B0_OK="$(jx "d['summary']['ok']" <"$TMP/b0.json")"
    B0_WARN="$(jx "d['summary']['warn']" <"$TMP/b0.json")"
    B0_FAIL="$(jx "d['summary']['fail']" <"$TMP/b0.json")"
    record baseline "doctor: ok=${B0_OK:-?} warn=${B0_WARN:-?} fail=${B0_FAIL:-?} (saved 0600)"
    : >"$TMP/b0.exposure"
    for a in $(installed_apps); do
        st="$(app_state "$a")"
        printf '%s %s\n' "$a" "$st" >>"$TMP/b0.exposure"
        record baseline "$a: exposure ${st%% *}, publish_legacy ${st##* }"
    done
fi

# --- listeners: every app internal, no public listener outside the allowed set ---------------------------------------------
MOVED=""
if want listeners; then
    for a in $(installed_apps); do
        [ "$(app_state "$a" | cut -d' ' -f1)" = internal ] && continue
        if timeout 120 "$CS" app settings "$a" --exposure internal --yes-risk >"$TMP/move.$a" 2>&1 </dev/null; then
            MOVED="$MOVED $a"
        else
            record listeners "$a: stays off internal ($(tail -n 1 "$TMP/move.$a" | cut -c1-120))"
        fi
    done
    record listeners "moved to internal:${MOVED:- none}"
    public_listeners >"$TMP/ss.txt"
    out="$(probe listen-check --static "$STATIC" --config-path "$CS_TOML" <"$TMP/ss.txt")"
    rc=$?
    verdict 1 "listeners: with every movable app internal, only the allowed set listens publicly" "$(probe_reason "$rc" "$out")"
fi

# --- outside-scan: outside scan over v4 and v6 --------------------------------------------------------------------------------
if want outside-scan; then
    FACTS="$(facts $(installed_apps))"
    CLOSED="$(printf '%s\n' "$FACTS" | sed -n 's/^PORT //p' | sort -nu | awk '$1 != 80 && $1 != 443' | tr '\n' ',')"
    CLOSED="${CLOSED}21115,21116,21117,21118,21119,2222,5369,42069,64209"
    if printf '%s\n' "$FACTS" | grep -q '^FACTFAIL'; then
        fail 2 "outside-scan: the closed set is derived from the repo" "$(printf '%s\n' "$FACTS" | sed -n '/^FACTFAIL/p')"
    elif [ -n "$SCAN" ] && [ -n "$PUB_V4" ]; then
        for addr in "$PUB_V4" "$PUB_V6"; do
            [ -n "$addr" ] || continue
            out="$(timeout 900 $SCAN nmap -Pn -p- "$addr" -oG - 2>/dev/null | probe scan-parse --expect-closed "$CLOSED" --expect-open 80,443)"
            rc=$?
            verdict 2 "outside-scan: $addr exposes only 80/443 from outside (manifest port list closed)" \
                "$(probe_reason "$rc" "$out")"
        done
    else
        manual 2 "outside-scan: set CS_GATE_SCAN_CMD (e.g. ssh scanner) and CS_GATE_PUBLIC_V4; then, from a second machine:"
        manual 2 "${SCAN:+$SCAN }nmap -Pn -p- <vm-v4> -oG - | python3 -I $PROBE scan-parse --expect-closed $CLOSED --expect-open 80,443"
        manual 2 "repeat for <vm-v6> (CS_GATE_PUBLIC_V6) and record both transcripts"
    fi
fi

# --- app-to-app: connections with every app internal -------------------------------------------------------------------------
probe_get() { # <container> <url>: reachable on any HTTP status (curl exit 0, or wget 8 = HTTP error response)
    local rc
    timeout 10 docker exec "$1" sh -c "if command -v curl >/dev/null 2>&1; then exec curl -s -o /dev/null -m 5 -w '%{http_code}' '$2'; fi; exec wget -q -T 5 -O /dev/null '$2'" >/dev/null 2>&1
    rc=$?
    [ "$rc" = 0 ] || [ "$rc" = 8 ]
}
if want app-to-app; then
    INST="$(installed_apps)"
    facts $INST >"$TMP/facts.txt"
    if ! grep -q '^CONTAINER ' "$TMP/facts.txt"; then
        fail 3 "app-to-app: the app-to-app pairs are derived from the repo" \
            "$(sed -n '/^FACTFAIL/p' "$TMP/facts.txt")"
    else
        grep '^PAIR ' "$TMP/facts.txt" | while read -r _ consumer alias port path alt; do
            if ! printf '%s\n' " $INST " | grep -q " $alias "; then
                echo "SKIP app-to-app $consumer -> $alias $port: $alias is not installed"
                continue
            fi
            if probe_get "cs-$consumer" "http://$alias:$port$path"; then
                echo "PASS app-to-app $consumer -> $alias $port (internal app-to-app)"
            elif [ -n "${alt:-}" ] && probe_get "cs-$consumer" "http://$alias:$alt$path"; then
                echo "PASS app-to-app $consumer -> $alias $alt (VPN-moved port)"
            else
                echo "FAIL app-to-app $consumer -> $alias $port: connect error or 5 s timeout (both ports tried)"
            fi
        done | tee "$TMP/a1.out"
        TOTAL=$((TOTAL + $(grep -cE '^(PASS|FAIL) app-to-app ' "$TMP/a1.out")))
        PASSED=$((PASSED + $(grep -c '^PASS app-to-app ' "$TMP/a1.out")))
        FAILED=$((FAILED + $(grep -c '^FAIL app-to-app ' "$TMP/a1.out")))
    fi
fi

# --- links-sync: links.sync and doctor at baseline --------------------------------------------------------------------------
if want links-sync; then
    since="$(now)"
    timeout 120 "$CS" links sync >"$TMP/links.out" 2>&1 </dev/null
    rc=1
    out=""
    for i in $(seq 1 60); do
        out="$(probe jobs --db "$DB" --kind links.sync --since "$since" --status succeeded)"
        rc=$?
        [ "$rc" = 0 ] && break
        sleep 1
    done
    verdict 3 "links-sync: links.sync succeeded (cs.db truth, no log grep)" "$(probe_reason "$rc" "$out")"
    read -r ok warn bad <<EOC
$(doctor_counts)
EOC
    why=""
    [ "${ok:-0}" -ge "${B0_OK:-0}" ] || why="${why}doctor ok ${ok:-?} < baseline ${B0_OK:-?} "
    [ "${warn:-0}" -le "$((B0_WARN + 1))" ] || why="${why}doctor warn ${warn:-?} > baseline ${B0_WARN} "
    [ "${bad:-0}" -le "${B0_FAIL:-0}" ] || why="${why}doctor fail ${bad:-?} > baseline ${B0_FAIL} "
    verdict 4 "links-sync: doctor error/warn counts not worse than baseline beyond the internal moves" "$why"
fi

# --- observability: Prometheus, Loki and notification checks ----------------------------------------------------------------------------------------------
if want observability; then
    out="$(timeout 15 docker exec cs-prometheus sh -c "wget -q -T 5 -O - http://127.0.0.1:9090/api/v1/targets" 2>/dev/null | probe targets)"
    rc=$?
    verdict 5 "observability: every Prometheus target is up (incl. the daemon scrape)" "$(probe_reason "$rc" "$out")"
    since_ns="$("$PY3" -I -c 'import time
print(int((time.time() - 300) * 1e9))')"
    # cs-loki ships distroless (no sh to exec into) and alloy lines carry app/container/service/stream, never a
    # job label (see the daemon scrape): query the API from the host over the container's own address instead.
    loki_ip="$(timeout 15 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' cs-loki 2>/dev/null | cut -d' ' -f1)"
    loki="$(timeout 15 "$PY3" -I -c 'import json, sys, urllib.request
ip, start = sys.argv[1], sys.argv[2]
url = f"http://{ip}:3100/loki/api/v1/query_range?query=%7Bapp%3D~%22.%2B%22%7D&limit=1&start={start}"
try:
    print("1" if (json.load(urllib.request.urlopen(url, timeout=10)).get("data") or {}).get("result") else "0")
except Exception:
    sys.exit(1)' "$loki_ip" "$since_ns" 2>/dev/null)"
    verdict 6 "observability: Loki has a line from the last 5 min pushed by alloy" "$([ "$loki" = 1 ] || echo "no stream in the last 5 min")"
    channel="$(timeout 60 "$CS" notify channels list --json 2>/dev/null | jx "next((c.get('id') for c in (d if isinstance(d, list) else []) if c.get('enabled')), '')")"
    if [ -z "$channel" ]; then
        skip 7 "observability: notification publish + poll round trip" "no enabled notification channel is configured"
    else
        if timeout 60 "$CS" notify channels test "$channel" >"$TMP/ntfy.out" 2>&1 </dev/null; then
            pass 7 "observability: notification channel $channel publish + poll round trip"
        else
            fail 7 "observability: notification channel $channel publish + poll round trip" "$(tail -n 1 "$TMP/ntfy.out" | cut -c1-120)"
        fi
    fi
    record 8 "observability: homepage widgets: open the panel and check every tile fetches (RECORD, never a cookie probe)"
fi

# --- reopen-ports: back to lan, Close ports and Move to LAN -------------------------------------------------------------------
if want reopen-ports; then
    back="$(echo $MOVED | awk '{print $1}')"
    if [ -z "$back" ]; then
        skip 9 "reopen-ports: one app back on lan re-opens its declared ports" "listeners moved nothing in this run"
    else
        if timeout 120 "$CS" app settings "$back" --exposure lan --yes-risk >"$TMP/back.out" 2>&1 </dev/null; then
            ports="$(facts $back | sed -n 's/^PORT //p' | sort -n | tail -n 3 | tr '\n' ' ')"
            seen=""
            for p in $ports; do ss -H -lntup 2>/dev/null | grep -q ":$p " && seen="$seen $p"; done
            verdict 9 "reopen-ports: $back back on lan re-opens its declared ports" "$([ -n "$seen" ] || echo "none of $ports listened after the move")"
        else
            fail 9 "reopen-ports: $back back on lan re-opens its declared ports" "$(tail -n 1 "$TMP/back.out" | cut -c1-120)"
        fi
    fi
    legacy="$(cut -d' ' -f1,3 "$TMP/b0.exposure" 2>/dev/null | awk '$2 == 1 {print $1}' | head -n 1)"
    if [ -z "$legacy" ]; then
        skip 10 "reopen-ports: Close ports on a grandfathered app" "no app had publish_legacy at baseline"
    else
        job="$(api POST "/api/apps/$legacy/ports/close" | jx "d.get('job_id', '')")"
        if [ -n "$job" ]; then
            verdict 10 "reopen-ports: POST /apps/$legacy/ports/close queues app.close_ports (job $job)" ""
            record 10 "reopen-ports: the panel's Move to LAN calls PUT /apps/{id}/exposure (the reopen-ports move above proves it)"
        else
            fail 10 "reopen-ports: Close ports on a grandfathered app" "the endpoint did not return a job id"
        fi
    fi
fi

# --- peer-port: qbittorrent peer port never on the host address ------------------------------------------------------------
if want peer-port; then
    leaked="$(ss -H -lntup 2>/dev/null | awk '$1 == "tcp" || $1 == "udp" {print $5}' | grep -E '(^|[^0-9])42069$' | awk '!/^(127\.|\[::1\])/' | head -n 1)"
    verdict 11 "peer-port: qbittorrent's peer port 42069 is not published on the host address" "$([ -z "$leaked" ] || echo "listener at $leaked")"
    if [ "$VPN_READY" = 1 ]; then
        fwd="$(timeout 10 docker exec cs-vpn-gluetun sh -c 'cat /tmp/gluetun/forwarded_port' 2>/dev/null)"
        record 12 "peer-port: VPN port-forwarding status: forwarded port ${fwd:-none (provider forwarding off or not up)}"
    else
        skip 12 "peer-port: VPN port-forwarding status" "CS_GATE_VPN_READY is not 1"
    fi
fi

# --- grant-overlap: a timed grant expiring while a redeploy overlaps it --------------------------------------------------------
if want grant-overlap; then
    INST="$(installed_apps)"
    facts $INST >"$TMP/n6.facts"
    since="$(now)"
    grant_id=""
    tool=""
    app=""
    while read -r _ c a _; do  # a linked pair first: the consumer's tool and the provider it reaches
        resp="$(api POST /api/network/grants "{\"tool\": \"$c\", \"app\": \"$a\", \"minutes\": 1}")"
        grant_id="$(printf '%s' "$resp" | jx "d.get('id', '')")"
        if [ -n "$grant_id" ]; then tool="$c"; app="$a"; break; fi
    done < <(sed -n 's/^PAIR //p' "$TMP/n6.facts")
    if [ -z "$grant_id" ]; then  # no linked pair is legal here: a bounded cross-product, refusals record nothing
        n=0
        for c in $INST; do
            for a in $INST; do
                [ "$n" -ge 144 ] && break 2
                [ "$c" = "$a" ] && continue
                n=$((n + 1))
                resp="$(api POST /api/network/grants "{\"tool\": \"$c\", \"app\": \"$a\", \"minutes\": 1}")"
                grant_id="$(printf '%s' "$resp" | jx "d.get('id', '')")"
                if [ -n "$grant_id" ]; then tool="$c"; app="$a"; break 2; fi
            done
        done
    fi
    if [ -z "$grant_id" ]; then
        fail 13 "grant-overlap: a timed grant expires while a redeploy overlaps it" \
            "no legal tool/app pair (net_grants._guards refused every candidate)"
    else
        api POST "/api/apps/$app/redeploy" >/dev/null
        expired=""
        for i in $(seq 1 48); do  # 240 s: the grant ends at 60 s, the scheduler ticks every 60 s + jitter
            left="$(api GET /api/network/grants | jx "sum(1 for g in d.get('grants', []) if g.get('id') == $grant_id)")"
            if [ "${left:-x}" = 0 ] && probe jobs --db "$DB" --kind net.grant_expire --since "$since" --status succeeded >"$TMP/expire.out" 2>/dev/null; then
                expired=1
                break
            fi
            sleep 5
        done
        why=""
        [ -n "$expired" ] || why="${why}grant $grant_id not expired and processed within 240 s "
        probe jobs --db "$DB" --kind app.redeploy --since "$since" --status succeeded >"$TMP/n6.out" 2>&1 \
            || why="${why}redeploy not succeeded "
        health="$(health_state "cs-$app")"
        { [ "$health" = healthy ] || [ "$health" = none:running ]; } || why="${why}app health $health "
        record 13 "grant-overlap: granted $tool -> $app for 1 minute (grant $grant_id) and redeployed $app; the expiry and the redeploy overlap"
        verdict 13 "grant-overlap: the grant expired during a redeploy; both jobs are clean and $app serves" "$why"
    fi
fi

# --- vpn-self-heal: the self-heal after a gluetun restart ---------------------------------------------------------------
members_json() { # {"tunnel": inspect, "members": {name: inspect}} from docker, the gate's own definition of a member
    timeout 30 docker inspect cs-vpn-gluetun >"$TMP/tunnel.json" 2>/dev/null
    tid="$(timeout 10 docker inspect -f '{{.Id}}' cs-vpn-gluetun 2>/dev/null)"
    : >"$TMP/members.tsv"
    for c in $(timeout 30 docker ps -q 2>/dev/null); do
        name="$(timeout 10 docker inspect -f '{{.Name}}' "$c" 2>/dev/null | sed 's#^/##')"
        mode="$(timeout 10 docker inspect -f '{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null)"
        # docker stores the resolved id here (``container:<id>``), never the container name, so match both.
        case "$mode" in container:cs-vpn-gluetun* | container:"$tid") timeout 10 docker inspect "$c" >"$TMP/m.$name.json" 2>/dev/null && printf '%s\t%s\n' "$name" "$TMP/m.$name.json" >>"$TMP/members.tsv" ;; esac
    done
    "$PY3" -I - "$TMP/tunnel.json" "$TMP/members.tsv" <<'PYNS'
import json, sys
tunnel = json.load(open(sys.argv[1], encoding="utf-8"))[0]
members = {}
for line in open(sys.argv[2], encoding="utf-8"):
    name, path = line.rstrip("\n").split("\t", 1)
    members[name] = json.load(open(path, encoding="utf-8"))[0]
print(json.dumps({"tunnel": tunnel, "members": members}))
PYNS
}
if want vpn-self-heal; then
    if [ "$VPN_READY" != 1 ]; then
        skip 14 "vpn-self-heal: self-heal after a gluetun restart" "CS_GATE_VPN_READY is not 1"
    else
        since="$(now)"
        members_json >"$TMP/ns.json" 2>/dev/null
        nmembers="$(cut -f1 "$TMP/members.tsv" 2>/dev/null | grep -c . || true)"
        if [ "${nmembers:-0}" = 0 ]; then
            skip 14 "vpn-self-heal: self-heal after a gluetun restart" "no running container joins cs-vpn-gluetun"
        else
            timeout 60 docker restart cs-vpn-gluetun >/dev/null 2>&1
            ok=""
            n_now="$nmembers"
            for i in $(seq 1 90); do
                members_json >"$TMP/ns.json" 2>/dev/null
                n_now="$(cut -f1 "$TMP/members.tsv" 2>/dev/null | grep -c . || true)"
                # a transient empty docker ps must retry: namespace over zero members is a vacuous pass
                if [ "${n_now:-0}" -ge 1 ] && probe namespace <"$TMP/ns.json" >"$TMP/ns.out" 2>/dev/null; then
                    ok=1
                    break
                fi
                sleep 2
            done
            why=""
            if [ -n "$ok" ]; then
                healed=""
                for i in $(seq 1 10); do
                    if probe activity --db "$DB" --action vpn.self_heal --since "$since" >"$TMP/selfheal.out" 2>/dev/null; then
                        healed=1
                        break
                    fi
                    sleep 1
                done
                record 14 "vpn-self-heal: $nmembers member(s) restarted after the new tunnel: $(sed '/^VERDICT/d' "$TMP/ns.out" | tr '\n' ' ')"
                [ -n "$healed" ] || why="${why}no vpn.self_heal activity row since $since "
            else
                why="${why}members not restarted onto the new tunnel within 180 s (last poll listed ${n_now:-0} member(s)): $(sed '/^VERDICT/d' "$TMP/ns.out" 2>/dev/null | head -n 4 | tr '\n' ' ')"
            fi
            verdict 14 "vpn-self-heal: within 180 s every member started after the restarted gluetun (StartedAt, not the id) and the self-heal is logged" "$why"
        fi
    fi
fi

# --- vpn-leak: vpn_leak.sh, then the ULA reachability --------------------------------------------------------------
if want vpn-leak; then
    if [ "$VPN_READY" != 1 ]; then
        skip 15 "vpn-leak: vpn_leak.sh" "CS_GATE_VPN_READY is not 1"
        skip 16 "vpn-leak: ULA lan_subnets reachable from a member" "CS_GATE_VPN_READY is not 1"
    else
        leak_target="${CS_GATE_LEAK_TARGET:-}"
        leak_apps="${CS_GATE_LEAK_APPS:-}"
        if [ ! -f "$SCRIPT_DIR/vpn_leak.sh" ]; then
            skip 15 "vpn-leak: vpn_leak.sh" "tests/gate/vpn_leak.sh is missing"
        elif [ -z "$leak_target" ]; then
            skip 15 "vpn-leak: vpn_leak.sh" "set CS_GATE_LEAK_TARGET to an operator-chosen reachable TCP service (host:port)"
        else
            timeout 3600 bash "$SCRIPT_DIR/vpn_leak.sh" --target "$leak_target" ${leak_apps:+--shared-apps "$leak_apps"} run >"$TMP/leak.out" 2>&1
            rc=$?
            fails="$(grep -c '^FAIL ' "$TMP/leak.out" || true)"
            # like the delegation step: an exit without a FAIL line (usage/prereq/crash) is still a failure
            if [ "$rc" != 0 ] && [ "$fails" -eq 0 ]; then
                fails=1
            fi
            record 15 "vpn-leak: vpn_leak.sh exit $rc, $fails FAIL lines: $(grep -E '[0-9]+/[0-9]+ passed' "$TMP/leak.out" | tail -n 1)"
            TOTAL=$((TOTAL + fails))
            FAILED=$((FAILED + fails))
        fi
        ula="$(api GET /api/vpn | jx "' '.join(str(x) for x in ((d.get('options') or {}).get('lan_subnets') or []))")"
        if [ -z "$ula" ]; then
            skip 16 "vpn-leak: ULA lan_subnets reachable from a member" "no lan_subnets configured on this VM"
        elif [ -z "$ULA_PEER" ]; then
            skip 16 "vpn-leak: ULA lan_subnets reachable from a member" "set CS_GATE_ULA_PEER to an in-LAN service URL; configured: $ula"
        else
            member="$(cut -f1 "$TMP/members.tsv" 2>/dev/null | head -n 1)"
            if [ -z "$member" ]; then  # vpn-self-heal skipped in this run: rebuild the member list from docker
                members_json >/dev/null 2>&1
                member="$(cut -f1 "$TMP/members.tsv" 2>/dev/null | head -n 1)"
            fi
            if [ -z "$member" ]; then
                skip 16 "vpn-leak: ULA lan_subnets reachable from a member" "no running container joins cs-vpn-gluetun"
            elif probe_get "cs-${member#cs-}" "$ULA_PEER"; then
                pass 16 "vpn-leak: a ULA LAN address answers from a VPN member while the tunnel is up"
            else
                fail 16 "vpn-leak: a ULA LAN address answers from a VPN member while the tunnel is up" "$ULA_PEER unreachable"
            fi
            manual 16 "vpn-leak: the kill switch still blocks other v6: from a member, ping a public v6 and expect no answer; record it"
        fi
    fi
fi

# --- hardening: the redeploy and the doctor hint ---------------------------------------------------------
if want hardening; then
    INST="$(installed_apps)"
    total_pids="$(default_pids)"
    facts $INST >"$TMP/h1.facts"
    if [ -z "$total_pids" ] || ! grep -q '^CONTAINER ' "$TMP/h1.facts"; then
        skip 17 "hardening: the redeploy" "the installed package did not give the pids default or the manifest containers"
    else
        "$PY3" -I -c 'import json, sys
out = {}
for line in sys.stdin:
    f = line.split()
    if len(f) == 4 and f[0] == "OPTOUT":
        out[f[1]] = {"pids_limit": None if f[2] == "none" else int(f[2]), "no_new_privileges": f[3] == "1"}
json.dump(out, sys.stdout)' <"$TMP/h1.facts" >"$TMP/h1.optouts.json"
        chmod 600 "$TMP/h1.optouts.json"
        record 17 "hardening: the old hint text the absent doctor row replaces: $(hardening_hint)"
        body="$(api POST /api/system/doctor)"
        checks="$(printf '%s' "$body" | jx "len(d.get('checks') or [])")"
        out="$(printf '%s' "$body" | probe pending)"
        prc=$?
        pending="$(printf '%s\n' "$out" | sed -n 's/^PENDING //p')"
        targets="$(printf '%s\n' "$out" | sed -n 's/^APPS //p')"
        record 17 "hardening: the doctor's pending_redeploy before: ${pending:-unreadable $(probe_reason "$prc" "$out")}"
        if [ -z "$checks" ] || [ "$checks" = 0 ] || [ "$prc" != 0 ]; then
            fail 17 "hardening: the doctor's pending_redeploy check" \
                "POST /api/system/doctor returned no usable checks ($(probe_reason "$prc" "$out"))"
        else
            n="$(echo $targets | wc -w)"
            since="$(now)"
            for a in $targets; do api POST "/api/apps/$a/redeploy" >/dev/null; done
            redeployed=0
            if [ "$n" -gt 0 ]; then
                for i in $(seq 1 600); do
                    out="$(probe jobs --db "$DB" --kind app.redeploy --since "$since" --status succeeded)"
                    rc=$?
                    if [ "$rc" = 0 ]; then
                        redeployed="$(printf '%s\n' "$out" | grep -c '^JOB ')"
                        [ "$redeployed" -ge "$n" ] && break
                    fi
                    sleep 1
                done
                record 17 "hardening: POST /apps/{id}/redeploy for $n pending app(s): $redeployed succeeded since $since (all-succeeded VERDICT only)"
            else
                record 17 "hardening: no app was pending a redeploy (the absent row is the pass state); inspect-hardening is the proof"
            fi
            bad=""
            for a in $targets; do health_ok "cs-$a" || bad="$bad $a:$(health_state "cs-$a")"; done
            timeout 30 docker ps -q --filter 'name=^cs-' | xargs -r timeout 30 docker inspect >"$TMP/h1.inspect.json" 2>/dev/null
            inspected="$(grep -c '"Name":' "$TMP/h1.inspect.json" 2>/dev/null || true)"
            ih="$(probe inspect-hardening --default-pids "$total_pids" --opt-outs "$TMP/h1.optouts.json" <"$TMP/h1.inspect.json")"
            irc=$?
            record 17 "hardening: manifests that disable the image healthcheck: $(sed -n 's/^NOHEALTH cs-//p' "$TMP/h1.facts" | tr '\n' ' ' | sed 's/ $//')"
            st="$(api POST /api/system/doctor | jx "next((c for c in d.get('checks', []) if c.get('id') == 'apps.pending_redeploy'), {}).get('status', '')")"
            why=""
            [ -z "$bad" ] || why="${why}unhealthy:${bad} "
            { [ "${inspected:-0}" -ge 1 ] || why="${why}no cs-* container inspected "; }
            [ "$irc" = 0 ] || why="${why}hardening: $(probe_reason "$irc" "$ih") "
            [ -z "$st" ] || [ "$st" = ok ] || why="${why}pending_redeploy still $st "
            verdict 17 "hardening: inspect-hardening passes on every running cs-* container and no pending redeploy remains" "$why"
        fi
    fi
fi

# --- gluetun-caps: the gluetun capability bisection (MANUAL) -------------------------------------------------------------
if want gluetun-caps; then
    manual 18 "gluetun-caps: edit render_shared_vpn's gluetun caps to cap_drop: [ALL], cap_add: [NET_ADMIN], redeploy the tunnel"
    manual 18 "gluetun-caps: if it does not come up healthy, add NET_RAW, then NET_BIND_SERVICE, one at a time; record the smallest working cap_add and the tunnel health evidence"
    manual 18 "gluetun-caps: the file to record is docs/security.md's gluetun line (:321) plus the release-notes sentence"
fi

# --- refusals: the listener refusals ----------------------------------------------------------------------------------------
if want refusals; then
    stack_app="$(echo $MOVED | awk '{print $1}')"
    if [ -z "$stack_app" ]; then
        skip 19 "refusals: traefik:8082 refused from a stack net" "listeners moved nothing in this run"
    else
        if probe_get "cs-$stack_app" "http://traefik:8082/ping"; then
            fail 19 "refusals: traefik:8082 refused from a stack net" "it answered from cs-$stack_app"
        else
            pass 19 "refusals: traefik:8082 refused from a stack net"
        fi
        gw="$(api GET /api/settings | jx "((d.get('network') or {}).get('values') or {}).get('v4_gateway', '')")"
        if [ -n "$gw" ] && probe_get "cs-$stack_app" "http://$gw:$PORT/api/system/info"; then
            fail 20 "refusals: the bridge listener refuses a stack net" "it answered from cs-$stack_app at $gw:$PORT"
        else
            pass 20 "refusals: the bridge listener refuses a stack net"
        fi
        manual 20 "refusals: panel login, one SSO app and a certificate issue: do all three by hand; record each"
    fi
fi

# --- delegation: the other gates (opt-in) ----------------------------------------------------------------------------------------
if want delegation; then
    for pair in "stalwart_exchange_gate.sh:exchange gate" \
                "forwards_gate.sh:forwards gate" \
                "m1_gate.sh:m1" "m2_gate.sh:m2" "m3_gate.sh:m3" "m4_gate.sh:m4" "m5_rehearsal.sh:m5"; do
        f="${pair%%:*}"; what="${pair#*:}"
        if [ ! -f "$SCRIPT_DIR/$f" ]; then
            skip 21 "delegation: $what ($f)" "$f is missing"
            continue
        fi
        # each child selects its own steps: this gate's list would name none of them and run nothing
        env -u CS_GATE_STEPS timeout 3600 bash "$SCRIPT_DIR/$f" >"$TMP/s1.$f.out" 2>&1
        rc=$?
        fails="$(grep -c '^FAIL ' "$TMP/s1.$f.out" || true)"
        if [ "$rc" != 0 ] && [ "$fails" -eq 0 ]; then
            fails=1  # exit 1/2 without a FAIL line is still the child's verdict: never a silent pass
        fi
        record 21 "delegation: $what exit $rc, $fails FAIL lines: $(grep -E '[0-9]+/[0-9]+ passed' "$TMP/s1.$f.out" | tail -n 1)"
        TOTAL=$((TOTAL + fails))
        FAILED=$((FAILED + fails))
    done
fi

# --- restore: the way back -------------------------------------------------------------------------------------------------
if [ -s "$TMP/b0.exposure" ]; then
    while read -r app exposure legacy; do
        [ "$exposure" = internal ] && continue
        manual restore "$app was $exposure at baseline: cs app settings $app --exposure $exposure --yes-risk"
    done <"$TMP/b0.exposure"
fi

echo "${PASSED}/${TOTAL} passed"
[ "$FAILED" = 0 ]
