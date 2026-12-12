#!/usr/bin/env bash
# read-only inventory of a Docker host, run on the
# orchestrator's machine, never on the host. Every remote command is one transport call taken from ALLOWLIST
# below; nothing is copied to the host or run there beyond that list. The same script captures the v1 host and
# the test VM's fresh install (the v2 side of parity_report.py).
# Usage: v1_inventory.sh --out <dir> (--alias <ssh-alias> | --transport <exe>) [flags]
#   --out <dir>            an existing directory outside this repository; the script creates <dir>/raw (0700:
#                          the unmasked capture, for the private artifact store only, never committed) and
#                          <dir>/masked (the masked captures, inventory.json and classify.json)
#   --alias <name>         the default transport: `ssh -T -o BatchMode=yes <name> '<cmd>'`
#   --transport <exe>      replaces ssh: <exe> gets one remote command string (for a POSIX sh on the host) as its
#                          single argument and writes that command's stdout; one invocation per command
#   --mask-domain <name>   the operator's domain: it and its subdomains become example.com (repeatable)
#   --mask-host <name>     a host name to mask as <hostname> (repeatable; the uname node name is always added)
#   --mask-file <file>     `domain <name>` and `host <name>` lines (# comments), next to or instead of the flags
#   --tls <host:port[/sni]>  a TLS endpoint probed from this machine, never on the host ([v6]:port; repeatable)
#   --python <exe>         the interpreter for parity_report.py (default python3; always run with -I)
# Prints one `PASS <check>` or `FAIL <check>: <reason>` line per check, then `SUMMARY v1-inventory: <p>/<t>
# passed`; exits non-zero when any check fails. Checks: out.dir; cmd.<slug> for each allowlist entry (ps runs
# twice, cmd.ps.before and cmd.ps.after); labels.filtered; untouched (`docker ps -a` before and after equal
# modulo uptime); tls.<n>; mask.clean; mask.hostname; inventory.parse; classify.
# Labels other than com.docker.compose.*, traefik.enable and traefik.http.routers.*.rule are dropped in memory
# (parity_report.py --filter-labels) before the inspect capture reaches disk, and never printed. No command
# reads a container's environment, a secret, state.json or acme.json. Each command's stderr goes to
# raw/<slug>.err only. `set -x` is never used.
set -uo pipefail
umask 077

# The only commands the host ever runs: `<slug>:<command>`, a leading `?` marks an optional one. Every inspect
# names its fields in a --format template; full JSON is never requested. The single-quoted `\$` reaches the
# host's shell as `$`, and `\"` as `"`, inside the double-quoted template. A key a container may lack (.State's
# Health) is read with `index`: newer Engines run the template on a map where a missing key is an error.
# shellcheck disable=SC2016
ALLOWLIST=(
    'ps:docker ps -a --no-trunc --format "{{.ID}}|{{.Names}}|{{.Image}}|{{.CreatedAt}}|{{.State}}|{{.Status}}|{{.Ports}}"'
    'docker-version:docker version'
    'compose-version:docker compose version'
    'inspect:docker ps -aq --no-trunc | xargs -r docker container inspect --format "[{{json .Id}},{{json .Name}},{{json .Config.Image}},{{json .Image}},{{json .State.Status}},{{with index .State \"Health\"}}{{json .Status}}{{else}}null{{end}},{{json .HostConfig.NetworkMode}},{{json .HostConfig.RestartPolicy.Name}},[{{range .Mounts}}{{json .Destination}},{{end}}null],[{{range \$n, \$s := .NetworkSettings.Networks}}[{{json \$n}},{{json \$s.IPAddress}},{{json \$s.GlobalIPv6Address}}],{{end}}null],{{json .HostConfig.PortBindings}},{{json .Config.Labels}}]"'
    'images:docker ps -aq --no-trunc | xargs -r docker container inspect --format "{{.Image}}" | sort -u | xargs -r docker image inspect --format "{{.Id}} {{json .RepoTags}} {{json .RepoDigests}}"'
    'network-ls:docker network ls'
    'networks:docker network ls -q --no-trunc | xargs -r docker network inspect --format "{{.Name}} {{.Driver}} {{.EnableIPv6}} {{range .IPAM.Config}}{{.Subnet}} {{end}}{{range .Containers}}{{.Name}} {{.IPv4Address}} {{.IPv6Address}} {{end}}"'
    'nproc:nproc'
    'free:free -m'
    'df:df -P'
    'os-release:cat /etc/os-release'
    'uname:uname -a'
    '?gpu:nvidia-smi -L'
)

OUT="" ALIAS="" TRANSPORT="" PYTHON="python3"
MASK_ARGS=()
TLS=()
usage() { sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p' | sed '$d' >&2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --out | --alias | --transport | --mask-domain | --mask-host | --mask-file | --tls | --python)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
            case "$1" in
                --out) OUT="$2" ;;
                --alias) ALIAS="$2" ;;
                --transport) TRANSPORT="$2" ;;
                --mask-domain) MASK_ARGS+=(--domain "$2") ;;
                --mask-host) MASK_ARGS+=(--host "$2") ;;
                --mask-file) MASK_ARGS+=(--mask-file "$2") ;;
                --tls) TLS+=("$2") ;;
                --python) PYTHON="$2" ;;
            esac
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done
[ -n "$OUT" ] || { echo "--out is required" >&2; usage; exit 2; }
if [ -n "$ALIAS" ] && [ -n "$TRANSPORT" ] || [ -z "$ALIAS$TRANSPORT" ]; then
    echo "give exactly one of --alias and --transport" >&2
    exit 2
fi
if [ -n "$ALIAS" ] && ! [[ "$ALIAS" =~ ^[A-Za-z0-9._][A-Za-z0-9._-]*$ ]]; then
    echo "--alias must be an ssh config alias (letters, digits, . _ -)" >&2
    exit 2
fi
case "$TRANSPORT" in "" | */*) ;; *) TRANSPORT="./$TRANSPORT" ;; esac  # never a PATH lookup
if [ -n "$TRANSPORT" ] && [ ! -x "$TRANSPORT" ]; then
    echo "--transport must name an executable file" >&2
    exit 2
fi
command -v "$PYTHON" >/dev/null 2>&1 || { echo "--python: $PYTHON not found" >&2; exit 2; }

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
HELPER="$SCRIPT_DIR/parity_report.py"
REPO=$(cd "$SCRIPT_DIR/../.." && pwd -P)
PASSED=0 TOTAL=0
ok() { PASSED=$((PASSED + 1)); TOTAL=$((TOTAL + 1)); printf 'PASS %s\n' "$1"; }
fail() { TOTAL=$((TOTAL + 1)); printf 'FAIL %s: %s\n' "$1" "$2"; }
info() { printf '     %s\n' "$1"; }
finish() {
    printf 'SUMMARY v1-inventory: %d/%d passed\n' "$PASSED" "$TOTAL"
    [ "$PASSED" -eq "$TOTAL" ]
    exit
}

# The one place the transport runs; stdin is closed so a command can never read the operator's terminal.
remote() {
    if [ -n "$TRANSPORT" ]; then
        "$TRANSPORT" "$1" </dev/null
    else
        ssh -T -o BatchMode=yes -- "$ALIAS" "$1" </dev/null
    fi
}

entry() {  # entry <slug>: print that allowlist entry's command
    local e
    for e in "${ALLOWLIST[@]}"; do
        if [ "${e%%:*}" = "$1" ]; then printf '%s' "${e#*:}"; return 0; fi
    done
    return 1
}

helper() {  # helper <check> <args...>: run parity_report.py and count the PASS/FAIL lines it prints
    local check="$1" out rc line seen=0
    shift
    out=$("$PYTHON" -I "$HELPER" "$@" 2>>"$RAW/helper.err")
    rc=$?
    while IFS= read -r line; do
        case "$line" in
            "PASS "*) PASSED=$((PASSED + 1)); TOTAL=$((TOTAL + 1)); seen=1; printf '%s\n' "$line" ;;
            "FAIL "*) TOTAL=$((TOTAL + 1)); seen=1; printf '%s\n' "$line" ;;
            "INFO "*) info "${line#INFO }" ;;
        esac
    done <<<"$out"
    if [ "$rc" -ne 0 ] && [ "$seen" -eq 0 ]; then fail "$check" "parity_report.py exited $rc (see raw/helper.err)"; fi
    return "$rc"
}

# out.dir: raw and masked are created fresh, outside the repository.
if [ ! -d "$OUT" ]; then
    fail out.dir "--out must be an existing directory"
    finish
fi
OUT=$(cd "$OUT" && pwd -P)
case "$OUT/" in
    "$REPO"/*)
        fail out.dir "--out is inside the repository; the raw capture must never land in a worktree"
        finish
        ;;
esac
RAW="$OUT/raw" MASKED="$OUT/masked"
if [ -e "$RAW" ] || [ -e "$MASKED" ] || [ -e "$MASKED.tmp" ]; then
    fail out.dir "raw/ or masked/ already exists under --out; use a fresh directory"
    finish
fi
if ! mkdir -m 700 "$RAW"; then
    fail out.dir "cannot create raw/"
    finish
fi
ok out.dir

PS_CMD=$(entry ps)
PS_OK=1
if remote "$PS_CMD" >"$RAW/ps.before.out" 2>>"$RAW/ps.err"; then ok cmd.ps.before; else
    fail cmd.ps.before "exit $? (stderr in raw/ps.err)"
    PS_OK=0
fi

for e in "${ALLOWLIST[@]}"; do
    slug=${e%%:*} cmd=${e#*:} optional=0
    case "$slug" in "?"*) optional=1 slug=${slug#\?} ;; esac
    case "$slug" in
        ps) continue ;;  # before and after the other commands
        inspect)
            remote "$cmd" 2>>"$RAW/inspect.err" |
                "$PYTHON" -I "$HELPER" --filter-labels --counts "$RAW/labels.counts" >"$RAW/inspect.out" 2>>"$RAW/helper.err"
            rcs=("${PIPESTATUS[@]}")
            if [ "${rcs[0]}" -eq 0 ]; then ok cmd.inspect; else fail cmd.inspect "exit ${rcs[0]} (stderr in raw/inspect.err)"; fi
            counts=$(cat "$RAW/labels.counts" 2>/dev/null)
            if [ "${rcs[1]}" -ne 0 ] || ! [[ "$counts" =~ ^kept=([0-9]+)\ dropped=([0-9]+)\ bad=([0-9]+)$ ]]; then
                fail labels.filtered "the label filter exited ${rcs[1]}"
            elif [ "${BASH_REMATCH[3]}" -ne 0 ]; then
                fail labels.filtered "${BASH_REMATCH[3]} malformed inspect row(s) dropped"
            else
                ok "labels.filtered (kept ${BASH_REMATCH[1]}, dropped ${BASH_REMATCH[2]})"
            fi
            ;;
        *)
            if remote "$cmd" >"$RAW/$slug.out" 2>>"$RAW/$slug.err"; then ok "cmd.$slug"
            else
                rc=$?
                if [ "$optional" -eq 1 ]; then ok "cmd.$slug (optional: not present, exit $rc)"
                else fail "cmd.$slug" "exit $rc (stderr in raw/$slug.err)"; fi
            fi
            ;;
    esac
done

if remote "$PS_CMD" >"$RAW/ps.after.out" 2>>"$RAW/ps.err"; then ok cmd.ps.after; else
    fail cmd.ps.after "exit $? (stderr in raw/ps.err)"
    PS_OK=0
fi
if [ "$PS_OK" -eq 1 ]; then
    helper untouched --ps-compare "$RAW/ps.before.out" "$RAW/ps.after.out"
else
    fail untouched "a docker ps capture failed"
fi

n=0
for t in ${TLS[@]+"${TLS[@]}"}; do
    n=$((n + 1))
    helper "tls.$n" --tls-probe "$t" --check "tls.$n" --out "$RAW/tls.$n.json"
done

helper mask.clean --mask "$RAW" "$MASKED" ${MASK_ARGS[@]+"${MASK_ARGS[@]}"}
if [ -d "$MASKED" ]; then  # written only when the scan found nothing unmasked
    if helper inventory.parse --parse "$MASKED" --out "$MASKED/inventory.json"; then
        helper classify --classify "$MASKED/inventory.json" --out "$MASKED/classify.json"
    else
        fail classify "skipped: no inventory.json"
    fi
else
    fail inventory.parse "skipped: nothing was masked"
    fail classify "skipped: nothing was masked"
fi
finish
