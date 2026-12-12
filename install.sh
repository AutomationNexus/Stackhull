#!/usr/bin/env bash
# StackHull bootstrap (ARCHITECTURE.md section 20).
#
#   sudo bash install.sh [--version X.Y.Z | --wheel FILE [--wheel-sha256 HEX]] [--port N]
#                        [--offline --find-links DIR --uv ARCHIVE --python PATH]
#                        [--yes] [--preflight-only] [--no-start]
#
# Checks the host, installs a pinned uv and a uv-managed Python 3.12, builds one hash-checked venv
# per version, writes the systemd unit and starts the service, then prints the setup token. Nothing
# is written until the preflight passes. Re-running repairs the install; a different version is
# handed to `cs self-update`. It never touches app containers, config_root, data_root or the
# Docker network, and it never runs the full `cs setup`.
#
# --no-start prepares an install that `cs adopt` will put in place: the unit and cs.toml are
# written but the service is neither enabled nor started, and a listening port (the manager being
# adopted still holds it) is not an error.
#
# It runs the same as `bash install.sh` and `bash < install.sh`: the body is one function, so bash
# has read the whole script before anything executes, and nothing looks for sibling files.
# CS_INSTALL_ROOT (tests only; never set it on a host) prefixes every absolute path.
set -euo pipefail
umask 022

UV_VERSION="0.12.23"
UV_SHA256_AMD64="9167d72b3319674b6303c4cbe071854bba13ebdf3d76b1a7cbdc175471fb66d6"
UV_SHA256_ARM64="6524bd338177ed50d035d39354e12545e993bbeba2ecbddf0480c5b3a81d313f"
UV_URL="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}"
MIN_VERSION="1.0.0" # the first redesign major; PyPI's older releases are v1
PYTHON_VERSION="3.12"
# The first 3.12 with the tarfile extraction-filter fixes (CVE-2025-4517 family): a restore extracts
# archives as root. A managed or --python interpreter below it is refused (doctor python.version).
PYTHON_FLOOR="3.12.11"
HEALTH_WAIT=60
SERVICE="stackhull.service"
TARGET="/opt/stackhull/current/bin/stackhull"
OLD_TARGET="/opt/stackhull/current/bin/cs" # what an earlier install linked to: still ours, re-pointed at TARGET

ROOT="${CS_INSTALL_ROOT:-}"
OPT="${ROOT}/opt/stackhull"
ETC="${ROOT}/etc/stackhull"
STATE="${ROOT}/var/lib/stackhull"
BIN_DIR="${ROOT}/usr/local/bin"

die() { echo "install.sh: $*" >&2; exit 1; }
bad() { echo "install.sh: $*" >&2; FAILS=$((FAILS + 1)); }
warn() { echo "install.sh: warning: $*" >&2; }
usage() {
    echo "Usage: sudo bash install.sh [--version X.Y.Z | --wheel FILE [--wheel-sha256 HEX]] [--port N]"
    echo "       [--offline --find-links DIR --uv ARCHIVE --python PATH] [--yes] [--preflight-only] [--no-start]"
}
# numver <text>: the leading digits and dots of a version (an optional v is dropped); empty if none.
numver() { printf '%s' "$1" | sed -n 's/^v\{0,1\}\([0-9][0-9]*\(\.[0-9][0-9]*\)*\).*/\1/p'; }
# ver_ge <a> <b>: a >= b by version order.
ver_ge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$2" ]; }
# py_version <python>: "<implementation> X.Y.Z" of an interpreter; empty when it does not run.
py_version() { "$1" -I -c 'import sys; print(sys.implementation.name, "%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || true; }
# py_floor_ok "<implementation> X.Y.Z": a CPython $PYTHON_VERSION at $PYTHON_FLOOR or newer.
py_floor_ok() { case "$1" in "cpython ${PYTHON_VERSION}."*) ver_ge "${1#cpython }" "$PYTHON_FLOOR" ;; *) return 1 ;; esac; }
# PINS_PY <version>: read PyPI's release JSON on stdin and print one --hash=sha256:<hex> per wheel of that
# release (S16, as selfupdate.release_hashes); it exits non-zero when the release or a well-formed hash is missing.
PINS_PY='import json, re, sys
d = json.load(sys.stdin)
h = [str(f["digests"]["sha256"]) for f in d["urls"] if f.get("packagetype") == "bdist_wheel" and str(f.get("filename", "")).endswith(".whl")]
if str(d["info"]["version"]) != sys.argv[1] or not h or not all(re.fullmatch("[0-9a-f]{64}", x) for x in h):
    sys.exit(1)
print(" ".join("--hash=sha256:" + x for x in h))'
cfg_port() { sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$ETC/cs.toml" 2>/dev/null | head -n 1 || true; }
# Succeeds when something accepts a connection on 127.0.0.1:<port>.
port_in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
# swap_link <target> <link>: point <link> at <target> atomically (a no-op when it already does; a failure exits).
swap_link() {
    if [ -L "$2" ] && [ "$(readlink -- "$2")" = "$1" ]; then return 0; fi
    ln -sfn -- "$1" "$2.new"
    mv -T -- "$2.new" "$2"
}
# check_docker_version <label> <version> <min>: a too-old version fails, an unparseable one warns.
check_docker_version() {
    local v
    v="$(numver "$2")"
    if [ -z "$v" ]; then warn "could not read the $1 version ('$2')"; elif ! ver_ge "$v" "$3"; then
        bad "$1 $2 is too old; StackHull needs $1 $3 or newer."
    fi
}
# has_install_marker <dir>: some .*-root file in <dir> says "stackhull" (a marker written under another name).
has_install_marker() {
    local f
    for f in "$1"/.*-root; do
        if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(head -c 64 -- "$f" 2>/dev/null)" = "stackhull" ]; then return 0; fi
    done
    return 1
}
cleanup() {
    [ -z "$TMP" ] || rm -rf -- "$TMP"
    [ -z "$NEW" ] || rm -rf -- "$NEW"
    if [ "$COMMITTED" = 0 ] && [ "$FRESH_OPT" = 1 ]; then rm -rf -- "$OPT"; fi
}

main() {
    FAILS=0 COMMITTED=0 FRESH_OPT=0 TMP="" NEW=""
    local VERSION="" WHEEL="" WHEEL_SHA="" FIND_LINKS="" UV_ARCHIVE="" PYBIN="" PORT_FLAG=""
    local OFFLINE=0 PREFLIGHT_ONLY=0 YES=0 NO_START=0

    # --- step 1: flags ----------------------------------------------------------------------
    while [ $# -gt 0 ]; do
        case "$1" in
            --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
            --wheel) WHEEL="${2:?--wheel needs a value}"; shift 2 ;;
            --wheel-sha256) WHEEL_SHA="${2:?--wheel-sha256 needs a value}"; shift 2 ;;
            --find-links) FIND_LINKS="${2:?--find-links needs a value}"; shift 2 ;;
            --uv) UV_ARCHIVE="${2:?--uv needs a value}"; shift 2 ;;
            --python) PYBIN="${2:?--python needs a value}"; shift 2 ;;
            --port) PORT_FLAG="${2:?--port needs a value}"; shift 2 ;;
            --offline) OFFLINE=1; shift ;;
            --yes) YES=1; shift ;;
            --preflight-only) PREFLIGHT_ONLY=1; shift ;;
            --no-start) NO_START=1; shift ;;
            -h | --help) usage; exit 0 ;;
            *) usage >&2; die "unknown option: $1" ;;
        esac
    done
    # No UV_* or PIP_* setting from the host may redirect an index or a Python.
    for name in $(compgen -e | grep -E '^(UV|PIP)_' || true); do unset "$name"; done
    export UV_PYTHON_INSTALL_DIR="$OPT/python" UV_NO_CONFIG=1
    [ -z "$PORT_FLAG" ] || { [[ "$PORT_FLAG" =~ ^[0-9]{1,5}$ ]] && [ "$PORT_FLAG" -ge 1 ] && [ "$PORT_FLAG" -le 65535 ]; } \
        || die "--port must be a number from 1 to 65535"
    [ -z "$VERSION" ] || [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version must look like 1.2.3"
    if [ -n "$WHEEL" ]; then
        [ -z "$VERSION" ] || die "--wheel and --version cannot be combined"
        [ -f "$WHEEL" ] || die "wheel not found: $WHEEL"
        [[ "$(basename -- "$WHEEL")" =~ ^stackhull-([0-9][0-9A-Za-z.+]*)-py3-none-any\.whl$ ]] \
            || die "not a stackhull wheel: $(basename -- "$WHEEL")"
        VERSION="${BASH_REMATCH[1]}"
    fi
    [ "$OFFLINE" = 0 ] || { [ -n "$WHEEL" ] && [ -n "$FIND_LINKS" ]; } || die "--offline needs --wheel and --find-links"

    # --- step 2: root -----------------------------------------------------------------------
    [ "$(id -u)" = "0" ] || die "Run as root (sudo)."

    # --- step 3: preflight, before anything is written ---------------------------------------
    [ -d "${ROOT}/run/systemd/system" ] || bad "systemd is required (no /run/systemd/system); StackHull runs as a systemd service."
    local machine UV_SHA256="" UV_TRIPLE=""
    machine="$(uname -m)"
    case "$machine" in
        x86_64 | amd64) UV_TRIPLE="x86_64-unknown-linux-gnu"; UV_SHA256="$UV_SHA256_AMD64" ;;
        aarch64 | arm64) UV_TRIPLE="aarch64-unknown-linux-gnu"; UV_SHA256="$UV_SHA256_ARM64" ;;
        *) bad "CPU architecture ${machine} is not supported; supported: amd64, arm64." ;;
    esac
    for tool in curl tar sha256sum; do command -v "$tool" >/dev/null 2>&1 || bad "$tool is required but was not found."; done
    if command -v docker >/dev/null 2>&1; then
        local dv cv
        if dv="$(docker version --format '{{.Server.Version}}' 2>/dev/null)"; then check_docker_version "Docker Engine" "$dv" 28.0
        else bad "Docker Engine did not answer; install Docker Engine (rootful) and start it."; fi
        if cv="$(docker compose version --short 2>/dev/null)"; then check_docker_version "Docker Compose" "$cv" 2.33
        else bad "Docker Compose v2 was not found; install the docker-compose-plugin."; fi
    else
        bad "Docker Engine is not installed; install Docker Engine (rootful), then run this again."
    fi
    local port="${PORT_FLAG:-$(cfg_port)}"
    port="${port:-8800}"
    if [ "$NO_START" = 0 ] && port_in_use "$port" \
        && ! { systemctl is-active --quiet "$SERVICE" 2>/dev/null && [ "$port" = "$(cfg_port)" ]; }; then
        bad "port $port on 127.0.0.1 is in use (a v1 install holds 8800); pass a free one with --port."
    fi
    for dir in "$OPT" "$STATE" "$ETC"; do
        if [ -e "$dir" ] && [ ! -f "$dir/.cs-root" ] && ! has_install_marker "$dir"; then
            bad "install_root_occupied: $dir exists but was not created by this installer; move it, or add an empty .cs-root file to adopt it."
        fi
    done
    if [ -n "$PYBIN" ]; then
        local pyv
        pyv="$(py_version "$PYBIN")"
        py_floor_ok "$pyv" || bad "--python $PYBIN is not a CPython $PYTHON_VERSION interpreter at $PYTHON_FLOOR or newer (found: ${pyv:-nothing that runs}); restore needs its tarfile fixes."
    fi
    if [ "$OFFLINE" = 1 ]; then
        [ -n "$UV_ARCHIVE" ] || [ -x "$OPT/bin/uv" ] || bad "--offline needs --uv <the pinned uv archive> (or an earlier install of it)."
        [ -n "$PYBIN" ] || compgen -G "$OPT/python/cpython-${PYTHON_VERSION}*" >/dev/null \
            || bad "--offline needs --python <path to CPython $PYTHON_FLOOR or newer> (no earlier managed Python was found)."
    elif [ -z "$WHEEL" ]; then
        if [ -z "$VERSION" ]; then
            VERSION="$(curl -fsSL --max-time 30 https://pypi.org/pypi/stackhull/json 2>/dev/null | grep -o '"version": *"[^"]*"' | head -n 1 | sed 's/.*: *"\(.*\)"/\1/' || true)"
        fi
        if [ -z "$VERSION" ] || ! ver_ge "$VERSION" "$MIN_VERSION"; then
            bad "no redesign release is published yet (PyPI has ${VERSION:-none}; the minimum is $MIN_VERSION); pass --wheel."
        fi
    fi
    [ "$FAILS" = 0 ] || exit 1
    if [ "$PREFLIGHT_ONLY" = 1 ]; then echo "Preflight passed; nothing was changed."; exit 0; fi

    if [ -n "$WHEEL" ]; then
        local wsha
        wsha="$(sha256sum "$WHEEL" | cut -d' ' -f1)"
        echo "wheel sha256: $wsha"
        [ -z "$WHEEL_SHA" ] || [ "$WHEEL_SHA" = "$wsha" ] || die "the wheel does not match --wheel-sha256"
    fi

    # Another version is installed: self-update owns the swap, the rollback and the downgrade rule.
    local installed=""
    if [ -L "$OPT/current" ]; then installed="$(readlink -- "$OPT/current")"; installed="${installed#venv-}"; fi
    if [ -n "$installed" ] && [ "$installed" != "$VERSION" ]; then
        echo "Version $installed is installed; handing over to cs self-update."
        local args=(--yes)
        if [ -n "$WHEEL" ]; then
            args+=(--wheel "$WHEEL")
            [ -z "$FIND_LINKS" ] || args+=(--find-links "$FIND_LINKS")
        else
            args+=(--version "$VERSION")
        fi
        exec "$OPT/current/bin/stackhull" self-update "${args[@]}"
    fi

    [ -e "$OPT" ] || FRESH_OPT=1
    trap cleanup EXIT
    install -d -m 0755 "$OPT"
    echo stackhull >"$OPT/.cs-root"
    install -d -m 0755 "$OPT/bin" "$OPT/.staging"
    TMP="$(mktemp -d "$OPT/.staging/install.XXXXXX")"
    local VENV="$OPT/venv-${VERSION}" UV="$OPT/bin/uv" CS BUILT=0

    if [ -x "$VENV/bin/stackhull" ] && [ "$installed" = "$VERSION" ] && py_floor_ok "$(py_version "$VENV/bin/python")" \
        && "$VENV/bin/stackhull" selftest >/dev/null 2>&1; then
        CS="$VENV/bin/stackhull" # a healthy install of this version on a Python at the floor: keep the venv
    else
        # --- step 4: the pinned uv ----------------------------------------------------------
        if [ "$("$UV" --version 2>/dev/null | cut -d' ' -f2)" != "$UV_VERSION" ]; then
            local archive="$TMP/uv.tar.gz" actual
            if [ "$OFFLINE" = 1 ]; then
                [ -n "$UV_ARCHIVE" ] || die "the installed uv is not the pinned $UV_VERSION; pass --uv <archive>."
                archive="$UV_ARCHIVE"
            else
                echo "Downloading uv ${UV_VERSION}"
                curl -fsSL --retry 3 --max-time 300 -o "$archive" "${UV_URL}/uv-${UV_TRIPLE}.tar.gz"
            fi
            actual="$(sha256sum "$archive" | cut -d' ' -f1)"
            [ "$actual" = "$UV_SHA256" ] || die "uv failed its sha256 check (expected ${UV_SHA256}, got ${actual}); nothing was installed."
            mkdir "$TMP/uv"
            tar -xzf "$archive" -C "$TMP/uv"
            install -m 0755 "$TMP/uv/uv-${UV_TRIPLE}/uv" "$UV"
        fi

        # --- step 5: Python ------------------------------------------------------------------
        local py="$PYBIN" mode=()
        if [ -z "$py" ]; then
            py="$PYTHON_VERSION"
            mode=(--managed-python)
            compgen -G "$OPT/python/cpython-${PYTHON_VERSION}*" >/dev/null || "$UV" --no-config python install --no-bin "$PYTHON_VERSION"
        fi

        # --- step 6: the venv, hash-checked (S16) ---------------------------------------------
        NEW="$OPT/venv-${VERSION}.tmp"
        rm -rf -- "$NEW"
        # The package from PyPI goes in under --require-hashes, pinned to the wheel sha256 PyPI publishes for the
        # release; a --wheel (always the case offline) is the operator's own file, checked by --wheel-sha256.
        local net=() pkg=("$WHEEL") lockargs=(--python "$NEW/bin/python") out pins
        [ "$OFFLINE" = 0 ] || { net=(--offline --find-links "$FIND_LINKS"); lockargs+=(--offline --find-links "$FIND_LINKS"); }
        "$UV" --no-config venv --python "$py" "${mode[@]}" --no-python-downloads "$NEW"
        local built
        built="$(py_version "$NEW/bin/python")"
        py_floor_ok "$built" || die "the venv's Python is ${built:-unknown}, below CPython $PYTHON_FLOOR (restore needs its tarfile fixes); remove the older $OPT/python/cpython-${PYTHON_VERSION}.* or pass --python, then run this again."
        if [ -z "$WHEEL" ]; then
            pins="$(curl -fsSL --retry 3 --max-time 30 "https://pypi.org/pypi/stackhull/${VERSION}/json" \
                | "$NEW/bin/python" -I -c "$PINS_PY" "$VERSION" 2>/dev/null)" \
                || die "could not read the wheel sha256 PyPI publishes for stackhull ${VERSION}; nothing was installed."
            printf 'stackhull==%s %s\n' "$VERSION" "$pins" >"$TMP/package.req"
            pkg=(--require-hashes -r "$TMP/package.req")
            echo "stackhull ${VERSION}: pinned to the published wheel sha256"
        fi
        "$UV" --no-config pip install --python "$NEW/bin/python" --no-deps "${net[@]}" "${pkg[@]}"
        out="$("$NEW/bin/python" -I -m stackhull.updates.install_argv "${lockargs[@]}")"
        mapfile -t lockargs <<<"$out"
        "$UV" --no-config "${lockargs[@]}"
        CS="$NEW/bin/stackhull"
        BUILT=1
    fi

    # --- step 7: the checks that need Python, and v1 detection ----------------------------------
    local report
    if ! report="$("$CS" doctor --preflight --json)"; then
        echo "$report" >&2
        die "the full preflight failed (see the checks above); nothing was installed."
    fi
    case "$report" in *'"v1.detected"'*) echo "A v1 install was found; it stays untouched (cs and stackhull are linked unless something else provides stackhull)." ;; esac

    # --- step 8: commit the venv ---------------------------------------------------------------
    if [ "$BUILT" = 1 ]; then
        # Entry-point scripts carry the build path in their shebang. Repoint them only now: step 7 ran
        # "$NEW/bin/stackhull", and the final venv path does not exist until the mv below.
        for f in "$NEW"/bin/*; do
            if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(head -c 2 "$f")" = "#!" ]; then sed -i "1s|${NEW}|${VENV}|" "$f"; fi
        done
        rm -rf -- "$VENV"
        mv -- "$NEW" "$VENV"
        NEW=""
        swap_link "venv-${VERSION}" "$OPT/current"
    fi
    COMMITTED=1

    # --- step 9: unit, cs.toml, state tree, local token ------------------------------------------
    local changed
    changed="$("$OPT/current/bin/stackhull" _install-unit ${PORT_FLAG:+--port "$PORT_FLAG"})"
    port="${PORT_FLAG:-$(cfg_port)}"
    port="${port:-8800}"

    # --- step 10: links on PATH ----------------------------------------------------------------
    install -d -m 0755 "$BIN_DIR"
    swap_link "$TARGET" "$BIN_DIR/cs"
    local other
    other="$(command -v stackhull || true)"
    if [ -L "$BIN_DIR/stackhull" ] && [ "$(readlink -- "$BIN_DIR/stackhull" || true)" = "$TARGET" ]; then
        :  # already our own link
    elif [ -L "$BIN_DIR/stackhull" ] && [ "$(readlink -- "$BIN_DIR/stackhull" || true)" = "$OLD_TARGET" ]; then
        swap_link "$TARGET" "$BIN_DIR/stackhull" # our own link from an earlier install
    elif [ -e "$BIN_DIR/stackhull" ] || [ -L "$BIN_DIR/stackhull" ]; then
        echo "Left $BIN_DIR/stackhull alone: something else is there." >&2
    elif [ -z "$other" ] || [ "$(readlink -- "$other" || true)" = "$TARGET" ] \
        || [ "$(readlink -- "$other" || true)" = "$OLD_TARGET" ]; then
        swap_link "$TARGET" "$BIN_DIR/stackhull"
    fi

    # --- step 11: start and wait for health -------------------------------------------------------
    if [ "$NO_START" = 1 ]; then
        echo "Installed StackHull ${VERSION}; the service was not started (--no-start)."
        echo "Next step: sudo cs adopt --dry-run, then sudo cs adopt --apply."
        return 0
    fi
    local active=0
    if systemctl is-active --quiet "$SERVICE"; then active=1; fi
    if [ "$active" = 0 ]; then
        systemctl enable --now "$SERVICE"
    else
        systemctl enable "$SERVICE"
        if [ "$BUILT" = 1 ] || [ "$changed" != "changed: nothing" ]; then systemctl restart "$SERVICE"; fi
    fi
    local healthy=0 i
    for ((i = 0; i < HEALTH_WAIT; i++)); do
        if curl -fsS -o /dev/null --max-time 2 "http://127.0.0.1:${port}/api/health" 2>/dev/null; then healthy=1; break; fi
        sleep 1
    done
    if [ "$healthy" = 0 ]; then
        echo "The service did not become healthy within ${HEALTH_WAIT}s; the install is left in place." >&2
        systemctl status "$SERVICE" --no-pager >&2 || true
        journalctl -u stackhull -n 50 --no-pager >&2 || true
        exit 1
    fi

    # --- step 12: the setup token (terminal only) -------------------------------------------
    echo "Installed StackHull ${VERSION}."
    if ! "$OPT/current/bin/stackhull" setup --issue-token; then
        echo "Panel: http://127.0.0.1:${port}/  (from another machine: ssh -L ${port}:127.0.0.1:${port} <host>)"
    fi
    echo "Next step: run  cs setup"
    : "$YES"
}

main "$@"; exit $?
