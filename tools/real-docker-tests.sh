#!/usr/bin/env bash
# The real-Docker network suite: run it against the WSL Ubuntu daemon (Linux + a daemon required).
#
# On Linux (native or inside WSL) it runs in place; from Windows (Git Bash) it hands over to WSL. It sets
# DOCKER_REAL=1, so a host the suite cannot use is a failure, not a quiet all-skipped run. No sudo: the caller
# must be able to use docker (root or a docker-group user). Extra arguments go to pytest.
# Exit status: pytest's; else 1 when no test passed (e.g. everything deselected or skipped) or when hullrd-
# objects were left on the daemon.
set -euo pipefail

WIN_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DISTRO="${WSL_DISTRO:-Ubuntu}"
PYTHON="${HULLRD_PYTHON:-$HOME/hullrd-venv/bin/python}"
LABEL="io.hullrd.test=1"

leftovers() {
    {
        docker ps -a --format '{{.Names}}' | grep '^hullrd-' || true
        docker ps -a --filter "label=$LABEL" --format '{{.Names}}' || true
        docker network ls --format '{{.Name}}' | grep '^hullrd-' || true
        docker network ls --filter "label=$LABEL" --format '{{.Name}}' || true
        docker volume ls --format '{{.Name}}' | grep '^hullrd-' || true
        docker volume ls --filter "label=$LABEL" --format '{{.Name}}' || true
    } | sort -u
}

run() {
    local repo="$1"
    shift
    cd "$repo"
    local rc=0 out
    out="$(mktemp)"
    set +e  # keep pytest's own status (an "|| true" would overwrite PIPESTATUS)
    DOCKER_REAL=1 PYTHONPATH=./src "$PYTHON" -m pytest tests/realdocker -q -rs --no-cov -p no:cacheprovider "$@" \
        2>&1 | tee "$out"
    rc="${PIPESTATUS[0]}"
    set -e
    if [ "$rc" -eq 0 ] && ! tail -n 1 "$out" | grep -Eq '[0-9]+ passed'; then
        echo "--- no test passed: a gate run must pass something ---"
        rc=1
    fi
    rm -f "$out"
    echo "--- leftovers (must be empty) ---"
    local left
    left="$(leftovers)"
    if [ -n "$left" ]; then
        echo "$left"
        [ "$rc" -ne 0 ] || rc=1
    fi
    exit "$rc"
}

if [ "$(uname -s)" = Linux ]; then
    run "$WIN_PATH" "$@"
else
    # Windows (Git Bash) side: the repo is visible inside WSL at /mnt/<drive>/...
    # Git Bash's pwd is /c/...; wslpath needs the drive form (pwd -W), MSYS must not rewrite it on the way.
    WIN_DRIVE_PATH="$(cd "$WIN_PATH" && (pwd -W 2>/dev/null || pwd))"
    WSL_PATH="$(MSYS_NO_PATHCONV=1 wsl.exe -d "$DISTRO" -- wslpath -a "$WIN_DRIVE_PATH" | tr -d '\r')"
    args=""
    for a in "$@"; do
        args+=" $(printf '%q' "$a")"
    done
    MSYS_NO_PATHCONV=1 wsl.exe -d "$DISTRO" -- bash -lc "$(printf '%q' "$WSL_PATH/tools/real-docker-tests.sh")$args"
fi
