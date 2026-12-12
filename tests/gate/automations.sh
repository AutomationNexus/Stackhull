#!/usr/bin/env bash
# Automations gate, run as root on the test VM after a fresh install (see
# the schedules record). It runs every scheduled automation once, now, through
# `cs schedule run <name> --json` (the schedule's own action, guards included) and checks the
# outcome in cs.db:
#   check 1        `cs schedule list --json` names exactly the 16 registered schedules
#   checks 2-17    one line per schedule, in name order: the job reaches a finished state within the
#                  schedule's timeout and succeeds, the runner's job.<kind>.end row and the operator's
#                  schedule.run row match it, plus the row the action is documented to write
#   checks 18-     one line per requested fault case, in the order edge, drift, health
# Not read-only for adguard: on a fresh adguard install (the hook.adguard.fresh marker) under the
# dns01_cloudflare challenge whose allowed clients hold a ClientID, `schedule run adguard.dot_reconcile`
# really turns the wildcard on, adds adguard to the certificate consumers, binds host port 853/tcp+udp
# and queues an adguard redeploy. Run it on the test VM only.
# Flags:
#   --fault edge|drift|health  also run that fault case (repeatable; never by default). Each one puts back
#                              what it changed from an EXIT trap, even when its check fails:
#       edge    delete one Traefik route file; edge.reconcile writes it back unchanged
#       drift   stop and remove one app's main container; system.drift_check reports it as missing and
#               leaves it removed; the app is then redeployed through the local API
#       health  pause one app; the second failed health.sweep raises one health_failed, a sweep after
#               unpause ends the episode, so a new pause raises it again
#   --app <id>     the app for the drift and health cases (default: the first installed app other than
#                  traefik whose main container is running)
#   --timeout <s>  the wait for each job (default: 900 s; 1200 s for certs.check; 1800 s for backups.run,
#                  updates.auto_apply and updates.check)
# Environment: CS_GATE_CS (the cs binary, default cs).
# Prints one `PASS <n> <check>`, `PASS <n> <check> (no job: <reason>)`, `SKIP <n> <check> (disabled)` or
# `FAIL <n> <check>: <reason>` line per check, then `<passed>/<total> passed[, <k> skipped]`; exits non-zero
# when any check fails. A schedule that is switched off (409 `schedule <name> is disabled`, e.g. backups.run
# with no time set) is a SKIP, never a PASS; a run whose guard queues nothing is a PASS only when that is the
# expected outcome for the host's state, and a FAIL otherwise.
# cs.db is opened read-only. Assertions read status columns, ids and counts only. The one file read is a
# health.sweep job's own log, for the "N new failure(s)" count in its summary line (health_failed is
# emitted to the notify sinks and has no cs.db row); no env or secret file, job error text, app log or
# container log is read or printed. `set -x` is never used.
set -euo pipefail
umask 077

usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p' >&2; }

FAULTS=()
TARGET=""
TIMEOUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --fault | --app | --timeout)
            [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
            case "$1" in
                --fault)
                    case "$2" in
                        edge | drift | health) FAULTS+=("$2") ;;
                        *) echo "--fault must be edge, drift or health" >&2; exit 2 ;;
                    esac
                    ;;
                --app) TARGET="$2" ;;
                --timeout) TIMEOUT="$2" ;;
            esac
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done
if [ -n "$TARGET" ] && ! [[ "$TARGET" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
    echo "--app must be an app id" >&2
    exit 2
fi
if [ -n "$TIMEOUT" ] && ! [[ "$TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
    echo "--timeout must be a number of seconds" >&2
    exit 2
fi

CS="${CS_GATE_CS:-cs}"
PY3=""
HULLPY=""
TMP=""
STATE=""
DB=""
RC=0
TOTAL=0
PASSED=0
SKIPPED=0
FAILED=0
PENDING=""  # the restore function of the fault case in progress, run by the EXIT trap
EDGE_FILE=""
DRIFT_APP=""
RESTORE_ERR=""
HEALTH_IDS=()
T_RC=0 T_JOB="" T_ERR=""
W_STATUS=""
F_JOB="" F_STATUS=""

# The registered schedules (16 of them), in the order the API lists them, and the job kind each action queues.
NAMES=(
    adguard.dot_reconcile app.pcd_check auth.login_guard backups.run certs.check certs.safety_net edge.reconcile
    health.sweep jobs.prune links.sync mounts.reconcile net.forward_check system.drift_check updates.auto_apply
    updates.check
    vpn.ipv6_watch
)
declare -A KIND_OF=(
    [app.pcd_check]=app.pcd_check [auth.login_guard]=auth.login_guard [backups.run]=backup.run
    [certs.check]=cert.issue [certs.safety_net]=cert.safety_net [edge.reconcile]=edge.reconcile
    [health.sweep]=health.sweep [jobs.prune]=jobs.prune [links.sync]=links.sync [mounts.reconcile]=mounts.reconcile
    [system.drift_check]=system.drift_check [updates.auto_apply]=update.apply [updates.check]=update.check
    [vpn.ipv6_watch]=vpn.ipv6_watch [net.forward_check]=net.forward_check
    [adguard.dot_reconcile]=adguard.dot_reconcile
)

# --- embedded python (stdlib only) ---

# The state dir as core/paths.py resolves it, for a host where the cs venv python is not found:
# CS_STATE_DIR, then `state_dir` in /etc/stackhull/cs.toml, then /var/lib/stackhull.
read -r -d '' STATE_PY <<'PYEOF' || true
import os
import re

env = os.environ.get("CS_STATE_DIR")
if env:
    print(env)
else:
    try:
        with open("/etc/stackhull/cs.toml", encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        text = ""
    try:
        import tomllib

        data = tomllib.loads(text)
    except ImportError:
        m = re.search(r'^state_dir\s*=\s*"([^"]+)"', text, re.M)
        data = {"state_dir": m.group(1)} if m else {}
    print(data.get("state_dir") or "/var/lib/stackhull")
PYEOF

# Read-only queries on cs.db: `<db> <mode> [args]`; one line out, `none` when there is nothing to report.
read -r -d '' DB_PY <<'PYEOF' || true
import json
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

db, mode, args = Path(sys.argv[1]), sys.argv[2], sys.argv[3:]
conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=10)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA query_only = ON")


def one(sql, *params):
    return conn.execute(sql, params).fetchone()


def rows(sql, *params):
    return conn.execute(sql, params).fetchall()


def detail(row):
    try:
        d = json.loads(row["detail_json"] or "{}")
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def after(action, base, target=None):
    sql, params = "SELECT * FROM activity WHERE action = ? AND id > ?", [action, int(base)]
    if target is not None:
        sql, params = sql + " AND target = ?", params + [target]
    return conn.execute(sql + " ORDER BY id", params).fetchall()


out = "none"
if mode == "max":  # the highest job id and activity id
    out = "%d %d" % (one("SELECT coalesce(max(id), 0) FROM jobs")[0], one("SELECT coalesce(max(id), 0) FROM activity")[0])
elif mode == "job":  # <id>: status, kind and actor of the job row
    r = one("SELECT status, kind, actor FROM jobs WHERE id = ?", int(args[0]))
    out = "%s %s %s" % (r["status"], r["kind"], r["actor"]) if r else "absent - -"
elif mode == "scheduled":  # <id>: whether the job's params carry scheduled: true
    r = one("SELECT params_json FROM jobs WHERE id = ?", int(args[0]))
    out = "yes" if r and json.loads(r["params_json"] or "{}").get("scheduled") is True else "no"
elif mode == "live":  # <kind>: the ids of its queued or running jobs
    live = rows("SELECT id FROM jobs WHERE kind = ? AND status IN ('queued','running') ORDER BY id", args[0])
    out = " ".join(str(r["id"]) for r in live) or "none"
elif mode == "end":  # <base> <kind> <id>: the status in the runner's job.<kind>.end row for that job
    for r in after("job.%s.end" % args[1], args[0]):
        if detail(r).get("job_id") == int(args[2]):
            out = str(detail(r).get("status"))
elif mode == "schedrun":  # <base> <name>: actor and job of the newest schedule.run row for the schedule
    found = after("schedule.run", args[0], args[1])
    if found:
        out = "%s %s" % (found[-1]["actor"], json.dumps(detail(found[-1]).get("job")))
elif mode == "drift":  # <base> [app]: complete|cancelled, then the app's drift kinds or every drifted app id
    found = after("apps.drift", args[0])
    if found:
        d = detail(found[-1])
        apps = d.get("apps") if isinstance(d.get("apps"), dict) else {}
        what = ",".join(apps.get(args[1]) or []) if len(args) > 1 else ",".join(sorted(apps))
        out = "%s %s" % ("cancelled" if d.get("cancelled") else "complete", what or "none")
elif mode == "edge":  # <base>: files written and deleted over the edge.reconciled rows
    found = after("edge.reconciled", args[0])
    if found:
        out = "%d %d" % (sum(int(detail(r).get("written") or 0) for r in found),
                         sum(int(detail(r).get("deleted") or 0) for r in found))
elif mode == "backup":  # <base>: the status of the newest backup.run row, or failed (a backup.failed row)
    done, failed = after("backup.run", args[0]), after("backup.failed", args[0])
    if done:
        out = str(detail(done[-1]).get("status"))
    elif failed:
        out = "failed"
elif mode == "held":  # <base>: the number of update.held rows
    out = str(len(after("update.held", args[0])))
elif mode == "waiting":  # installed auto-update apps with a waiting digest and no live update.apply
    live = {r["app_id"] for r in rows("SELECT app_id FROM jobs WHERE kind = 'update.apply' "
                                      "AND status IN ('queued','running')")}
    found = rows("SELECT DISTINCT u.app_id FROM updates u JOIN apps a ON a.id = u.app_id "
                 "WHERE u.available_digest IS NOT NULL AND u.available_digest IS NOT u.held_digest "
                 "AND a.installed = 1 AND a.auto_update = 1 ORDER BY u.app_id")
    out = ",".join(r["app_id"] for r in found if r["app_id"] not in live) or "none"
elif mode == "pcd":  # whether profilarr has a database mirror (options.pcd), and whether a check for it is queued
    r = one("SELECT installed, options_json FROM apps WHERE id = 'profilarr'")
    mirror = bool(r and r["installed"] and json.loads(r["options_json"] or "{}").get("pcd"))
    queued = any(json.loads(j["params_json"] or "{}").get("app") == "profilarr"
                 for j in rows("SELECT params_json FROM jobs WHERE kind = 'app.pcd_check' AND status = 'queued'"))
    out = "%s %s" % ("yes" if mirror else "no", "yes" if queued else "no")
elif mode == "backoff":  # whether the default certificate is within 24 h of a failed attempt
    r = one("SELECT status, last_attempt_at FROM certs WHERE name = 'default'")
    out = "no"
    if r and r["status"] == "failed" and r["last_attempt_at"]:
        at = datetime.fromisoformat(r["last_attempt_at"].replace("Z", "+00:00"))
        out = "yes" if datetime.now(timezone.utc) - at < timedelta(hours=24) else "no"
elif mode == "apps":  # the installed app ids
    out = " ".join(r["id"] for r in rows("SELECT id FROM apps WHERE installed = 1 ORDER BY id")) or "none"
elif mode == "sweep":  # <id>: N from the sweep job's own "health sweep done, N new failure(s)" line
    r = one("SELECT log_path FROM jobs WHERE id = ?", int(args[0]))
    try:
        text = (db.parent / r["log_path"]).read_text(encoding="utf-8", errors="replace") if r else ""
    except OSError:
        text = ""
    counts = re.findall(r"health sweep done, (\d+) new failure", text)
    if counts:
        out = counts[-1]
print(out)
PYEOF

# `cs settings show updates --json` on stdin: whether host-local now is inside the update window, and the window.
read -r -d '' WINDOW_PY <<'PYEOF' || true
import json
import re
import sys
from datetime import datetime, time

w = (json.load(sys.stdin).get("updates") or {}).get("window") or "03:00-05:00"
start, end = (time.fromisoformat(x) for x in re.split("\\s*[-\u2013\u2014]\\s*", w.strip()))
t = datetime.now().time()
inside = start <= t < end if start < end else (t >= start or t < end)
print("yes" if inside else "no", "%s-%s" % (start.strftime("%H:%M"), end.strftime("%H:%M")))
PYEOF

# `cs cert status --json` on stdin: the default certificate's needs_issue, empty when it has no row yet.
read -r -d '' CERT_PY <<'PYEOF' || true
import json
import sys

found = [r for r in json.load(sys.stdin) if r.get("name") == "default"]
print(("yes" if found[0].get("needs_issue") else "no") if found else "")
PYEOF

# Run with the cs venv python: queue a redeploy through the local API (no CLI verb recreates a removed
# container); prints the job id only. The local token stays inside the installed client.
read -r -d '' REDEPLOY_PY <<'PYEOF' || true
import sys

from stackhull.cli.client import LocalClient

print(LocalClient.from_state().post("/api/apps/%s/redeploy" % sys.argv[1])["job_id"])
PYEOF

# --- output ---

ok() { # <n> <check> [note]
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
    printf 'PASS %s %s%s\n' "$1" "$2" "${3:+ ($3)}"
}

bad() { # <n> <check> <reason>
    FAILED=$((FAILED + 1))
    TOTAL=$((TOTAL + 1))
    printf 'FAIL %s %s: %s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n' ' ' | cut -c1-400)"
}

skip() { # <n> <check> <why>
    SKIPPED=$((SKIPPED + 1))
    TOTAL=$((TOTAL + 1))
    printf 'SKIP %s %s (%s)\n' "$1" "$2" "$3"
}

verdict() { # <n> <check> <reason>: PASS when the reason is empty
    if [ -z "$3" ]; then ok "$1" "$2"; else bad "$1" "$2" "$3"; fi
}

info() { printf '     %s\n' "$*" >&2; }

# --- helpers ---

pyrun() { "$PY3" -I -c "$@"; }

dbq() { pyrun "$DB_PY" "$DB" "$@" || echo error; }

hullx() { # <cs args>: stdout to $TMP/out, stderr to $TMP/err, the exit code in RC
    RC=0
    timeout "${HULLX_TIMEOUT:-120}" "$CS" "$@" >"$TMP/out" 2>"$TMP/err" </dev/null || RC=$?
}

errtext() { tr '\n' ' ' <"$TMP/err" | cut -c1-300; }

timeout_of() { # <schedule>: the seconds to wait for its job
    if [ -n "$TIMEOUT" ]; then
        echo "$TIMEOUT"
        return 0
    fi
    case "$1" in
        backups.run | updates.auto_apply | updates.check) echo 1800 ;;
        certs.check) echo 1200 ;;
        *) echo 900 ;;
    esac
}

container_state() { docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null || true; }

await_job() { # <id> <seconds>: sets W_STATUS to the finished status, or timeout:<status>
    local waited=0 st
    while :; do
        st="$(dbq job "$1")"
        st="${st%% *}"
        case "$st" in
            succeeded | failed | cancelled | interrupted) W_STATUS="$st"; return 0 ;;
        esac
        if [ "$waited" -ge "$2" ]; then
            W_STATUS="timeout:$st"
            return 0
        fi
        sleep 2
        waited=$((waited + 2))
    done
}

wait_idle() { # <kind> <seconds>: wait until no job of that kind is queued or running
    local waited=0
    while [ "$(dbq live "$1")" != none ]; do
        [ "$waited" -lt "$2" ] || return 0
        sleep 2
        waited=$((waited + 2))
    done
    return 0
}

end_row() { # <base activity id> <kind> <id>: the job.<kind>.end status, waiting up to 10 s (it follows the status)
    local e="none"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        e="$(dbq end "$1" "$2" "$3")"
        [ "$e" = none ] || break
        sleep 1
    done
    printf '%s' "$e"
}

trigger() { # <schedule>: run it now; sets T_RC, T_JOB (empty when nothing was queued) and T_ERR
    T_JOB="" T_ERR=""
    hullx schedule run "$1" --json
    if [ "$RC" != 0 ] && grep -Eq 'is still running|already queued or running' "$TMP/err"; then
        # 409: the schedule's last job (a natural fire) or another job of its kind is live; run once it ends.
        info "$1: a ${KIND_OF[$1]} job is live; waiting for it, then running once more"
        wait_idle "${KIND_OF[$1]}" "$(timeout_of "$1")"
        hullx schedule run "$1" --json
    fi
    T_RC="$RC"
    if [ "$RC" != 0 ]; then
        T_ERR="$(errtext)"
        return 0
    fi
    T_JOB="$(pyrun 'import json,sys; j=json.load(sys.stdin)["job"]; print("" if j is None else int(j))' <"$TMP/out" \
        2>/dev/null || echo error)"
    if [ "$T_JOB" = error ]; then
        T_RC=1 T_JOB="" T_ERR="the answer is not the {name, job} JSON"
    fi
    return 0
}

run_wait() { # <schedule>: run it now and wait; sets F_JOB and F_STATUS (a finished status, nojob, timeout:..., error: ...)
    F_JOB="" F_STATUS=""
    trigger "$1"
    if [ "$T_RC" != 0 ]; then
        F_STATUS="error: $T_ERR"
    elif [ -z "$T_JOB" ]; then
        F_STATUS="nojob"
    else
        F_JOB="$T_JOB"
        await_job "$T_JOB" "$(timeout_of "$1")"
        F_STATUS="$W_STATUS"
    fi
    return 0
}

find_python() {
    local cs_bin
    PY3="$(command -v python3 2>/dev/null || true)"
    cs_bin="$(readlink -f "$(command -v "$CS" 2>/dev/null)" 2>/dev/null || true)"
    if [ -n "$cs_bin" ] && [ -x "$(dirname "$cs_bin")/python" ]; then
        HULLPY="$(dirname "$cs_bin")/python"
    fi
    return 0
}

resolve_state() { # the state dir from the installed code's own path layout; cs.db lives in it
    local s=""
    if [ -n "$HULLPY" ]; then
        s="$("$HULLPY" -I -c 'from stackhull.core.runtime import load_bootstrap_config
print(load_bootstrap_config().state_dir)' 2>/dev/null || true)"
    fi
    [ -n "$s" ] || s="$(pyrun "$STATE_PY" 2>/dev/null || true)"
    STATE="$s"
    DB="$STATE/cs.db"
}

pick_target() { # the app for the drift and health cases, unless --app named one
    local id
    [ -z "$TARGET" ] || return 0
    for id in $(dbq apps); do
        case "$id" in none | error | traefik) continue ;; esac
        if [ "$(container_state "cs-$id")" = running ]; then
            TARGET="$id"
            return 0
        fi
    done
    return 0
}

cleanup() {
    if [ -n "$PENDING" ]; then
        info "putting back what the interrupted fault case changed"
        "$PENDING" || true
        PENDING=""
    fi
    if [ -n "$TMP" ]; then
        rm -rf -- "$TMP" || true
    fi
    return 0
}

# --- check 1: the list ---

check_list() {
    local n=1 check=schedule.list got want off
    hullx schedule list --json
    if [ "$RC" != 0 ]; then
        bad "$n" "$check" "cs schedule list --json exited $RC: $(errtext)"
        return 0
    fi
    got="$(pyrun 'import json,sys; print(" ".join(r["name"] for r in json.load(sys.stdin)))' <"$TMP/out" 2>/dev/null \
        || true)"
    off="$(pyrun 'import json,sys; print(" ".join(r["name"] for r in json.load(sys.stdin) if not r["enabled"]))' \
        <"$TMP/out" 2>/dev/null || true)"
    [ -z "$off" ] || info "switched off: $off"
    want="${NAMES[*]}"
    if [ "$got" = "$want" ]; then
        ok "$n" "$check"
    else
        bad "$n" "$check" "want the 16 schedules ($want), got: ${got:-an unreadable answer}"
    fi
}

# --- checks 2-17: one schedule each ---

cert_due() { # yes|no|unknown: whether the default certificate is due for issue (cs cert status)
    local d
    hullx cert status --json
    if [ "$RC" != 0 ]; then
        echo unknown
        return 0
    fi
    d="$(pyrun "$CERT_PY" <"$TMP/out" 2>/dev/null || echo unknown)"
    if [ -z "$d" ]; then # no certificate row yet: due exactly when edge.domain is set
        hullx settings show edge --json
        if [ "$RC" != 0 ]; then
            echo unknown
            return 0
        fi
        d="$(pyrun 'import json,sys; print("yes" if (json.load(sys.stdin).get("edge") or {}).get("domain") else "no")' \
            <"$TMP/out" 2>/dev/null || echo unknown)"
    fi
    echo "$d"
}

window_state() { # "yes|no <start>-<end>": whether host-local now is inside updates.window
    hullx settings show updates --json
    if [ "$RC" != 0 ]; then
        echo "unknown -"
        return 0
    fi
    pyrun "$WINDOW_PY" <"$TMP/out" 2>/dev/null || echo "unknown -"
}

pre_state() { # <schedule>: the facts a guard decides on, taken before the run
    case "$1" in
        app.pcd_check) dbq pcd ;;
        certs.check) echo "$(cert_due) $(dbq backoff)" ;;
        certs.safety_net) dbq live cert.safety_net | tr ' ' ',' ;;
        mounts.reconcile) dbq live mounts.reconcile | tr ' ' ',' ;;
        updates.auto_apply) echo "$(window_state) $(dbq waiting)" ;;
        *) echo "-" ;;
    esac
}

expect_null() { # <schedule> <pre state> <base activity id>: "ok:<reason>" when no job is the expected outcome
    local a="" b="" c=""
    read -r a b c <<<"$2" || true
    case "$1" in
        app.pcd_check)
            # Queues a check only for an installed profilarr with a database mirror (options.pcd), and reuses a
            # queued one: a fresh host has no mirror, so no job is the expected outcome there.
            if [ "$a" = no ]; then
                echo "ok:profilarr is not installed or has no database mirror"
            elif [ "$b" = yes ]; then
                echo "ok:a check for profilarr is already queued"
            else
                echo "profilarr has a database mirror and no check was queued"
            fi
            ;;
        certs.check)
            # Queues an issue only when the default certificate is due (needs_issue) and not within 24 h of a
            # failed attempt: the certificate issued at setup has 30+ days left and covers every name, so a
            # fresh host is not due and no job is the expected outcome.
            if [ "$a" = no ]; then
                echo "ok:the certificate is not due"
            elif [ "$b" = yes ]; then
                echo "ok:the last attempt failed less than 24 h ago (backoff)"
            else
                echo "the certificate is due (needs_issue=$a) and not in backoff"
            fi
            ;;
        certs.safety_net)
            # Queues nothing while a safety net is queued or running (the daemon-start hook queues one).
            if [ "$a" != none ] || [ "$(dbq live cert.safety_net)" != none ]; then
                echo "ok:a safety net is already queued or running"
            else
                echo "no safety net is queued or running"
            fi
            ;;
        mounts.reconcile)
            # Single flight: queues nothing while a sweep is queued or running (the 3-minute interval).
            if [ "$a" != none ] || [ "$(dbq live mounts.reconcile)" != none ]; then
                echo "ok:a mounts sweep is already queued or running"
            else
                echo "no mounts sweep is queued or running"
            fi
            ;;
        updates.auto_apply)
            # Applies only inside the update window (default 03:00-05:00 host-local; the gate normally runs in
            # the daytime), never while a migration is not finalized (an update.held row), and only when an
            # installed auto-update app has a waiting digest: each of these makes no job the expected outcome.
            if [ "$(dbq held "$3")" != 0 ]; then
                echo "ok:a migration is not finalized (update.held)"
            elif [ "$a" = no ]; then
                echo "ok:outside the update window $b"
            elif [ "$a" = yes ] && [ "$c" = none ]; then
                echo "ok:no update is waiting"
            else
                echo "window $b (inside: $a), updates waiting for: $c"
            fi
            ;;
        *) echo "this schedule always queues a job" ;;
    esac
}

extra_checks() { # <schedule> <job> <base job id> <base activity id>: prints a reason, or nothing
    local x="" y=""
    case "$1" in
        system.drift_check)
            # One apps.drift row per run (app ids and kinds only), complete unless the job was cancelled.
            read -r x y <<<"$(dbq drift "$4")" || true
            if [ "$x" != complete ]; then
                echo "no complete apps.drift row after the run ($x)"
            elif [ "$y" != none ]; then
                info "drift reported for: $y"
            fi
            ;;
        backups.run)
            x="$(dbq backup "$4")"
            [ "$x" = ok ] || echo "backup.run row status: $x (want ok)"
            ;;
        updates.check)
            # A scheduled check carries scheduled: true (a live check started elsewhere may be reused instead).
            if [ "$2" -gt "$3" ] && [ "$(dbq scheduled "$2")" != yes ]; then
                echo "job $2 params lack scheduled: true"
            fi
            ;;
        health.sweep)
            info "health sweep: $(dbq sweep "$2") new failure(s)"
            ;;
        edge.reconcile)
            # edge.reconciled is written only on a real change; the edge fault case checks that row.
            x="$(dbq edge "$4")"
            if [ "$x" = none ]; then info "edge: no change"; else info "edge.reconciled written/deleted: $x"; fi
            ;;
    esac
    return 0
}

check_schedule() { # <n> <schedule>
    local n="$1" name="$2" kind="${KIND_OF[$2]}" pre base_job base_act srow why reason="" st jkind actor end extra
    pre="$(pre_state "$name")"
    read -r base_job base_act <<<"$(dbq max)" || true
    trigger "$name"
    if [ "$T_RC" != 0 ]; then
        case "$T_ERR" in
            *"is disabled"*) skip "$n" "$name" disabled ;;
            *) bad "$n" "$name" "cs schedule run exited $T_RC: $T_ERR" ;;
        esac
        return 0
    fi
    srow="$(dbq schedrun "$base_act" "$name")"
    if [ -z "$T_JOB" ]; then
        why="$(expect_null "$name" "$pre" "$base_act")"
        if [ "$srow" != "operator null" ]; then
            bad "$n" "$name" "no job, and the schedule.run row is '$srow' (want 'operator null')"
        elif [ "${why#ok:}" != "$why" ]; then
            ok "$n" "$name" "no job: ${why#ok:}"
        else
            bad "$n" "$name" "no job was queued, but one was expected: $why"
        fi
        return 0
    fi
    [ "$srow" = "operator $T_JOB" ] || reason="the schedule.run row is '$srow' (want 'operator $T_JOB')"
    await_job "$T_JOB" "$(timeout_of "$name")"
    if [ "${W_STATUS#timeout:}" != "$W_STATUS" ]; then
        bad "$n" "$name" "job $T_JOB still ${W_STATUS#timeout:} after $(timeout_of "$name") s"
        return 0
    fi
    read -r st jkind actor <<<"$(dbq job "$T_JOB")" || true
    [ "$jkind" = "$kind" ] || reason="${reason:+$reason; }job $T_JOB is a $jkind job (want $kind)"
    [ "$st" = succeeded ] || reason="${reason:+$reason; }job $T_JOB $st"
    if [ "$T_JOB" -gt "$base_job" ] && [ "$actor" != scheduler ]; then
        reason="${reason:+$reason; }job $T_JOB actor is $actor (want scheduler, the action's own)"
    fi
    end="$(end_row "$base_act" "$kind" "$T_JOB")"
    [ "$end" = "$st" ] || reason="${reason:+$reason; }job.$kind.end row for job $T_JOB: $end (want $st)"
    if [ "$st" = succeeded ]; then
        extra="$(extra_checks "$name" "$T_JOB" "$base_job" "$base_act")"
        [ -z "$extra" ] || reason="${reason:+$reason; }$extra"
    fi
    info "$name: job $T_JOB $st"
    verdict "$n" "$name" "$reason"
}

# --- fault cases ---

edge_restore() {
    if [ -n "$EDGE_FILE" ] && [ ! -e "$EDGE_FILE" ] && [ -f "$TMP/edge.saved" ]; then
        cp -p -- "$TMP/edge.saved" "$EDGE_FILE" && info "put traefik/dynamic/${EDGE_FILE##*/} back from the saved copy"
    fi
    return 0
}

fault_edge() { # <n>
    local n="$1" check=fault.edge dyn="$STATE/traefik/dynamic" p before after w="" base_act reason=""
    for p in "$dyn"/*.yml "$dyn"/*.yaml; do
        if [ -f "$p" ] && [ ! -L "$p" ]; then
            EDGE_FILE="$p"
            break
        fi
    done
    if [ -z "$EDGE_FILE" ]; then
        bad "$n" "$check" "no route file under traefik/dynamic/ to delete"
        return 0
    fi
    if ! cp -p -- "$EDGE_FILE" "$TMP/edge.saved"; then
        bad "$n" "$check" "could not save a copy of traefik/dynamic/${EDGE_FILE##*/}"
        return 0
    fi
    before="$(sha256sum <"$EDGE_FILE" | cut -d' ' -f1)"
    read -r _ base_act <<<"$(dbq max)" || true
    PENDING=edge_restore
    if ! rm -f -- "$EDGE_FILE" || [ -e "$EDGE_FILE" ]; then
        edge_restore
        PENDING=""
        bad "$n" "$check" "could not delete traefik/dynamic/${EDGE_FILE##*/}"
        return 0
    fi
    info "deleted traefik/dynamic/${EDGE_FILE##*/}"
    run_wait edge.reconcile
    if [ "$F_STATUS" != succeeded ]; then
        reason="edge.reconcile job ${F_JOB:-none}: $F_STATUS"
    else
        read -r w _ <<<"$(dbq edge "$base_act")" || true
        case "$w" in
            '' | none | error) reason="no edge.reconciled row after the run" ;;
            0) reason="the edge.reconciled row says 0 files written" ;;
        esac
        if [ ! -f "$EDGE_FILE" ]; then
            reason="${reason:+$reason; }traefik/dynamic/${EDGE_FILE##*/} was not written back"
        else
            after="$(sha256sum <"$EDGE_FILE" | cut -d' ' -f1)"
            [ "$after" = "$before" ] || reason="${reason:+$reason; }the file was written back with other content"
        fi
    fi
    edge_restore
    PENDING=""
    verdict "$n" "$check" "$reason"
}

drift_restore() { # redeploy the removed app; sets RESTORE_ERR when that did not work
    local job
    [ -n "$DRIFT_APP" ] || return 0
    if docker inspect "cs-$DRIFT_APP" >/dev/null 2>&1; then
        DRIFT_APP=""
        return 0
    fi
    job="$("$HULLPY" -I -c "$REDEPLOY_PY" "$DRIFT_APP" 2>/dev/null || true)"
    if ! [[ "$job" =~ ^[0-9]+$ ]]; then
        RESTORE_ERR="the redeploy of $DRIFT_APP was not queued"
        info "cs-$DRIFT_APP is still removed: redeploy $DRIFT_APP from the panel"
        return 0
    fi
    info "redeploying $DRIFT_APP (job $job)"
    await_job "$job" 900
    if [ "$W_STATUS" != succeeded ]; then
        RESTORE_ERR="redeploy job $job: $W_STATUS"
        info "the redeploy of $DRIFT_APP did not succeed: check it from the panel"
    elif [ "$(container_state "cs-$DRIFT_APP")" != running ]; then
        RESTORE_ERR="cs-$DRIFT_APP is not running after the redeploy"
    fi
    DRIFT_APP=""
    return 0
}

fault_drift() { # <n>
    local n="$1" check=fault.drift app="$TARGET" base_act flag="" kinds="" reason=""
    if [ -z "$app" ]; then
        bad "$n" "$check" "no app to remove: no installed app has a running main container (pass --app <id>)"
        return 0
    fi
    if [ -z "$HULLPY" ]; then
        bad "$n" "$check" "the cs venv python was not found, so the removed container could not be redeployed"
        return 0
    fi
    if [ "$(container_state "cs-$app")" != running ]; then
        bad "$n" "$check" "cs-$app is not running"
        return 0
    fi
    read -r _ base_act <<<"$(dbq max)" || true
    DRIFT_APP="$app"
    PENDING=drift_restore
    docker stop -t 30 "cs-$app" >/dev/null 2>&1 || true
    docker rm "cs-$app" >/dev/null 2>&1 || true
    if docker inspect "cs-$app" >/dev/null 2>&1; then
        reason="cs-$app could not be removed"
    else
        info "stopped and removed cs-$app"
        run_wait system.drift_check
        if [ "$F_STATUS" != succeeded ]; then
            reason="system.drift_check job ${F_JOB:-none}: $F_STATUS"
        else
            read -r flag kinds <<<"$(dbq drift "$base_act" "$app")" || true
            if [ "$flag" != complete ]; then
                reason="no complete apps.drift row after the run ($flag)"
            elif [[ ",$kinds," != *",missing,"* ]]; then
                reason="apps.drift lists $app with '$kinds' (want missing)"
            fi
            # Drift is only reported: the check never recreates the container.
            if docker inspect "cs-$app" >/dev/null 2>&1; then
                reason="${reason:+$reason; }cs-$app exists again after the drift check"
            fi
        fi
    fi
    RESTORE_ERR=""
    drift_restore
    PENDING=""
    [ -z "$RESTORE_ERR" ] || reason="${reason:+$reason; }restore: $RESTORE_ERR"
    verdict "$n" "$check" "$reason"
}

set_paused() { # yes|no: pause or unpause the containers this case found running
    local id st
    for id in "${HEALTH_IDS[@]}"; do
        st="$(container_state "$id")"
        if [ "$1" = yes ] && [ "$st" = running ]; then
            docker pause "$id" >/dev/null 2>&1 || info "could not pause container $id"
        elif [ "$1" = no ] && [ "$st" = paused ]; then
            docker unpause "$id" >/dev/null 2>&1 || info "could not unpause container $id: run docker unpause $id"
        fi
    done
    return 0
}

health_restore() { set_paused no; }

sweep_count() { # run one health.sweep; prints its new-failure count, or !<reason>
    run_wait health.sweep
    if [ "$F_STATUS" != succeeded ]; then
        printf '!sweep job %s: %s' "${F_JOB:-none}" "$F_STATUS"
        return 0
    fi
    dbq sweep "$F_JOB"
}

fault_health() { # <n>
    local n="$1" check=fault.health app="$TARGET" c state seq="" reason=""
    if [ -z "$app" ]; then
        bad "$n" "$check" "no app to pause: no installed app has a running main container (pass --app <id>)"
        return 0
    fi
    mapfile -t HEALTH_IDS < <(docker ps -q --filter "label=com.docker.compose.project=cs-$app" \
        --filter status=running 2>/dev/null || true)
    if [ "${#HEALTH_IDS[@]}" -eq 0 ]; then
        bad "$n" "$check" "no running container of $app to pause"
        return 0
    fi
    # Two baseline sweeps with the app running. health_failed lives in the daemon's notify sinks (no cs.db row),
    # so the count comes from each sweep job's own summary line. After the second baseline sweep nothing else is
    # due to alert (an app already failing alerted by then), so each later count is this app's. A natural hourly
    # sweep landing inside the case would shift the counts.
    c="$(sweep_count)"
    c="$(sweep_count)"
    if [ "$c" != 0 ]; then
        bad "$n" "$check" "baseline sweep with $app running: ${c#!} (want 0 new failures)"
        return 0
    fi
    PENDING=health_restore
    for state in paused paused running paused paused; do
        if [ "$state" = paused ]; then
            set_paused yes
        else
            set_paused no
            sleep 5 # the app answers its probe again
        fi
        c="$(sweep_count)"
        seq="${seq:+$seq }$c"
    done
    health_restore
    PENDING=""
    sleep 5
    c="$(sweep_count)" # ends the second episode, as the operator's unpause would
    info "health sweeps while paused, paused, running, paused, paused: $seq; after the unpause: $c"
    # One alert on the second failed sweep, none while running (the episode ends), one again on a new episode.
    [ "$seq" = "0 1 0 0 1" ] || reason="new failures per sweep: $seq (want 0 1 0 0 1)"
    verdict "$n" "$check" "$reason"
}

has_fault() { # <case>
    local f
    for f in ${FAULTS[@]+"${FAULTS[@]}"}; do
        [ "$f" != "$1" ] || return 0
    done
    return 1
}

# --- main ---

if [ "$(id -u)" != 0 ]; then
    echo "run as root: cs.db and the local token are root-only" >&2
    exit 2
fi
for tool in "$CS" docker python3 timeout sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "FAIL 1 prerequisites: $tool not found" >&2; exit 2; }
done
find_python
TMP="$(mktemp -d /tmp/csautomations.XXXXXX)"
chmod 700 "$TMP"
trap cleanup EXIT
trap 'exit 130' INT TERM
resolve_state
if [ ! -f "$DB" ]; then
    echo "FAIL 1 prerequisites: no cs.db in the state dir ${STATE:-?}" >&2
    exit 2
fi
info "state dir: $STATE"

check_list
n=2
for name in "${NAMES[@]}"; do
    check_schedule "$n" "$name"
    n=$((n + 1))
done
CASES=()
for f in edge drift health; do
    if has_fault "$f"; then CASES+=("$f"); fi
done
if [ "${#CASES[@]}" -gt 0 ]; then
    pick_target
    case " ${CASES[*]} " in *" drift "* | *" health "*) info "fault target app: ${TARGET:-none}" ;; esac
    for f in "${CASES[@]}"; do
        "fault_$f" "$n"
        n=$((n + 1))
    done
fi

EXPECTED=$((1 + ${#NAMES[@]} + ${#CASES[@]}))  # schedule.list, one row per schedule, the faults
if [ "$SKIPPED" -gt 0 ]; then
    printf '%s/%s passed, %s skipped\n' "$PASSED" "$TOTAL" "$SKIPPED"
else
    printf '%s/%s passed\n' "$PASSED" "$TOTAL"
fi
[ "$TOTAL" -eq "$EXPECTED" ] || printf 'note: expected %s lines, got %s\n' "$EXPECTED" "$TOTAL"
if [ "$FAILED" -eq 0 ] && [ "$TOTAL" -eq "$EXPECTED" ]; then
    exit 0
fi
exit 1
