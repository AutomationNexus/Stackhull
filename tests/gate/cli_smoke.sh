#!/usr/bin/env bash
# The CLI smoke: run as root on the test VM after a fresh install, one section per part.
# Every row prints one `PASS <row> <check>` or `FAIL <row> <check>: <reason>` line; the script exits
# non-zero when any row fails. A section starts no prelude of its own: use `verdict`, `wait_job`,
# `job_status`, `job_total` and `app_state` below.
#
#   lifecycle  cs stop / cs start / cs redeploy reach a succeeded job and the expected
#                        `cs status` state; `cs stop` off a terminal without --yes is refused and
#                        adds no job row to cs.db
#   custom  add / preview / edit / rm a harmless fixture definition (busybox, internal
#                        exposure: no port, no mount, no secret; never installed); an unacknowledged
#                        guardrail and an unprompted rm are refused; no row adds a job
#   notify  add / edit --disable, --enable / test / rm a fixture ntfy channel
#                        (cs-smoke-ntfy, server https://127.0.0.1:9: the send fails and never leaves
#                        the host); the dummy topic is piped on stdin and appears in no output
#   credentials list / reveal / rotate / reharvest on --cred-app; reveal adds exactly one
#                        secret.reveal row; values are captured and compared by sha256, never printed;
#                        set without --yes off a terminal is refused and adds no secret.set row
#   cert  add / status / assignments / assign / rm round-trip; the unprompted rm and
#                        an empty stdin token are refused
#
# Usage:
#   cli_smoke.sh --app <id> [--only <section>] [--cs <path>] [--state-dir <dir>]
#                [--cs-toml <path>] [--timeout <seconds>]
#                [--cred-app <id> --rotate-secret <name> --readback-secret <name>]
#
#   --app <id>         an installed bundled app; the script never installs or removes one
#   --only <section>   run one section; the default runs every section this file defines
#   --cs <path>        the cs executable (default: $CS_GATE_CS, else `cs` from PATH)
#   --state-dir <dir>  the state dir; cs.db is <dir>/cs.db (default: core/paths.py's order,
#                      $CS_STATE_DIR, then cs.toml's state_dir, then /var/lib/stackhull)
#   --cs-toml <path>   the bootstrap file read for state_dir (default: /etc/stackhull/cs.toml)
#   --timeout <s>      how long one job may run before the row fails (default: 300)
#   --cred-app <id>    credentials: an installed app with a rotatable secret and a readback one
#   --rotate-secret <name>    credentials: that app's rotatable secret (its value changes)
#   --readback-secret <name>  credentials: that app's harvest-readback secret
#
# Outcomes come from `cs ... --no-wait` job ids, `cs status <app> --json`, and the jobs table of
# cs.db (its status column and its row count only, opened read-only). The script never reads a job
# log, never runs Docker, and never prints an env file or a secret. The EXIT trap starts the app
# again when the script stops while it is down.
#
# Environment: CS_GATE_CS, CS_GATE_CS_TOML and CS_GATE_PY3 override the defaults (and CS_STATE_DIR is
# honoured as core/paths.py does). All of them name a path or an interpreter, never a secret.
set -euo pipefail
umask 077

CS="${CS_GATE_CS:-cs}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
PY3="${CS_GATE_PY3:-python3}"
APP=""
CRED_APP=""
ROTATE_SECRET=""
READBACK_SECRET=""
ONLY=""
STATE_DIR_ARG=""
TIMEOUT=300
DEFAULT_STATE_DIR="/var/lib/stackhull"
PASSED=0
FAILED=0
TOTAL=0
RESTORE=0

usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -n 's/^# \{0,1\}//p' | sed '$d' >&2; }
die() { printf '%s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --app | --only | --cs | --state-dir | --cs-toml | --timeout | --cred-app | --rotate-secret | \
            --readback-secret)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --app) APP="$2" ;;
                --only) ONLY="$2" ;;
                --cs) CS="$2" ;;
                --state-dir) STATE_DIR_ARG="$2" ;;
                --cs-toml) CS_TOML="$2" ;;
                --timeout) TIMEOUT="$2" ;;
                --cred-app) CRED_APP="$2" ;;
                --rotate-secret) ROTATE_SECRET="$2" ;;
                --readback-secret) READBACK_SECRET="$2" ;;
            esac
            shift 2
            ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
case "$TIMEOUT" in
    '' | *[!0-9]*) die "--timeout must be a positive integer" ;;
esac
[ "$TIMEOUT" -gt 0 ] || die "--timeout must be a positive integer"

# -- the shared prelude ---------------------------------------------------------------

ok() { # <row> <check>
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
    printf 'PASS %s %s\n' "$1" "$2"
}

bad() { # <row> <check> <reason>; never returns non-zero, so one failed row does not stop the rest
    FAILED=$((FAILED + 1))
    TOTAL=$((TOTAL + 1))
    printf 'FAIL %s %s: %s\n' "$1" "$2" "$(printf '%s' "${3:-}" | tr '\n' ' ' | cut -c1-400)"
}

verdict() { # <row> <check> [<reason>]: PASS on an empty reason, FAIL otherwise
    if [ -z "${3:-}" ]; then ok "$1" "$2"; else bad "$1" "$2" "$3"; fi
}

job_status() { # <job id>: the row's jobs.status, or nothing when the row is gone
    "$PY3" -I - "$CS_DB" "$1" <<'PY'
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=10)
try:
    row = con.execute("SELECT status FROM jobs WHERE id = ?", (int(sys.argv[2]),)).fetchone()
finally:
    con.close()
print(row[0] if row else "")
PY
}

job_total() { # the jobs table's row count
    "$PY3" -I - "$CS_DB" <<'PY'
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=10)
try:
    print(con.execute("SELECT COUNT(*) FROM jobs").fetchone()[0])
finally:
    con.close()
PY
}

wait_job() { # <job id> <timeout seconds>: the terminal status, or `timeout` / `error`
    local id="$1" deadline=$((SECONDS + $2)) status
    while :; do
        status="$(job_status "$id" 2>/dev/null)" || status="error"
        case "$status" in
            succeeded | failed | cancelled | interrupted) printf '%s\n' "$status"; return 0 ;;
        esac
        if [ "$SECONDS" -ge "$deadline" ]; then
            printf 'timeout\n'
            return 0
        fi
        sleep 2
    done
}

app_state() { # <app>: running | partial | stopped | not-installed | unreadable, from `cs status --json`
    local doc
    if ! doc="$("$CS" status "$1" --json 2>/dev/null)"; then
        printf 'unreadable\n'
        return 0
    fi
    printf '%s' "$doc" | "$PY3" -I -c '
import json, sys
try:
    doc = json.load(sys.stdin)
except ValueError:
    print("unreadable")
    raise SystemExit(0)
if not doc.get("installed"):
    print("not-installed")
    raise SystemExit(0)
states = [c.get("state") for c in doc.get("containers") or []]
running = sum(1 for s in states if s == "running")
if not states or running == 0:
    print("stopped")
elif running == len(states):
    print("running")
else:
    print("partial")
' || printf 'unreadable\n'
}

toml_state_dir() { # <cs.toml>: its top-level state_dir, when it sets one
    "$PY3" -I - "$1" <<'PY'
import re, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        text = fh.read()
except OSError:
    raise SystemExit(0)
m = re.search(r'(?m)^\s*state_dir\s*=\s*"([^"]+)"', text)
if m:
    print(m.group(1))
PY
}

resolve_state_dir() { # core/paths.py::state_dir: the environment, then cs.toml, then the default
    if [ -n "$STATE_DIR_ARG" ]; then printf '%s\n' "$STATE_DIR_ARG"; return 0; fi
    if [ -n "${CS_STATE_DIR:-}" ]; then printf '%s\n' "$CS_STATE_DIR"; return 0; fi
    local from_toml
    from_toml="$(toml_state_dir "$CS_TOML")" || from_toml=""
    if [ -n "$from_toml" ]; then printf '%s\n' "$from_toml"; return 0; fi
    printf '%s\n' "$DEFAULT_STATE_DIR"
}

restore_app() { # the EXIT trap: never leave the app down because a row failed
    [ "$RESTORE" -eq 1 ] || return 0
    printf 'NOTE %s may be stopped; starting it again\n' "$APP" >&2
    if ! "$CS" start "$APP" --no-wait >/dev/null 2>&1; then
        printf 'NOTE could not start %s again: run `cs start %s`\n' "$APP" "$APP" >&2
    fi
}

on_exit() {
    local code=$?
    trap - EXIT INT TERM
    restore_app
    exit "$code"
}

# -- the sections; add one per part, nothing else --------------------------------

section_lifecycle() { # WP-55a: the three verbs and the refused stop
    local before id status state why verb

    # 1. stop: --yes off a terminal, the job succeeds, the app is stopped.
    RESTORE=1 # from here the app may be down; the EXIT trap brings it back
    if id="$("$CS" stop "$APP" --yes --no-wait 2>/dev/null)"; then
        status="$(wait_job "$id" "$TIMEOUT")"
        state="$(app_state "$APP")"
        why=""
        [ "$status" = succeeded ] || why="job $id: $status, not succeeded"
        if [ -z "$why" ] && [ "$state" != stopped ]; then why="cs status $APP: $state, not stopped"; fi
        verdict lifecycle.stop "--yes --no-wait: the job succeeds and the app is stopped" "$why"
    else
        verdict lifecycle.stop "--yes --no-wait: the job succeeds and the app is stopped" \
            "cs stop exited $?"
    fi

    # 2-3. start and redeploy: no prompt, the job succeeds, the app is running.
    for verb in start redeploy; do
        if id="$("$CS" "$verb" "$APP" --no-wait 2>/dev/null)"; then
            status="$(wait_job "$id" "$TIMEOUT")"
            state="$(app_state "$APP")"
            why=""
            [ "$status" = succeeded ] || why="job $id: $status, not succeeded"
            if [ -z "$why" ] && [ "$state" != running ]; then why="cs status $APP: $state, not running"; fi
            verdict "lifecycle.$verb" "--no-wait: the job succeeds and the app is running" "$why"
        else
            verdict "lifecycle.$verb" "--no-wait: the job succeeds and the app is running" \
                "cs $verb exited $?"
        fi
    done

    # 4. stop without --yes and stdin not a terminal: refused, and no job row.
    before="$(job_total)"
    if "$CS" stop "$APP" < /dev/null > /dev/null 2>&1; then
        verdict lifecycle.no_yes "stop without --yes off a terminal is refused and adds no job" \
            "it exited 0; it must refuse without --yes"
    else
        local after
        after="$(job_total)"
        why=""
        if [ "$after" -ne "$before" ]; then
            why="the refusal added $((after - before)) job row(s) to cs.db"
        fi
        verdict lifecycle.no_yes "stop without --yes off a terminal is refused and adds no job" "$why"
    fi

    if [ "$(app_state "$APP")" = running ]; then
        RESTORE=0 # the app is back up; the EXIT trap has nothing to do
    fi
}

section_cert() { # WP-62b: add / status / assignments / assign / rm; the unprompted rm is refused
    local name="smoke-cert" status why listed

    _cert_status() { # <name>: its status from `cs cert status --json`, or nothing
        "$CS" cert status --json 2>/dev/null | "$PY3" -I -c '
import json, sys
try:
    rows = json.load(sys.stdin)
except ValueError:
    raise SystemExit(0)
for row in rows if isinstance(rows, list) else []:  # the CLI prints a bare list of certificate rows
    if row.get("name") == sys.argv[1]:
        print(row.get("status") or "")
' "$1"
    }

    _cert_lists() { # <name>: "yes" when `cs cert assignments --json` still holds a row for it
        "$CS" cert assignments --json 2>/dev/null | "$PY3" -I -c '
import json, sys
try:
    rows = json.load(sys.stdin)
except ValueError:
    raise SystemExit(0)
if any(r.get("app") == sys.argv[1] and r.get("cert") == "default" for r in rows):
    print("yes")
' "$1"
    }

    # 1-2. add a named certificate, then read it back from status as pending.
    why=""
    if "$CS" cert add "$name" --domain smoke.example.com --challenge http01 >/dev/null 2>&1; then
        status="$(_cert_status "$name")"
        [ "$status" = pending ] || why="cs cert status --json: $name is ${status:-missing}, not pending"
    else
        why="cs cert add exited $?"
    fi
    verdict cert.add "add --domain: the status lists it pending" "$why"

    # 3. the assignments list names this installed app on default.
    listed="$(_cert_lists "$APP")"
    verdict cert.assignments "assignments --json lists the installed app on default" \
        "$([ "$listed" = yes ] || printf 'cs cert assignments --json does not list %s on default' "$APP")"

    # 4. assigning default is the un-assign path; it must succeed without moving anything.
    if "$CS" cert assign "$APP" default >/dev/null 2>&1; then
        verdict cert.assign "assign <app> default exits 0" ""
    else
        verdict cert.assign "assign <app> default exits 0" "cs cert assign exited $?"
    fi

    # 5. an empty stdin token is refused before any request.
    if "$CS" cert cloudflare-token --name "$name" < /dev/null >/dev/null 2>&1; then
        verdict cert.token_empty "cloudflare-token with an empty stdin is refused" \
            "it exited 0; it must refuse an empty token"
    else
        verdict cert.token_empty "cloudflare-token with an empty stdin is refused" ""
    fi

    # 6. rm off a terminal without --yes is refused and removes nothing.
    why=""
    if "$CS" cert rm "$name" < /dev/null >/dev/null 2>&1; then
        why="it exited 0; it must refuse without --yes"
    elif [ -z "$(_cert_status "$name")" ]; then
        why="$name is gone after the refused rm"
    fi
    verdict cert.rm_no_yes "rm without --yes off a terminal is refused and removes nothing" "$why"

    # 7. rm --yes removes the row.
    why=""
    if "$CS" cert rm "$name" --yes >/dev/null 2>&1; then
        [ -z "$(_cert_status "$name")" ] || why="$name is still listed after rm --yes"
    else
        why="cs cert rm --yes exited $?"
    fi
    verdict cert.rm "rm --yes removes the row from status" "$why"
}

section_custom() { # WP-55b: add / preview / edit / rm a fixture definition; refusals send nothing
    local slug="smoke-custom" id="custom-smoke-custom" guard="custom-smoke-custom-guard"
    local dir def edited guarded out why before
    dir="$(mktemp -d)"
    def="$dir/def.yml"
    edited="$dir/edited.yml"
    guarded="$dir/guarded.yml"
    # Harmless: a tiny public image, internal exposure (no host port), no mount, no secret, and the
    # definition is never installed, so no container ever runs from it.
    printf 'slug: %s\nimage: busybox\ntag: "1.36"\nexposure: internal\n' "$slug" > "$def"
    printf 'slug: %s\nimage: busybox\ntag: "1.37"\nexposure: internal\n' "$slug" > "$edited"
    printf 'slug: %s-guard\nimage: busybox\ntag: "1.36"\nprivileged: true\n' "$slug" > "$guarded"

    _custom_tag() { # <id>: its tag from `cs custom show <id> --json`, or nothing when it is not stored
        "$CS" custom show "$1" --json 2>/dev/null | "$PY3" -I -c '
import json, sys
try:
    print(json.load(sys.stdin).get("tag") or "")
except ValueError:
    pass
'
    }

    if [ -n "$(_custom_tag "$id")" ]; then # a leftover from an earlier run: start clean
        "$CS" custom rm "$id" --yes >/dev/null 2>&1 || true
    fi
    before="$(job_total)"

    # 1. preview: the compose names the image; nothing is stored.
    why=""
    if out="$("$CS" custom preview --file "$def" 2>/dev/null)"; then
        case "$out" in *"image: busybox:1.36"*) ;; *) why="the compose does not name busybox:1.36" ;; esac
        if [ -z "$why" ] && [ -n "$(_custom_tag "$id")" ]; then why="preview stored $id"; fi
    else
        why="cs custom preview exited $?"
    fi
    verdict custom.preview "preview --file prints the compose and stores nothing" "$why"

    # 2. add: stored, and show reads it back.
    why=""
    if "$CS" custom add --file "$def" >/dev/null 2>&1; then
        [ "$(_custom_tag "$id")" = "1.36" ] || why="cs custom show $id --json: tag is not 1.36"
    else
        why="cs custom add exited $?"
    fi
    verdict custom.add "add --file stores it; show --json reads it back" "$why"

    # 3. a triggered guardrail without --acknowledge (and with --yes) is refused; nothing is stored.
    why=""
    if "$CS" custom add --file "$guarded" < /dev/null >/dev/null 2>&1; then
        why="the unacknowledged add exited 0"
    elif "$CS" custom add --file "$guarded" --yes < /dev/null >/dev/null 2>&1; then
        why="--yes satisfied the acknowledgement"
    elif [ -n "$(_custom_tag "$guard")" ]; then
        why="$guard was stored"
        "$CS" custom rm "$guard" --yes >/dev/null 2>&1 || true
    fi
    verdict custom.guardrail "an unacknowledged guardrail is refused, --yes does not help" "$why"

    # 4. edit: the diff shows the tag change, and show reads the new tag.
    why=""
    if out="$("$CS" custom edit "$id" --file "$edited" 2>/dev/null)"; then
        case "$out" in
            *"-    image: busybox:1.36"*"+    image: busybox:1.37"*) ;;
            *) why="the diff does not show the image line changing" ;;
        esac
        if [ -z "$why" ] && [ "$(_custom_tag "$id")" != "1.37" ]; then why="the tag is not 1.37 after edit"; fi
    else
        why="cs custom edit exited $?"
    fi
    verdict custom.edit "edit --file prints the compose diff and stores the new tag" "$why"

    # 5. rm without --yes off a terminal: refused, and the definition stays.
    why=""
    if "$CS" custom rm "$id" < /dev/null >/dev/null 2>&1; then
        why="it exited 0; it must refuse without --yes"
    elif [ -z "$(_custom_tag "$id")" ]; then
        why="$id is gone after the refused rm"
    fi
    verdict custom.rm_no_yes "rm without --yes off a terminal is refused and removes nothing" "$why"

    # 6. rm --yes: gone.
    why=""
    if "$CS" custom rm "$id" --yes >/dev/null 2>&1; then
        [ -z "$(_custom_tag "$id")" ] || why="$id is still stored after rm --yes"
    else
        why="cs custom rm --yes exited $?"
    fi
    verdict custom.rm "rm --yes deletes the definition" "$why"

    # 7. none of these verbs queues a job.
    why=""
    if [ "$(job_total)" -ne "$before" ]; then why="the section added job row(s) to cs.db"; fi
    verdict custom.no_jobs "no custom verb adds a job row" "$why"

    rm -rf -- "$dir"
}

section_notify() { # WP-55c: a fixture ntfy channel round trip; the dummy topic never appears in any output
    local id="cs-smoke-ntfy" topic out shown why rc state
    # A closed loopback port: the test send fails fast and never leaves the host.
    topic="smoke-notify-topic-$$-$RANDOM"

    _notify_cleanup() { # only ever the fixture channel (a literal: the EXIT trap may run outside this function)
        "$CS" notify channels rm cs-smoke-ntfy --yes >/dev/null 2>&1 || true
    }

    _notify_state() { # "<enabled> <topic set>" from `cs notify channels show --json`, or nothing when it is gone
        "$CS" notify channels show "$id" --json 2>/dev/null | "$PY3" -I -c '
import json, sys
try:
    doc = json.load(sys.stdin)
except ValueError:
    raise SystemExit(0)
print(str(doc.get("enabled")).lower(), str(((doc.get("secrets") or {}).get("topic") or {}).get("set")).lower())
' || true # a missing channel fails `show`; under pipefail that must not stop the script
    }

    if [ -n "$(_notify_state)" ]; then _notify_cleanup; fi # a leftover from an earlier run: start clean
    # If a row stops the script, still remove the fixture channel, then run the shared EXIT trap with the
    # original status in $? (on_exit reads it). `(exit N) || on_exit` keeps a non-zero N from tripping set -e.
    trap '_rc=$?; _notify_cleanup; if [ "$_rc" -eq 0 ]; then on_exit; else (exit "$_rc") || on_exit; fi' EXIT

    # 1. add: the topic is piped on stdin, show --json says it is set, and no output carries it.
    why=""
    if out="$(printf '%s\n' "$topic" | "$CS" notify channels add "$id" --kind ntfy \
        --config server=https://127.0.0.1:9 --secret topic=- 2>&1)"; then
        shown="$("$CS" notify channels show "$id" --json 2>&1 || true)$("$CS" notify channels list 2>&1 || true)"
        state="$(_notify_state)"
        [ "$state" = "true true" ] || why="show --json: enabled/topic set is '${state:-missing}', not 'true true'"
        case "$out$shown" in *"$topic"*) why="the topic appears in the output" ;; esac
    else
        why="cs notify channels add exited $?"
        case "$out" in *"$topic"*) why="$why, and the topic appears in its output" ;; esac
    fi
    verdict notify.add "add --secret topic=- stores it; show --json has it set; no output carries it" "$why"

    # 2. edit --disable, then --enable: each is reflected, and the topic stays set.
    for state in disable enable; do
        why=""
        if "$CS" notify channels edit "$id" "--$state" >/dev/null 2>&1; then
            out="$(_notify_state)"
            if [ "$state" = disable ]; then
                [ "$out" = "false true" ] || why="show --json: '${out:-missing}', not 'false true'"
            else
                [ "$out" = "true true" ] || why="show --json: '${out:-missing}', not 'true true'"
            fi
        else
            why="cs notify channels edit --$state exited $?"
        fi
        verdict "notify.$state" "edit --$state is reflected and the topic stays set" "$why"
    done

    # 3. test: the send to the closed port fails, so the verb exits non-zero with ok false and an error class.
    why=""
    if out="$("$CS" notify channels test "$id" --json 2>/dev/null)"; then
        why="it exited 0; a send to a closed port must fail"
    else
        rc=$?
        out="$(printf '%s' "$out" | "$PY3" -I -c '
import json, sys
try:
    doc = json.load(sys.stdin)
except ValueError:
    print("unreadable")
    raise SystemExit(0)
print("yes" if doc.get("ok") is False and doc.get("error_class") else "no")
')"
        [ "$out" = yes ] || why="exit $rc, but the answer is not ok false with an error class ($out)"
    fi
    verdict notify.test "test exits non-zero with ok false and an error_class" "$why"

    # 4. rm --yes: gone.
    why=""
    if "$CS" notify channels rm "$id" --yes >/dev/null 2>&1; then
        [ -z "$(_notify_state)" ] || why="$id is still listed after rm --yes"
    else
        why="cs notify channels rm --yes exited $?"
    fi
    verdict notify.rm "rm --yes removes the channel" "$why"

    trap on_exit EXIT
    unset topic
}

section_credentials() { # WP-55c: list / reveal / rotate / reharvest on --cred-app; values are never printed
    local why id status before after v1 v2 d1 d2 names

    _activity_count() { # <action>: the activity rows of that action for --cred-app (a count only)
        "$PY3" -I - "$CS_DB" "$1" "$CRED_APP" <<'PY' || echo "?"
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=10)
try:
    print(con.execute("SELECT COUNT(*) FROM activity WHERE action = ? AND target = ?",
                      (sys.argv[2], sys.argv[3])).fetchone()[0])
finally:
    con.close()
PY
    } # a failed read prints `?`, which never equals a count: the row fails instead of the script stopping

    # 1. list --json names both secrets.
    why=""
    if names="$("$CS" credentials list "$CRED_APP" --json 2>/dev/null)"; then
        names="$(printf '%s' "$names" | "$PY3" -I -c '
import json, sys
try:
    print(" ".join(sorted(c.get("name", "") for c in json.load(sys.stdin).get("credentials") or [])))
except ValueError:
    pass
')"
        case " $names " in *" $ROTATE_SECRET "*) ;; *) why="$ROTATE_SECRET is not listed" ;; esac
        case " $names " in *" $READBACK_SECRET "*) ;; *) why="${why:+$why; }$READBACK_SECRET is not listed" ;; esac
    else
        why="cs credentials list exited $?"
    fi
    verdict credentials.list "list --json names both secrets" "$why"

    # 2. reveal: a non-empty value (captured, never printed) and exactly one new secret.reveal row.
    why=""
    before="$(_activity_count secret.reveal)"
    if v1="$("$CS" credentials reveal "$CRED_APP" "$ROTATE_SECRET" 2>/dev/null)"; then
        after="$(_activity_count secret.reveal)"
        [ -n "$v1" ] || why="the revealed value is empty"
        if [ "$before" = "?" ] || [ "$after" != "$((before + 1))" ]; then
            why="${why:+$why; }secret.reveal rows went from $before to $after, not up by one"
        fi
    else
        why="cs credentials reveal exited $?"
    fi
    verdict credentials.reveal "reveal prints a value and the server adds one secret.reveal row" "$why"

    # 3. rotate --yes --no-wait: the job succeeds and a fresh reveal differs (sha256 compared, neither printed).
    why=""
    if id="$("$CS" credentials rotate "$CRED_APP" "$ROTATE_SECRET" --yes --no-wait 2>/dev/null)"; then
        status="$(wait_job "$id" "$TIMEOUT")"
        if [ "$status" != succeeded ]; then
            why="job $id: $status, not succeeded"
        elif ! v2="$("$CS" credentials reveal "$CRED_APP" "$ROTATE_SECRET" 2>/dev/null)"; then
            why="the reveal after the rotation exited $?"
        else
            d1="$(printf '%s' "$v1" | sha256sum | cut -d' ' -f1)"
            d2="$(printf '%s' "$v2" | sha256sum | cut -d' ' -f1)"
            [ -n "$v2" ] && [ "$d1" != "$d2" ] || why="the value after the rotation is empty or unchanged"
        fi
    else
        why="cs credentials rotate exited $?"
    fi
    verdict credentials.rotate "rotate --yes --no-wait succeeds and the value changes" "$why"
    unset v1 v2 d1 d2

    # 4. reharvest --no-wait: the job succeeds.
    why=""
    if id="$("$CS" credentials reharvest "$CRED_APP" "$READBACK_SECRET" --no-wait 2>/dev/null)"; then
        status="$(wait_job "$id" "$TIMEOUT")"
        [ "$status" = succeeded ] || why="job $id: $status, not succeeded"
    else
        why="cs credentials reharvest exited $?"
    fi
    verdict credentials.reharvest "reharvest --no-wait succeeds" "$why"

    # 5. set --current off a terminal without --yes: refused, and no secret.set row.
    why=""
    before="$(_activity_count secret.set)"
    if printf 'smoke-not-a-secret\n' | "$CS" credentials set "$CRED_APP" "$ROTATE_SECRET" --current \
        >/dev/null 2>&1; then
        why="it exited 0; it must refuse without --yes"
    elif [ "$before" = "?" ] || [ "$(_activity_count secret.set)" != "$before" ]; then
        why="the refusal added a secret.set row (or cs.db could not be read)"
    fi
    verdict credentials.set_no_yes "set without --yes off a terminal is refused and adds no secret.set row" "$why"
}

# -- resolve, check the host, then run -------------------------------------------------

SECTIONS=(lifecycle custom notify credentials cert)
PRESENT=()
for name in "${SECTIONS[@]}"; do
    if declare -F "section_$name" >/dev/null 2>&1; then PRESENT+=("$name"); fi
done
[ "${#PRESENT[@]}" -gt 0 ] || die "this file defines no section"

RUN=()
if [ -n "$ONLY" ]; then
    for name in "${PRESENT[@]}"; do
        if [ "$name" = "$ONLY" ]; then RUN+=("$name"); fi
    done
    [ "${#RUN[@]}" -gt 0 ] || die "--only $ONLY: no such section (present: ${PRESENT[*]})"
else
    RUN=("${PRESENT[@]}")
fi

WANTS_APP=0
for name in "${RUN[@]}"; do
    if [ "$name" = lifecycle ]; then WANTS_APP=1; fi
done
if [ "$WANTS_APP" -eq 1 ] && [ -z "$APP" ]; then
    die "--app <id> is required for the lifecycle section"
fi
for name in "${RUN[@]}"; do
    if [ "$name" = credentials ] && { [ -z "$CRED_APP" ] || [ -z "$ROTATE_SECRET" ] ||
        [ -z "$READBACK_SECRET" ]; }; then
        die "--cred-app, --rotate-secret and --readback-secret are required for the credentials section"
    fi
done

[ "$(id -u)" -eq 0 ] || die "run as root: the local token is root-only"
command -v "$CS" >/dev/null 2>&1 || die "cs not found: $CS (pass --cs)"
command -v "$PY3" >/dev/null 2>&1 || die "python3 not found: $PY3 (set CS_GATE_PY3)"
STATE_DIR="$(resolve_state_dir)"
CS_DB="$STATE_DIR/cs.db"
[ -f "$CS_DB" ] || die "no cs.db at $CS_DB (pass --state-dir or --cs-toml)"
job_total >/dev/null || die "cannot read the jobs table of $CS_DB"

if [ -n "$APP" ]; then
    state="$(app_state "$APP")"
    case "$state" in
        not-installed | unreadable) die "app $APP: $state; pass an installed app (--app)" ;;
    esac
fi

trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for name in "${RUN[@]}"; do
    "section_$name"
done

printf '%s/%s rows passed' "$PASSED" "$TOTAL"
if [ "$FAILED" -gt 0 ]; then
    printf ', %s failed\n' "$FAILED"
else
    printf '\n'
fi
[ "$FAILED" -eq 0 ]
