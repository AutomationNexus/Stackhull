#!/usr/bin/env bash
# Stalwart Exchange (ActiveSync) G-plan gate driver, run as root on the DISPOSABLE test VM only (never
# production). It drives the test plan through `tests/gate/stalwart_exchange.py`:
#   G1  Exchange is on after a fresh install, the JMAP toggle reads true, no restart in 2 minutes
#   G2  Autodiscover answers 401/Basic without credentials and a POX with a Protocol with them
#   G2b the client discovery order ends in ok (an ok-noauth answer is a RECORD, never a pass)
#   G3  every advertised host is mail.<zone>
#   G4  EWS GetFolder inbox succeeds   G5 ActiveSync OPTIONS and FolderSync succeed
#   G6a an ActiveSync Ping is held past its heartbeat, one client and two; EWS streaming is RECORD only
#   G6b a throttled large upload and G7 a MAPI Connect request are RECORD only
#   G8  only on a host seeded on 1.1.x and only when asked: `cs update stalwart`, then the job is judged from
#       cs.db read-only (never a log grep for status), the role step ran once, Exchange off, enable, G2/G4/G5,
#       the CS hooks and a mail round trip still pass; the rollback drill is printed as MANUAL steps
#   G10 only when asked: delegate to stalwart_upgrade_gate.sh, then the tag is 1.2.3 and Exchange is off
#   G8g, G9, G11, G12, G-W, G-H are printed as MANUAL steps with what to record (see the 348 spec)
# Environment (no defaults for a host or a secret; nothing secret is passed on argv):
#   CS_GATE_SANDBOX=1      required: confirms this is the test VM
#   CS_GATE_DOMAIN         the gate zone, e.g. example.com (mail/autodiscover hosts derive from it)
#   CS_GATE_USER           the ordinary test account (an email, or a local part taken as local@zone)
#   CS_GATE_USER_PWFILE    0600 file of that account's password
#   CS_GATE_ADMIN_PWFILE   0600 file of cs-admin's password (stalwart_g1.py)
#   CS_GATE_CS / CS_STATE_DIR / CS_GATE_CS_TOML   as in m4_gate.sh
#   CS_GATE_NET            the Docker network to read container addresses on (default `stackhull`;
#                          when a container is not on it, as on a post-NETSEG install, its first joined
#                          network by name is used)
#   CS_GATE_STEPS          comma list, default G1,G2,G2b,G3,G4,G5,G6a; G6b, G7, G8 and G10 run only when listed
# Prints `PASS <n> <check>` / `FAIL <n> <check>: <reason>`, `SKIP`, `RECORD` and `MANUAL` lines plus
# `<passed>/<total> passed`; exits non-zero on a FAIL. A probe-tool usage error (exit 2) is a driver failure.
if [ "${CS_GATE_SANDBOX:-}" != 1 ]; then
    echo "refusing: set CS_GATE_SANDBOX=1 to confirm this is the disposable sandbox VM" >&2
    exit 2
fi
set -uo pipefail
umask 077

CS="${CS_GATE_CS:-cs}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
DOMAIN="${CS_GATE_DOMAIN:-}"
USER_EMAIL="${CS_GATE_USER:-}"
USER_PWFILE="${CS_GATE_USER_PWFILE:-}"
ADMIN_PWFILE="${CS_GATE_ADMIN_PWFILE:-}"
STEPS="${CS_GATE_STEPS:-G1,G2,G2b,G3,G4,G5,G6a}"
WANT_TAG="1.2.3"
NET="${CS_GATE_NET:-stackhull}"
PASSED=0 TOTAL=0 FAILED=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY3="$(command -v python3 || true)"
if [ -z "$DOMAIN" ] || [ -z "$USER_EMAIL" ] || [ -z "$USER_PWFILE" ] || [ -z "$ADMIN_PWFILE" ] || [ -z "$PY3" ]; then
    echo "set CS_GATE_DOMAIN, CS_GATE_USER, CS_GATE_USER_PWFILE and CS_GATE_ADMIN_PWFILE" >&2
    echo "(placeholders: example.com, gate@example.com, 0600 files); python3 is required" >&2
    exit 2
fi
case "$USER_EMAIL" in
    *@*) ;;
    *) USER_EMAIL="${USER_EMAIL}@${DOMAIN}" ;;
esac
MAIL_HOST="${CS_GATE_MAIL_HOST:-mail.${DOMAIN}}"
AUTO_HOST="autodiscover.${DOMAIN}"

STALWART_TAG="$(docker inspect -f '{{index .Config.Labels "io.stackhull.tag"}}' cs-stalwart 2>/dev/null)"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT

pass() { TOTAL=$((TOTAL + 1)); PASSED=$((PASSED + 1)); echo "PASS $1 $2"; }
fail() { TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); echo "FAIL $1 $2: $3"; }
skip() { echo "SKIP $1 $2: $3"; }
record() { echo "RECORD $1 $2"; }
manual() { echo "MANUAL $1 $2"; }
verdict() { if [ -z "${3:-}" ]; then pass "$1" "$2"; else fail "$1" "$2" "$3"; fi; } # <n> <check> <reason or empty>
wanted() { case ",${STEPS}," in *",$1,"*) return 0 ;; esac; return 1; }

bridge_ip() { # the container's address on $NET, else its first joined network by name
    local ip
    ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${NET}\").IPAddress}}" "cs-$1" 2>/dev/null)"
    [ -n "$ip" ] || ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "cs-$1" 2>/dev/null | awk '{print $1; exit}')"
    printf '%s\n' "$ip"
}
tool() { "$PY3" -I "$SCRIPT_DIR/stalwart_exchange.py" "$@" </dev/null; }
g1x() { # OP [ARGS]: 1.x management over JMAP as the CS admin account
    local ip
    ip="$(bridge_ip stalwart)"
    [ -n "$ip" ] || return 1
    "$PY3" -I "$SCRIPT_DIR/stalwart_g1.py" --url "http://${ip}:8080" --user "cs-admin@${DOMAIN}" \
        --pwfile "$ADMIN_PWFILE" "$@" </dev/null
}
auth_args() { printf '%s\n' --email "$USER_EMAIL" --pwfile "$USER_PWFILE"; }

# op_step <id> <what> <pass|record> <streaming|plain> [tool args...]
# The exit code decides: 0 pass/record, 1 FAIL even without a FAIL line (except ews-streaming, always a RECORD),
# 2 a driver failure. A `FAIL <op>: ...` or `MISMATCH ...` line, when present, is only the reason.
op_step() {
    local id="$1" what="$2" kind="$3" stream="$4" out rc reason
    shift 4
    out="$(tool "$@" 2>&1)"
    rc=$?
    printf '%s\n' "$out"
    if [ "$rc" = 2 ]; then
        echo "driver failure: stalwart_exchange.py $1 exited 2 (usage error)" >&2
        exit 2
    fi
    reason="$(printf '%s\n' "$out" | grep -m 1 -e '^FAIL ' -e '^MISMATCH ' || true)"
    # an `ok-noauth` STEP line (a redirect or SRV target answered without credentials) is recorded, never a G2b
    # pass; the exit code still decides G2b (a later step that answers `ok` is what passes it)
    if printf '%s\n' "$out" | grep -q -- '-> ok-noauth'; then
        record "$id-noauth" "$(printf '%s\n' "$out" | grep -m 1 -- '-> ok-noauth')"
    fi
    if [ "$kind" = record ] || [ "$stream" = streaming ]; then
        record "$id" "${reason:-recorded (exit $rc)}"
        return 0
    fi
    if [ "$rc" = 0 ]; then
        pass "$id" "$what"
    else
        fail "$id" "$what" "${reason:-exit $rc}"
    fi
}

# cs_db <mode> [args]: a read-only look at cs.db (the m4_gate.sh pattern); never a log grep for a status.
read -r -d '' DB_PY <<'PYEOF' || true
import sqlite3
import sys

state, mode = sys.argv[1], sys.argv[2]
db = sqlite3.connect("file:%s/cs.db?mode=ro" % state, uri=True, timeout=10)
db.execute("PRAGMA query_only = ON")


def newest(min_id):
    return db.execute(
        "SELECT id, status, created_at FROM jobs WHERE kind='update.apply' AND app_id='stalwart' AND id > ?"
        " ORDER BY id DESC LIMIT 1", (min_id,)).fetchone()


if mode == "last":
    row = newest(0)
    print(row[0] if row else 0)
elif mode == "job":
    row = newest(int(sys.argv[3]))
    if row is None:
        print("-\tmissing\t")
    else:
        print("%s\t%s\t%s" % row)
elif mode == "hook":
    row = db.execute("SELECT created_at FROM jobs WHERE id = ?", (int(sys.argv[3]),)).fetchone()
    if row is None:
        print("?\t?")
    else:
        role = db.execute("SELECT COUNT(*) FROM activity WHERE action='hook.stalwart.role_migration' AND ts >= ?",
                          (row[0],)).fetchone()[0]
        failed = db.execute("SELECT COUNT(*) FROM activity WHERE action='update.post_update_failed' AND ts >= ?",
                            (row[0],)).fetchone()[0]
        print("%s\t%s" % (role, failed))
else:
    sys.exit(2)
PYEOF
cs_db() { "$PY3" -I -c "$DB_PY" "$STATE_DIR" "$@"; }

wait_job() { # <min job id> [polls]: print "<id> <status> <created_at>" once the job is terminal, or "timeout"
    local i row status
    for i in $(seq 1 "${2:-360}"); do
        row="$(cs_db job "$1")"
        status="$(printf '%s' "$row" | cut -f 2)"
        case "$status" in
            succeeded | failed | cancelled | interrupted) printf '%s\n' "$row"; return 0 ;;
        esac
        sleep 5
    done
    echo "timeout"
}

# --- G1: Exchange on after a fresh install ------------------------------------------------------------------------
if wanted G1; then
    st="$("$CS" stalwart exchange status 2>&1)"
    verdict G1 "cs stalwart exchange status says on" "$(printf '%s' "$st" | grep -q 'exchange: on' || echo "${st:-no output}")"
    g1="$(g1x exchange)"
    verdict G1b "the JMAP toggle reads enable true" "$([ "$g1" = "enable true" ] || echo "${g1:-no output}")"
    r0="$(docker inspect -f '{{.RestartCount}}' cs-stalwart 2>/dev/null)"
    sleep 120
    r1="$(docker inspect -f '{{.RestartCount}}' cs-stalwart 2>/dev/null)"
    verdict G1c "the container restart count stays 0 after 2 minutes" \
        "$([ "${r0:-x}" = 0 ] && [ "${r1:-x}" = 0 ] || echo "before ${r0:-unknown}, after ${r1:-unknown}")"
fi

# --- G2, G2b, G3: Autodiscover and the client order ---------------------------------------------------------------
if wanted G2; then
    op_step G2 "Autodiscover answers 401/Basic without credentials" pass plain \
        autodiscover --url "https://${AUTO_HOST}" --no-auth --timeout 10
    op_step G2b-auth "Autodiscover answers a POX with a Protocol" pass plain \
        autodiscover --url "https://${AUTO_HOST}" $(auth_args) --timeout 10
fi
if wanted G2b; then
    op_step G2b-order "the client discovery order ends in ok (ok-noauth is only a RECORD)" pass plain \
        autodiscover-order --zone "$DOMAIN" $(auth_args) --timeout 10
fi
if wanted G3; then
    op_step G3 "every advertised host is ${MAIL_HOST}" pass plain \
        autodiscover --url "https://${AUTO_HOST}" $(auth_args) --expect-host "$MAIL_HOST" --timeout 10
fi

# --- G4, G5: EWS and ActiveSync -----------------------------------------------------------------------------------
if wanted G4; then
    op_step G4 "EWS GetFolder inbox succeeds" pass plain ews-getfolder --url "https://${MAIL_HOST}" $(auth_args)
fi
if wanted G5; then
    op_step G5opts "ActiveSync OPTIONS advertises the service" pass plain \
        eas-options --url "https://${MAIL_HOST}" $(auth_args)
    op_step G5fs "ActiveSync FolderSync lists the inbox" pass plain \
        eas-foldersync --url "https://${MAIL_HOST}" $(auth_args)
fi

# --- G6a: long poll held past the heartbeat; streaming is RECORD only --------------------------------------------
if wanted G6a; then
    op_step G6a "one ActiveSync Ping is held past 180 s and answers status 1 or 2" pass plain \
        eas-ping --url "https://${MAIL_HOST}" $(auth_args) --heartbeat 300 --min-hold 180
    op_step G6a2 "two concurrent Pings still hold past 180 s" pass plain \
        eas-ping --url "https://${MAIL_HOST}" $(auth_args) --heartbeat 300 --min-hold 180 --clients 2
    op_step G6a-stream "EWS streaming is UNVERIFIED: record only" record streaming \
        ews-streaming --url "https://${MAIL_HOST}" $(auth_args) --minutes 4
fi
if wanted G6b; then
    op_step G6b "a throttled 20 MiB upload: record the outcome" record plain \
        ews-upload --url "https://${MAIL_HOST}" $(auth_args) --mib 20 --min-seconds 60
fi
if wanted G7; then
    op_step G7 "a MAPI Connect request: record status and headers" record plain \
        mapi-connect --url "https://${MAIL_HOST}" $(auth_args)
fi

# --- G8: update from 1.1.x through the CS update path ------------------------------------------------------------
if wanted G8; then
    if case "${STALWART_TAG:-}" in v1.1.* | 1.1.*) true ;; *) false ;; esac; then
        # the version move needs an offer in the updates table: a host whose last scheduled check ran
        # before the manifest moved has none, and `cs update` correctly reports "up to date" without one
        if ! "$CS" update --check stalwart >"$TMP/check.out" 2>&1 </dev/null; then
            echo "update --check stalwart failed: $(tail -n 2 "$TMP/check.out" | tr '\n' ' ')" >&2
        fi
        before="$(cs_db last)"
        before="${before:-0}"
        if "$CS" update stalwart --yes >"$TMP/update.out" 2>&1 </dev/null; then
            up_rc=0
        else
            up_rc=$?
        fi
        # a failed CLI may have queued no row at all: poll for a minute, not the full 30
        polls=360
        [ "$up_rc" = 0 ] || polls=12
        job="$(wait_job "$before" "$polls")"
        jid="$(printf '%s' "$job" | cut -f 1)"
        jstatus="$(printf '%s' "$job" | cut -f 2)"
        if [ "$up_rc" != 0 ]; then
            fail G8a "the update job succeeds" \
                "cs update stalwart exited ${up_rc}: $(tail -n 3 "$TMP/update.out" | tr '\n' ' ')"
        elif [ "$jid" = timeout ] || [ "$jstatus" = missing ]; then
            fail G8a "the update job succeeds" "no update.apply job for stalwart appeared (${job})"
        else
            verdict G8a "the update job succeeds" "$([ "$jstatus" = succeeded ] || echo "the job ended ${jstatus}")"
            log="${STATE_DIR}/jobs/${jid}.log"
            why=""
            [ -f "$log" ] || why="${why}no job log "
            [ -f "$log" ] && { grep -q -F 'stalwart post_update hook: ok' "$log" || why="${why}post_update-ok "; }
            hook="$(cs_db hook "$jid")"
            role="$(printf '%s' "$hook" | cut -f 1)"
            failed_rows="$(printf '%s' "$hook" | cut -f 2)"
            [ "${role:-0}" = 1 ] || why="${why}role-rows:${role:-?} "
            [ "${failed_rows:-0}" = 0 ] || why="${why}post_update_failed:${failed_rows} "
            verdict G8b "post_update ran once with no failure row" "$why"
        fi
        st="$("$CS" stalwart exchange status 2>&1)"
        verdict G8c "Exchange is off after the update" "$(printf '%s' "$st" | grep -q 'exchange: off' || echo "${st:-no output}")"
        if "$CS" stalwart exchange enable >"$TMP/enable.out" 2>&1 </dev/null; then
            op_step G8d "Autodiscover still answers with Exchange enabled" pass plain \
                autodiscover --url "https://${AUTO_HOST}" $(auth_args) --timeout 10
            op_step G8d-ews "EWS still answers with Exchange enabled" pass plain \
                ews-getfolder --url "https://${MAIL_HOST}" $(auth_args)
            op_step G8d-noauth "Autodiscover still answers 401/Basic with Exchange enabled" pass plain \
                autodiscover --url "https://${AUTO_HOST}" --no-auth --timeout 10
            op_step G8d-eas "ActiveSync OPTIONS still answers with Exchange enabled" pass plain \
                eas-options --url "https://${MAIL_HOST}" $(auth_args)
            op_step G8d-fs "ActiveSync FolderSync still lists the inbox with Exchange enabled" pass plain \
                eas-foldersync --url "https://${MAIL_HOST}" $(auth_args)
        else
            fail G8d "Exchange can be enabled and G2/G4/G5 still pass" \
                "cs stalwart exchange enable exited $?: $(tail -n 3 "$TMP/enable.out" | tr '\n' ' ')"
        fi
        why=""
        g1x session | grep -q '^OK$' || why="${why}session "
        g1x dkim "$DOMAIN" >/dev/null || why="${why}dkim "
        listeners="$(g1x listeners | tr '\n' ' ')"
        for l in smtp submissions submission imap imaps http; do
            case " $listeners " in *" $l "*) ;; *) why="${why}listener:${l} " ;; esac
        done
        mailx_rt() { # a round trip over the bridge: 587 to send, 143 to read back
            local bridge
            bridge="$(bridge_ip stalwart)"
            [ -n "$bridge" ] || return 1
            "$PY3" -I "$SCRIPT_DIR/stalwart_mail.py" "$bridge" send 587 "$USER_EMAIL" "$USER_EMAIL" gate-rt \
                "$USER_PWFILE" >/dev/null 2>&1 </dev/null || return 1
            "$PY3" -I "$SCRIPT_DIR/stalwart_mail.py" "$bridge" wait 143 "$USER_EMAIL" "$USER_PWFILE" gate-rt \
                >/dev/null 2>&1 </dev/null
        }
        mailx_rt || why="${why}mail-round-trip "
        verdict G8e "the CS hooks and a mail round trip still pass" "$why"
        manual G8f "rollback drill: deliver one message, snapshot the VM, then cs update stalwart --rollback; record that 1.1.x starts on the restored store, the pre-update mail and hook state are present, the post-update message is absent, the role set is back, and a second cs update re-runs the migration once (plus the forced health-gate failure path)"
    else
        skip G8 "the update path" "the driver accepts a 1.1.* seed; tag: ${STALWART_TAG:-unknown}"
    fi
fi

# --- G10: the 0.15.5 -> 1.2.3 hop, delegated to the upgrade gate --------------------------------------------------
if wanted G10; then
    if CS_GATE_SANDBOX=1 CS_GATE_DOMAIN="$DOMAIN" CS_GATE_MAIL_HOST="$MAIL_HOST" CS_GATE_CS="$CS" \
        CS_STATE_DIR="$STATE_DIR" CS_GATE_CS_TOML="$CS_TOML" \
        bash "$SCRIPT_DIR/stalwart_upgrade_gate.sh" >"$TMP/upgrade.out" 2>&1; then
        up_rc=0
    else
        up_rc=$?
        tail -n 5 "$TMP/upgrade.out"
    fi
    tag="$(docker inspect -f '{{index .Config.Labels "io.stackhull.tag"}}' cs-stalwart 2>/dev/null)"
    st="$("$CS" stalwart exchange status 2>&1)"
    why=""
    [ "$up_rc" = 0 ] || why="${why}upgrade-gate:${up_rc} "
    case "$tag" in "v${WANT_TAG}" | "$WANT_TAG") ;; *) why="${why}tag:${tag:-unknown} " ;; esac
    printf '%s' "$st" | grep -q 'exchange: off' || why="${why}exchange-not-off "
    verdict G10 "the 0.15.5 hop lands on ${WANT_TAG} with Exchange off" "$why"
fi

# --- MANUAL steps: what to do and what to record (never automated) ------------------------------------------------
manual G8g "failure injection: kill the role-migration helper while it starts; record that the update still ends applied, the log warns, an update.post_update_failed row exists, cs doctor warns, and the next exchange enable completes the migration"
manual G9 "optional reload shape: x:Action/set create {\"@type\": \"ReloadSettings\"}; record the wire shape (unused here)"
manual G11 "spam rules: record upstream's mechanism (a SpamFilterMaintenance updateRules action versus an automatic step) and whether it touches trained data; this gate does not run it"
manual G12 "app password: an account with TOTP, plain Basic fails and an app password passes G4; record the exact UI path"
manual G-W "WebUI: the admin UI's About/version shows WebUI 2.1.1 or newer; if not, record upstream's update mechanism (CS never downloads it)"
manual G-H "g0 -> g1 hop onto ${WANT_TAG}: the role marker is absent after the hop and the first reconcile runs the role step once"

echo "${PASSED}/${TOTAL} passed"
[ "$FAILED" = 0 ]
