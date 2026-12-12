#!/usr/bin/env bash
# Stalwart 0.15.5 -> 1.1.1 upgrade gate, run as root on the DISPOSABLE test VM only (never production).
# It drives `cs stalwart upgrade` and checks, in order:
#   1 refusal-free preflight (the upgrade is always offered to a 0.15.5 host, no setting)
#   2 seed mail on 0.15.5 (two accounts, a message each, the IMAP UIDVALIDITY/UID recorded)
#   3 drill A: cancel in P3 -> exact rollback, 0.15.5 back, UID unchanged
#   4 drill B: cancel after the cutover started -> restore of the P1 snapshot, mail since the cutover gone
#   5 the real upgrade succeeds             6 P5 holds: generation 1, six listeners, DKIM selectors read
#   7 round trip 587 -> 143 and 25 -> 993   8 the seeded UID is unchanged (the same UIDVALIDITY and UID)
#   9 SnappyMail answers and the seeded account logs in over IMAP
# Environment (no defaults for a host or a secret; nothing secret is passed on argv):
#   CS_GATE_SANDBOX=1       required: confirms this is the test VM
#   CS_GATE_DOMAIN          the mail domain, e.g. example.com
#   CS_GATE_MAIL_HOST       the address Traefik answers the mail ports on (25/465/993), e.g. 127.0.0.1 on the host
#                           itself; 587/143 go to the stalwart bridge address
#   CS_GATE_CS / CS_STATE_DIR / CS_GATE_CS_TOML   as in m4_gate.sh
# Prints `PASS <n> <check>` / `FAIL <n> <check>: <reason>` and `<passed>/<total> passed`; exits non-zero on a FAIL.
# The two drills depend on timing (a cancel must land in a phase): a drill that cannot land prints SKIP, not PASS.
set -uo pipefail
umask 077

CS="${CS_GATE_CS:-cs}"
STATE_DIR="${CS_STATE_DIR:-/var/lib/stackhull}"
CS_TOML="${CS_GATE_CS_TOML:-/etc/stackhull/cs.toml}"
DOMAIN="${CS_GATE_DOMAIN:-}"
MAIL_HOST="${CS_GATE_MAIL_HOST:-}"
NET="stackhull"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY3="$(command -v python3 || true)"
UPGRADE_PHRASE="upgrade stalwart"
ACCT_A="gatea"
ACCT_B="gateb"
PASSED=0 TOTAL=0 FAILED=0

if [ "${CS_GATE_SANDBOX:-}" != 1 ]; then
    echo "refusing: set CS_GATE_SANDBOX=1 to confirm this is the disposable sandbox VM" >&2
    exit 2
fi
if [ -z "$DOMAIN" ] || [ -z "$MAIL_HOST" ] || [ -z "$PY3" ]; then
    echo "set CS_GATE_DOMAIN and CS_GATE_MAIL_HOST (placeholders: example.com, mail.example.com); python3 is required" >&2
    exit 2
fi

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT

pass() { TOTAL=$((TOTAL + 1)); PASSED=$((PASSED + 1)); echo "PASS $1 $2"; }
fail() { TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); echo "FAIL $1 $2: $3"; }
skip() { echo "SKIP $1 $2: $3"; }
verdict() { if [ -z "${3:-}" ]; then pass "$1" "$2"; else fail "$1" "$2" "$3"; fi; } # <n> <check> <reason or empty>

secret_file() { printf '%s/secrets/%s.%s' "$STATE_DIR" "$1" "$2"; } # <app> <name>
bridge_ip() { docker inspect -f "{{(index .NetworkSettings.Networks \"${NET}\").IPAddress}}" "cs-$1" 2>/dev/null; }
mailx() { # OP PORT ...: 25/465/993 go through Traefik (MAIL_HOST; the listeners trust PROXY from the bridge), 587/143 to the bridge
    local h="$MAIL_HOST"
    case "${2:-}" in 587 | 143) h="$(bridge_ip stalwart)" ;; esac
    "$PY3" -I "$SCRIPT_DIR/stalwart_mail.py" "$h" "$@" 2>/dev/null </dev/null
}
g1x() { # OP [ARGS]: 1.x management over JMAP as the CS admin account
    local ip
    ip="$(bridge_ip stalwart)"
    [ -n "$ip" ] || return 1
    "$PY3" -I "$SCRIPT_DIR/stalwart_g1.py" --url "http://${ip}:8080" --user "cs-admin@${DOMAIN}" \
        --pwfile "$(secret_file stalwart admin_password)" "$@" 2>/dev/null </dev/null
}

PORT="$(sed -n 's/^port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CS_TOML" 2>/dev/null | head -n 1)"
PORT="${PORT:-8800}"
TOKH="$TMP/token.h"
printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$STATE_DIR/local-token")" >"$TOKH"
api() { # METHOD PATH [JSON]
    local args=(-sS --max-time 60 -X "$1" -H "@${TOKH}" -H 'Accept: application/json')
    [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' --data-binary "$3")
    curl "${args[@]}" "http://127.0.0.1:${PORT}$2" 2>/dev/null
}
jx() { "$PY3" -I -c 'import json, sys
d = json.load(sys.stdin)
print(eval(sys.argv[1]))' "$1" 2>/dev/null; }

generation() { # 0, 1 or unknown, from the active deployment's main image tag
    local t
    t="$(api GET /api/apps/stalwart | jx "((d.get('deployment') or {}).get('images') or {}).get('main', {}).get('tag', '')")"
    case "$t" in v0.15.* | 0.15.*) echo 0 ;; v1.* | 1.*) echo 1 ;; *) echo unknown ;; esac
}
last_row() { api GET /api/stalwart/upgrade/preflight | jx "$1"; } # an expression on d (the preflight document)

make_pw() { # <name>: a random 0600 password file $TMP/<name>.pw
    "$PY3" -I -c 'import os, secrets, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, secrets.token_urlsafe(18).encode())' "$TMP/$1.pw"
}

# seed_account <name>: a 0.15 principal over the admin REST API; password and basic-auth pair stay in 0600 files
seed_account() {
    local ip
    ip="$(bridge_ip stalwart)"
    make_pw "$1"
    "$PY3" -I -c 'import json, os, sys
cfg, body, pwf, adminf, name, dom = sys.argv[1:7]
pw = open(pwf, encoding="utf-8").read().strip()
admin = open(adminf, encoding="utf-8").read().strip()
os.write(os.open(cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), ("user = \"admin:%s\"\n" % admin).encode())
os.write(os.open(body, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), json.dumps({
    "type": "individual", "name": name, "secrets": [pw], "emails": [name + "@" + dom], "roles": ["user"]}).encode())' \
        "$TMP/st.cfg" "$TMP/seed.json" "$TMP/$1.pw" "$(secret_file stalwart admin_password)" "$1" "$DOMAIN"
    curl -sS --max-time 30 -K "$TMP/st.cfg" -H 'Content-Type: application/json' --data-binary "@$TMP/seed.json" \
        -o /dev/null -w '%{http_code}' "http://${ip}:8080/api/principal" 2>/dev/null | grep -q '^2'
}

# cancel_in_phase <phase...>: start the upgrade in the background and cancel its job once the row reaches a phase
CANCEL_PHASE=""
cancel_in_phase() {
    local pid ph="" jid i want="$*"
    "$CS" stalwart upgrade --confirm "$UPGRADE_PHRASE" >"$TMP/up.out" 2>&1 </dev/null &
    pid=$!
    for i in $(seq 1 600); do
        ph="$(last_row "(d.get('last') or {}).get('phase', '')")"
        case " $want " in
            *" $ph "*)
                jid="$(last_row "(d.get('last') or {}).get('job_id', '')")"
                api POST "/api/jobs/${jid}/cancel" >/dev/null
                break
                ;;
        esac
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    wait "$pid"
    CANCEL_PHASE="$ph"
}

first_msg() { mailx uids 143 "${ACCT_A}@${DOMAIN}" "$TMP/${ACCT_A}.pw" | head -n 1; } # "<uidvalidity> <uid> <subject>"
back_to_015() { [ "$(last_row "(d.get('last') or {}).get('state', '')")" = rolled_back ] && [ "$(generation)" = 0 ] && [ "$(first_msg)" = "$MSG_BEFORE" ]; }

# --- 1: the preflight -----------------------------------------------------------------------------------------------
"$CS" stalwart upgrade --dry-run >"$TMP/dry.out" 2>&1 </dev/null
rc=$?
verdict 1 "preflight passes (no setting gates the upgrade)" "$([ "$rc" = 0 ] || sed -n 's/^  \([a-z_]*\):.*/\1/p' "$TMP/dry.out" | tr '\n' ' ')"
if [ "$(generation)" != 0 ]; then
    echo "the sandbox VM must run Stalwart 0.15.5 to start (generation: $(generation))" >&2
    exit 2
fi

# --- 3: seed mail on 0.15.5 -----------------------------------------------------------------------------------------
seeded=""
if seed_account "$ACCT_A" && seed_account "$ACCT_B"; then
    mailx send 25 "${ACCT_B}@${DOMAIN}" "${ACCT_A}@${DOMAIN}" seed-a "$TMP/${ACCT_B}.pw" >/dev/null
    mailx send 25 "${ACCT_A}@${DOMAIN}" "${ACCT_B}@${DOMAIN}" seed-b "$TMP/${ACCT_A}.pw" >/dev/null
    if mailx wait 143 "${ACCT_A}@${DOMAIN}" "$TMP/${ACCT_A}.pw" seed-a >/dev/null &&
        mailx wait 143 "${ACCT_B}@${DOMAIN}" "$TMP/${ACCT_B}.pw" seed-b >/dev/null; then
        seeded=1
    fi
fi
MSG_BEFORE="$(first_msg)"
verdict 2 "two accounts seeded with a message each, UID recorded" "$([ -n "$seeded" ] && [ -n "$MSG_BEFORE" ] || echo "seed failed")"
if [ -z "$seeded" ]; then
    echo "cannot go on without seeded mail" >&2
    exit 1
fi

# --- 4: drill A, cancel in P3: the exact rollback -------------------------------------------------------------------
cancel_in_phase migrate
if [ "$CANCEL_PHASE" != migrate ]; then
    skip 3 "drill A (exact rollback)" "the cancel did not land in P3 (phase ${CANCEL_PHASE:-none}); run again"
else
    verdict 3 "drill A: cancel in P3 rolls back exactly; 0.15.5 and the UID are back" \
        "$(back_to_015 || echo "state $(last_row "(d.get('last') or {}).get('state', '')"), generation $(generation)")"
fi

# --- 5: drill B, cancel after the cutover started: the restore ------------------------------------------------------
cancel_in_phase cutover verify
if [ "$CANCEL_PHASE" != cutover ] && [ "$CANCEL_PHASE" != verify ]; then
    skip 4 "drill B (restore)" "the cancel did not land after the cutover (phase ${CANCEL_PHASE:-none}); run again"
else
    verdict 4 "drill B: cancel after the cutover restores the snapshot; the 0.15 mail and UID are back" \
        "$(back_to_015 || echo "state $(last_row "(d.get('last') or {}).get('state', '')"), generation $(generation)")"
fi

# --- 6: the real upgrade (re-run to success) ------------------------------------------------------------------------
"$CS" stalwart upgrade --confirm "$UPGRADE_PHRASE" >"$TMP/up.out" 2>&1 </dev/null
rc=$?
if [ "$rc" = 0 ] && [ "$(last_row "(d.get('last') or {}).get('state', '')")" = done ]; then
    pass 5 "the upgrade succeeds after the drills"
else
    fail 5 "the upgrade succeeds after the drills" "exit ${rc}: $(tail -n 3 "$TMP/up.out" | tr '\n' ' ')"
fi

# --- 7: P5 holds ----------------------------------------------------------------------------------------------------
why=""
[ "$(generation)" = 1 ] || why="${why}generation "
listeners="$(g1x listeners | tr '\n' ' ')"
for l in smtp submissions submission imap imaps http; do
    case " $listeners " in *" $l "*) ;; *) why="${why}listener:${l} " ;; esac
done
[ "$(g1x accounts | grep -c -e "^${ACCT_A}\$" -e "^${ACCT_B}\$")" = 2 ] || why="${why}accounts "
g1x dkim "$DOMAIN" >/dev/null || why="${why}dkim-read "
verdict 6 "P5: generation 1, six listeners, both accounts, DKIM read" "$why"

# --- 8: round trips -------------------------------------------------------------------------------------------------
why=""
if ! { mailx send 587 "${ACCT_A}@${DOMAIN}" "${ACCT_B}@${DOMAIN}" rt-587 "$TMP/${ACCT_A}.pw" >/dev/null &&
    mailx wait 143 "${ACCT_B}@${DOMAIN}" "$TMP/${ACCT_B}.pw" rt-587 >/dev/null; }; then why="${why}587->143 "; fi
if ! { mailx send 25 "${ACCT_B}@${DOMAIN}" "${ACCT_A}@${DOMAIN}" rt-25 "$TMP/${ACCT_B}.pw" >/dev/null &&
    mailx wait 993 "${ACCT_A}@${DOMAIN}" "$TMP/${ACCT_A}.pw" rt-25 >/dev/null; }; then why="${why}25->993 "; fi
verdict 7 "send/receive round trip on 25 and 587, read on 143 and 993" "$why"

# --- 9: the seeded UID ----------------------------------------------------------------------------------------------
verdict 8 "the seeded message keeps its IMAP UIDVALIDITY and UID" \
    "$([ "$(mailx uids 143 "${ACCT_A}@${DOMAIN}" "$TMP/${ACCT_A}.pw" | grep -c -x -F "$MSG_BEFORE")" = 1 ] || echo "changed")"

# --- 10: SnappyMail -------------------------------------------------------------------------------------------------
sm="$(bridge_ip snappymail)"
code="$([ -n "$sm" ] && curl -sS --max-time 20 -o /dev/null -w '%{http_code}' "http://${sm}:8888/" 2>/dev/null)"
login="$(mailx uids 143 "${ACCT_A}@${DOMAIN}" "$TMP/${ACCT_A}.pw" | wc -l)"
verdict 9 "SnappyMail answers and the account logs in over IMAP" \
    "$({ [ "$code" = 200 ] && [ "$login" -ge 1 ]; } || echo "http ${code:-none}, imap lines ${login}")"

# The seed accounts are left to the test VM's revert: the gate never touches production data.
echo "${PASSED}/${TOTAL} passed"
[ "$FAILED" = 0 ]
