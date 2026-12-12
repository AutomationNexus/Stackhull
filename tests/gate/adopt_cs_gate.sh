#!/usr/bin/env bash
# Adopt gate: rehearse `cs adopt` against a real cognitivesystems 1.10.1 host (the
# disposable test VM, as root). Never run this on the production VM.
#
# Setup on a fresh, disposable host:
#   - cognitivesystems 1.10.1 installed and serving several apps (its normal state)
#   - StackHull installed but not started:  sudo sh install.sh --no-start
#   - `cs` resolves to /opt/stackhull/current/bin/stackhull (install.sh links it there)
#
# Stages (each prints PASS/FAIL lines and its own summary; run them in order):
#   ./adopt_cs_gate.sh preflight          before anything changes
#   ./adopt_cs_gate.sh apply              adopt, verify, and refuse a second apply
#   systemctl reboot
#   ./adopt_cs_gate.sh after-reboot       autonomy: the adopted host comes back by itself
#   ./adopt_cs_gate.sh rollback           undo, byte-equal database, predecessor serving
#   ./adopt_cs_gate.sh re-adopt           adopt again after the rollback
#   ./adopt_cs_gate.sh fault              SIGKILL between steps, boot guard, --resume
#   ./adopt_cs_gate.sh purge              remove the predecessor tree (the snapshot stays)
#
# The fault stage sets CS_ADOPT_FAULT=<step>, the debug seam in adopt/apply.py: the process
# dies exactly between two steps, as a power cut would.
#
# Output masks public addresses the same way tests/gate/m1_gate.sh does; no secret is read.
set -uo pipefail

CS="${CS_BIN:-/opt/stackhull/current/bin/cs}"  # the StackHull binary: after a rollback `cs` is the predecessor again
CS_LINK=/usr/local/bin/cs
OLD_STATE=/var/lib/cognitivesystems
NEW_STATE=/var/lib/stackhull
OLD_ETC=/etc/cognitivesystems
NEW_ETC=/etc/stackhull
OLD_UNIT=/etc/systemd/system/cognitivesystems.service
OLD_OPT=/opt/cognitivesystems
OLD_ALIAS=/usr/local/bin/cognitivesystems
RUN_ROOT=/var/lib/stackhull-adoption
WORK=/root/adopt-gate
BASELINE="$WORK/baseline.env"
PHRASE_APPLY="adopt cognitivesystems"
PHRASE_ROLLBACK="roll back adoption"
PHRASE_PURGE="purge the old install"
PORT="${CS_GATE_PORT:-8800}"
NEW_EXEC=/opt/stackhull/current/bin/stackhull
OLD_EXEC=/opt/cognitivesystems/current/bin/cs

mkdir -p "$WORK"
TOTAL=0
PASSED=0

ok()   { TOTAL=$((TOTAL+1)); PASSED=$((PASSED+1)); echo "PASS $TOTAL $1"; }
bad()  { TOTAL=$((TOTAL+1)); echo "FAIL $TOTAL $1: $2"; }
eq()   { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "want [$2], got [$3]"; fi; }
note() { echo "---- $*"; }

app_count() {  # $1 = db path
    python3 - "$1" <<'PY'
import sqlite3, sys
try:
    print(sqlite3.connect(sys.argv[1]).execute("select count(*) from apps where installed=1").fetchone()[0])
except Exception as exc:
    print(f"error: {exc}")
PY
}

db_sha() { [ -f "$1" ] && sha256sum "$1" | cut -d' ' -f1 || echo missing; }

containers() {  # ids across both label namespaces, order-independent
    { docker ps -aq --filter label=io.stackhull.managed=true
      docker ps -aq --filter label=io.cognitivesystems.managed=true
    } | sort -u | sha256sum | cut -d' ' -f1
}

container_count() {  # managed containers either manager sees, deduplicated by id
    { docker ps -aq --filter label=io.stackhull.managed=true
      docker ps -aq --filter label=io.cognitivesystems.managed=true
    } | sort -u | wc -l
}

network_ids() {  # every managed network id, in both label namespaces, one per line
    { docker network ls -q --filter label=io.stackhull.managed=true
      docker network ls -q --filter label=io.cognitivesystems.managed=true
    } | sort -u
}

check_network_ids() {  # every baseline network id must still exist; new ones are expected
    local missing=0 extra id
    for id in $NETWORK_IDS; do
        docker network inspect "$id" >/dev/null 2>&1 || missing=$((missing + 1))
    done
    eq "every managed network still exists (same ids)" 0 "$missing"
    extra=$(comm -13 <(printf '%s\n' $NETWORK_IDS | sort) <(network_ids) | wc -l)
    note "managed networks now: $(network_ids | wc -l), new since the baseline: $extra"
}

health() { curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; }

exited_count() {  # managed containers either manager sees that have exited, deduplicated by id
    { docker ps -aq --filter status=exited --filter label=io.stackhull.managed=true
      docker ps -aq --filter status=exited --filter label=io.cognitivesystems.managed=true
    } | sort -u | wc -l
}

# $1 = the output of an apply or a resume. With no container left on the old state dir the check syncs and
# prints "N checked, none broken"; while one is, it only reads the stored rows ("N read, K not ok; not synced
# while ..."), and a gate host has every link ok before the adoption, so K must be 0.
check_link_report() {
    grep -Eq '^links: [0-9]+ checked, none broken$|^links: [0-9]+ read, 0 not ok; not synced while ' "$1" \
        && ok "the adopt link check ran and found no broken link" \
        || bad "link check" "$(grep -m1 -e '^links:' -e 'could not be synced' -e 'link sync (job' "$1" || echo 'no link report')"
}

summary() {
    echo "${PASSED}/${TOTAL} passed"
    [ "$PASSED" -eq "$TOTAL" ]
}

stage_preflight() {
    note "preflight: detection is read-only, apply is gated"
    eq "the predecessor is the serving manager" active "$(systemctl is-active cognitivesystems.service 2>/dev/null)"
    eq "StackHull was installed but not started" inactive "$(systemctl is-active stackhull.service 2>/dev/null)"

    local db_before toml_before
    db_before=$(db_sha "$OLD_STATE/cs.db")
    toml_before=$(sha256sum "$OLD_ETC/cs.toml" | cut -d' ' -f1)
    "$CS" adopt --dry-run >"$WORK/dry-run.txt" 2>&1
    eq "the dry run exits 0 on an adoptable host" 0 "$?"
    eq "the dry run leaves cs.db untouched" "$db_before" "$(db_sha "$OLD_STATE/cs.db")"
    eq "the dry run leaves cs.toml untouched" "$toml_before" "$(sha256sum "$OLD_ETC/cs.toml" | cut -d' ' -f1)"
    [ -d "$OLD_ETC" ] && ok "the dry run leaves /etc/cognitivesystems in place" || bad "etc still in place" "missing"

    "$CS" adopt --apply --yes >"$WORK/refuse-yes.txt" 2>&1
    eq "--apply --yes is refused (exit 2)" 2 "$?"
    grep -q "does not satisfy the phrase" "$WORK/refuse-yes.txt" \
        && ok "--yes names the phrase it needs" || bad "--yes message" "$(tail -1 "$WORK/refuse-yes.txt")"

    {
        echo "APP_COUNT=$(app_count "$OLD_STATE/cs.db")"
        echo "CONTAINERS=$(containers)"
        echo "CONTAINER_COUNT=$(container_count)"
        echo "EXITED=$(exited_count)"
        echo "NETWORK_IDS=\"$(network_ids | tr '\n' ' ')\""
        echo "DB_SHA=$db_before"
        echo "TOML_SHA=$(sha256sum "$OLD_ETC/cs.toml" | cut -d' ' -f1)"
    } >"$BASELINE"
    note "baseline: $(tr '\n' ' ' <"$BASELINE")"
    summary
}

stage_apply() {
    note "apply: move in place and verify"
    # shellcheck disable=SC1090
    . "$BASELINE"
    "$CS" adopt --apply --confirm "$PHRASE_APPLY" >"$WORK/apply.txt" 2>&1
    eq "the adoption completes" 0 "$?"
    check_link_report "$WORK/apply.txt"
    eq "no container left stopped by the adoption" "$EXITED" "$(exited_count)"
    eq "stackhull.service is active" active "$(systemctl is-active stackhull.service 2>/dev/null)"
    eq "cognitivesystems.service is stopped and disabled" inactive "$(systemctl is-active cognitivesystems.service 2>/dev/null)"
    health && ok "the panel answers /api/health" || bad "health" "no 200 on 127.0.0.1:${PORT}"
    [ ! -e "$OLD_STATE" ] && ok "/var/lib/cognitivesystems is gone" || bad "old state dir" "still there"
    grep -q "state_dir = \"$NEW_STATE\"" "$NEW_ETC/cs.toml" \
        && ok "cs.toml names the new state dir" || bad "cs.toml state_dir" "$(grep '^state_dir' "$NEW_ETC/cs.toml")"
    eq "the app count is unchanged" "$APP_COUNT" "$(app_count "$NEW_STATE/cs.db")"
    eq "no container id changed by the adoption itself" "$CONTAINERS" "$(containers)"
    eq "the cs link points at the StackHull binary" "$NEW_EXEC" "$(readlink "$CS_LINK")"
    check_network_ids

    local legacy
    legacy=$(docker ps -q --filter label=io.cognitivesystems.managed=true | head -1)
    if [ -n "$legacy" ]; then
        docker inspect -f '{{index .Config.Labels "io.cognitivesystems.managed"}}' "$legacy" | grep -qx true \
            && ok "an un-redeployed container still carries the predecessor labels" \
            || bad "legacy label" "not true"
        "$CS" list 2>/dev/null | grep -q running && ok "cs list still shows the adopted apps running" || bad "cs list" "no running app"
    else
        note "no container still carries the legacy labels (they were redeployed); label read covered by tests"
    fi

    "$CS" adopt --apply --confirm "$PHRASE_APPLY" >"$WORK/apply-twice.txt" 2>&1
    eq "a second apply is refused (exit 1)" 1 "$?"
    grep -q "already adopted" "$WORK/apply-twice.txt" \
        && ok "the second apply says already adopted" || bad "second apply message" "$(tail -1 "$WORK/apply-twice.txt")"

    local run snap
    run=$(ls -1d "$RUN_ROOT"/*/ 2>/dev/null | tail -1)
    snap="$run/snapshot/cs.db"
    [ -f "$snap" ] && ok "the snapshot is in the run directory" || bad "snapshot" "missing under $run"
    grep -q "rolled_back\|purged" "$run/ledger.json" && bad "ledger state" "not applied" || ok "the ledger records a finished run"
    echo "SNAPSHOT_SHA=$(db_sha "$snap")" >>"$BASELINE"
    echo "RUN_DIR=$run" >>"$BASELINE"
    summary
}

stage_after_reboot() {
    note "after-reboot: the adopted host starts by itself"
    # shellcheck disable=SC1090
    . "$BASELINE"
    eq "stackhull.service is active after the reboot" active "$(systemctl is-active stackhull.service 2>/dev/null)"
    health && ok "the panel answers after the reboot" || bad "health after reboot" "no 200"
    eq "the app count survives the reboot" "$APP_COUNT" "$(app_count "$NEW_STATE/cs.db")"
    # the first start converges the per-stack networks, which redeploys each app once:
    # container ids change by design, the managed set must not
    eq "the managed container count survives the reboot" "$CONTAINER_COUNT" "$(container_count)"
    "$CS" adopt --dry-run >"$WORK/dry-run-adopted.txt" 2>&1
    eq "dry-run on an adopted host exits 2" 2 "$?"
    summary
}

stage_rollback() {
    note "rollback: predecessor restored, database byte-equal to the snapshot"
    # shellcheck disable=SC1090
    . "$BASELINE"
    "$CS" adopt --rollback --yes >"$WORK/refuse-rollback.txt" 2>&1
    eq "--rollback --yes is refused (exit 2)" 2 "$?"
    "$CS" adopt --rollback --confirm "$PHRASE_ROLLBACK" >"$WORK/rollback.txt" 2>&1
    eq "the rollback completes" 0 "$?"
    eq "cognitivesystems.service is serving again" active "$(systemctl is-active cognitivesystems.service 2>/dev/null)"
    eq "stackhull.service is stopped" inactive "$(systemctl is-active stackhull.service 2>/dev/null)"
    health && ok "the predecessor answers /api/health" || bad "predecessor health" "no 200"
    eq "the database is byte-equal to the snapshot" "$SNAPSHOT_SHA" "$(db_sha "$OLD_STATE/cs.db")"
    eq "the app count is the baseline" "$APP_COUNT" "$(app_count "$OLD_STATE/cs.db")"
    eq "the managed container count is the baseline" "$CONTAINER_COUNT" "$(container_count)"
    apps_running=0
    for _ in $(seq 1 15); do
        "$OLD_EXEC" list 2>/dev/null | grep -q running && { apps_running=1; break; }
        sleep 2
    done
    [ "$apps_running" = 1 ] && ok "the predecessor lists the apps running" || bad "cs list" "no running app after 30 s"
    eq "cs.toml is byte-equal to the pre-adoption file" "$TOML_SHA" \
        "$(sha256sum "$OLD_ETC/cs.toml" | cut -d' ' -f1)"
    eq "the cs link points at the predecessor again" "$OLD_EXEC" "$(readlink "$CS_LINK")"
    note "stack networks the new manager created stay; the predecessor reports them as a name conflict:"
    note "$(journalctl -u cognitivesystems.service --since "-10 min" --no-pager 2>/dev/null | grep -c StackNetworkConflict) net.segment conflicts in the last 10 min"
    "$CS" adopt --rollback --confirm "$PHRASE_ROLLBACK" >"$WORK/rollback-twice.txt" 2>&1
    eq "a second rollback is refused" 1 "$?"
    summary
}

stage_re_adopt() {
    note "re-adopt: the host adopts again after a rollback"
    # shellcheck disable=SC1090
    . "$BASELINE"
    "$CS" adopt --apply --confirm "$PHRASE_APPLY" >"$WORK/readopt.txt" 2>&1
    eq "the second adoption completes" 0 "$?"
    check_link_report "$WORK/readopt.txt"
    eq "stackhull.service is active" active "$(systemctl is-active stackhull.service 2>/dev/null)"
    health && ok "the panel answers" || bad "health" "no 200"
    eq "the app count is unchanged" "$APP_COUNT" "$(app_count "$NEW_STATE/cs.db")"
    eq "the managed container count is the baseline" "$CONTAINER_COUNT" "$(container_count)"
    eq "the cs link points at the StackHull binary" "$NEW_EXEC" "$(readlink "$CS_LINK")"
    summary
}

stage_fault() {
    note "fault: SIGKILL between rename-etc and install-unit, then --resume"
    # shellcheck disable=SC1090
    . "$BASELINE"
    # Start from the predecessor again: undo the run re-adopt left behind.
    "$CS" adopt --rollback --confirm "$PHRASE_ROLLBACK" >"$WORK/fault-rollback.txt" 2>&1 \
        || { bad "fault setup: rollback" "$(tail -1 "$WORK/fault-rollback.txt")"; summary; return; }
    CS_ADOPT_FAULT=rename-etc "$CS" adopt --apply --confirm "$PHRASE_APPLY" >"$WORK/fault-apply.txt" 2>&1
    eq "the apply dies between steps (SIGKILL, exit 137)" 137 "$?"
    grep -q '"rename-etc": {' "$(ls -1d "$RUN_ROOT"/*/ | tail -1)/ledger.json" \
        && ok "the ledger shows rename-etc ran" || bad "ledger" "rename-etc not recorded"
    systemctl start stackhull.service >/dev/null 2>&1
    sleep 3
    local guard_state
    guard_state=$(systemctl is-active stackhull.service 2>/dev/null)
    [ "$guard_state" != active ] \
        && ok "the boot guard keeps StackHull from serving mid-adoption (state: $guard_state)" \
        || bad "boot guard" "the service is active mid-adoption"
    health && bad "boot guard" "the panel answers mid-adoption" || ok "nothing answers on the port mid-adoption"
    journalctl -u stackhull.service --since "-1 min" --no-pager 2>/dev/null | grep -q "unfinished" \
        && ok "the journal names the unfinished adoption" || bad "journal" "guard message not found"
    note "now reboot, then run: ./adopt_cs_gate.sh resume"
    summary
}

stage_resume() {
    note "resume: finish the killed adoption without redoing a step"
    # shellcheck disable=SC1090
    . "$BASELINE"
    "$CS" adopt --resume >"$WORK/resume.txt" 2>&1
    eq "the resume completes" 0 "$?"
    check_link_report "$WORK/resume.txt"
    eq "stackhull.service is active" active "$(systemctl is-active stackhull.service 2>/dev/null)"
    health && ok "the panel answers" || bad "health" "no 200"
    eq "the app count is unchanged" "$APP_COUNT" "$(app_count "$NEW_STATE/cs.db")"
    eq "the managed container count is the baseline" "$CONTAINER_COUNT" "$(container_count)"
    summary
}

stage_purge() {
    note "purge: remove the predecessor tree, keep the snapshot"
    # shellcheck disable=SC1090
    . "$BASELINE"
    "$CS" adopt --purge-old --yes >"$WORK/refuse-purge.txt" 2>&1
    eq "--purge-old --yes is refused (exit 2)" 2 "$?"
    # Containers the adopt left on the old path block the purge until each app is redeployed.
    "$CS" adopt --purge-old --confirm "$PHRASE_PURGE" >"$WORK/purge-blocked.txt" 2>&1
    local rc=$?
    local apps
    apps=$(grep -o 'cs redeploy [^ ]*' "$WORK/purge-blocked.txt" | awk '{print $3}' | sort -u)
    if [ -n "$apps" ]; then
        [ "$rc" -ne 0 ] && ok "the purge is refused while containers still mount the old state dir" \
            || bad "purge guard" "exit 0 with legacy binds present"
        grep -q "still mount" "$WORK/purge-blocked.txt" && ok "the refusal names the legacy mounts" \
            || bad "purge refusal text" "$(head -3 "$WORK/purge-blocked.txt")"
        local app
        for app in $apps; do
            "$CS" redeploy "$app" >>"$WORK/redeploy.txt" 2>&1 && ok "redeployed $app" || bad "redeploy $app" "non-zero"
        done
    else
        eq "no legacy binds remain, so the purge is not blocked" 0 "$rc"
    fi
    if [ -n "$apps" ]; then
        "$CS" adopt --purge-old --confirm "$PHRASE_PURGE" >"$WORK/purge.txt" 2>&1
        rc=$?
    fi
    eq "the purge completes" 0 "$rc"
    [ ! -e "$OLD_UNIT" ] && ok "the predecessor unit file is gone" || bad "unit" "still at $OLD_UNIT"
    [ ! -e "$OLD_OPT" ] && ok "/opt/cognitivesystems is gone" || bad "old install" "still at $OLD_OPT"
    eq "stackhull.service still serves" active "$(systemctl is-active stackhull.service 2>/dev/null)"
    health && ok "the panel answers after the purge" || bad "health" "no 200"
    [ -f "$RUN_DIR/snapshot/manifest.json" ] && ok "the snapshot stays as evidence" || bad "snapshot" "missing"
    summary
}

case "${1:-}" in
    preflight)    stage_preflight ;;
    apply)        stage_apply ;;
    after-reboot) stage_after_reboot ;;
    rollback)     stage_rollback ;;
    re-adopt)     stage_re_adopt ;;
    fault)        stage_fault ;;
    resume)       stage_resume ;;
    purge)        stage_purge ;;
    *) echo "usage: $0 {preflight|apply|after-reboot|rollback|re-adopt|fault|resume|purge}" >&2; exit 2 ;;
esac
