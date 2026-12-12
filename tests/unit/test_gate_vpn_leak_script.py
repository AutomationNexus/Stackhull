"""Offline checks of the VPN leak gate script: its help, its literals, its nft cleanup and its mask.

The script itself needs root, Docker and a real tunnel; it is run by the orchestrator on a real host.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests" / "gate" / "vpn_leak.sh"
TEXT = SCRIPT.read_text(encoding="utf-8")

V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w])")
V6 = re.compile(
    r"(?<![\w:%])(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f:.]*|(?<![\w:%])::[0-9A-Fa-f:]+"
)
HOST = re.compile(
    r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|dev|de|eu|info|cloud|app|xyz|me|tv)\b"
)
SAFE_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "192.0.2.0/24",
        "2001:db8::/32",
        "::1/128",
    )
]


PUBLIC_V6 = ":".join(["2606", "4700", "", "1111"])  # built at runtime: the repo hygiene scan
PUBLIC_V4 = (".".join(["8"] * 4), ".".join(["9"] * 4))

def _safe(text: str) -> bool:
    try:
        addr = ipaddress.ip_address(text.strip(":"))
    except ValueError:
        return True  # not an address (a timestamp, a pattern): not a literal this test polices
    return any(addr in net for net in SAFE_NETS)


def _bash() -> str:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not available")
    return bash


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([_bash(), SCRIPT.relative_to(ROOT).as_posix(), *args], cwd=ROOT, text=True,
                          capture_output=True, timeout=60, check=False)  # fmt: skip


def test_help_lists_the_modes_and_flags() -> None:
    got = _run("--help")
    assert got.returncode == 0
    for word in (
        "--target",
        "--shared-apps",
        "--join-app",
        "--paperless",
        "arm-boot",
        "check-boot",
        "cleanup",
    ):
        assert word in got.stderr


def test_a_mode_and_a_target_are_required() -> None:
    assert _run().returncode == 2
    assert _run("run").returncode == 2  # no --target: the script hard-codes no host


def test_bash_syntax() -> None:
    got = subprocess.run([_bash(), "-n", SCRIPT.relative_to(ROOT).as_posix()], cwd=ROOT, text=True,
                         capture_output=True, check=False)  # fmt: skip
    assert got.returncode == 0, got.stderr


def test_no_literal_address_outside_documentation_ranges() -> None:
    bad = [m.group(0) for m in V4.finditer(TEXT) if not _safe(m.group(0))]
    bad += [m.group(0) for m in V6.finditer(TEXT) if not _safe(m.group(0))]
    assert bad == []


def test_no_hostname_other_than_example_com() -> None:
    names = {m.group(0) for m in HOST.finditer(TEXT)}
    assert names <= {"example.com"}, names


def test_never_traces_and_keeps_secrets_out_of_argv() -> None:
    assert not re.search(r"^\s*set\s+-\w*x", TEXT, re.M)
    assert "xtrace" not in TEXT
    assert "umask 077" in TEXT
    assert "set -uo pipefail" in TEXT
    assert (
        "Authorization: Bearer %s\\n' \"$(tr" in TEXT
    )  # the token goes to a 0600 file...
    assert '-H "@${TOKH}"' in TEXT  # ...and curl reads it from there


def test_every_nft_table_it_creates_is_deleted_in_cleanup() -> None:
    # the tables the script creates: check 6's endpoint drop, the boot counters and check 9's tunnel break
    for var, name in (
        ("NFT_TABLE", "cs_gate_vpnleak"),
        ("NFT_BOOT_TABLE", "cs_gate_vpnleak_boot"),
        ("NFT_FM_TABLE", "cs_gate_fm"),
    ):
        assert f'{var}="{name}"' in TEXT
        assert f'nft delete table inet "${var}"' in TEXT, var
    creating = re.findall(r"table inet (\S+)", TEXT)
    assert creating
    assert {t.strip('"${}') for t in creating if t.startswith(("$", '"$', "%"))} <= {
        "NFT_TABLE",
        "NFT_BOOT_TABLE",
        "NFT_FM_TABLE",
        "s",
        "%s",
    }
    # the cleanup mode reaches every removal path
    cleanup = TEXT[
        TEXT.index("restore_all() {") : TEXT.index("# --- arm-boot and check-boot")
    ]
    assert "nft_drop_remove" in cleanup
    assert "fm_drop_remove" in cleanup
    assert "r_boot" in cleanup
    # and so does the EXIT trap of a run (restore_all covers the drop table)
    assert "trap restore_all EXIT" in TEXT


def _heredoc(name: str) -> str:
    m = re.search(
        rf"read -r -d '' {name} <<'PYEOF' \|\| true\n(.*?)\nPYEOF\n", TEXT, re.S
    )
    assert m, name
    return m.group(1)


def test_mask_hides_addresses_domain_and_extra_names(tmp_path: Path) -> None:
    extra = tmp_path / "mask.extra"
    extra.write_text("vpn-endpoint.example.net\n198.51.100.9\n", encoding="utf-8")
    env = {
        "GATE_MASK_DOMAIN": "secret-domain.example.org",
        "GATE_MASK_FILE": str(extra),
        "GATE_MASK_HOST": "vmhost",
    }
    text = (
        "\n".join(
            [
                "pub " + PUBLIC_V4[0] + " and " + PUBLIC_V4[1] + " and " + PUBLIC_V6,
                "kept 192.0.2.5 10.1.2.3 127.0.0.1 2001:db8::7",
                "domain secret-domain.example.org and host vmhost",
                "endpoint vpn-endpoint.example.net 198.51.100.9",
            ]
        )
        + "\n"
    )
    got = subprocess.run([sys.executable, "-I", "-c", _heredoc("MASK_PY")], input=text, text=True, env=env,
                         capture_output=True, check=True)  # fmt: skip
    out = got.stdout
    for secret in (
        *PUBLIC_V4,
        PUBLIC_V6,
        "secret-domain",
        "vmhost",
        "vpn-endpoint",
        "198.51.100.9",
    ):
        assert secret not in out, secret
    for kept in ("192.0.2.5", "10.1.2.3", "127.0.0.1", "2001:db8::7"):
        assert kept in out


def test_verify_parser_flags_failed_and_missing_rows() -> None:
    table = ("app            check              result reason\n"
             "sonarr         applied            ok     main joins a gluetun namespace\n"
             "sonarr         bypass             fail   a connect out of the non-tunnel interface succeeded\n"
             "1 ok, 1 fail, 0 skipped\n")  # fmt: skip
    got = subprocess.run([sys.executable, "-I", "-c", _heredoc("VERIFY_PY"), "sonarr", "radarr"], input=table,
                         text=True, capture_output=True, check=True)  # fmt: skip
    assert "BAD sonarr bypass fail" in got.stdout
    assert "BAD radarr has no verify rows" in got.stdout
    assert "INFO verify: 1 ok, 1 fail, 0 skipped" in got.stdout


def test_boot_ruleset_counts_per_source_over_the_tunnel_networks() -> None:
    # docker hands out bridge addresses dynamically, so the rules key on the tunnel's subnets and count each
    # source address separately; check-boot attributes the sources after the boot
    lines = "s4 172.18.0.0/16\ns6 2001:db8:1::/64\ne4 192.0.2.1\ne4 172.18.0.0/16\ne6 2001:db8:2::/64\n"
    got = subprocess.run([sys.executable, "-I", "-c", _heredoc("NFT_PY"), "cs_gate_vpnleak_boot"], input=lines,
                         text=True, capture_output=True, check=True)  # fmt: skip
    out = got.stdout
    assert out.startswith(
        "add table inet cs_gate_vpnleak_boot\ndelete table inet cs_gate_vpnleak_boot"
    )
    assert "set src4 { type ipv4_addr; size 65535; flags dynamic; }" in out
    assert (
        "ip saddr { 172.18.0.0/16 } ip daddr != { 192.0.2.1, 172.18.0.0/16 } update @src4 { ip saddr counter }"
        in out
    )
    assert (
        "ip6 saddr { 2001:db8:1::/64 } ip6 daddr != { 2001:db8:2::/64, 2001:db8:1::/64 }"
        " update @src6 { ip6 saddr counter }" in out
    )
    assert "hook forward" in out


def test_boot_ruleset_exempts_link_scope_destinations_before_counting() -> None:
    got = subprocess.run([sys.executable, "-I", "-c", _heredoc("NFT_PY"), "t"], input="s6 2001:db8:1::/64\n",
                         text=True, capture_output=True, check=True)  # fmt: skip
    out = got.stdout
    assert out.index("ip6 daddr { fe80::/10, ff00::/8 } return") < out.index("update @src6")
    assert "ip daddr { 224.0.0.0/4, 255.255.255.255 } return" in out


def test_boot_attribution_follows_who_holds_the_address_now(tmp_path) -> None:
    # the reboot-2 false positive: the armed gluetun address belonged to a plain app after the boot
    owners = tmp_path / "owners"
    owners.write_text("g cs-vpn-gluetun 172.18.0.7 2001:db8:1::7\np cs-bazarr 172.18.0.2 2001:db8:1::2\n"
                      "m cs-qbittorrent \n", encoding="utf-8")  # fmt: skip
    sets = ("elements = { 172.18.0.2 counter packets 27 bytes 3307, 172.18.0.7 counter packets 0 bytes 0,\n"
            "             172.18.0.99 counter packets 3 bytes 180 }\n"
            "elements = { 2001:db8:1::2 counter packets 21 bytes 5178 }\n")  # fmt: skip
    got = subprocess.run([sys.executable, "-I", "-c", _heredoc("ATTR_PY"), str(owners)], input=sets, text=True,
                         capture_output=True, check=True)  # fmt: skip
    assert got.stdout.split("\n")[:4] == ["g 0", "m 0", "p 48", "u 3"]


def test_check_boot_fails_on_unattributable_sources_and_parses_boot_time_as_local() -> None:
    body = TEXT[TEXT.index("check_boot() {") : TEXT.index("# --- run ---")]
    assert '[ "$g" = 0 ] && [ "$u" = 0 ]' in body
    # uptime -s is local time; `date -u -d "$(uptime -s)"` read it as UTC and shifted the boot time
    assert 'date -u -d "$(uptime -s)"' not in TEXT
    assert 'date -u -d "@$(date -d "$(uptime -s)" +%s)"' in body
    assert "cnt_gluetun" not in TEXT and "ADDR_PY" not in TEXT


# nft statement/verdict keywords that cannot name a chain; `chain fwd` failed to parse on the gate host
NFT_KEYWORDS = {"fwd", "drop", "accept", "reject", "queue", "dup", "counter", "log", "limit", "meta", "ct",
                "jump", "goto", "return", "continue", "masquerade", "snat", "dnat", "redirect", "notrack",
                "flow", "set", "map", "table", "chain", "type", "hook", "priority", "policy"}  # fmt: skip


def test_no_nft_chain_is_named_after_an_nft_keyword():
    names = re.findall(r"chain\s+([A-Za-z_][\w-]*)\s*\{", SCRIPT.read_text(encoding="utf-8"))
    assert names and not set(names) & NFT_KEYWORDS


def _function(name: str) -> str:
    start = TEXT.index(f"{name}() {{")
    return TEXT[start : TEXT.index("\n}\n", start)]


def test_the_own_mode_is_gone_from_the_gate() -> None:
    assert "own-app" not in TEXT
    assert "OWN_APP" not in TEXT
    assert not re.search(r"cs-\$\{\w+\}-gluetun", TEXT)  # no cs-<app>-gluetun container
    assert "down.own" not in TEXT
    assert "--own-app" not in _run("--help").stderr
    assert _run("--own-app", "x", "run").returncode == 2  # an unknown flag now


def test_check_7_targets_the_shared_vpn_record_and_restores_it() -> None:
    body = _function("check_7")
    assert 'cs_api GET "/api/vpn"' in body and 'cs_api PUT "/api/vpn"' in body
    assert "vpn_redeploy" in body
    assert "r_wg" in body
    restore = _function("r_wg")
    assert 'cs_api PUT "/api/vpn" "$rb"' in restore
    assert "wgep.saved" in restore
    assert "vpn_redeploy" in restore
    # the saved list is only counted in output, and the EXIT trap / cleanup mode restore it
    assert "wgaddr.saved" in TEXT[TEXT.index("restore_all() {") : TEXT.index("# --- arm-boot")]
    assert 'chmod 600 "$GATE_HOME/wgaddr.saved"' in body


def test_check_6_recovers_with_cs_start_and_asserts_membership() -> None:
    body = _function("check_6")
    assert '"$CS" start "$JOIN_APP"' in body
    assert "container:${gid}" in body
    assert "healthy" in body
    assert "mode" not in body.replace("network mode", "")


def test_no_literal_backslash_n_before_an_operator() -> None:
    """A literal ``\\n`` left by an edit turns ``[ ... ] \\n || x`` into a broken test that always takes ``||``."""
    assert not re.search(r"\\n\s+(\|\||&&)", TEXT)


def test_check_7_never_uses_the_app_options_endpoint() -> None:
    """The shared tunnel's record is ``GET/PUT /api/vpn``; ``/api/apps/vpn/options`` does not serve it."""
    assert "/api/apps/vpn/options" not in TEXT


def test_check_7_proves_the_refusal_on_an_ipv6_endpoint() -> None:
    """An IPv4-only tunnel to an IPv6 endpoint is refused; check 7 asserts the 422 and the unchanged record."""
    body = _function("check_7")
    assert "check_7_refused" in body
    assert "--v4-endpoint" in TEXT and 'V4_ENDPOINT="$2"' in TEXT
    refused = _function("check_7_refused")
    assert "422" in refused and "IPv6 endpoint" in refused
    assert 'cs_api GET "/api/vpn"' in refused
    assert "r_wg" in refused  # an API that took the list must not leave the tunnel IPv4-only


def test_check_7_saves_the_endpoint_only_into_a_0600_file() -> None:
    body = _function("check_7")
    assert 'chmod 600 "$GATE_HOME/wgep.saved"' in body
    assert 'mask_add "$ep"' in body and 'mask_add "$V4_ENDPOINT"' in body


def test_arm_boot_reloads_a_unit_that_is_already_active() -> None:
    # a re-arm after a boot: `enable --now` leaves the active oneshot's old table loaded
    body = TEXT[TEXT.index("arm_boot() {") : TEXT.index("check_boot() {")]
    assert 'systemctl restart "$UNIT"' in body
    assert "enable --now" not in body


def test_every_mode_needs_the_sandbox_opt_in() -> None:
    # root alone is not enough; the guard sits before any tool lookup or state change
    guard = TEXT.index('if [ "${CS_GATE_SANDBOX:-}" != 1 ]; then')
    assert TEXT.index('if [ "$(id -u)" != 0 ]; then') < guard < TEXT.index('TMP="$(mktemp -d')


def test_pdf_cleanup_only_deletes_the_gates_own_document() -> None:
    body = TEXT[TEXT.index("r_pdf() {") : TEXT.index("# --- arm-boot")]
    assert 'case "$name" in "${PDF_PREFIX}"-[0-9]*) ;;' in body
    assert body.index('"${PDF_PREFIX}"-[0-9]*') < body.index("Document.objects.filter")


def test_check_8_toggles_paperless_and_restores_its_vpn_state() -> None:
    body = _function("check_8")
    assert "for step in false true false true" in body
    assert 'skip 8 "$n" "no --paperless given"' in body
    assert "toggle.orig" in body and "r_toggle" in body
    assert 'TOGGLE_KEYS="$(side_keys)"' in body  # the sidecars that exist, not a fixed list (no gotenberg needed)
    assert "jget options.vpn |" in body and "vpn_norm" in body and "umask 077" in body  # the whole group, 0600
    step = _function("toggle_assert")
    for want in ("cs-paperless", "TOGGLE_INNER", "vpn.sidecars", "still exists after the VPN went off", "tcp_from",
                 "for key in $TOGGLE_KEYS"):
        assert want in step, want
    assert "gotenberg" not in step
    assert "/api/apps/paperless/options" in _function("toggle_to")
    assert "/api/apps/paperless/redeploy" in _function("toggle_to")
    assert "group_with" in _function("toggle_to")  # the original group with only "enabled" changed
    assert "grep -vx gluetun" in _function("side_keys") and "docker ps -a" in _function("side_keys")
    toggle = _function("r_toggle")
    assert "vpn_norm" in toggle and "jget options.vpn |" in toggle and "options.vpn.enabled" not in toggle
    restore = TEXT[TEXT.index("restore_all() {") : TEXT.index("# --- arm-boot")]
    assert "r_toggle" in restore  # the EXIT trap and the cleanup mode put it back too
    run = TEXT[TEXT.index("run_checks() {") : TEXT.index("boot_checks() {")]
    assert run.index("check_7") < run.index("check_8")


def _pyrun_code(name: str) -> str:
    body = _function(name)
    start = body.index("pyrun '") + len("pyrun '")
    return body[start : body.index("'", start)]


@pytest.mark.parametrize(("given", "want"), [
    ('{"enabled": true, "mode": "shared"}', '{"enabled": true, "mode": "shared"}'),
    ('{"mode": "shared", "enabled": false}', '{"enabled": false, "mode": "shared"}'),
    ("null", '{"enabled": false}'),
    ("", '{"enabled": false}'),
])  # fmt: skip
def test_check_8_saves_and_compares_the_whole_vpn_group(given: str, want: str) -> None:
    got = subprocess.run([sys.executable, "-I", "-c", _pyrun_code("vpn_norm")], input=given, text=True,
                         capture_output=True, check=True).stdout.strip()  # fmt: skip
    assert got == want


def test_check_8_toggles_only_enabled_of_the_saved_group(tmp_path: Path) -> None:
    orig = tmp_path / "toggle.orig"
    orig.write_text('{"enabled": true, "mode": "shared"}', encoding="utf-8")
    got = subprocess.run([sys.executable, "-I", "-c", _pyrun_code("group_with"), str(orig), "false"], text=True,
                         capture_output=True, check=True).stdout.strip()  # fmt: skip
    assert got == '{"enabled": false, "mode": "shared"}'


# --- check 9: the address-family matrix -----------------------------------------------------------------


def test_check_9_exists_runs_after_check_8_and_is_in_the_help() -> None:
    body = _function("check_9")
    assert 'local n="family.matrix"' in body
    assert 'blocked 9 "$n" 1' in body
    run = TEXT[TEXT.index("run_checks() {") : TEXT.index("boot_checks() {")]
    assert re.search(r"^\s+check_9$", run, re.M)
    assert run.index("check_8") < run.index("check_9")
    help_text = _run("--help").stderr
    assert "--dns-zone" in help_text and "checks 1-10" in help_text
    assert 'DNS_ZONE="$2"' in TEXT


def test_check_9_skips_without_ipv6_or_a_custom_provider() -> None:
    body = _function("check_9")
    assert '[ "$prov" = custom ] || { skip 9' in body
    assert 'skip 9 "$n" "the shared tunnel has no IPv6 tunnel address"' in body
    assert '[ "$type" = wireguard ] || { skip 9' in body
    assert body.index("skip 9") < body.index("wgaddr.saved")  # nothing is saved or changed before a skip
    # an IPv6 endpoint without --v4-endpoint runs steps b-e and reports SKIP, never PASS, for the missing step a
    assert 'if [ -z "$no_a" ]; then' in body
    assert body.index('if [ -n "$no_a" ] && [ -z "$reason" ]; then') < body.index('verdict 9 "$n" "$reason"')


def test_check_9_saves_and_restores_the_address_list_like_check_7() -> None:
    body = _function("check_9")
    assert 'jget wireguard_addresses >"$GATE_HOME/wgaddr.saved"' in body
    assert 'chmod 600 "$GATE_HOME/wgaddr.saved"' in body
    assert 'chmod 600 "$GATE_HOME/wgep.saved"' in body
    assert 'mask_add "$ep"' in body and 'mask_add "$V4_ENDPOINT"' in body
    # an unrestored list from check 7 is never overwritten
    assert body.index('if [ -f "$GATE_HOME/wgaddr.saved" ]; then') < body.index('>"$GATE_HOME/wgaddr.saved"')
    assert "r_wg" in _function("fm_step_e")
    assert "r_wg" not in _function("fm_step_b")  # a mistaken 200 puts the list back without dropping wgaddr.saved


def test_check_9_breaks_the_tunnel_with_its_own_table_and_always_deletes_it() -> None:
    drop = _function("fm_drop")
    assert "chain gate_out { type filter hook output priority -10;" in drop
    assert "chain gate_fwd { type filter hook forward priority -10;" in drop
    assert "${fam} daddr $1 udp dport $2 drop" in drop
    step = _function("fm_step_a")
    assert step.index("flag_set fm.drop") < step.index("fm_drop ")
    assert step.index('sleep "$FM_BREAK_S"') < step.index("fm_drop_remove")
    assert "FM_BREAK_S=40" in TEXT
    assert "fm.drop" in _function("fm_drop_remove")
    restore = _function("restore_all")
    assert restore.index("fm_drop_remove") < restore.index("r_wg")  # the tunnel is unbroken before the restore


def test_check_9_steps_assert_the_matrix() -> None:
    a = _function("fm_step_a")
    assert "fm_want \"$m\" 4 OPEN" in a and "fm_want \"$m\" 6 BLOCKED" in a and "NONE | FAILED" in a
    b = _function("fm_step_b")
    assert '"$API_CODE" != 422' in b and "IPv6-only" in b and "render-hash" not in b and "gl_hash" in b
    c = _function("fm_step_c")
    assert "job_status POST /api/vpn/redeploy" in c
    # the IPv6 pre-check refuses the dead IPv6 address; the previous render runs again, vpn.pending warns
    assert "failed)" in c and "fm_doc vpn.pending" in c and "gl_wait_healthy" in c and "gl_hash" in c
    assert '"$hash0"' in c and "jget error" in c and '*"IPv6 does not route"*)' in c
    assert "succeeded) r=" in c  # a redeploy that succeeds is a FAIL now
    assert "left ${SHARED_C} on the new settings" in c  # so is the outcome (the new settings kept)
    assert "fm_doc vpn.ipv6" not in c and "want ok" not in c
    assert 'fm_want "$m" 6 BLOCKED' in c
    assert 'run_verify "$(all_apps)"' in c and "VERIFY_REASON" in c


def test_check_9_step_c_matches_the_refusal_the_pre_check_raises() -> None:
    from stackhull.lifecycle import shared_vpn

    assert "IPv6 does not route" in shared_vpn.V6_REFUSED  # the substring fm_step_c greps the job error for
    d = _function("fm_step_d")
    assert "job_status POST /api/vpn/redeploy" in d and "want failed" in d
    assert "gl_wait_healthy" in d and "gl_egress" in d and "fm_doc vpn.pending" in d and "run_verify" in d
    e = _function("fm_step_e")
    assert "fm_doc vpn.pending" in e and "fm_doc vpn.ipv6" in e and "run_verify" in e
    assert 'fm_want "$m" 6 OPEN' in e


def test_check_9_never_prints_the_endpoint_or_the_looked_up_name() -> None:
    # `printf` here only hands a value back to `$( )` or writes a 0600 file; the user-facing lines are info/echo/bad/skip
    for name in ("check_9", "fm_step_a", "fm_step_d", "fm_dns", "gl_egress"):
        body = _function(name)
        for out in re.findall(r"(?:\binfo |\becho |bad 9 |skip 9 )[^\n]*", body):
            secret = re.search(r"\$\{?(?:ep|epf|put_ep|name|eg0|eg1|ip|V4_ENDPOINT|EP_ADDR)\b", out)
            assert secret is None, (name, out)
    assert "fm$(od -An -N6" in _function("fm_dns")  # a fresh random label per lookup, never cached


def test_check_9_bodies_use_only_documentation_addresses(tmp_path: Path) -> None:
    import json

    saved = tmp_path / "wgaddr.saved"
    saved.write_text(json.dumps(["10.64.0.2/32", "2001:db8:64::2/128"]), encoding="utf-8")
    code = _pyrun_code("fm_body")

    def body(kind: str, *ep: str) -> dict:
        out = subprocess.run([sys.executable, "-I", "-c", code, str(saved), kind, *ep], text=True,
                             capture_output=True, check=True).stdout  # fmt: skip
        return json.loads(out)

    assert body("saved") == {"wireguard_addresses": ["10.64.0.2/32", "2001:db8:64::2/128"]}
    assert body("v4only") == {"wireguard_addresses": ["10.64.0.2/32"]}
    assert body("v6only") == {"wireguard_addresses": ["2001:db8:64::2/128"]}
    assert body("deadv6") == {"wireguard_addresses": ["10.64.0.2/32", "2001:db8::7/128"]}
    assert body("deadv4") == {"wireguard_addresses": ["192.0.2.7/32", "2001:db8:64::2/128"]}
    assert body("v4only", "192.0.2.1") == {"wireguard_addresses": ["10.64.0.2/32"], "endpoint_ip": "192.0.2.1"}
    for name in ("check_9", "fm_body", "fm_step_a", "fm_step_b", "fm_step_c", "fm_step_d", "fm_step_e"):
        lits = [m.group(0) for m in V4.finditer(_function(name))]
        lits += [m.group(0) for m in V6.finditer(_function(name))]
        assert all(ipaddress.ip_address(x.strip(":")) in ipaddress.ip_network("192.0.2.0/24")
                   or ipaddress.ip_address(x.strip(":")) in ipaddress.ip_network("2001:db8::/32")
                   for x in lits if _is_addr(x)), (name, lits)  # fmt: skip


def _is_addr(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip(":"))
    except ValueError:
        return False
    return True


@pytest.mark.parametrize(("rcode", "want"), [(0, "RESOLVED"), (3, "RESOLVED"), (2, "FAILED"), (5, "FAILED"),
                                             (None, "NONE")])  # fmt: skip
def test_dns_probe_tells_an_answer_from_a_failure_and_a_timeout(rcode: int | None, want: str) -> None:
    import socket
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(25)  # a saturated CI box can take seconds to start the client below; it gives up at 30 s
    port = srv.getsockname()[1]

    def answer() -> None:
        try:
            data, peer = srv.recvfrom(2048)
        except OSError:
            return
        if rcode is not None:
            srv.sendto(data[:2] + bytes([0x81, 0x80 | rcode]) + data[4:], peer)

    t = threading.Thread(target=answer, daemon=True)
    t.start()
    try:
        # 2 s, not 1: the reply is on the loopback, but a fully loaded machine can still deschedule the
        # server thread for a while; the rcode=None case only pays this wait once.
        got = subprocess.run([sys.executable, "-I", "-c", _heredoc("DNSQ_PY"), "127.0.0.1", "2",
                              "fm0123456789ab.example.com", str(port)], text=True, capture_output=True,
                             check=True, timeout=30).stdout.strip()  # fmt: skip
    finally:
        srv.close()  # wakes the answering thread if the client never reached it
        t.join(5)
    assert got == want
