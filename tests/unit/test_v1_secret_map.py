"""The wg-easy, portainer, vaultwarden and sftpgo rows of ``SECRET_MAP`` follow v1's ``svc_password`` order."""

from __future__ import annotations

import pytest

from stackhull.migrate.v1_reader import SECRET_MAP, secret_plan

ROWS = {r.new_name: r for r in SECRET_MAP}


@pytest.mark.parametrize("v1_id,new_name", [
    ("wg-easy", "wg-easy.password"), ("portainer", "portainer.admin_password"),
    ("vaultwarden", "vaultwarden.admin_token"), ("sftpgo", "sftpgo.admin_password"),
])
def test_the_row_lists_the_three_v1_keys_in_order(v1_id, new_name):
    assert ROWS[new_name].v1_keys == (
        f"passwords.svc.private/{v1_id}",
        f"passwords.svc.{v1_id}",
        "passwords.container_service",
    )


@pytest.mark.parametrize("new_name,v1_id", [
    ("wg-easy.password", "wg-easy"), ("portainer.admin_password", "portainer"),
    ("vaultwarden.admin_token", "vaultwarden"), ("sftpgo.admin_password", "sftpgo"),
])
def test_the_first_present_key_wins_and_a_missing_one_reports_the_first(new_name, v1_id):
    got = {p["new_name"]: p for p in secret_plan({f"passwords.svc.{v1_id}": True, "passwords.container_service": True})}
    assert got[new_name] == {"v1_key": f"passwords.svc.{v1_id}", "new_name": new_name, "present": True}
    got = {p["new_name"]: p for p in secret_plan({f"passwords.svc.private/{v1_id}": True, f"passwords.svc.{v1_id}": True})}
    assert got[new_name]["v1_key"] == f"passwords.svc.private/{v1_id}"
    got = {p["new_name"]: p for p in secret_plan({})}
    assert got[new_name] == {"v1_key": f"passwords.svc.private/{v1_id}", "new_name": new_name, "present": False}


def test_adguard_has_no_row():
    assert not [n for n in ROWS if n.startswith("adguard.")]
