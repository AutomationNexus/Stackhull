"""Step 9, the subnet-settings assert.

After the cutover the rendered Traefik ``trustedIPs`` and Stalwart's PROXY ``trusted-networks`` must each
contain every network v1 trusted and every network StackHull requires (``trusted_cidrs``). The
dry-run checked the same thing from the plan; this reads the files that are live now. A miss fails the
step with the code the dry-run used. Read-only, so there is no undo. The ledger keeps the networks only.

Stalwart is checked only when step 5 cut it over, or when v1's stalwart is running: step 9 runs after step 6,
so its PROXY traffic then comes from the new edge and the source IPs changed. A stalwart that was stopped in
v1 is skipped: its ``config.toml`` is v1's own, untouched, and nothing reaches it.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from stackhull.links.formats import toml_get
from stackhull.migrate.apply import Env, Step, StepError
from stackhull.migrate.dryrun import _covered
from stackhull.net.network import trusted_cidrs

LISTENERS = ("smtp", "submissions", "imaptls")


def traefik_trusted(env: Env) -> list[str] | None:
    """Return the networks trusted on every entrypoint of the rendered ``static.yml``; None without the file."""
    path = env.rt.paths.root / "traefik" / "static.yml"
    if not path.is_file():
        return None
    points = (yaml.safe_load(path.read_text("utf-8")) or {}).get("entryPoints") or {}
    # Only entrypoints that read forwarded headers trust anything: ``ping`` and the TCP ones never declare them.
    heads = [(p or {}).get("forwardedHeaders") for p in points.values()]
    lists = [set((h or {}).get("trustedIPs") or []) for h in heads if h is not None]
    return sorted(set.intersection(*lists)) if lists else []


def stalwart_trusted(env: Env) -> list[str] | None:
    """Return the networks trusted on all three PROXY listeners of Stalwart's ``config.toml``; None without it."""
    app = next((a for a in env.plan.get("apps", []) if a["app_id"] == "stalwart"), None)
    for base in map(Path, (app or {}).get("config_mounts", {}).values()):
        for cand in (base, base / "config.toml", base / "etc" / "config.toml"):
            if cand.name != "config.toml" or not cand.is_file():
                continue
            text = cand.read_text("utf-8")
            lists = []
            for name in LISTENERS:
                val = toml_get(text, f"server.listener.{name}.proxy.trusted-networks")
                lists.append(set(val.split(",") if isinstance(val, str) else val or []))
            return sorted({v.strip() for v in set.intersection(*lists)})
    return None


def stalwart_checked(env: Env) -> bool:
    """Return True when Stalwart's list must be asserted: cut over by step 5, or running in v1.

    A plan without ``was_running`` (an older report) counts as running, so it is checked as before.
    """
    app = next((a for a in env.plan.get("apps", []) if a["app_id"] == "stalwart"), None)
    if app is None:
        return True  # no stalwart in the plan: the missing-file rule below decides, as before
    cut = env.ledger.data["apps"].get("stalwart", {}).get("state") == "configured"
    return cut or bool(app.get("was_running", True))


def do(env: Env) -> None:
    """Assert both lists cover v1's networks and the required ones."""
    old = env.plan.get("v1_values") or {}
    required = trusted_cidrs(env.rt.settings)
    facts: dict[str, dict] = {}
    checks = [("traefik_trusted_ips", traefik_trusted(env), old.get("trusted_proxy_cidrs") or [])]
    if stalwart_checked(env):
        checks.append(("stalwart_trusted_networks", stalwart_trusted(env), old.get("stalwart_trusted_networks") or []))
    else:
        facts["stalwart_trusted_networks"] = {"found": False, "skipped": "stopped in v1"}
        env.ctx.log("stalwart_trusted_networks: skipped (stalwart is stopped in v1, not migrated)")
    for code, found, v1 in checks:
        if found is None:
            if v1:  # v1 trusted something and the file that must keep it is gone
                env.ctx.log(f"{code}: the rendered file was not found")
                raise StepError(code)
            facts[code] = {"found": False}
            continue
        ok_v1, _ = _covered(v1, found)
        ok_req, _ = _covered(required, found)
        if not (ok_v1 and ok_req):
            env.ctx.log(f"{code}: v1 {', '.join(v1) or 'none'}; required {', '.join(required)}; rendered {', '.join(found) or 'none'}")
            raise StepError(code)
        facts[code] = {"found": True, "networks": found, "added": _covered(v1, found)[1]}
        env.ctx.log(f"{code}: ok")
    env.ledger.note("subnet_settings", facts)


STEP = Step("s9", "assert trusted networks", do)
