"""The app verbs: ``cs install``, the lifecycle verbs, ``list``, ``status`` and ``logs``."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sqlite3
import time
from pathlib import Path
from collections.abc import Callable
from typing import Any

from stackhull.cli.client import ApiFailure, LocalClient
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.cli.commands import _common, app_settings, app_upgrade
from stackhull.cli.commands._common import MAX_FOLLOW, POLL_SECONDS, _show_job
from stackhull.cli.commands.notify import _Usage, prompt_secret, secret_sources, stdin_line
from stackhull.docker.controller import DockerError


MAX_TAIL = 5000


def _tail(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer") from None
    if not 1 <= n <= MAX_TAIL:
        raise argparse.ArgumentTypeError(f"must be from 1 to {MAX_TAIL}")
    return n


def _known(rt: Any, app: str) -> bool:
    try:
        rt.registry.get(app)
    except ValueError:
        warn(f"unknown app {app!r}")
        return False
    return True


def install(client: LocalClient, a: Any) -> int:
    """``cs install <app>``; a one-shot input is read from stdin or an echo-off prompt, never an argument (S1)."""
    try:
        sources = secret_sources(a.secret)  # before any request: ``NAME=VALUE`` is refused (WP-107, S-2)
    except _Usage as exc:
        warn(str(exc))
        return 2
    with_requires = a.yes
    preview = client.post(f"/api/apps/{a.app}/install/preview")
    missing = preview["missing_requires"]
    if missing and not a.yes and _common.interactive():
        if not ask(f"{a.app} requires: {', '.join(missing)}. Install them too? [y/N] "):
            warn(f"cancelled: {a.app} cannot be installed without {', '.join(missing)}")
            return _common.DECLINED
        with_requires = True
    asked = preview.get("one_shot", [])  # an input whose purpose is met is left out (WP-78)
    try:  # each value is registered for masking as it is read
        given = {n: stdin_line() if piped else prompt_secret(f"{a.app} {n} token") for n, piped in sources if n in asked}
        for name in asked:
            if name not in given and _common.interactive():
                given[name] = prompt_secret(f"{a.app} {name} token")
    except _Usage as exc:
        warn(str(exc))
        return 2
    body: dict[str, Any] = {"with_requires": with_requires, "secrets": given}
    if (acknowledged := _lan_risk_ack(a, preview)) is None:
        return 2
    ack = [a.app] if acknowledged else []
    if getattr(a, "yes_risk", False) and with_requires:
        ack += missing  # the flag accepts the risk of each missing requires installed with the app too
    if ack:
        body["acknowledge"] = ack
    name = None
    if getattr(a, "take_over_route", None):
        body["take_over_route"] = a.take_over_route
    if getattr(a, "import_file", None):
        if (name := _stage_import(client, a.import_file)) is None:
            return 2
        body["import"] = name
    try:
        job = client.post(f"/api/apps/{a.app}/install", body)
    except ApiFailure:
        if name is not None:  # the API refused: the staged copy has no job to use it
            (client.imports_dir() / name).unlink(missing_ok=True)
        raise
    return _show_job(client, job, "app.install", a)


def _lan_risk_ack(a: Any, preview: dict[str, Any]) -> bool | None:
    """Show the risks of a new install and return whether the operator acknowledged them (WP-261c, WP-261g).

    A risk is a LAN port with something wrong (no login, the first visitor makes the admin, no https), a domain
    with no SSO in front of the app's own login (the first visitor makes the admin), or an internal landing that
    closes the host ports the app published (WP-323a). ``False`` when there is nothing to acknowledge (the app is
    installed already, or its exposure has no risk); ``None`` when the operator declined, or is not on a terminal and
    passed no ``--yes-risk`` (``--yes-lan-risk`` is the old name of it): the install stops before any request that
    changes anything. The server asks for the same acknowledgement (a 422 without it).
    """
    exposure = preview.get("exposure") or {}
    risks = [] if preview.get("installed") else exposure.get("lan_risks") or []
    if not risks:
        return False
    mode = exposure.get("mode")
    # the sentence of each risk of the placement in force: ``risk_messages`` (WP-323a) also covers an internal
    # landing, which the LAN map must never carry (the dialog reads its keys as the risks of a LAN pick)
    notes = exposure.get("risk_messages") or exposure.get("domain_risk_messages" if mode == "domain" else "lan_risk_messages") or {}
    for code in risks:
        warn(notes.get(code, f"{a.app}: {code}"))
    if getattr(a, "yes_risk", False):
        return True
    where = {"domain": "your domain", "internal": "internal"}.get(mode, "the LAN")
    if not _common.interactive():
        warn(f"installing {a.app} on {where} has the risk above: pass --yes-risk to accept it")
        return None
    if not ask(f"Install {a.app} on {where} anyway? [y/N] "):
        warn("cancelled")
        return None
    return True


def _stage_import(client: LocalClient, source: str) -> str | None:
    """Copy the tar into the state dir's ``imports/`` (the server reads it there); return its name, else ``None``.

    The copy goes to a unique temporary name and is renamed to a unique final name, so nothing is ever overwritten
    and the server never sees a half-written file. The free space is checked first.
    """
    src, dest_dir = Path(source), client.imports_dir()
    if not src.name.endswith((".tar", ".tar.gz")) or not src.is_file():
        warn("--import needs an existing .tar or .tar.gz file")
        return None
    if dest_dir is None:
        warn("--import needs the state dir, which this client does not know")
        return None
    from stackhull.core.paths import ensure_dir

    ensure_dir(dest_dir)
    size = src.stat().st_size
    if (free := shutil.disk_usage(dest_dir).free) < size + (64 << 20):
        warn(f"not enough free disk space in {dest_dir} for the import ({size} bytes needed, {free} free)")
        return None
    name = f"{secrets.token_hex(4)}-{src.name}"
    part = dest_dir / f".{name}.part"
    try:
        with src.open("rb") as fin, part.open("xb") as fout:
            shutil.copyfileobj(fin, fout)
        os.replace(part, dest_dir / name)
    finally:
        part.unlink(missing_ok=True)
    return name


def takeover_undo(client: LocalClient, a: Any) -> int:
    """``cs app takeover-undo <app>``: remove the app (config and data stay) and put the external route back."""
    if not a.yes:
        if not _common.interactive():
            warn(f"takeover-undo {a.app} removes the app and restores its external route: pass --yes to confirm")
            return 2
        if not ask(f"Remove {a.app} and restore its external route? [y/N] "):
            warn("cancelled")
            return _common.DECLINED
    return _show_job(client, client.post(f"/api/apps/{a.app}/takeover/undo"), "app.takeover_undo", a)


def _show_remove_preview(p: dict[str, Any]) -> None:
    """Print what a remove does and keeps: the server's lines, the links it deletes and what it releases."""
    say(f"remove {p['app']}:")
    for line in p.get("lines") or []:
        say(f"  {line}")
    for link in p.get("links") or []:
        refs = ", ".join(r["name"] for r in link.get("managed_refs") or [])
        say(f"  link deleted: {link['consumer']} -> {link['provider']} ({link['capability']})"
            + (f"; its entries removed: {refs}" if refs else ""))  # fmt: skip
    releases = p.get("releases") or {}
    for port in releases.get("ports") or []:
        say(f"  port released: {port}")
    for address in releases.get("addresses") or []:
        say(f"  address released: {address}")
    if p.get("keeps"):
        say(f"  kept: {p['keeps']}")


def remove_app(client: LocalClient, a: Any) -> int:
    """``cs remove <app>``: print the preview, then confirm (``--yes``, or ``[y/N]`` on a terminal) before the job."""
    p = client.post(f"/api/apps/{a.app}/remove/preview")
    _show_remove_preview(p)
    if p.get("required_by"):
        warn(f"{a.app} is required by: {', '.join(p['required_by'])}")
        return 1
    if not a.yes:
        if not _common.interactive():
            warn(f"remove {a.app} is destructive: pass --yes to confirm")
            return 2
        if not ask(f"Remove {a.app}? Its config and data are kept. [y/N] "):
            warn("cancelled")
            return _common.DECLINED
    return _show_job(client, client.post(f"/api/apps/{a.app}/remove"), "app.remove", a)


def lifecycle(verb: str) -> Callable[[LocalClient, Any], int]:
    """Build the handler for a one-app verb (``start``, ``redeploy``)."""

    def handler(client: LocalClient, a: Any) -> int:
        return _show_job(client, client.post(f"/api/apps/{a.app}/{verb}"), f"app.{verb}", a)

    return handler


def _needed_by(client: LocalClient, app: str) -> str:
    """Return who a stop or restart of ``app`` affects, as text ("" when nobody)."""
    d = client.get(f"/api/apps/{app}/dependents")
    if not d.get("confirm_required"):
        return ""
    parts = [(d.get("required_by"), "requires it"), (d.get("linked_by"), "links")]
    return ", ".join(f"{', '.join(ids)} ({why})" for ids, why in parts if ids)


def _guarded(client: LocalClient, a: Any, verb: str, *, always_ask: bool) -> int:
    """Confirm (``--yes``, or ``[y/N]`` on a terminal) when needed, then post with ``confirm=true``."""
    if always_ask and not a.yes and not _common.interactive():
        warn(f"{verb} {a.app} is destructive: pass --yes to confirm")
        return 2
    needed = _needed_by(client, a.app)
    if not a.yes and (always_ask or needed):
        why = f" It is needed by: {needed}." if needed else ""
        if not _common.interactive():
            warn(f"{verb} {a.app} is needed by: {needed}: pass --yes to confirm")
            return 2
        if not ask(f"{verb.capitalize()} {a.app}?{why} [y/N] "):
            warn("cancelled")
            return _common.DECLINED
    suffix = "?confirm=true" if a.yes or needed or always_ask else ""
    return _show_job(client, client.post(f"/api/apps/{a.app}/{verb}{suffix}"), f"app.{verb}", a)


def stop_app(client: LocalClient, a: Any) -> int:
    """``cs stop <app>``: destructive, so it asks ``[y/N]`` on a terminal and needs ``--yes`` off one (ADR-068)."""
    return _guarded(client, a, "stop", always_ask=True)


def restart_app(client: LocalClient, a: Any) -> int:
    """``cs restart <app>``: no prompt unless other apps depend on it (WP-315)."""
    return _guarded(client, a, "restart", always_ask=False)


def list_apps(client: LocalClient, a: Any) -> int:
    """``cs list``."""
    data = client.get("/api/apps")
    if a.json:
        say_json(data)
        return 0
    for r in data["apps"]:
        say(f"{r['id']:<16} {r['state']:<8} {r['group']:<10} {r['name']}")
    return 0


def show_status(client: LocalClient, a: Any) -> int:
    """``cs status [app]``."""
    data = client.get(f"/api/apps/{a.app}" if a.app else "/api/system/info")
    if a.json:
        say_json(data)
    else:
        for k, v in data.items():
            if k in ("binds", "addresses") and a.app:
                continue
            say(f"{k}: {json.dumps(v) if isinstance(v, (dict, list)) else v}")
        if a.app:
            for b in data["binds"]:
                say(f"bind: {b['container']} {b['container_port']}/{b['proto']} -> "
                    f"{b['host_ip']}:{b['host_port']} ({b['family']})")
            for r in data["addresses"]:
                say(f"address: {r['container']} {r['family']} {r['address']} on {r['network']}")
    return 0


def logs(rt: Any, a: Any) -> int:
    """``cs logs <app> [--container NAME]``: the main container, or a sidecar by its key or its ``cs-`` name."""
    from stackhull.lifecycle.health import container_name  # the lifecycle is loaded only here

    if not _known(rt, a.app):
        return 2
    keys = list(rt.registry.get(a.app).all_containers)
    names = {container_name(a.app, k): k for k in keys}
    key = names.get(a.container, a.container)
    if key not in keys:
        warn(f"{a.app} has no container {a.container!r}; its containers: {', '.join(keys)}")
        return 2
    name = container_name(a.app, key)
    try:
        for line in rt.docker.logs(name, tail=a.tail):
            say(line)
        if not a.follow:
            return 0
        since = int(time.time())
        while True:
            _common.sleep(POLL_SECONDS)
            now = int(time.time())
            for line in rt.docker.logs(name, tail=MAX_FOLLOW, since=since, until=now):
                say(line)
            since = now
    except DockerError as exc:
        warn(f"logs: {exc}")
        return 1
    except KeyboardInterrupt:
        return 0


def close_ports(client: LocalClient, a: Any) -> int:
    """``cs app close-ports <app>``: stop publishing an internal app's legacy host ports (WP-323a, D49)."""
    return _show_job(client, client.post(f"/api/apps/{a.app}/ports/close"), "app.close_ports", a)


def legacy_ports(client: LocalClient, a: Any) -> int:
    """``cs app legacy-ports``: the internal apps whose host ports the grandfather path still publishes (read-only).

    It reads the state database directly, never the daemon (the same read-only listing the design's Q10 asks for):
    a database that predates migration ``2140`` has no column to read and lists nothing, as does a missing one.
    Any other read failure is said as one and exits non-zero: an all-clear must mean "read it, none found", never
    "could not read it".
    """
    from stackhull.core.paths import StatePaths, state_dir

    rows: list[tuple[Any, ...]] = []
    try:
        db = StatePaths(state_dir()).db
        if db.exists():  # a missing state dir has nothing to list, like a database from before the flag
            conn = sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True)
            try:
                rows = conn.execute(
                    "SELECT a.id, p.container, p.container_port, p.proto, p.host_port, p.family "
                    "FROM apps a JOIN ports p ON p.app_id = a.id "
                    "WHERE a.installed = 1 AND a.exposure = 'internal' AND a.publish_legacy = 1 "
                    "ORDER BY a.id, p.container, p.container_port, p.proto, p.host_port, p.family").fetchall()  # fmt: skip
            finally:
                conn.close()
    except sqlite3.OperationalError as exc:
        if "no such column" not in str(exc):
            warn(f"legacy-ports: could not read the state database ({exc}); run it again once the state dir is readable")
            return 1
        rows = []  # a database from before the grandfather flag: nothing to list
    except (sqlite3.Error, OSError, ValueError) as exc:
        warn(f"legacy-ports: could not read the state database ({exc}); run it again once the state dir is readable")
        return 1
    grouped: dict[tuple[Any, ...], list[str]] = {}
    for app_id, container, cport, proto, host_port, family in rows:
        grouped.setdefault((app_id, container, cport, proto, host_port), []).append(family)
    listed = [{"app": k[0], "container": k[1], "container_port": k[2], "proto": k[3], "host_port": k[4],
               "families": sorted(set(f))} for k, f in grouped.items()]  # fmt: skip
    if a.json:
        say_json(listed)
        return 0
    if not listed:
        say("no internal app publishes legacy host ports")
        return 0
    for r in listed:
        say(f"{r['app']:<16} {r['container']} {r['container_port']}/{r['proto']} -> {r['host_port']} "
            f"({', '.join(r['families'])})")  # fmt: skip
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    """Add the parsers: install, the lifecycle verbs, list, status and logs."""
    s = sub.add_parser("install", help="install an app")
    s.add_argument("app")
    s.add_argument("--yes", action="store_true", help="also install required apps")
    s.add_argument("--secret", action="append", default=[], metavar="NAME=-|NAME",
                   help="a one-shot install input (plex claim), never a value: NAME=- reads one stdin line, "
                        "NAME alone asks on a terminal")  # fmt: skip
    s.add_argument("--take-over-route", metavar="HOST", default=None,
                   help="take over this external route's host (its label or the full name cs routes list prints): the "
                        "route is replaced by the app and put back if the install fails")  # fmt: skip
    s.add_argument("--import", dest="import_file", metavar="TAR", default=None,
                   help="seed the app's config dir from this .tar/.tar.gz before its first start")
    s.add_argument("--yes-risk", "--yes-lan-risk", dest="yes_risk", action="store_true",
                   help="accept the warning when the app (and any requires installed with it) would be installed with "
                        "a risk: on a LAN port (no login, the first visitor makes the admin, or it needs https) or on "
                        "a domain with no Stackhull sign-in in front of it (the first visitor makes the admin); "
                        "required when not on a terminal. --yes-lan-risk is the old name")  # fmt: skip
    s.add_argument("--no-wait", action="store_true", help="print the job id and return")
    for verb, text in (("remove", "remove an app"), ("restart", "restart an app"),
                       ("start", "start an app"), ("stop", "stop an app"),
                       ("redeploy", "redeploy an app")):  # fmt: skip
        s = sub.add_parser(verb, help=text)
        s.add_argument("app")
        s.add_argument("--no-wait", action="store_true", help="print the job id and return")
        if verb in ("remove", "stop", "restart"):
            s.add_argument("--yes", action="store_true", help={
                "remove": "confirm the remove after its preview; required when not on a terminal",
                "stop": "confirm the stop; required when not on a terminal",
            }.get(verb, "confirm when other apps depend on it; required when not on a terminal"))

    s = sub.add_parser("list", help="list apps")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("status", help="system or app status")
    s.add_argument("app", nargs="?")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("logs", help="show an app's container logs")
    s.add_argument("app")
    s.add_argument("--tail", type=_tail, default=100)
    s.add_argument("-f", "--follow", action="store_true")
    s.add_argument("--container", default="main", metavar="NAME",
                   help="a sidecar by its key or its cs- name, as cs status <app> lists them (default: main)")

    s = sub.add_parser("app", help="app operations: generation upgrades, settings, takeover undo and legacy ports")
    act = s.add_subparsers(dest="action", required=True)
    up = act.add_parser("upgrade", help="show or run the one-way generation upgrade of an app (snapshot first; "
                                        "rollback for 7 days, then finalize)")  # fmt: skip
    up.add_argument("app")
    app_upgrade.add_flags(up)
    st = act.add_parser("settings", help="list or change an app's settings and extra environment variables")
    st.add_argument("app")
    app_settings.add_flags(st)
    tu = act.add_parser("takeover-undo", help="undo an install's external route takeover (7 days): remove the app, "
                                              "keep its data, restore the route")  # fmt: skip
    tu.add_argument("app")
    tu.add_argument("--yes", action="store_true", help="confirm; required when not on a terminal")
    tu.add_argument("--no-wait", action="store_true", help="print the job id and return")
    cp = act.add_parser("close-ports", help="stop publishing an internal app's legacy host ports (they keep "
                                            "publishing after the update until you close them or move the app)")
    cp.add_argument("app")
    cp.add_argument("--no-wait", action="store_true", help="print the job id and return")
    lp = act.add_parser("legacy-ports", help="list the internal apps that still publish legacy host ports (read-only)")
    lp.add_argument("--json", action="store_true")


def app_verb(client: LocalClient, a: Any) -> int:
    """``cs app <upgrade|settings|takeover-undo|close-ports|legacy-ports> ...``."""
    if a.action == "takeover-undo":
        return takeover_undo(client, a)
    if a.action == "close-ports":
        return close_ports(client, a)
    if a.action == "legacy-ports":
        return legacy_ports(client, a)
    return (app_settings.app_settings if a.action == "settings" else app_upgrade.app_upgrade)(client, a)


HANDLERS = {"logs": logs}
CLIENT_HANDLERS = {
    "install": install, "remove": remove_app, "restart": restart_app,
    "start": lifecycle("start"), "stop": stop_app, "redeploy": lifecycle("redeploy"),
    "list": list_apps, "status": show_status, "app": app_verb,
}
