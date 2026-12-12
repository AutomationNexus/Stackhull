"""``stacks`` routes: each stack with its members and a roll-up, and the "Install stack" plan.

A stack is a manifest ``group`` (``apps/stacks.py``); custom apps and the built-in ones are in none. The install
runs through the one install plan of ``lifecycle/setup_install.py`` (source ``stack:<id>``), so a stack install
and the setup wizard never run at the same time and each app is a normal ``app.install`` job.
"""

from __future__ import annotations

from collections import Counter
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import MAX_APPS, AckList, AppId, SwitchInfo, _not_migrating
from stackhull.api.routers.setup import PlanRow, SetupInstallJob, plan_job
from stackhull.apps.stacks import STACK_IDS, STACKS
from stackhull.lifecycle import alloc, exposure_default, preview, records, setup_install, status
from stackhull.net.ports import HostListenerProbe, PortAllocator
from stackhull.links import reconcile

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class StackMember(BaseModel):
    """One app of a stack; ``core`` apps are the ones the install dialog ticks first."""

    id: str
    name: str
    core: bool
    installed: bool
    state: str
    switch: SwitchInfo | None = None  # the app's switchable group, when it is in one
    has_icon: bool = False
    # where a NEW install lives when the operator chooses nothing (the manifest default, or LAN on a host
    # with no domain). ``None``: the app needs a domain; ``lan_without_login``: that is a LAN port with no login of
    # its own; ``skip_without_domain``: the dialog does not tick it by default (it needs a domain, or it only
    # prefers providers that do) but it can still be ticked by hand unless ``needs_domain``.
    install_exposure: Literal["internal", "lan", "domain"] | None = None
    needs_domain: bool = False
    lan_without_login: bool = False
    # every risk of that placement (``lan_without_login`` is the ``no_login`` one of them), and the sentence
    # of each risk the app has on a LAN port (whatever its install exposure is). A new install with a risk in
    # ``lan_risks`` needs the app in the body's ``acknowledge``, and the dialog shows the sentence first.
    # ``lan_risks`` covers a domain with no SSO in front too (``first_visitor_admin``); ``domain_risk_messages``
    # are the sentences the app has on a domain once it runs on its own login.
    lan_risks: list[exposure_default.LanRisk] = []
    lan_risk_messages: dict[str, str] = {}
    domain_risk_messages: dict[str, str] = {}
    skip_without_domain: bool = False
    # where the app's login leaves it. ``install_auth_mode`` is the mode a NEW install renders (a
    # login-policy app starts behind StackHull's sign-in and moves to ``app`` once StackHull confirms its own login); an app with
    # its own login keeps it, and ``creates_admin`` says StackHull makes its first admin (its ``admin_password`` secret).
    own_login: bool = False
    install_auth_mode: Literal["sso", "sso+bypass", "sso+strict", "app"] | None = None
    login_policy: bool = False
    creates_admin: bool = False
    # the manifest's one advisory line about the install's cost (Immich's RAM); shown in the row
    install_note: str | None = None


class StackRollup(BaseModel):
    """What a stack's tile shows: the member counts and the links of its installed members, by tone.

    ``attention`` counts the installed members that are not ``running``. A link counts once per stack when its
    consumer or its provider is an installed member; a deferred or inactive link is not counted.
    """

    installed: int
    total: int
    running: int
    attention: int
    links_ok: int
    links_warn: int
    links_fail: int


class StackOut(BaseModel):
    """One stack: its text, its members (by name) and the roll-up."""

    id: str
    title: str
    blurb: str
    order: int
    members: list[StackMember]
    rollup: StackRollup


class StackList(BaseModel):
    """The stacks that have at least one app in the catalog, in stack order."""

    stacks: list[StackOut]


# the body is bounded before the handler runs (``MAX_APPS`` ids, each an ``AppId``: see ``routers/apps.py``).
MAX_NAMED = 10  # a 422 names at most this many ids; the rest is "and N more"


class StackInstall(BaseModel):
    """The apps of the stack to install (the dialog ticks the core ones first)."""

    apps: list[AppId] = Field(default=[], max_length=MAX_APPS)
    # the apps whose risk the operator was shown (``StackMember.lan_risks``); an app with no risk is ignored
    acknowledge: AckList = []


class StackPlan(BaseModel):
    """The live or last stack install plan; empty (no rows, no ``stack``) when the stored plan is not a stack's."""

    rows: list[PlanRow]
    job_id: int | None = None
    stack: str | None = None


class StackMemberPorts(BaseModel):
    """One member's would-be host-port clashes: what the install dialog shows before it starts."""

    app: str
    port_conflicts: list[dict[str, Any]] = []


class StackPortsPreview(BaseModel):
    """The host-port clashes a stack install would meet: one entry per member that has one."""

    stack: str
    members: list[StackMemberPorts] = []


def link_bucket(link_status: str, last_error: str | None) -> Literal["ok", "warn", "fail"] | None:
    """Return the roll-up bucket of a link, or ``None`` when it is not counted.

    The tones of ``frontend/src/components/links/linkStatus.ts``: ``ok`` is ok; ``error`` and ``conflict`` are fail;
    ``checklist`` and ``exists-unmanaged`` are warn; ``inactive`` is not counted. A ``pending`` link is judged by
    ``reconcile.needs_attention`` — the rule the doctor and ``cs links sync`` read — so a deferral or a link not
    attempted yet is not counted, and any other pending error is a warn. A link waiting on its consumer's redeploy
    to join the shared VPN is a warn too: only the operator ends it.
    """
    if link_status == "ok":
        return "ok"
    if link_status in ("error", "conflict"):
        return "fail"
    if link_status == "pending":
        if last_error == reconcile.JOIN_DEFERRED:  # intended, but the operator's redeploy ends it: shown, not failed
            return "warn"
        return "warn" if reconcile.needs_attention(link_status, last_error) else None
    return "warn" if link_status in ("checklist", "exists-unmanaged") else None


def _named(ids: list[str]) -> list[str]:
    """Return the ids a 422 echoes: the first ``MAX_NAMED`` of them (the caller adds the count of the rest)."""
    return ids[:MAX_NAMED]


def _naming(ids: list[str]) -> str:
    """Return ``ids`` for a message: at most ``MAX_NAMED`` of them, then ``and N more``."""
    more = len(ids) - MAX_NAMED
    return ", ".join(_named(ids)) + (f" and {more} more" if more > 0 else "")


def _rollup(members: list[dict[str, Any]], links: list[Any]) -> dict[str, int]:
    here = [m for m in members if m["installed"]]
    ids = {m["id"] for m in here}
    running = sum(m["state"] == "running" for m in here)
    seen = Counter(link_bucket(r["status"], r["last_error"]) for r in links
                   if r["consumer"] in ids or r["provider"] in ids)  # fmt: skip
    return {"installed": len(here), "total": len(members), "running": running, "attention": len(here) - running,
            "links_ok": seen["ok"], "links_warn": seen["warn"], "links_fail": seen["fail"]}  # fmt: skip


@router.get("/stacks", response_model=StackList)
def list_stacks(rt: Runtime) -> dict[str, Any]:
    """List the stacks in order, each with its members and a health and link roll-up.

    One catalog summary and one links read serve every stack: no second Docker pass.
    """
    by_stack: dict[str, list[dict[str, Any]]] = {}
    for app in status.app_summaries(rt)["apps"]:
        if app["group"] in STACKS:  # custom and built-in apps are in no stack
            by_stack.setdefault(app["group"], []).append(app)
    links = reconcile.rows(rt)
    manifests = {m.id: m for m in rt.registry.all()}
    out = []
    for stack_id in STACK_IDS:
        if not (found := by_stack.get(stack_id)):
            continue
        stack = STACKS[stack_id]
        members = [{"id": a["id"], "name": a["name"], "core": a["id"] in stack.core, "installed": a["installed"],
                    "state": a["state"], "switch": a["switch"], "has_icon": a["has_icon"],
                    "install_exposure": a["install_exposure"], "needs_domain": a["needs_domain"],
                    "lan_without_login": exposure_default.lan_without_login(manifests[a["id"]], a["install_exposure"]),
                    "lan_risks": a["lan_risks"],
                    "lan_risk_messages": a["lan_risk_messages"],
                    "domain_risk_messages": a["domain_risk_messages"],
                    "skip_without_domain": exposure_default.skip_without_domain(manifests[a["id"]], rt.settings, manifests),
                    "own_login": manifests[a["id"]].own_login,
                    "install_auth_mode": manifests[a["id"]].install_auth_mode,
                    "login_policy": manifests[a["id"]].staged_signin,
                    "creates_admin": manifests[a["id"]].creates_admin,
                    "install_note": manifests[a["id"]].install_note}
                   for a in sorted(found, key=lambda a: (a["name"].casefold(), a["id"]))]  # fmt: skip
        out.append({"id": stack_id, "title": stack.title, "blurb": stack.blurb, "order": stack.order,
                    "members": members, "rollup": _rollup(members, links)})  # fmt: skip
    return {"stacks": out}


@router.get("/stacks/plan", response_model=StackPlan)
def stack_plan(rt: Runtime) -> dict[str, Any]:
    """Return the live or last stack install plan and the stack it installs (empty when the plan is not a stack's)."""
    found = setup_install.plan(rt)
    source = found["source"] or ""
    if not source.startswith(setup_install.STACK_PREFIX):
        return {"rows": [], "job_id": None, "stack": None}
    return {"rows": found["rows"], "job_id": found["job_id"], "stack": source.removeprefix(setup_install.STACK_PREFIX)}


@router.post("/stacks/plan/{action}", response_model=SetupInstallJob, status_code=202)
def stack_plan_action(action: Literal["retry", "skip"], rt: Runtime, response: Response) -> dict[str, int | None]:
    """Retry or skip the failed app of the stack install; the manager runs the rest.

    The setup wizard's plan answers 409: a stack route never moves it.
    """
    _not_migrating(rt)
    act = setup_install.retry if action == "retry" else setup_install.skip
    return plan_job(response, lambda: act(rt, source=setup_install.STACK_PREFIX))


@router.post("/stacks/{stack_id}/install/preview", response_model=StackPortsPreview)
def stack_install_preview(stack_id: str, rt: Runtime) -> dict[str, Any]:
    """Return each member's would-be host-port clashes, checked once for the whole stack.

    Only members that would be installed now are listed, and only the ones with a clash (an installed app
    keeps its ports; a clashing redeploy reports it itself). Read-only: nothing is written and nothing blocks —
    the dialog shows the lines and the install decides. An unknown stack is a 404, as on the install itself.
    """
    members = {m.id: m for m in rt.registry.all() if m.group == stack_id}
    if stack_id not in STACKS or not members:
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown stack {stack_id}")
    _not_migrating(rt)
    installed = set(records.installed_apps(rt.db))
    allocator = PortAllocator(rt.db, rt.docker, HostListenerProbe(rt.host))
    try:
        snap = allocator.snapshot()
    except alloc.DockerUnavailable:
        return {"stack": stack_id, "members": []}  # nothing to read; the install reports the daemon itself
    out = []
    for app_id, m in sorted(members.items()):
        if app_id in installed:
            continue
        app = records.get_app(rt.db, app_id)
        found = preview.port_conflicts(rt, m, app.options if app else {}, app.exposure if app else
                                       alloc.exposure_of(rt, m), allocator=allocator, snapshot=snap)
        if found:
            out.append({"app": app_id, "port_conflicts": found})
    return {"stack": stack_id, "members": out}


@router.post("/stacks/{stack_id}/install", response_model=SetupInstallJob, status_code=202)
def install_stack(stack_id: str, body: StackInstall, rt: Runtime, response: Response) -> dict[str, int | None]:
    """Install the chosen apps of a stack in link order, with the wizard's retry and skip flow.

    An unknown stack is a 404. An empty list, an app that is not a member of the stack, a list where every app
    is installed already and an app that needs a domain on a host with none are 422s naming the ids (the
    first ten, then "and N more"); a body of more than 64 ids, or an id that is no app id, is a 422 before that;
    a live plan (a stack's or the wizard's) and a running migration are 409s. A new install that lands on a risky LAN
    port (``StackMember.lan_risks``) and is not in ``acknowledge`` is a 422 naming the apps and their risks.
    Two exclusive rivals ticked together are not refused here: the plan stores the second one skipped
    with its message, as the wizard does. Removing one app of a stack is ``POST /api/apps/{id}/remove``.
    """
    _not_migrating(rt)
    members = {m.id for m in rt.registry.all() if m.group == stack_id}
    if stack_id not in STACKS or not members:
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown stack {stack_id}")
    apps = list(dict.fromkeys(body.apps))
    if not apps:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "choose at least one app to install")
    if foreign := [a for a in apps if a not in members]:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"not in the {stack_id} stack: {_naming(foreign)}",
                       {"apps": _named(foreign)})  # fmt: skip
    installed = set(records.installed_apps(rt.db))
    if not [a for a in apps if a not in installed]:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"already installed: {_naming(apps)}", {"apps": _named(apps)})
    return plan_job(response, lambda: setup_install.start(rt, apps, source=setup_install.stack_source(stack_id),
                                                           acknowledge=body.acknowledge))
