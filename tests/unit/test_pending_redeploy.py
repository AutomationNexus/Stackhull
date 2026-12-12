"""An app whose definition gained a container is pending a redeploy, and the doctor says so.

A StackHull self-update never redeploys an app. An app that gains a sidecar in the update keeps its old deployment,
which has no image ref for the new container, so the dry render cannot pin a digest and used to read as "nothing
pending". ``options.has_pending`` now counts such a container, ``apps.pending_redeploy`` lists the apps, and
``net.stack_networks`` downgrades the problem of a pending member from fail to warn.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx
from test_link_network_lifecycle import OBS, lrt, put  # noqa: F401 - the fixture is used by name
from test_net_preflight_link_networks import doctor

import stackhull.apps as apps_pkg
from stackhull.api.errors import ApiError
from stackhull.api.routers import credentials
from stackhull.apps import generations
from stackhull.apps.registry import Registry
from stackhull.core import checks
from stackhull.lifecycle import drift, link_net, options, records, redeploy
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.net import preflight

APP = """
id: {id}
name: {id}
group: {group}
manifest_version: 1
containers:
  main:
    image: example.com/{id}
    tag: "1"
    runs_as: image
    web_port: {port}
{env}{sidecars}exposure: {{ default: internal, allowed: [internal] }}
health: {{ http: {{ container: main, port: {port}, path: / }}, timeout: 3 }}
"""
BUNDLED = Path(apps_pkg.__file__).parent  # the real manifests the wheel ships
SIDECARS = """sidecars:
  exporter:
    image: example.com/{id}-exporter
    tag: "1"
    runs_as: image
    essential: false
"""


def write(root, app_id, *, sidecar=False, group="manage", port=28080, env=""):
    """Write ``app_id``'s manifest, with an ``exporter`` sidecar when ``sidecar``."""
    d = root / app_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "app.yml").write_text(
        APP.format(id=app_id, group=group, port=port, sidecars=SIDECARS.format(id=app_id) if sidecar else "", env=env),
        encoding="utf-8",
    )


def bundled(root, app_id, *, drop=""):
    """Copy the shipped ``app_id`` into ``root``; ``drop`` removes a line, as the definition before an update."""
    shutil.copytree(BUNDLED / app_id, root / app_id)
    yml = root / app_id / "app.yml"
    real = yml.read_text(encoding="utf-8")
    if drop:
        assert drop in real
        yml.write_text(real.replace(drop, ""), encoding="utf-8")
    return real


def update(rt, root, app_id, **kw):
    """Play a StackHull update that rewrites ``app_id``'s definition: new manifest, registry reloaded, nothing redeployed."""
    write(root, app_id, **kw)
    rt.registry = Registry.load(root)


def deploy(rt, app_id):
    """Install ``app_id`` and deploy it for real (the fake daemon), as an operator's install does."""
    put(rt, app_id)
    redeploy_app(StubCtx(rt), app_id)


@pytest.fixture
def prt(life, tmp_path, monkeypatch):
    """A runtime over ``tmp_path/apps`` with no app yet; ``prt.root`` is where the manifests go."""
    root = tmp_path / "apps"
    root.mkdir()
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True, status="ok", message=""))
    rt = life.build()
    rt.root = root
    return rt


def check_ctx(rt):
    """What the doctor hands a check: the runtime's parts, no more."""
    return SimpleNamespace(db=rt.db, docker=rt.docker, registry=rt.registry, settings=rt.settings, paths=rt.paths,
                           secrets=rt.secrets, host=rt.host)  # fmt: skip


# --- options.has_pending -------------------------------------------------------------------------------------------


def test_a_sidecar_added_by_an_update_is_pending_until_the_redeploy(prt):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    assert options.has_pending(prt, prt.registry.get("relay")) is False  # identical: the dry render equals the deploy
    update(prt, prt.root, "relay", sidecar=True)
    m, active = prt.registry.get("relay"), records.active_deployment(prt.db, "relay")
    assert options.new_containers(m, active) == ["exporter"]
    assert options.has_pending(prt, m) is True  # the digest of the new container is unknown: it used to read False
    redeploy_app(StubCtx(prt), "relay")
    assert "exporter" in records.active_deployment(prt.db, "relay").image_refs
    assert options.has_pending(prt, m) is False


def test_a_sidecar_with_an_image_ref_is_not_pending(prt):
    write(prt.root, "relay", sidecar=True)
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    m = prt.registry.get("relay")
    assert options.new_containers(m, records.active_deployment(prt.db, "relay")) == []
    assert options.has_pending(prt, m) is False


def test_a_never_deployed_or_uninstalled_app_is_not_pending(prt):
    write(prt.root, "relay", sidecar=True)
    prt.registry = Registry.load(prt.root)
    m = prt.registry.get("relay")
    assert options.has_pending(prt, m) is False  # no app row
    put(prt, "relay")
    assert options.has_pending(prt, m) is False  # installed, no deployment to compare with


def test_an_unrenderable_app_is_not_pending_and_does_not_raise(prt, monkeypatch):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    monkeypatch.setattr(options, "_hash", lambda *a: None)  # the dry render failed
    assert options.has_pending(prt, prt.registry.get("relay")) is False


def test_the_option_diff_semantics_are_unchanged(prt):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    m = prt.registry.get("relay")
    assert options.pending_redeploy(prt, m, {}, {}, "internal") is False
    assert options.pending_redeploy(prt, m, {}, {"gpu": "none"}, "internal") is False  # stored, same render


def test_an_app_at_a_later_generation_is_compared_in_that_generation(prt):
    """A fresh Stalwart takes ``app.g1.yml``: a generation-0 dry render of it can never match its deployment."""
    bundled(prt.root, "stalwart")
    prt.registry = Registry.load(prt.root)
    generations.set_generation(prt.db, "stalwart", 1)  # what a fresh install pins
    deploy(prt, "stalwart")
    g0, app = prt.registry.get("stalwart"), records.get_app(prt.db, "stalwart")
    active = records.active_deployment(prt.db, "stalwart")
    assert options._hash(prt, g0, dict(app.options), app.exposure) != active.render_hash  # why g0 read as pending
    assert options.running_manifest(prt, g0).generation == 1
    assert options.has_pending(prt, g0) is False  # deployed cleanly: what every caller's registry.get now hears
    assert options.has_pending(prt, prt.registry.get_generation("stalwart", 1)) is False
    assert drift.check_apps_pending_redeploy(check_ctx(prt)) is None  # no permanent warn that a redeploy never clears


def test_a_later_generation_that_gains_a_sidecar_is_pending(prt):
    bundled(prt.root, "stalwart")
    prt.registry = Registry.load(prt.root)
    generations.set_generation(prt.db, "stalwart", 1)
    deploy(prt, "stalwart")
    g1 = prt.root / "stalwart" / "app.g1.yml"
    g1.write_text(g1.read_text(encoding="utf-8").replace("exposure:", SIDECARS.format(id="stalwart") + "exposure:", 1),
                  encoding="utf-8")  # fmt: skip
    prt.registry = Registry.load(prt.root)  # the update: g0 is untouched, g1 gains the exporter
    g0 = prt.registry.get("stalwart")
    assert options.new_containers(g0, records.active_deployment(prt.db, "stalwart")) == []  # g0 alone cannot see it
    assert options.has_pending(prt, g0) is True
    assert drift.check_apps_pending_redeploy(check_ctx(prt)).data == {"apps": ["stalwart"], "reasons": {"stalwart": "definition"}}
    redeploy_app(StubCtx(prt), "stalwart")
    assert options.has_pending(prt, g0) is False


def test_a_generation_the_registry_cannot_give_keeps_the_callers_manifest(prt):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    generations.set_generation(prt.db, "relay", 3)  # recorded, never shipped (or a registry that dropped it)
    m = prt.registry.get("relay")
    assert options.running_manifest(prt, m) is m and options.has_pending(prt, m) is False


# --- credentials._no_pending ---------------------------------------------------------------------------------------


def test_a_rotation_refused_for_a_new_container_names_it_and_the_redeploy(prt):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    credentials._no_pending(prt, prt.registry.get("relay"))  # nothing pending: no refusal
    update(prt, prt.root, "relay", sidecar=True)
    with pytest.raises(ApiError) as err:
        credentials._no_pending(prt, prt.registry.get("relay"))
    assert err.value.message == ("relay: its new definition adds exporter, not deployed yet; "
                                 "redeploy it first (cs redeploy relay)")  # fmt: skip


def test_a_rotation_refused_for_saved_options_keeps_its_message(prt, monkeypatch):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    monkeypatch.setattr(options, "has_pending", lambda rt, m: True)  # pending for a changed option, no new container
    with pytest.raises(ApiError, match="relay has option changes not deployed yet; redeploy it first"):
        credentials._no_pending(prt, prt.registry.get("relay"))


# --- apps.pending_redeploy -----------------------------------------------------------------------------------------


def test_the_check_is_registered_for_the_doctor_only():
    assert checks._REGISTRY["apps.pending_redeploy"].phases == {"doctor"}


@pytest.mark.parametrize("missing", ["db", "registry"])
def test_the_check_reports_nothing_without_its_inputs(prt, missing):
    ctx = check_ctx(prt)
    setattr(ctx, missing, None)
    assert drift.check_apps_pending_redeploy(ctx) is None


def test_the_check_reports_nothing_when_no_app_is_pending(prt):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    assert drift.check_apps_pending_redeploy(check_ctx(prt)) is None


def test_the_check_warns_with_the_names_of_the_pending_apps_only(prt):
    for app_id in ("alpha", "bravo", "steady"):
        write(prt.root, app_id)
    prt.registry = Registry.load(prt.root)
    for app_id in ("alpha", "bravo", "steady"):
        deploy(prt, app_id)
    for app_id in ("alpha", "bravo"):
        update(prt, prt.root, app_id, sidecar=True)
    res = drift.check_apps_pending_redeploy(check_ctx(prt))
    assert (res.id, res.status) == ("apps.pending_redeploy", "warn")
    assert res.summary == "not redeployed since their definition changed: alpha, bravo"
    assert "cs redeploy <app>" in res.hint and "only takes effect on the app's next redeploy" in res.hint
    assert drift.HARDENING_HINT in res.hint  # a definition entry carries the hardening sentence
    assert "no-new-privileges, pids limit" in res.hint
    assert res.data == {"apps": ["alpha", "bravo"], "reasons": {"alpha": "definition", "bravo": "definition"}}


def test_a_builtin_app_is_never_listed(prt):
    """Traefik is redeployed by the nightly ``edge.reconcile``, so the operator has nothing to do for it."""
    real = bundled(prt.root, "traefik", drop="    link_networks: [observe]\n")  # traefik before 1.6.1
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "traefik")
    deploy(prt, "relay")
    (prt.root / "traefik" / "app.yml").write_text(real, encoding="utf-8")  # the update gives it cs-observe
    update(prt, prt.root, "relay", sidecar=True)
    assert prt.registry.get("traefik").group == "builtin"
    assert options.has_pending(prt, prt.registry.get("traefik")) is True  # pending, and still not listed
    assert drift.check_apps_pending_redeploy(check_ctx(prt)).data == {"apps": ["relay"], "reasons": {"relay": "definition"}}


def test_an_app_the_registry_no_longer_ships_is_skipped(prt):
    write(prt.root, "relay")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "relay")
    records.upsert_app(prt.db, "ghost", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(prt.db, "ghost", 1)
    assert drift.check_apps_pending_redeploy(check_ctx(prt)) is None


# --- why an app is pending ---------------------------------------------------------------------------------

URL_ENV = "    env:\n      ROOT_URL: '{{ app.url }}'\n"


def with_domain(rt, domain):
    """Set ``edge.domain`` on the runtime's (frozen) settings, as ``PUT /api/settings/edge`` does."""
    edge = rt.settings.edge.model_copy(update={"domain": domain})
    rt.settings = rt.settings.model_copy(update={"edge": edge})


def reasons(rt):
    res = drift.check_apps_pending_redeploy(check_ctx(rt))
    return res, (res.data["reasons"] if res else {})


def test_an_app_embedding_its_url_is_pending_for_the_edge_domain_once_the_domain_is_set(prt):
    with_domain(prt, None)  # the shared settings carry a domain: start before it was set
    write(prt.root, "linky", env=URL_ENV)
    prt.registry = Registry.load(prt.root)
    deploy(prt, "linky")  # no edge domain yet: app.url renders empty
    assert drift.check_apps_pending_redeploy(check_ctx(prt)) is None
    with_domain(prt, "example.com")
    assert options.pending_reason(prt, prt.registry.get("linky")) == "edge_domain"
    res, why = reasons(prt)
    assert why == {"linky": "edge_domain"} and res.data["apps"] == ["linky"] and res.status == "warn"
    assert res.summary == "not redeployed since the edge domain was set: linky"
    assert "definition changed" not in res.summary and "cs redeploy <app>" in res.hint
    assert "deployed before the edge domain was set keeps its old URL" in res.hint
    assert "StackHull update" not in res.hint  # nothing here is a StackHull update: the hint does not lead with that
    assert drift.HARDENING_HINT not in res.hint  # only a `definition` entry carries it
    assert res.data == {"apps": ["linky"], "reasons": {"linky": "edge_domain"}}


def test_an_app_without_its_url_is_not_flagged_by_a_domain_change(prt):
    with_domain(prt, None)
    write(prt.root, "sonarr")
    prt.registry = Registry.load(prt.root)
    deploy(prt, "sonarr")
    with_domain(prt, "example.com")
    assert options.pending_reason(prt, prt.registry.get("sonarr")) is None
    assert drift.check_apps_pending_redeploy(check_ctx(prt)) is None


def test_a_redeploy_clears_the_edge_domain_flag(prt):
    with_domain(prt, None)  # the shared settings carry a domain: start before it was set
    write(prt.root, "linky", env=URL_ENV)
    prt.registry = Registry.load(prt.root)
    deploy(prt, "linky")
    with_domain(prt, "example.com")
    assert reasons(prt)[1] == {"linky": "edge_domain"}
    redeploy_app(StubCtx(prt), "linky")
    assert drift.check_apps_pending_redeploy(check_ctx(prt)) is None


def env_change(rt, app_id, extra):
    """Play an update that adds an env var to ``app_id`` (a render-level change: no new container)."""
    write(rt.root, app_id, env=URL_ENV + extra)
    rt.registry = Registry.load(rt.root)


def test_a_definition_change_still_reads_as_definition_and_both_reasons_are_split(prt):
    with_domain(prt, None)
    for app_id in ("linky", "alpha"):
        write(prt.root, app_id, env=URL_ENV if app_id == "linky" else "")
    prt.registry = Registry.load(prt.root)
    for app_id in ("linky", "alpha"):
        deploy(prt, app_id)
    with_domain(prt, "example.com")
    env_change(prt, "alpha", "      EXTRA: one\n")  # a render-level change, not a new container
    res, why = reasons(prt)
    assert why == {"linky": "edge_domain", "alpha": "definition"}
    assert res.summary == ("not redeployed since their definition changed: alpha; "
                           "since the edge domain was set: linky")  # fmt: skip
    assert "only takes effect on the app's next redeploy" in res.hint
    assert "deployed before the edge domain was set keeps its old URL" in res.hint


def test_a_definition_change_that_renders_differently_is_a_definition_change_with_a_domain_set(prt):
    """A render-level change (an env var), not a new container, so the no-domain render is compared and differs."""
    with_domain(prt, None)
    write(prt.root, "linky", env=URL_ENV)
    prt.registry = Registry.load(prt.root)
    deploy(prt, "linky")
    with_domain(prt, "example.com")
    env_change(prt, "linky", "      EXTRA: one\n")
    assert options.new_containers(prt.registry.get("linky"), records.active_deployment(prt.db, "linky")) == []
    assert reasons(prt)[1] == {"linky": "definition"}


def test_a_definition_change_to_an_app_deployed_with_the_domain_is_a_definition_change(prt):
    write(prt.root, "linky", env=URL_ENV)
    prt.registry = Registry.load(prt.root)
    with_domain(prt, "example.com")
    deploy(prt, "linky")
    env_change(prt, "linky", "      EXTRA: one\n")
    assert reasons(prt)[1] == {"linky": "definition"}


@pytest.mark.parametrize("later", ["other.example.org", None])
def test_a_domain_changed_or_cleared_since_the_deploy_reads_as_definition(prt, later):
    """The old domain is not stored, so A to B and A to nothing cannot be told from a definition change."""
    with_domain(prt, "example.com")
    write(prt.root, "linky", env=URL_ENV)
    prt.registry = Registry.load(prt.root)
    deploy(prt, "linky")
    with_domain(prt, later)
    res, why = reasons(prt)
    assert why == {"linky": "definition"}
    assert res.summary == "not redeployed since their definition changed: linky"
    assert "deployed before the edge domain was set" not in res.hint


def install_bundled(rt, *app_ids):
    """Copy the shipped ``app_ids`` into ``rt.root`` and seed the secrets their first deploy needs."""
    for app_id in app_ids:
        shutil.copytree(BUNDLED / app_id, rt.root / app_id, dirs_exist_ok=True)
    rt.registry = Registry.load(rt.root)
    rt.secrets.set("grafana.admin_password", "seed-grafana", kind="password")
    rt.secrets.set("ntfy.admin_password", "seed-ntfy", kind="password")
    rt.secrets.set("ntfy.admin_password_hash", "$2a$10$" + "A" * 53, kind="password")  # valid bcrypt format
    rt.secrets.set("ntfy.token", "tk_" + "A" * 29, kind="token")


def test_the_observe_ui_apps_install_cleanly(prt):
    """The 1.6.1 grafana/ntfy pair: the real manifests, a host that already carries the domain."""
    install_bundled(prt, "grafana", "ntfy")
    for app_id in ("grafana", "ntfy"):
        deploy(prt, app_id)
        assert options.pending_reason(prt, prt.registry.get(app_id)) is None
    assert drift.check_apps_pending_redeploy(check_ctx(prt)) is None


def test_the_observe_ui_apps_installed_before_the_domain_read_as_edge_domain(prt):
    """What that pair actually was: both embed ``app.url``, and the gate host got its domain after they deployed."""
    install_bundled(prt, "grafana", "ntfy")
    with_domain(prt, None)
    for app_id in ("grafana", "ntfy"):
        deploy(prt, app_id)
    with_domain(prt, "example.com")
    res, why = reasons(prt)
    assert why == {"grafana": "edge_domain", "ntfy": "edge_domain"}
    assert res.summary == "not redeployed since the edge domain was set: grafana, ntfy"


# --- net.stack_networks ---------------------------------------------------------------------------------------------


def lan_only(rt, app_id):
    """Replace ``app_id``'s containers with one on the StackHull network only, as an older StackHull deployed it."""
    rt.docker.containers.pop(f"cs-{app_id}", None)
    rt.docker.add_container(f"cs-{app_id}", project=f"cs-{app_id}", service="main", networks=[rt.settings.network.name])


def with_sidecar(rt, tmp_path, app_id):
    """Play the update that gives ``app_id`` a sidecar (the ``lrt`` manifests are the ``LINKED`` ones)."""
    d = tmp_path / "apps" / app_id
    text = (d / "app.yml").read_text(encoding="utf-8")
    sidecar = SIDECARS.format(id=app_id)
    (d / "app.yml").write_text(text.replace("exposure:", sidecar + "exposure:", 1), encoding="utf-8")
    rt.registry = Registry.load(tmp_path / "apps")


def test_a_pending_member_that_is_not_on_the_network_is_a_warn(lrt, tmp_path):  # noqa: F811
    deploy(lrt, "grafana")  # on both networks: off cs-observe is its only problem
    with_sidecar(lrt, tmp_path, "grafana")
    lan_only(lrt, "grafana")
    res = doctor(lrt, paths=lrt.paths, secrets=lrt.secrets, host=lrt.host)
    assert res.status == "warn" and "grafana not redeployed since the update" in res.summary
    assert f"cs-grafana is not on {OBS}" in res.summary and res.hint == "Redeploy grafana (cs redeploy grafana)"


def test_a_pending_members_isolation_drift_stays_a_fail(lrt, tmp_path):  # noqa: F811
    """A container on the StackHull network it must be off is never "just not redeployed"."""
    deploy(lrt, "loki")
    with_sidecar(lrt, tmp_path, "loki")
    lan_only(lrt, "loki")  # on the StackHull network only: not on cs-observe (a warn) and the isolation drift (a fail)
    res = doctor(lrt, paths=lrt.paths, secrets=lrt.secrets, host=lrt.host)
    assert res.status == "fail" and "isolation drift" in res.summary and "cs redeploy loki" in res.hint
    assert f"cs-loki is not on {OBS} " not in res.summary  # that one is only the warn; the summary lists the fails


@pytest.mark.parametrize(("why", "late"), [
    (f"{OBS} is missing (cs redeploy loki)", True),
    (f"cs-loki is not on {OBS} (cs redeploy loki)", True),
    (f"cs-loki-exporter is not on {OBS} (cs redeploy loki)", True),
    (f"cs-loki is on the StackHull network stackhull but must be on {OBS} only (isolation drift; cs redeploy loki)",
     False),
    (f"a network named {OBS} exists and is not managed; remove or rename it", False),
    ("cs-loki-exporter is not on the StackHull network stackhull, so it cannot reach loki (cs redeploy loki)", False),
])  # fmt: skip
def test_only_what_a_redeploy_after_an_update_fixes_is_downgraded(why, late):
    assert link_net.awaits_redeploy(why) is late


def test_the_real_traefik_gaining_link_networks_is_a_warn_until_its_redeploy(lrt, tmp_path):  # noqa: F811
    """The VM gate: traefik from before 1.6.1 has no cs-observe; after the update it declares it."""
    root = tmp_path / "apps"
    real = bundled(root, "traefik", drop="    link_networks: [observe]\n")
    lrt.registry = Registry.load(root)
    deploy(lrt, "traefik")
    assert lrt.docker.network_inspect(OBS) is None
    (root / "traefik" / "app.yml").write_text(real, encoding="utf-8")
    lrt.registry = Registry.load(root)
    assert options.has_pending(lrt, lrt.registry.get("traefik")) is True  # the render now attaches cs-observe
    res = doctor(lrt, paths=lrt.paths, secrets=lrt.secrets, host=lrt.host)
    assert (res.status, res.summary) == ("warn", f"{OBS} is missing (traefik need it): not redeployed since the update")
    redeploy_app(StubCtx(lrt), "traefik")
    assert options.has_pending(lrt, lrt.registry.get("traefik")) is False
    assert doctor(lrt, paths=lrt.paths, secrets=lrt.secrets, host=lrt.host).status == "ok"


def test_a_pending_member_when_the_network_is_missing_is_a_warn(lrt, tmp_path):  # noqa: F811
    deploy(lrt, "loki")
    with_sidecar(lrt, tmp_path, "loki")
    lrt.docker.containers.clear()
    lrt.docker.network_remove(OBS)  # as if StackHull had never made it
    res = doctor(lrt, paths=lrt.paths, secrets=lrt.secrets, host=lrt.host)
    assert res.status == "warn" and f"{OBS} is missing (loki need it): not redeployed since the update" in res.summary
    assert res.hint == "Redeploy loki (cs redeploy <app>)"


def test_the_same_problem_of_a_member_that_is_not_pending_stays_a_fail(lrt):  # noqa: F811
    deploy(lrt, "loki")  # deployed, definition unchanged: the broken attachment is a real fault
    lan_only(lrt, "loki")
    res = doctor(lrt, paths=lrt.paths, secrets=lrt.secrets, host=lrt.host)
    assert res.status == "fail" and f"cs-loki is not on {OBS}" in res.summary and "not redeployed" not in res.summary


def test_one_failing_member_keeps_the_whole_check_a_fail(lrt, tmp_path):  # noqa: F811
    deploy(lrt, "loki")
    deploy(lrt, "grafana")
    with_sidecar(lrt, tmp_path, "grafana")  # grafana is pending, loki is not
    lan_only(lrt, "loki")
    lan_only(lrt, "grafana")
    res = doctor(lrt, paths=lrt.paths, secrets=lrt.secrets, host=lrt.host)
    assert res.status == "fail" and f"cs-loki is not on {OBS}" in res.summary
    assert "cs-grafana" not in res.summary  # grafana's problem is only a warn, and the summary lists the fails


def test_the_pending_aware_check_is_the_registered_one():
    assert checks._REGISTRY["net.stack_networks"].fn is preflight.check_stack_networks
