"""``cs adopt``: the app links are synced through the running service and checked when an adoption finishes."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from _adopt_helpers import FakeDocker, bind, build
from stackhull.adopt import apply as apply_mod
from stackhull.adopt.apply import AdoptError, LinksBroken, apply, held_by_legacy_binds
from stackhull.adopt.ledger import Ledger
from stackhull.adopt.resume import resume
from stackhull.cli import adopt_links
from stackhull.cli.client import CallTimeout, DaemonDown
from stackhull.cli.commands import _common, adoption
from stackhull.links.reconcile import JOIN_DEFERRED


def _row(consumer, provider, status, *, mode="auto", error=None, hint=None, cap="indexer"):
    return {"id": 1, "consumer": consumer, "provider": provider, "capability": cap, "mode": mode,
            "status": status, "last_error": error, "hint": hint, "last_sync": None, "last_writes": 0}  # fmt: skip


BROKEN = [_row("sonarr", "prowlarr", "ok"),
          _row("qbittorrent", "radarr", "error", cap="webhook-sink", error="radarr returned 401")]  # fmt: skip
INTENDED = [
    _row("sonarr", "prowlarr", "ok"),
    _row("radarr", "prowlarr", "checklist", error="set the API key in Prowlarr first"),
    _row("lidarr", "prowlarr", "pending", error=JOIN_DEFERRED, hint="Redeploy the consumer"),
    _row("readarr", "prowlarr", "pending"),  # created, not attempted yet
    _row("bazarr", "sonarr", "error", mode="manual", error="the operator's own entry"),
    _row("bazarr", "radarr", "inactive", mode="off"),
]


class FakeClient:
    """The local API: queues the sync job, answers its status in turn, then lists the links."""

    def __init__(self, rows, statuses=("running", "succeeded"), error=None):
        self.rows, self.statuses, self.error = rows, list(statuses), error
        self.posted: list[tuple[str, dict]] = []

    def post(self, path, body=None):
        self.posted.append((path, body))
        return {"job_id": 7}

    def get(self, path):
        if path == "/api/links":
            return self.rows
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        if isinstance(status, Exception):
            raise status
        return {"status": status, "error": self.error}


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(adopt_links, "_sleep", lambda s: None)


def _check(client):
    return lambda out, held: adopt_links.check(lambda: client, out, held=held)


def _apply(host, links):
    return apply(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
                 health=lambda port: True, out=host.say, links=links)  # fmt: skip


def test_a_broken_link_fails_the_adoption_but_leaves_it_applied(tmp_path):
    host = build(tmp_path)
    client = FakeClient(BROKEN)
    with pytest.raises(LinksBroken, match="cs links sync") as err:
        _apply(host, _check(client))
    assert isinstance(err.value, AdoptError)  # the CLI maps it to a non-zero exit
    assert Ledger.newest(host.run_root).state == "applied"
    assert client.posted == [("/api/links/sync-all", {})]
    text = "\n".join(host.out)
    assert "qbittorrent ← radarr (webhook-sink): error — radarr returned 401" in text
    assert "1 of 2 broken" in text and "`cs links sync`" in text
    assert text.index("adoption complete") < text.index("1 of 2 broken")


def test_intended_states_only_warn_and_the_adoption_succeeds(tmp_path):
    host = build(tmp_path)
    ledger = _apply(host, _check(FakeClient(INTENDED)))
    assert ledger.state == "applied"
    warnings = [line for line in host.out if line.startswith("warning: link ")]
    assert len(warnings) == 5  # every row but the ok one
    assert any("bazarr ← sonarr" in w and "set to manual by the operator" in w for w in warnings)
    assert any("lidarr ← prowlarr" in w and "intended" in w for w in warnings)
    assert "  Redeploy the consumer" in host.out
    assert "links: 6 checked, none broken" in host.out


@pytest.mark.parametrize("failure", [DaemonDown(), CallTimeout(10.0)])
def test_an_unreachable_service_only_warns(tmp_path, failure):
    host = build(tmp_path)

    def factory():
        raise failure

    ledger = _apply(host, lambda out, held: adopt_links.check(factory, out, held=held))
    assert ledger.state == "applied"
    assert any(line.startswith("warning: the app links could not be synced") and "`cs links sync`" in line
               for line in host.out)  # fmt: skip


def test_a_sync_that_does_not_finish_in_time_only_warns(tmp_path, monkeypatch):
    ticks = iter(range(0, 10_000, 100))
    monkeypatch.setattr(adopt_links, "_clock", lambda: next(ticks))
    host = build(tmp_path)
    client = FakeClient(BROKEN, statuses=("running", CallTimeout(10.0), "running"))
    ledger = _apply(host, lambda out, held: adopt_links.check(lambda: client, out, wait=300, held=held))
    assert ledger.state == "applied"
    assert any("job 7" in line and "did not finish within 300s" in line for line in host.out)
    assert not any("broken" in line for line in host.out), "stored rows are not judged without a finished sync"


def test_a_failed_sync_job_only_warns(tmp_path):
    host = build(tmp_path)
    ledger = _apply(host, _check(FakeClient(BROKEN, statuses=("failed",))))
    assert ledger.state == "applied"
    assert any("job 7) ended failed" in line for line in host.out)


def test_resume_prints_the_same_link_report_and_fails_on_a_broken_link(tmp_path):
    host = build(tmp_path)
    with pytest.raises(AdoptError, match="not answering"):  # a verify failure leaves the run unfinished
        apply(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
              health=lambda port: False, out=host.say)  # fmt: skip
    host.out.clear()
    with pytest.raises(LinksBroken):
        resume(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
               health=lambda port: True, out=host.say, links=_check(FakeClient(BROKEN)))  # fmt: skip
    assert Ledger.newest(host.run_root).state == "applied"
    assert "  qbittorrent ← radarr (webhook-sink): error — radarr returned 401" in host.out


def _args(**kw):
    base = dict(dry_run=False, apply=False, resume=False, rollback=False, purge_old=False, json=False,
                confirm=["adopt cognitivesystems"], yes=False)  # fmt: skip
    return SimpleNamespace(**{**base, **kw})


@pytest.mark.parametrize("flag", ["apply", "resume"])
@pytest.mark.parametrize(("rows", "code"), [(BROKEN, 1), (INTENDED, 0)])
def test_the_cli_exits_non_zero_only_on_a_broken_link(monkeypatch, capsys, flag, rows, code):
    from stackhull.adopt.apply import check_links

    led = SimpleNamespace(run_dir="/var/lib/stackhull-adoption/run",
                          data={"facts": {"legacy_binds": {"apps": [], "containers": []}}})  # fmt: skip
    monkeypatch.setattr(_common, "make_docker", lambda: None)
    monkeypatch.setattr(adoption, "LocalClient", SimpleNamespace(from_state=lambda: FakeClient(rows)))
    run = lambda **kw: check_links(led, kw["links"], kw["out"])  # noqa: E731
    monkeypatch.setattr(adoption, flag, run)
    assert adoption.adopt(_args(**{flag: True})) == code
    seen = capsys.readouterr()
    assert ("radarr (webhook-sink): error" in seen.out) is (code == 1)  # the arrow depends on the console encoding
    if code:
        assert "the adoption is applied" in seen.err


# A row the reconciler keeps only to report what its unlink left behind; no sync clears it.
LEFTOVER = [_row("sonarr", "prowlarr", "ok"),
            _row("homepage", "sonarr", "error", cap="dashboard",
                 error="no longer declared by the manifests; the entries it created stay in homepage")]  # fmt: skip


def _bound(tmp_path):
    host = build(tmp_path)
    old = host.layout.state
    host.docker = FakeDocker(("homepage", "sonarr"), mounts={"homepage": [bind(f"{old}/stacks/homepage")]},
                             labels={"homepage": {"io.stackhull.app": "homepage"},
                                     "sonarr": {"io.stackhull.app": "sonarr"}})  # fmt: skip
    return host


def test_no_sync_is_queued_while_an_app_still_mounts_the_old_state_dir(tmp_path):
    host = _bound(tmp_path)
    client = FakeClient(BROKEN)
    ledger = _apply(host, _check(client))  # a broken stored row does not fail it: a redeploy and a sync settle it
    assert ledger.state == "applied"
    assert client.posted == [], "a sync could restart a consumer that cannot start again until redeployed"
    assert "links: 2 read, 1 not ok; not synced while 1 app(s) or container(s) still mount the old state dir" in host.out
    assert "  qbittorrent ← radarr (webhook-sink): error — radarr returned 401" in host.out
    assert host.out[-1] == "redeploy the listed apps, then run `cs links sync`"
    assert "cs redeploy homepage" in "\n".join(host.out)


def test_no_sync_is_queued_when_docker_could_not_tell_which_apps_hold_the_old_dir():
    out: list[str] = []
    client = FakeClient(INTENDED)
    assert adopt_links.check(lambda: client, out.append, held=None) is True
    assert client.posted == []
    assert any(line.startswith("links: 6 read, 0 not ok; not synced while Docker could not tell") for line in out)


@pytest.mark.parametrize(("noted", "held"), [
    ({"apps": ["homepage"], "containers": ["homepage"]}, ["homepage"]),
    ({"apps": [], "containers": ["stray"]}, ["stray"]),
    ({"apps": [], "containers": []}, []),
    (None, None),
])  # fmt: skip
def test_the_check_is_told_what_verify_noted_about_the_old_state_dir(noted, held):
    led = SimpleNamespace(data={"facts": {"legacy_binds": noted}})
    assert held_by_legacy_binds(led) == held


def test_a_row_no_sync_clears_names_off_or_manual_instead_of_another_sync():
    out: list[str] = []
    assert adopt_links.check(lambda: FakeClient(LEFTOVER), out.append) is False
    text = "\n".join(out)
    assert "a sync never clears this one: set the link to off (this retries the unlink and clears the error) " \
           "or to manual" in text
    assert "for a link that names entries left in the consumer, set the link to off" in text.splitlines()[-1]


class _Shaped(FakeClient):
    def __init__(self, rows=BROKEN, *, job=None, status=None):
        super().__init__(rows)
        self.job, self.status = job, status

    def post(self, path, body=None):
        self.posted.append((path, body))
        return self.job if self.job is not None else {"job_id": 7}

    def get(self, path):
        if path == "/api/links" or self.status is None:
            return super().get(path)
        return self.status


@pytest.mark.parametrize(("client", "held"), [
    (_Shaped(job={}), ()),  # no job_id in the answer
    (_Shaped(status=[]), ()),  # a job record that is not a mapping
    (_Shaped(rows=[{"consumer": "sonarr"}]), ()),  # link rows without their keys
    (_Shaped(rows=[{"consumer": "sonarr"}]), ["homepage"]),
    (_Shaped(rows=None), ["homepage"]),
])  # fmt: skip
def test_an_answer_of_an_unexpected_shape_only_warns(client, held):
    out: list[str] = []
    assert adopt_links.check(lambda: client, out.append, held=held) is True
    assert out[-1].startswith("warning: the app links could not be synced (")


def test_a_resume_with_only_finalize_left_waits_for_the_service_before_the_check(tmp_path, monkeypatch):
    host = build(tmp_path)
    finalize = apply_mod._STEP_FUNCS["finalize"]

    def boom(ctx):
        raise AdoptError("finalize interrupted")

    monkeypatch.setitem(apply_mod._STEP_FUNCS, "finalize", boom)
    with pytest.raises(AdoptError, match="finalize interrupted"):
        _apply(host, None)
    monkeypatch.setitem(apply_mod._STEP_FUNCS, "finalize", finalize)
    seen: list[str] = []
    client = FakeClient(INTENDED)

    def health(port):
        seen.append("health")
        return True

    def links(out, held):
        seen.append("links")
        return adopt_links.check(lambda: client, out, held=held)

    resume(layout=host.layout, root=host.run_root, systemd=host.systemd, docker=host.docker,
           health=health, out=host.say, links=links)  # fmt: skip
    assert seen == ["health", "links"]
