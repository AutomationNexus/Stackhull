"""adguard's configure applies plain-HTTP DoH and Traefik trust and logs a probe-able DoH state."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.lifecycle.hookctx import Response
from stackhull.links import formats
from stackhull.links.formats import yaml_load

APP_DIR = Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "adguard"
PASSWORD = "adguard-admin-password-value"
SUBNET = "10.20.0.0/24"
OPERATOR = "192.168.0.0/16"


def _load_hooks():
    spec = importlib.util.spec_from_file_location("d5_adguard_hooks", APP_DIR / "hooks.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hooks = _load_hooks()


class FakeDocker:
    def __init__(self, events, *, running=True, mounted=False, start_error=None):
        self.events, self.running, self.mounted = events, running, mounted
        self.start_error = start_error

    def inspect(self, name):
        mounts = [{"Destination": "/opt/adguardhome/conf"}] + (
            [{"Destination": "/opt/certs"}] if self.mounted else []
        )
        return {"State": {"Running": self.running}, "Mounts": mounts}

    def stop(self, name):
        self.events.append(("stop", name))
        self.running = False

    def start(self, name):
        self.events.append(("start", name))
        if self.start_error:
            raise self.start_error
        self.running = True


class FakeFiles:
    def __init__(self, files, events, *, write_error=None):
        self.files, self.events = files, events
        self.write_error = write_error

    def read(self, root, rel):
        return self.files.get(rel)

    def write(self, root, rel, data, **_kw):
        self.events.append(("write", rel))
        if self.write_error:
            raise self.write_error
        self.files[rel] = data.encode() if isinstance(data, str) else data


class FakeHttp:
    def __init__(self, files, events, *, force_status=None):
        self.files, self.events, self.force_status = files, events, force_status

    def get(self, path):
        self.events.append(("GET", path))
        return Response(302, {}, b"")

    def post(self, path, json=None, data=None, headers=None, auth=False):
        self.events.append(("POST", path))
        if path != hooks.DOH_PATH:
            return Response(200, {}, b"")
        if self.force_status is not None:
            return Response(self.force_status, {}, b"")
        conf = yaml_load(self.files[hooks.CONF].decode())
        on = (conf.get("http") or {}).get("doh", {}).get("insecure_enabled") is True
        return Response(200 if on else 404, {}, b"")


def make_ctx(conf, *, running=True, subnets=(SUBNET,), exposure="domain", mounted=False,
             write_error=None, force_status=None):  # fmt: skip
    events, files = [], {} if conf is None else {hooks.CONF: conf.encode()}
    logs, progress = [], []
    ctx = SimpleNamespace(
        app=SimpleNamespace(id="adguard", exposure=exposure, options={}, host="adguard.example.com"),
        settings=SimpleNamespace(domain="example.com", subnets=tuple(subnets)),
        http=FakeHttp(files, events, force_status=force_status),
        docker=FakeDocker(events, running=running, mounted=mounted),
        files=FakeFiles(files, events, write_error=write_error),
        activity=SimpleNamespace(log=lambda action, detail: logs.append((action, detail))),
        progress=progress.append,
        secrets=SimpleNamespace(
            get=lambda name: SimpleNamespace(reveal=lambda: PASSWORD), kept=lambda name: False
        ),
        remember=lambda v: None,
        scrub=lambda text: text.replace(PASSWORD, "<redacted>"),
    )
    ctx.logs, ctx.lines, ctx.events, ctx.files_map = logs, progress, events, files
    return ctx


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(formats, "_sleep", lambda s: None)


def conf_of(ctx):
    return yaml_load(ctx.files_map[hooks.CONF].decode())


def test_configure_applies_insecure_enabled_on_the_management_path():
    # an adopted host keeps insecure_enabled false; the management (configure) path must turn it on
    ctx = make_ctx("http:\n  doh:\n    insecure_enabled: false\n")
    hooks.configure(ctx)
    new = conf_of(ctx)
    assert new["http"]["doh"]["insecure_enabled"] is True
    assert new["dns"]["trusted_proxies"] == [SUBNET]
    assert ("stop", "cs-adguard") in ctx.events and ("start", "cs-adguard") in ctx.events
    action, detail = ctx.logs[-1]
    assert action == hooks.DOH
    assert detail["insecure_enabled"] is True and detail["doh_answers"] is True


def test_trusted_proxies_keeps_the_operators_own_entries():
    ctx = make_ctx(
        f"http:\n  doh:\n    insecure_enabled: true\ndns:\n  trusted_proxies:\n    - {OPERATOR}\n"
    )
    hooks.configure(ctx)
    assert conf_of(ctx)["dns"]["trusted_proxies"] == [OPERATOR, SUBNET]


def test_unrelated_top_level_keys_survive_the_rewrite():
    ctx = make_ctx(
        "http:\n  doh:\n    insecure_enabled: false\n"
        "users:\n  - name: admin\n    password: hash\n"
        "filtering:\n  protection_enabled: true\n"
    )
    hooks.configure(ctx)
    new = conf_of(ctx)
    assert new["users"] == [{"name": "admin", "password": "hash"}]
    assert new["filtering"] == {"protection_enabled": True}
    assert new["dns"]["trusted_proxies"] == [SUBNET]


def test_no_dns_block_is_created_when_there_are_no_subnets():
    ctx = make_ctx("http:\n  doh:\n    insecure_enabled: false\n", subnets=())
    hooks.configure(ctx)
    new = conf_of(ctx)
    assert new["http"]["doh"]["insecure_enabled"] is True
    assert "dns" not in new  # nothing to trust, so the block is left absent rather than created empty


def test_a_matching_config_is_not_rewritten_but_is_still_probed():
    ctx = make_ctx(
        f"http:\n  doh:\n    insecure_enabled: true\ndns:\n  trusted_proxies:\n    - {SUBNET}\n"
    )
    hooks.configure(ctx)
    assert ("stop", "cs-adguard") not in ctx.events
    assert ("write", hooks.CONF) not in ctx.events
    assert ("POST", hooks.DOH_PATH) in ctx.events
    assert ctx.logs[-1] == (hooks.DOH, {"insecure_enabled": True, "doh_answers": True, "probe_status": 200})


def test_a_stopped_adguard_is_rewritten_but_not_started_and_not_probed():
    ctx = make_ctx("http:\n  doh:\n    insecure_enabled: false\n", running=False)
    hooks.configure(ctx)
    assert conf_of(ctx)["http"]["doh"]["insecure_enabled"] is True
    assert ("start", "cs-adguard") not in ctx.events
    assert ("POST", hooks.DOH_PATH) not in ctx.events
    assert ctx.logs[-1][1]["insecure_enabled"] is True and ctx.logs[-1][1]["doh_answers"] is None


def test_a_non_domain_app_is_left_alone():
    ctx = make_ctx("http:\n  doh:\n    insecure_enabled: false\n", exposure="internal")
    hooks.configure(ctx)
    assert ctx.events == [] and ctx.logs == []


def test_a_write_failure_is_recorded_and_never_raised():
    ctx = make_ctx("http:\n  doh:\n    insecure_enabled: false\n", write_error=OSError("disk full"))
    hooks.configure(ctx)  # never raises
    action, detail = ctx.logs[-1]
    assert action == hooks.DOH and detail["insecure_enabled"] is None and "disk full" in detail["error"]
    assert ("start", "cs-adguard") in ctx.events  # the failed write did not leave DNS stopped


def test_post_install_also_sets_trusted_proxies():
    ctx = make_ctx("http:\n  doh:\n    insecure_enabled: false\n")
    hooks._enable_plain_doh(ctx)
    new = conf_of(ctx)
    assert new["http"]["doh"]["insecure_enabled"] is True and new["dns"]["trusted_proxies"] == [SUBNET]
    assert ("stop", "cs-adguard") in ctx.events


def _probe_ctx(status=None, *, error=None):
    def post(path, **_kw):
        assert path == hooks.DOH_PATH
        if error:
            raise error
        return Response(status, {}, b"")

    return SimpleNamespace(http=SimpleNamespace(post=post))


def test_probe_passes_when_doh_answers():
    assert hooks._doh_probe(_probe_ctx(200)) == (True, 200)


def test_probe_fails_with_404_when_doh_is_off():
    assert hooks._doh_probe(_probe_ctx(404)) == (False, 404)


def test_probe_reports_no_answer_when_adguard_does_not_respond():
    assert hooks._doh_probe(_probe_ctx(error=ConnectionRefusedError())) == (False, None)
