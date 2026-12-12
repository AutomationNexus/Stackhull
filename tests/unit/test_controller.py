import importlib
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import docker.errors
import pytest
import requests.exceptions

from stackhull.core import redaction
from stackhull.docker.controller import (
    MANAGED_LABEL,
    Docker,
    DockerError,
    TIMEOUT_PULL,
    DockerUnavailable,
    ProjectName,
    RestartNotObserved,
    UnmanagedRefused,
)

PIN = "busybox@sha256:" + "b" * 64
MANAGED = {MANAGED_LABEL: "true"}


@pytest.fixture(autouse=True)
def _clean():
    redaction.reset()
    yield
    redaction.reset()


class StubContainer:
    def __init__(self, name, labels, env=None, freeze=False):
        self.name, self.id, self.labels, self.status = name, "id-" + name, labels, "running"
        self.freeze = freeze
        self.clock = 0
        self.removed = False
        self.calls = []
        self.attrs = {
            "State": {"Status": "running", "StartedAt": "t0"},
            "Config": {"Image": "img", "Labels": labels, "Env": env or []},
        }

    def reload(self):
        pass

    def start(self):
        self.calls.append("start")

    def stop(self, timeout):
        self.calls.append(("stop", timeout))

    def restart(self, timeout):
        self.calls.append(("restart", timeout))
        if not self.freeze:
            self.clock += 1
            self.attrs["State"]["StartedAt"] = f"t{self.clock}"

    def exec_run(self, cmd, **kwargs):
        self.calls.append(("exec", cmd, kwargs))
        return 0, (b"out", b"err")

    def logs(self, **kwargs):
        self.calls.append(("logs", kwargs))
        return b"a\nb\n"

    def remove(self, force=False):
        self.removed = force


class OneshotContainer(StubContainer):
    def __init__(self, wait_exc=None):
        super().__init__("oneshot", MANAGED)
        self.wait_exc = wait_exc

    def wait(self, timeout):
        if self.wait_exc:
            raise self.wait_exc
        return {"StatusCode": 0}

    def logs(self, stdout=True, stderr=True):
        return b"to-stdout" if stdout else b"x" * 5000 + b"tail-end"


class StubStream:
    """What ``api.exec_start(stream=True, demux=True)`` returns: an iterator of pairs, with ``close()``."""

    def __init__(self, chunks, on_next=None):
        self._it = iter(chunks)
        self._on_next = on_next
        self.closed = False
        self.close_calls = 0
        self.consumed = 0

    def __iter__(self):
        return self

    def __next__(self):
        if self._on_next:
            self._on_next()
        item = next(self._it)
        self.consumed += 1
        return item

    def close(self):
        self.closed = True
        self.close_calls += 1


class BlockingStream:
    """A silent command: ``__next__`` blocks until ``close()``, then ends quietly or raises ``exc``.

    The wait is capped at 3 s so that code that never closes the stream fails the test instead of hanging it.
    """

    def __init__(self, exc=None):
        self._closed = threading.Event()
        self._exc = exc
        self.close_calls = 0

    def __iter__(self):
        return self

    def __next__(self):
        self._closed.wait(3)
        if self._exc is not None and self._closed.is_set():
            raise self._exc
        raise StopIteration

    def close(self):
        self.close_calls += 1
        self._closed.set()


class StubApi:
    def __init__(self):
        self.chunks = []
        self.exit_code = 0
        self.on_next = None
        self.create_calls = []
        self.stream = None
        self.create_exc = None
        self.custom_stream = None

    def exec_create(self, container_id, cmd, **kwargs):
        if self.create_exc:
            raise self.create_exc
        self.create_calls.append((container_id, cmd, kwargs))
        return {"Id": "exec-1"}

    def exec_start(self, exec_id, stream=False, demux=False, **kwargs):
        assert (exec_id, stream, demux) == ("exec-1", True, True)
        self.stream = self.custom_stream or StubStream(self.chunks, self.on_next)
        return self.stream

    def exec_inspect(self, exec_id):
        return {"ExitCode": self.exit_code, "Running": False}


class StubNetwork:
    def __init__(self, name, labels):
        self.name, self.removed = name, False
        self.attrs = {"Name": name, "Labels": labels, "EnableIPv6": True}

    def remove(self):
        self.removed = True


class StubVolume:
    def __init__(self, name, labels):
        self.name, self.removed = name, False
        self.attrs = {"Name": name, "Labels": labels}

    def remove(self):
        self.removed = True


class StubClient:
    def __init__(self):
        self._containers, self._networks, self.created, self.ran = {}, {}, [], []
        self.list_filters: list[dict] = []
        self._volumes = {}
        outer = self

        class Containers:
            def get(self, name):
                if name not in outer._containers:
                    raise docker.errors.NotFound("gone")
                return outer._containers[name]

            def list(self, all=True, filters=None):
                outer.list_filters.append(filters)
                return list(outer._containers.values())

            def create(self, image, **kwargs):
                outer.created.append((image, kwargs))
                return outer.oneshot

            def run(self, image, **kwargs):
                outer.ran.append((image, kwargs))

        class Networks:
            def get(self, name):
                if name not in outer._networks:
                    raise docker.errors.NotFound("gone")
                return outer._networks[name]

            def list(self):
                return list(outer._networks.values())

            def create(self, name, **kwargs):
                outer.net_kwargs = kwargs
                outer._networks[name] = StubNetwork(name, kwargs["labels"])
                return {"Id": "create-response"}

        class Volumes:
            def get(self, name):
                if name not in outer._volumes:
                    raise docker.errors.NotFound("gone")
                return outer._volumes[name]

        self.containers, self.networks, self.volumes = Containers(), Networks(), Volumes()
        self.oneshot = OneshotContainer()
        self.api = StubApi()

    def add(self, c):
        self._containers[c.name] = c
        return c

    def info(self):
        return {
            "OperatingSystem": "Debian",
            "SecurityOptions": ["name=seccomp"],
            "CgroupVersion": "2",
            "CgroupDriver": "systemd",
            "DockerRootDir": "/var/lib/docker",
            "ServerVersion": "28.1.1",
            "Name": "secret-hostname",
            "ID": "daemon-id",
            "HttpProxy": "http://user:pw@proxy",
            "HttpsProxy": "http://user:pw@proxy",
        }

    def version(self):
        return {"Version": "28.1.1", "ApiVersion": "1.50", "Components": [{"Name": "Engine"}]}

    def ping(self):
        return True

    def events(self, **kwargs):
        self.event_kwargs = kwargs
        return iter([{"Action": "start"}])


@pytest.fixture
def client():
    return StubClient()


@pytest.fixture
def docker_(client):
    return Docker(client=client)


@pytest.mark.docker
def test_real_daemon_answers_ping():
    assert Docker(timeout=3).ping()


def test_import_needs_no_sdk(monkeypatch):
    monkeypatch.setitem(sys.modules, "docker", None)
    monkeypatch.delitem(sys.modules, "stackhull.docker.controller", raising=False)
    mod = importlib.import_module("stackhull.docker.controller")
    assert mod.Docker is not None
    with pytest.raises(ImportError):
        Docker()._sdk()


def test_ping_never_raises():
    class Boom:
        def ping(self):
            raise RuntimeError("down")

    assert Docker(client=Boom()).ping() is False


def test_unreachable_daemon_message_is_fixed():
    class Boom:
        def info(self):
            raise requests.exceptions.ConnectionError("http://user:pw@leak")

    with pytest.raises(DockerUnavailable) as err:
        Docker(client=Boom()).info()
    assert "leak" not in str(err.value)


def test_version_without_cli(client, tmp_path):
    d = Docker(client=client, docker_bin=str(tmp_path / "docker"))
    ver = d.version()
    assert (ver.engine, ver.api, ver.components) == ("28.1.1", "1.50", ("Engine",))


def test_info_drops_identity(docker_):
    info = docker_.info()
    assert info.server_version == "28.1.1" and info.security_options == ("name=seccomp",)
    assert set(info.__dataclass_fields__) == {
        "operating_system",
        "security_options",
        "cgroup_version",
        "cgroup_driver",
        "docker_root_dir",
        "server_version",
    }
    text = repr(info)
    for leaked in ("secret-hostname", "daemon-id", "proxy"):
        assert leaked not in text


def test_inspect_strips_env_by_default(client, docker_):
    client.add(StubContainer("web", MANAGED, env=["TOKEN=abc"]))
    assert "Env" not in docker_.inspect_container("web")["Config"]
    assert docker_.inspect_container("web", include_env=True)["Config"]["Env"] == ["TOKEN=abc"]
    assert client._containers["web"].attrs["Config"]["Env"] == ["TOKEN=abc"]
    assert docker_.inspect_container("missing") is None


def test_list_containers(client, docker_):
    client.add(StubContainer("web", MANAGED))
    (row,) = docker_.list_containers({MANAGED_LABEL: "true"})
    assert row.name == "web" and row.started_at == "t0"
    # ours first, then the predecessor-namespace twins (an adopted container's labels are immutable)
    assert client.list_filters == [{"label": ["io.stackhull.managed=true"]},
                                   {"label": ["io.cognitivesystems.managed=true"]}]  # fmt: skip


def test_actions_refuse_unmanaged(client, docker_):
    client.add(StubContainer("v1", {"com.docker.compose.project": "x"}))
    for call in (
        lambda: docker_.start_container("v1"),
        lambda: docker_.stop_container("v1"),
        lambda: docker_.restart_container("v1"),
        lambda: docker_.exec("v1", ["true"]),
    ):
        with pytest.raises(UnmanagedRefused):
            call()
    assert client._containers["v1"].calls == []


def test_missing_container_is_docker_error(docker_):
    with pytest.raises(DockerError) as err:
        docker_.restart_container("nope")
    assert err.value.status == 404


def test_restart_observed(client, docker_):
    client.add(StubContainer("web", MANAGED))
    res = docker_.restart_container("web", timeout=5)
    assert (res.started_before, res.started_after) == ("t0", "t1")
    assert ("restart", 5) in client._containers["web"].calls


def test_restart_not_observed(client, docker_):
    client.add(StubContainer("web", MANAGED, freeze=True))
    with pytest.raises(RestartNotObserved):
        docker_.restart_container("web")


CAP = 1024 * 1024


def test_exec_caps_and_passes_env(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"out", None), (None, b"err")]
    res = docker_.exec("web", ["echo", "x"], user="1000", env={"K": "v"}, workdir="/w")
    assert (res.exit_code, res.stdout, res.stderr, res.truncated) == (0, "out", "err", False)
    cid, cmd, kw = client.api.create_calls[0]
    assert cid == "id-web" and cmd == ["echo", "x"]
    assert kw == {"user": "1000", "environment": {"K": "v"}, "workdir": "/w"}
    assert client.api.stream.closed


def test_exec_output_capped(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"x" * 65536, None)] * 32  # 2 MiB
    res = docker_.exec("web", ["cat"])
    assert len(res.stdout) == CAP and res.stderr == "" and res.truncated is True


def test_exec_memory_bounded_and_stream_drained(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"x" * 65536, None) for _ in range(128)]  # 8 MiB
    res = docker_.exec("web", ["cat"])
    assert len(res.stdout) == CAP
    assert client.api.stream.consumed == 128  # read to the end, not abandoned
    assert client.api.stream.closed


def _patch_clock(monkeypatch, now, **extra):
    """Patch the clock ``Docker.exec`` reads, through the class's own globals.

    By name would be fragile: ``test_import_needs_no_sdk`` reloads the module, and a later import can bind a
    different module object than the one the fixture's ``Docker`` class was defined in.
    """
    monkeypatch.setitem(Docker.exec.__globals__, "time", SimpleNamespace(monotonic=lambda: now[0], **extra))


def test_exec_deadline_covers_exec_inspect(client, docker_, monkeypatch):
    client.add(StubContainer("web", MANAGED))
    now = [0.0]
    _patch_clock(monkeypatch, now)
    client.api.chunks = [(b"ok", None)]
    real_inspect = client.api.exec_inspect

    def slow_inspect(exec_id):
        now[0] += 2.5  # a slow daemon: the deadline passes while inspecting
        return real_inspect(exec_id)

    client.api.exec_inspect = slow_inspect
    with pytest.raises(DockerError) as ei:
        docker_.exec("web", ["x"], timeout=1)
    assert ei.value.status == 408 and "timed out after 1s" in str(ei.value)


def test_exec_truncated_flag_only_over_cap(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"x" * CAP, None)]
    assert docker_.exec("web", ["cat"]).truncated is False
    client.api.chunks = [(b"x" * CAP, None), (b"y", None)]
    assert docker_.exec("web", ["cat"]).truncated is True


def test_exec_timeout_closes_stream_and_leaves_no_thread(client, docker_, monkeypatch):
    import itertools
    import threading

    client.add(StubContainer("web", MANAGED))
    now = [0.0]

    def tick():
        now[0] += 10.0

    _patch_clock(monkeypatch, now)
    client.api.chunks = itertools.repeat((b"x", None))  # never ends
    client.api.on_next = tick
    before = set(threading.enumerate())
    with pytest.raises(DockerError) as ei:
        docker_.exec("web", ["sleep", "99"], timeout=25)
    assert ei.value.status == 408 and "exec of 'sleep' timed out after 25s" in str(ei.value)
    assert client.api.stream.closed
    assert set(threading.enumerate()) <= before


@pytest.mark.parametrize("exc", [None, OSError("socket closed")], ids=["ends-quietly", "raises-oserror"])
def test_exec_silent_hang_is_cut_by_the_watchdog(client, docker_, exc, monkeypatch):
    client.add(StubContainer("web", MANAGED))
    stream = client.api.custom_stream = BlockingStream(exc)
    threads_before = threading.active_count()
    # Injected clock (as the sibling timeout test), so the watchdog's 0.2 s wait is the only real time spent;
    # BlockingStream gives up after 3 s, so an unfixed exec ends quietly and fails the 408 assertion.
    _patch_clock(monkeypatch, [0.0])
    with pytest.raises(DockerError) as ei:
        docker_.exec("web", ["sleep", "99"], timeout=0.2)
    assert ei.value.status == 408 and "exec of 'sleep' timed out after 0.2s" in str(ei.value)
    assert stream.close_calls >= 1
    assert threading.active_count() == threads_before


def test_exec_normal_completion_cancels_the_watchdog(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"ok", None)]
    threads_before = threading.active_count()
    res = docker_.exec("web", ["x"], timeout=30)
    assert res.stdout == "ok" and res.exit_code == 0
    assert client.api.stream.close_calls == 1  # the calling thread's own close; the watchdog never fired
    assert threading.active_count() == threads_before


def test_exec_read_error_before_deadline_keeps_error_mapping(client, docker_):
    client.add(StubContainer("web", MANAGED))

    def boom():
        raise OSError("reset by peer")

    client.api.chunks = [(b"x", None)]
    client.api.on_next = boom
    threads_before = threading.active_count()
    with pytest.raises(DockerUnavailable):
        docker_.exec("web", ["x"], timeout=30)
    assert client.api.stream is None or client.api.stream.close_calls == 1
    assert threading.active_count() == threads_before


def test_exec_split_streams_survive_truncation(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"o" * 65536, b"e") for _ in range(20)]
    res = docker_.exec("web", ["x"])
    assert len(res.stdout) == CAP and res.stderr == "e" * 20 and res.truncated is True


def test_exec_drains_after_one_stream_is_full(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"o" * CAP, None), (b"more", None), (None, b"late-err"), (b"o", b"x")]
    res = docker_.exec("web", ["x"])
    assert res.stderr == "late-errx" and len(res.stdout) == CAP
    assert client.api.stream.consumed == 4


def test_exec_exit_code_from_inspect(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.exit_code = 3
    assert docker_.exec("web", ["x"]).exit_code == 3
    client.api.exit_code = None
    assert docker_.exec("web", ["x"]).exit_code == -1


def test_exec_multibyte_split_at_cap_is_replaced(client, docker_):
    client.add(StubContainer("web", MANAGED))
    client.api.chunks = [(b"a" * (CAP - 1) + "é".encode(), None)]  # 2-byte char straddles the cap
    res = docker_.exec("web", ["x"])
    assert res.stdout == "a" * (CAP - 1) + "�" and res.truncated is True


def test_exec_error_mapping(client, docker_):
    with pytest.raises(UnmanagedRefused):
        client.add(StubContainer("other", {}))
        docker_.exec("other", ["x"])
    client.add(StubContainer("web", MANAGED))
    client.api.create_exc = docker.errors.APIError("no", response=SimpleNamespace(status_code=409), explanation="busy")
    with pytest.raises(DockerError) as ei:
        docker_.exec("web", ["x"])
    assert ei.value.status == 409
    client.api.create_exc = requests.exceptions.ConnectionError("down")
    with pytest.raises(DockerUnavailable):
        docker_.exec("web", ["x"])


def test_logs_pass_window_to_sdk(client, docker_):
    c = client.add(StubContainer("web", MANAGED))
    assert docker_.logs("web", tail=10, since=100, until=200) == ["a", "b"]
    (_, kw) = c.calls[0]
    assert (kw["tail"], kw["since"], kw["until"]) == (10, 100, 200)


def test_log_stream_passes_since_only_when_set(client, docker_):
    c = client.add(StubContainer("web", MANAGED))
    for since in (1700000000, None):
        docker_.log_stream("web", tail=5, since=since).close()
    seen = [kw["since"] for name, kw in c.calls if name == "logs"]
    assert seen[0] == 1700000000 and seen[-1] is None


def test_events_default_filter(client, docker_):
    assert list(docker_.events(until=5)) == [{"Action": "start"}]
    assert client.event_kwargs["filters"] == {"label": [f"{MANAGED_LABEL}=true"]}
    assert client.event_kwargs["until"] == 5 and client.event_kwargs["decode"] is True


def test_network_remove_refuses_unmanaged(client, docker_):
    client.networks.create("stackhull", labels={"com.docker.compose.project": "x"})
    with pytest.raises(UnmanagedRefused):
        docker_.network_remove("stackhull")
    assert not client._networks["stackhull"].removed


def test_network_remove_managed_and_missing(client, docker_):
    client.networks.create("cs-net", labels=MANAGED)
    docker_.network_remove("cs-net")
    assert client._networks["cs-net"].removed
    docker_.network_remove("absent")


def test_volume_remove_takes_only_the_socket_proxy_volume_of_its_own_project(client, docker_):
    """``compose down`` keeps ``cs-<app>-dockerapi``; this removes that one volume, by exact name."""
    client._volumes["cs-web-dockerapi"] = StubVolume("cs-web-dockerapi", {"com.docker.compose.project": "cs-web"})
    assert docker_.volume_remove("cs-web-dockerapi") is True
    assert client._volumes["cs-web-dockerapi"].removed
    del client._volumes["cs-web-dockerapi"]
    assert docker_.volume_remove("cs-web-dockerapi") is False  # missing is not an error


@pytest.mark.parametrize("name", ["data", "cs-web", "cs-web-data", "cs-web-dockerapi-x", "dockerapi", "cs--dockerapi",
                                  "cs-Web-dockerapi", "x-cs-web-dockerapi", "cs-web-dockerapi\n", ""])
def test_volume_remove_refuses_any_other_name_before_the_daemon_is_asked(client, docker_, name):
    client._volumes[name] = StubVolume(name, {"com.docker.compose.project": "cs-web"})
    with pytest.raises(ValueError):
        docker_.volume_remove(name)
    assert not client._volumes[name].removed


def test_volume_remove_refuses_a_volume_another_project_made(client, docker_):
    for labels in ({}, {"com.docker.compose.project": "cs-other"}, {"com.docker.compose.project": "stackhull"}):
        client._volumes["cs-web-dockerapi"] = StubVolume("cs-web-dockerapi", labels)
        with pytest.raises(UnmanagedRefused):
            docker_.volume_remove("cs-web-dockerapi")
        assert not client._volumes["cs-web-dockerapi"].removed


def test_compose_down_still_keeps_volumes_unless_asked(docker_, monkeypatch):
    """Callers rely on this: the app's remove never passes ``--volumes`` (an image's anonymous volumes stay)."""
    calls = []
    monkeypatch.setattr(docker_, "_compose", lambda project, stack_dir, args, **kw: calls.append(args))
    docker_.compose_down(ProjectName.for_app("web"), Path("/x"))
    docker_.compose_down(ProjectName.for_app("web"), Path("/x"), volumes=True)
    assert calls == [["down", "--remove-orphans"], ["down", "--remove-orphans", "--volumes"]]


def test_network_create_returns_inspect(client, docker_):
    res = docker_.network_create(
        "cs-net",
        driver="bridge",
        enable_ipv6=True,
        ipam=[{"subnet": "172.30.0.0/24", "gateway": "172.30.0.1", "ip_range": "172.30.0.0/25"}],
        labels=MANAGED,
        options={"com.docker.network.bridge.name": "br-cs"},
    )
    assert res["Name"] == "cs-net" and "Id" not in res
    assert client.net_kwargs["enable_ipv6"] is True
    pool = client.net_kwargs["ipam"]["Config"][0]
    assert pool["Subnet"] == "172.30.0.0/24" and pool["IPRange"] == "172.30.0.0/25"
    assert docker_.network_inspect("absent") is None


def test_network_subnets_lists_every_networks_pools(client, docker_):
    client.networks.create("none", labels={})
    client.networks.create("a", labels={})
    client.networks.create("b", labels={})
    client._networks["a"].attrs["IPAM"] = {"Config": [{"Subnet": "10.1.0.0/24"}, {"Gateway": "x"}]}
    client._networks["b"].attrs["IPAM"] = {"Config": [{"Subnet": "fd00::/64"}]}
    assert sorted(docker_.network_subnets()) == ["10.1.0.0/24", "fd00::/64"]


def test_oneshot_hardening(client, docker_):
    res = docker_.run_oneshot(PIN, ["true"], network="cs-net", labels={"x": "y"}, timeout=5)
    (image, kw) = client.created[0]
    assert image == PIN
    assert kw["read_only"] is True and kw["cap_drop"] == ["ALL"]
    assert kw["security_opt"] == ["no-new-privileges"] and kw["user"] == "65534:65534"
    assert kw["labels"] == {"x": "y", MANAGED_LABEL: "true"} and kw["network"] == "cs-net"
    assert res.exit_code == 0 and res.stdout == "to-stdout" and not res.timed_out
    assert len(res.stderr_tail.encode()) == 4096 and res.stderr_tail.endswith("tail-end")
    assert client.oneshot.removed is True


class _PullClient(StubClient):
    """create() raises ImageNotFound for the first ``misses`` calls."""

    def __init__(self, misses):
        super().__init__()
        self.misses = misses
        real = self.containers.create

        def create(image, **kwargs):
            if self.misses > 0:
                self.misses -= 1
                self.created.append((image, "miss"))
                raise docker.errors.ImageNotFound(
                    "no such image",
                    response=SimpleNamespace(status_code=404, url="/create", reason="Not Found"),
                    explanation="No such image",
                )
            return real(image, **kwargs)

        self.containers.create = create


def _spawn_spy(monkeypatch, ok=True):
    # test_import_needs_no_sdk reloads the module; patch the one Docker was defined in
    g = Docker.run_oneshot.__globals__
    calls = []

    def fake(argv, env, timeout, on_line=None, collect=None):
        calls.append((argv, env, timeout))
        return g["ComposeResult"](ok, 0 if ok else 1, ("denied: https://u:abc@reg.example/v2",), 0.0)

    monkeypatch.setitem(g, "_spawn", fake)
    return calls


def test_oneshot_pulls_missing_image_then_retries(monkeypatch, tmp_path):
    calls = _spawn_spy(monkeypatch)
    client = _PullClient(misses=1)
    cfg = tmp_path / "cfg"
    d = Docker(client=client, docker_bin=str(tmp_path / "docker"), docker_config=cfg)
    res = d.run_oneshot(PIN, ["true"])
    assert res.exit_code == 0
    ((argv, env, timeout),) = calls
    assert argv == [str(tmp_path / "docker"), "pull", "--quiet", PIN]
    assert env["DOCKER_CONFIG"] == str(cfg)
    assert timeout == TIMEOUT_PULL
    assert [c[1] for c in client.created[:1]] == ["miss"] and len(client.created) == 2
    assert client.oneshot.removed is True


def test_oneshot_present_image_is_not_pulled(monkeypatch, tmp_path):
    calls = _spawn_spy(monkeypatch)
    d = Docker(client=_PullClient(misses=0), docker_bin=str(tmp_path / "docker"))
    assert d.run_oneshot(PIN, ["true"]).exit_code == 0
    assert calls == []


def test_oneshot_pull_failure_raises_without_second_create(monkeypatch, tmp_path):
    _spawn_spy(monkeypatch, ok=False)
    client = _PullClient(misses=1)
    d = Docker(client=client, docker_bin=str(tmp_path / "docker"))
    with pytest.raises(DockerError) as err:
        d.run_oneshot(PIN, ["true"])
    assert err.value.status is None and "abc" not in err.value.explanation
    assert len(client.created) == 1


def test_oneshot_image_still_missing_after_pull_does_not_loop(monkeypatch, tmp_path):
    calls = _spawn_spy(monkeypatch)
    client = _PullClient(misses=5)
    d = Docker(client=client, docker_bin=str(tmp_path / "docker"))
    with pytest.raises(DockerError) as err:
        d.run_oneshot(PIN, ["true"])
    assert err.value.status == 404
    assert len(calls) == 1 and len(client.created) == 2


def test_oneshot_timeout_force_removes(client, docker_):
    client.oneshot.wait_exc = requests.exceptions.ReadTimeout("slow")
    res = docker_.run_oneshot(PIN, ["sleep", "99"], timeout=1)
    assert res.timed_out and res.exit_code is None
    assert client.oneshot.removed is True


def test_oneshot_rejects_tag_only_ref(client, docker_):
    for bad in ("busybox:1.36", "busybox:latest", "busybox"):
        with pytest.raises(ValueError):
            docker_.run_oneshot(bad, ["true"])
    assert client.created == []


def test_api_error_explanation_is_redacted_and_truncated(client, docker_):
    redaction.register_secret_value("registry-secret-9")

    def boom(name):
        raise docker.errors.APIError(
            "x", explanation="denied for registry-secret-9 " + "z" * 900
        )

    client.containers.get = boom
    with pytest.raises(DockerError) as err:
        docker_.start_container("web")
    assert "registry-secret-9" not in str(err.value) and "****" in err.value.explanation
    assert len(err.value.explanation) <= 500


def test_start_helper_passes_a_user_only_when_given(client, docker_):
    docker_.start_helper("cs-h", "example.com/img@sha256:" + "a" * 64, env={"K": "v"})
    docker_.start_helper("cs-h2", "example.com/img@sha256:" + "a" * 64, user="2000:2000")
    (_i, first), (_j, second) = client.ran
    assert "user" not in first and second["user"] == "2000:2000"
    assert "group_add" not in first and "group_add" not in second
    assert second["cap_drop"] == ["ALL"] and second["read_only"] is True


def test_start_helper_passes_supplementary_groups_when_given(client, docker_):
    docker_.start_helper("cs-h", "example.com/img@sha256:" + "a" * 64, group_add=["911"])
    ((_i, kw),) = client.ran
    assert kw["group_add"] == ["911"]


def test_list_containers_reports_the_healthcheck_status(client, docker_):
    ok = StubContainer("ok", MANAGED)
    sick = StubContainer("sick", MANAGED)
    sick.attrs["State"]["Health"] = {"Status": "unhealthy"}
    client.add(ok)
    client.add(sick)
    got = {c.name: c.health for c in docker_.list_containers({MANAGED_LABEL: "true"})}
    assert got == {"ok": None, "sick": "unhealthy"}
