import io
import os
import subprocess

import pytest

from stackhull.core import redaction
from stackhull.docker import controller
from stackhull.docker.controller import (
    Docker,
    InvalidProjectName,
    ProjectName,
    V1ProjectRefused,
)


@pytest.fixture(autouse=True)
def _clean():
    redaction.reset()
    yield
    redaction.reset()


class FakePopen:
    instances = []
    output = ""
    hang = False

    def __init__(self, argv, **kwargs):
        self.argv, self.kwargs = argv, kwargs
        self.env = kwargs.get("env")
        self.stdout = io.StringIO(type(self).output)
        self.pid = 4242
        self.returncode = 0
        self._waits = 0
        type(self).instances.append(self)

    def wait(self, timeout=None):
        self._waits += 1
        if type(self).hang and self._waits == 1:
            raise subprocess.TimeoutExpired(self.argv, timeout)
        self.returncode = -15 if type(self).hang else 0
        return self.returncode


@pytest.fixture
def popen(monkeypatch):
    FakePopen.instances, FakePopen.output, FakePopen.hang = [], "", False
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    return FakePopen


@pytest.fixture
def docker(tmp_path):
    return Docker(
        "unix:///tmp/test.sock",
        docker_config=tmp_path / "dc",
        docker_bin=str(tmp_path / "docker"),
    )


PROJECT = ProjectName.for_app("heimdall")


def test_v1_project_refused():
    for value in ("cognitivesystems", "CognitiveSystems"):
        with pytest.raises(V1ProjectRefused, match="v1 Compose project"):
            ProjectName(value)
    assert issubclass(V1ProjectRefused, InvalidProjectName)


@pytest.mark.parametrize(
    "value", ["cs-", "cs-Bad", "cs-a_b", "cs-a--b", "../x", "cs-" + "a" * 33, "x-app", "cs-1a"]
)
def test_invalid_names_refused(value):
    with pytest.raises(InvalidProjectName):
        ProjectName(value)


def test_valid_names():
    assert str(ProjectName("cs-a")) == "cs-a"
    assert str(ProjectName("cs-" + "a" * 32)) == "cs-" + "a" * 32
    assert str(ProjectName("cs-my-app2")) == "cs-my-app2"


def test_plain_str_project_is_type_error(docker, popen, tmp_path):
    with pytest.raises(TypeError):
        docker._compose("cs-heimdall", tmp_path, ["ps"], timeout=1)
    assert popen.instances == []


VERBS = {
    "compose_pull": ["pull", "--quiet"],
    "compose_up": ["up", "--detach", "--remove-orphans"],
    "compose_down": ["down", "--remove-orphans"],
    "compose_restart": ["restart"],
    "compose_stop": ["stop"],
    "compose_start": ["start"],
}


@pytest.mark.parametrize("verb", VERBS)
def test_compose_argv_always_has_validated_project(verb, docker, popen, tmp_path):
    getattr(docker, verb)(PROJECT, tmp_path)
    argv = popen.instances[-1].argv
    assert argv[0] == str(tmp_path / "docker") and os.path.isabs(argv[0])
    assert argv[1:6] == ["compose", "--ansi", "never", "--project-name", "cs-heimdall"]
    assert argv[6:10] == [
        "--project-directory",
        str(tmp_path),
        "--file",
        str(tmp_path / "compose.yml"),
    ]
    assert argv[10:] == VERBS[verb]
    assert not popen.instances[-1].kwargs.get("shell")
    assert all(isinstance(a, str) for a in argv)


def test_compose_ps(docker, popen, tmp_path):
    popen.output = '{"Name": "a"}\n{"Name": "b"}\n'
    assert [r["Name"] for r in docker.compose_ps(PROJECT, tmp_path)] == ["a", "b"]
    argv = popen.instances[-1].argv
    assert argv[1:6] == ["compose", "--ansi", "never", "--project-name", "cs-heimdall"]
    assert argv[10:] == ["ps", "--all", "--format", "json"]
    popen.output = '[{"Name": "c"}]\n'
    assert docker.compose_ps(PROJECT, tmp_path) == [{"Name": "c"}]


def test_compose_ls_has_no_project(docker, popen):
    popen.output = '[{"Name": "cs-x", "Status": "running(1)", "ConfigFiles": "/a/compose.yml"}]'
    (info,) = docker.compose_ls()
    assert info.name == "cs-x" and info.config_files == "/a/compose.yml"
    assert "--project-name" not in popen.instances[-1].argv


def test_down_never_removes_volumes(docker, popen, tmp_path):
    docker.compose_down(PROJECT, tmp_path)
    assert not {"-v", "--volumes"} & set(popen.instances[-1].argv)


def test_recreate_is_a_no_deps_force_recreate_of_validated_services(docker, popen, tmp_path):  # WP-81
    docker.compose_recreate(PROJECT, tmp_path, ["web"])
    assert popen.instances[-1].argv[10:] == ["up", "--detach", "--no-deps", "--force-recreate", "web"]
    for bad in ([], ["--rm"]):  # never a whole-project recreate, never an option
        with pytest.raises(ValueError):
            docker.compose_recreate(PROJECT, tmp_path, bad)
    assert len(popen.instances) == 1


def test_restart_services_validated(docker, popen, tmp_path):
    docker.compose_restart(PROJECT, tmp_path, ["web", "db"])
    assert popen.instances[-1].argv[-3:] == ["restart", "web", "db"]
    with pytest.raises(ValueError):
        docker.compose_restart(PROJECT, tmp_path, ["--rm"])


def test_child_env_is_allowlisted(docker, popen, monkeypatch, tmp_path):
    for k, v in {
        "COMPOSE_PROJECT_NAME": "stackhull",
        "COMPOSE_FILE": "/x",
        "DOCKER_CONTEXT": "evil",
        "CS_SECRET__API_KEY": "leaky-value",
        "DOCKER_HOST": "tcp://elsewhere:2375",
        "LANG": "C.UTF-8",
        "PATH": os.environ.get("PATH", ""),
    }.items():
        monkeypatch.setenv(k, v)
    docker.compose_up(PROJECT, tmp_path)
    docker.compose_pull(PROJECT, tmp_path)
    docker.compose_down(PROJECT, tmp_path)
    up, pull, down = (p.env for p in popen.instances)
    banned = {"COMPOSE_PROJECT_NAME", "COMPOSE_FILE", "DOCKER_CONTEXT", "CS_SECRET__API_KEY"}
    for env in (up, pull, down):
        assert env["DOCKER_HOST"] == "unix:///tmp/test.sock"
        assert env["LANG"] == "C.UTF-8"
        assert not banned & set(env)
    assert up["DOCKER_CONFIG"] == pull["DOCKER_CONFIG"] == str(tmp_path / "dc")
    assert "DOCKER_CONFIG" not in down


def test_timeout_terminates_process_group(docker, popen, monkeypatch, tmp_path):
    sent = []
    monkeypatch.setattr(controller, "_signal_group", lambda proc, kill: sent.append(kill))
    popen.hang = True
    res = docker.compose_up(PROJECT, tmp_path, timeout=0.01)
    assert res.timed_out and res.exit_code is None and not res.ok
    assert sent == [False]


def test_nonzero_exit_is_not_an_exception(docker, popen, tmp_path, monkeypatch):
    monkeypatch.setattr(FakePopen, "wait", lambda self, timeout=None: 3)
    res = docker.compose_up(PROJECT, tmp_path)
    assert not res.ok and res.exit_code == 3


def test_secret_masked_in_tail_and_callback(docker, popen, tmp_path):
    redaction.register_secret_value("hunter2-secret")
    popen.output = "pulling with hunter2-secret ok\nplain\n"
    seen = []
    res = docker.compose_pull(PROJECT, tmp_path, on_line=seen.append)
    assert res.output_tail == ("pulling with **** ok", "plain")
    assert seen == list(res.output_tail)


def test_tail_keeps_last_50_lines(docker, popen, tmp_path):
    popen.output = "".join(f"l{i}\n" for i in range(80))
    res = docker.compose_up(PROJECT, tmp_path)
    assert len(res.output_tail) == 50 and res.output_tail[-1] == "l79"


def test_relative_docker_bin_refused(popen, tmp_path):
    with pytest.raises(controller.DockerUnavailable):
        Docker(docker_bin="docker").compose_up(PROJECT, tmp_path)
