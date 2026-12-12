"""``_SdkTty.hangup`` signals only a pid proven to be in its container."""

from __future__ import annotations

import pytest

from stackhull.docker.controller import _SdkTty

CID = "c0ffee" * 10 + "abcd"


class Api:
    def __init__(self, inspect):
        self.inspect, self.created, self.started = inspect, [], []

    def exec_inspect(self, exec_id):
        return self.inspect

    def exec_create(self, cid, argv, user=""):
        self.created.append((cid, argv, user))
        return {"Id": "kill1"}

    def exec_start(self, exec_id):
        self.started.append(exec_id)


def _proc(tmp_path, cgroup, nspid="NSpid:\t4242\t7"):
    d = tmp_path / "4242"
    d.mkdir()
    (d / "cgroup").write_text(cgroup, encoding="utf-8")
    (d / "status").write_text(f"Name:\tbash\n{nspid}\nPPid:\t1\n", encoding="utf-8")
    return tmp_path


def test_the_shell_gets_sighup_by_its_pid_inside_the_container(tmp_path):
    api = Api({"Running": True, "Pid": 4242, "ContainerID": CID})
    proc = _proc(tmp_path, f"0::/system.slice/docker-{CID}.scope\n")
    _SdkTty(api, "e1", object(), user="abc", proc=proc).hangup()
    assert api.created == [(CID, ["sh", "-c", 'kill -HUP "$1"', "sh", "7"], "abc")] and api.started == ["kill1"]


@pytest.mark.parametrize(
    "inspect, cgroup, nspid",
    [
        ({"Running": False, "Pid": 4242, "ContainerID": CID}, f"0::/docker-{CID}.scope", "NSpid:\t4242\t7"),
        ({"Running": True, "Pid": 0, "ContainerID": CID}, f"0::/docker-{CID}.scope", "NSpid:\t4242\t7"),
        ({"Running": True, "Pid": 4242, "ContainerID": CID}, "0::/user.slice/other.scope", "NSpid:\t4242\t7"),
        ({"Running": True, "Pid": 4242, "ContainerID": CID}, f"0::/docker-{CID}.scope", "NSpid:\tx"),
        ({"Running": True, "Pid": 9999, "ContainerID": CID}, f"0::/docker-{CID}.scope", "NSpid:\t4242\t7"),
    ],
    ids=["exited", "no-pid", "pid-reused-elsewhere", "bad-nspid", "no-such-pid"],
)
def test_nothing_is_signalled_without_proof(tmp_path, inspect, cgroup, nspid):
    api = Api(inspect)
    _SdkTty(api, "e1", object(), proc=_proc(tmp_path, cgroup, nspid)).hangup()
    assert api.created == [] and api.started == []
