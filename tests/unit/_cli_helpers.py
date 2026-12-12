"""Builders for the CLI tests: a real ``open_runtime`` over fakes."""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from types import SimpleNamespace

from _lifecycle_helpers import ProbeDocker, write_app

from stackhull.apps.registry import Registry
from stackhull.core.runtime import BootstrapConfig, open_runtime


class CliHost:
    """A host probe with one static IPv6 uplink and every command succeeding."""

    def __init__(self, uid=0, runs=None):
        self.uid, self.ran, self.written = uid, [], {}
        self.runs = {("uname", "-m"): (0, "x86_64\n"),
                     ("uname", "-r"): (0, "6.1.0\n"), **(runs or {})}
        self.files = {}

    def read_text(self, path):
        return self.files.get(path)

    def ip_json(self, *args):
        if "addr" in args:
            return []
        return [{"dst": "default", "dev": "eth0", "protocol": "static"}]

    def geteuid(self):
        return self.uid

    def write_text(self, path, text, mode=0o644):
        self.written[path] = (text, mode)

    def run(self, argv):
        self.ran.append(list(argv))
        return self.runs.get(tuple(argv), (0, ""))

    def tcp_open(self, host, port):
        return False

    @contextmanager
    def listen(self, host, port):
        yield True


def stub_images():
    """Return an image resolver that hashes ``image:tag``."""
    return SimpleNamespace(
        resolve=lambda image, tag: SimpleNamespace(
            digest="sha256:" + hashlib.sha256(f"{image}:{tag}".encode()).hexdigest()
        )
    )


def build_runtime(state_dir, tmp_path, *, apps=None, docker=None, host=None):
    """Open a real runtime on ``state_dir`` with fixture apps, a fake daemon and a fake host."""
    root = tmp_path / "apps"
    root.mkdir(exist_ok=True)
    for app_id, kw in (apps or {}).items():
        write_app(root, app_id, **kw)
    return open_runtime(
        bootstrap=BootstrapConfig(port=8800, state_dir=state_dir.root),
        docker=docker or ProbeDocker(), registry=Registry.load(root), images=stub_images(),
        host=host or CliHost(),
    )  # fmt: skip


def configure(rt):
    """Persist the shared test settings and create the default network on the fake daemon."""
    from _render_helpers import SETTINGS

    for group, patch in SETTINGS.items():
        rt.store.update(group, patch, actor="operator")
    net = rt.settings.network
    rt.docker.network_create(net.name, driver="bridge", enable_ipv6=False, ipam=[], labels={})
    return rt
