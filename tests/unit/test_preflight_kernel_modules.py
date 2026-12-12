"""WP-29a: ``preflight.kernel_modules`` fails an install before any write (ARCH section 19)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from test_manifest import make, ok

from stackhull.lifecycle import install as install_module
from stackhull.lifecycle.redeploy import LifecycleError


def ctx_for(*modules):
    m = ok(make(preflight={"kernel_modules": list(modules)}))
    return SimpleNamespace(runtime=SimpleNamespace(registry=SimpleNamespace(get=lambda _app: m)))


def test_the_manifest_field_defaults_to_empty_and_checks_names():
    assert ok(make()).preflight.kernel_modules == ()
    with pytest.raises(Exception):  # noqa: B017 - a path-like name is refused
        ok(make(preflight={"kernel_modules": ["../x"]}))


def test_a_loaded_module_passes(tmp_path, monkeypatch):
    (tmp_path / "wireguard").mkdir()
    monkeypatch.setattr(install_module, "SYS_MODULE_DIR", tmp_path)
    install_module._kernel_modules(ctx_for("wireguard"), ["demo"])


def test_a_missing_module_fails_with_the_modprobe_hint(tmp_path, monkeypatch):
    monkeypatch.setattr(install_module, "SYS_MODULE_DIR", tmp_path)
    with pytest.raises(LifecycleError) as exc:
        install_module._kernel_modules(ctx_for("wireguard"), ["demo"])
    msg = str(exc.value)
    assert "demo needs the kernel module wireguard" in msg and "modprobe wireguard" in msg
    assert "/etc/modules-load.d/" in msg


def test_an_app_without_modules_needs_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(install_module, "SYS_MODULE_DIR", tmp_path)
    install_module._kernel_modules(ctx_for(), ["demo"])
