"""The operator app packs: validation, trust, install/remove, registry and hooks."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import sys
import threading
import tracemalloc
import zipfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from _lifecycle_helpers import write_app

from stackhull.apps import packs
from stackhull.apps.manifest import parse_manifest
from stackhull.apps.packs import (
    TRUST,
    PackError,
    PackInfo,
    PackManifest,
    PackState,
    apply_packs,
    check_packs,
    install,
    load_packs,
    pack_digest,
    read_trust,
    remove_pack,
    unpack,
    write_trust,
)
from stackhull.apps.registry import Registry, RegistryError
from stackhull.core.checks import CheckContext
from stackhull.core.hostchecks import _rule
from stackhull.lifecycle.hooks import HookLoader, HookLoadError

UID = os.getuid() if hasattr(os, "getuid") else 0
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
HOOKS = "def pre_install(ctx):\n    return 1\n"


def pack_yaml(pack_id="demo", *, apps=("foo",), version="1.0.0", min_manager=None, extra=""):
    """Return a minimal valid ``pack.yml`` text."""
    lines = [f"id: {pack_id}", "name: Demo", f'version: "{version}"', "description: A demo pack",
             "apps: [" + ", ".join(apps) + "]"]  # fmt: skip
    if min_manager is not None:
        lines.append(f'min_manager: "{min_manager}"')
    return "\n".join(lines) + "\n" + extra


def record_trust(root: Path, pack_id: str) -> None:
    """Record the current tree digest of ``root/<pack_id>`` in the trust file."""
    write_trust(root, {**read_trust(root), pack_id: pack_digest(root / pack_id)})


def build_pack(root: Path, pack_id="demo", apps=("foo",), *, text=None, trust=True, hooks=None) -> Path:
    """Write ``root/<pack_id>`` with an ``apps/`` subtree; trust it unless ``trust`` is False."""
    root.mkdir(parents=True, exist_ok=True)
    pack = root / pack_id
    (pack / "apps").mkdir(parents=True)
    for app_id in apps:
        write_app(pack / "apps", app_id)
    for app_id, body in (hooks or {}).items():
        (pack / "apps" / app_id / "hooks.py").write_text(body, encoding="utf-8")
    (pack / "pack.yml").write_text(text if text is not None else pack_yaml(pack_id, apps=apps), encoding="utf-8")
    if trust:
        record_trust(root, pack_id)
    return pack


@pytest.fixture
def no_safety(monkeypatch):
    """Skip the POSIX ownership/mode walk so load logic also runs on Windows (the walk has its own tests)."""
    monkeypatch.setattr(packs, "_chain", lambda *args, **kwargs: None)
    monkeypatch.setattr(packs, "_tree", lambda *args, **kwargs: None)


def test_pack_manifest_validation():
    good = PackManifest.model_validate({"id": "demo", "version": "0.2.2", "apps": ["foo"]})
    assert good.id == "demo" and good.name == "" and good.min_manager is None
    bad = [
        {"id": "Bad", "version": "1", "apps": ["foo"]},
        {"id": "custom", "version": "1", "apps": ["foo"]},
        {"id": "demo", "version": "1 0", "apps": ["foo"]},
        {"id": "demo", "version": "", "apps": ["foo"]},
        {"id": "demo", "version": "1", "apps": []},
        {"id": "demo", "version": "1", "apps": ["foo", "foo"]},
        {"id": "demo", "version": "1", "apps": ["custom"]},
        {"id": "demo", "version": "1", "apps": ["foo"], "unknown": True},
    ]
    for data in bad:
        with pytest.raises(ValidationError):
            PackManifest.model_validate(data)


def test_missing_root_is_not_configured(tmp_path):
    state = load_packs(tmp_path / "absent", bundled_ids=set())
    assert state == PackState() and state.dir is None


def test_digest_is_deterministic_and_ignores_pycache(tmp_path):
    pack = build_pack(tmp_path, trust=False)
    first = pack_digest(pack)
    assert first == pack_digest(pack)
    (pack / "__pycache__").mkdir()
    (pack / "__pycache__" / "cached.pyc").write_bytes(b"x")
    assert pack_digest(pack) == first
    (pack / "apps" / "foo" / "app.yml").write_text("changed", encoding="utf-8")
    assert pack_digest(pack) != first


@POSIX
@pytest.mark.linux
def test_digest_refuses_a_symlink(tmp_path):
    pack = build_pack(tmp_path, trust=False)
    (pack / "link").symlink_to(pack / "pack.yml")
    with pytest.raises(PackError, match="symlink"):
        pack_digest(pack)


def test_trust_file_roundtrip_and_corrupt(tmp_path):
    root = tmp_path / "packs"
    root.mkdir()
    assert read_trust(root) == {}
    (root / TRUST).write_text("{not json", encoding="utf-8")
    assert read_trust(root) == {}
    write_trust(root, {"demo": "abc"})
    assert read_trust(root) == {"demo": "abc"}
    assert (root / TRUST).read_text(encoding="utf-8") == '{\n  "demo": "abc"\n}\n'


@pytest.mark.linux
def test_trust_file_is_recorded_with_mode_0600(tmp_path):
    root = tmp_path / "packs"
    root.mkdir()
    write_trust(root, {"demo": "abc"})
    assert stat.S_IMODE((root / TRUST).stat().st_mode) == 0o600


def test_untrusted_and_changed_hash_are_refused(tmp_path, no_safety):
    root = tmp_path / "packs"
    build_pack(root, trust=False)
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and state.packs == ()
    assert any("not trusted" in p and "cs pack trust demo" in p for p in state.problems)

    write_trust(root, {"demo": "0" * 64})
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and any("not trusted" in p for p in state.problems)

    record_trust(root, "demo")
    state = load_packs(root, bundled_ids=set())
    assert set(state.manifests) == {"foo"} and state.problems == ()
    assert state.packs[0].id == "demo" and state.packs[0].sha256 == pack_digest(root / "demo")


def test_pack_id_must_equal_its_directory_name(tmp_path, no_safety):
    root = tmp_path / "packs"
    build_pack(root, "demo", text=pack_yaml("other"))
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and any("must equal its directory name" in p for p in state.problems)


def test_missing_apps_dir_is_refused(tmp_path, no_safety):
    root = tmp_path / "packs"
    pack = root / "demo"
    pack.mkdir(parents=True)
    (pack / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")
    record_trust(root, "demo")
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and any("apps/ is missing" in p for p in state.problems)


def test_extra_app_dir_is_refused(tmp_path, no_safety):
    root = tmp_path / "packs"
    pack = build_pack(root, trust=False)
    (pack / "apps" / "bar").mkdir()
    record_trust(root, "demo")
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and any("bar" in p and "not declared" in p for p in state.problems)


def test_generations_are_refused(tmp_path, no_safety):
    root = tmp_path / "packs"
    pack = build_pack(root, trust=False)
    (pack / "apps" / "foo" / "app.g1.yml").write_text("id: foo\n", encoding="utf-8")
    record_trust(root, "demo")
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and any("generations" in p for p in state.problems)


def test_app_group_custom_is_refused(tmp_path, no_safety):
    root = tmp_path / "packs"
    pack = build_pack(root, trust=False)
    text = (pack / "apps" / "foo" / "app.yml").read_text(encoding="utf-8").replace("group: manage", "group: custom")
    (pack / "apps" / "foo" / "app.yml").write_text(text, encoding="utf-8")
    record_trust(root, "demo")
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and any("group custom is reserved" in p for p in state.problems)


def test_a_pack_sink_without_its_webhook_block_still_loads_with_a_warning(tmp_path, no_safety, caplog):
    root = tmp_path / "packs"
    pack = build_pack(root, trust=False)
    path = pack / "apps" / "foo" / "app.yml"
    path.write_text(path.read_text(encoding="utf-8") + "provides:\n  - {capability: webhook-sink}\n",
                    encoding="utf-8")  # fmt: skip
    record_trust(root, "demo")
    with caplog.at_level("WARNING", logger="stackhull.apps.packs"):
        state = load_packs(root, bundled_ids=set())
    assert set(state.manifests) == {"foo"} and state.problems == ()
    assert any("webhook" in rec.getMessage() for rec in caplog.records)


def test_min_manager_too_new_or_unparsable(tmp_path, no_safety, monkeypatch):
    monkeypatch.setattr(packs, "__version__", "1.0.0")
    root = tmp_path / "packs"
    build_pack(root, "demo", text=pack_yaml("demo", min_manager="2.0"))
    state = load_packs(root, bundled_ids=set())
    assert state.manifests == {} and any("newer manager" in p for p in state.problems)

    build_pack(root, "old", text=pack_yaml("old", min_manager="0.9.0"))
    state = load_packs(root, bundled_ids=set())
    assert set(state.manifests) == {"foo"}
    assert any(problem.startswith("demo:") or "demo" in problem for problem in state.problems)

    build_pack(root, "odd", text=pack_yaml("odd", min_manager="v1"))
    state = load_packs(root, bundled_ids=set())
    assert any("dotted numeric" in p for p in state.problems)


@POSIX
@pytest.mark.linux
def test_load_refuses_group_writable_tree(tmp_path):
    root = tmp_path / "packs"
    build_pack(root)
    (root / "demo" / "apps" / "foo" / "app.yml").chmod(0o666)
    state = load_packs(root, bundled_ids=set(), root_uid=UID, top=tmp_path)
    assert state.manifests == {} and any("writable" in p for p in state.problems)


@POSIX
@pytest.mark.linux
def test_load_refuses_a_symlink_in_the_tree(tmp_path):
    root = tmp_path / "packs"
    build_pack(root)
    (root / "demo" / "evil").symlink_to(tmp_path / "outside")
    state = load_packs(root, bundled_ids=set(), root_uid=UID, top=tmp_path)
    assert state.manifests == {} and any("symlink" in p for p in state.problems)


@POSIX
@pytest.mark.linux
def test_load_refuses_a_foreign_owner(tmp_path):
    root = tmp_path / "packs"
    build_pack(root)
    state = load_packs(root, bundled_ids=set(), root_uid=UID + 1, top=tmp_path)
    assert state.manifests == {} and any("not owned by root" in p for p in state.problems)


def test_app_id_colliding_with_bundled_is_refused(tmp_path, no_safety):
    root = tmp_path / "packs"
    build_pack(root, apps=("traefik",))
    state = load_packs(root, bundled_ids={"traefik"})
    assert state.manifests == {} and any("traefik" in p and "bundled" in p for p in state.problems)


def test_app_id_colliding_with_another_pack_is_refused(tmp_path, no_safety):
    root = tmp_path / "packs"
    build_pack(root, "a", apps=("shared",))
    build_pack(root, "b", apps=("shared",))
    state = load_packs(root, bundled_ids=set())
    assert set(state.manifests) == {"shared"}
    assert any("another app pack" in p for p in state.problems)


def test_install_copies_digest_and_trust(tmp_path):
    src = tmp_path / "src" / "demo"
    (src / "apps").mkdir(parents=True)
    write_app(src / "apps", "foo")
    (src / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")

    root = tmp_path / "packs"
    manifest, digest, dest = install(src, root, reserved_ids=set())
    assert manifest.id == "demo" and dest == root / "demo"
    assert (dest / "apps" / "foo" / "app.yml").is_file()
    assert digest == pack_digest(src) == pack_digest(dest)
    assert read_trust(root) == {"demo": digest}
    with pytest.raises(PackError, match="already exists"):
        install(src, root, reserved_ids=set())


def test_install_refuses_a_reserved_id(tmp_path):
    src = tmp_path / "src" / "demo"
    (src / "apps").mkdir(parents=True)
    write_app(src / "apps", "foo")
    (src / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")
    with pytest.raises(PackError, match="bundled"):
        install(src, tmp_path / "packs", reserved_ids={"foo"})


@POSIX
@pytest.mark.linux
def test_install_normalizes_modes(tmp_path):
    src = tmp_path / "src" / "demo"
    (src / "apps" / "foo").mkdir(parents=True)
    write_app(src / "apps", "foo")
    (src / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")
    (src / "apps" / "foo" / "app.yml").chmod(0o644)
    (src / "apps" / "foo").chmod(0o755)
    _manifest, _digest, dest = install(src, tmp_path / "packs", reserved_ids=set())
    assert stat.S_IMODE((dest / "apps" / "foo" / "app.yml").stat().st_mode) == 0o600
    assert stat.S_IMODE((dest / "apps" / "foo").stat().st_mode) == 0o700
    # the copy satisfies the doctor's state.perms rule for every path under packs/ (a fresh pack add failed it)
    for path in [dest, *dest.rglob("*")]:
        parts = ("packs", *path.relative_to(dest.parent).parts)
        modes, _gid, _uid = _rule(parts, path.is_dir(), 0)
        assert stat.S_IMODE(path.stat().st_mode) in modes, path


@POSIX
@pytest.mark.linux
def test_install_refuses_a_symlink_in_the_source(tmp_path):
    src = tmp_path / "src" / "demo"
    (src / "apps").mkdir(parents=True)
    write_app(src / "apps", "foo")
    (src / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")
    (src / "evil").symlink_to(tmp_path / "outside")
    with pytest.raises(PackError, match="symlink"):
        install(src, tmp_path / "packs", reserved_ids=set())


def test_install_refuses_an_oversized_source(tmp_path, monkeypatch):
    monkeypatch.setattr(packs, "MAX_BYTES", 16)
    src = tmp_path / "src" / "demo"
    (src / "apps").mkdir(parents=True)
    write_app(src / "apps", "foo")
    (src / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")
    with pytest.raises(PackError, match="larger than"):
        install(src, tmp_path / "packs", reserved_ids=set())


def test_remove_pack_removes_dir_and_trust(tmp_path):
    src = tmp_path / "src" / "demo"
    (src / "apps").mkdir(parents=True)
    write_app(src / "apps", "foo")
    (src / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")
    root = tmp_path / "packs"
    _manifest, digest, _dest = install(src, root, reserved_ids=set())

    info = remove_pack(root, "demo")
    assert isinstance(info, PackInfo)
    assert info.id == "demo" and info.version == "1.0.0" and info.sha256 == digest
    assert not (root / "demo").exists() and read_trust(root) == {}


def test_remove_pack_refuses_a_traversal_id_or_missing_dir(tmp_path):
    root = tmp_path / "packs"
    root.mkdir()
    for bad in ("../evil", "Bad", "no/slash"):
        with pytest.raises(PackError):
            remove_pack(root, bad)
    with pytest.raises(PackError, match="not a pack directory"):
        remove_pack(root, "missing")
    (root / "notpack").mkdir()
    with pytest.raises(PackError, match="cannot read"):
        remove_pack(root, "notpack")


@POSIX
@pytest.mark.linux
def test_remove_pack_refuses_a_symlink_outside_root(tmp_path):
    root = tmp_path / "packs"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "pack.yml").write_text(pack_yaml("evil"), encoding="utf-8")
    (root / "evil").symlink_to(outside)
    with pytest.raises(PackError, match="not a pack directory"):
        remove_pack(root, "evil")


def test_apply_packs_drops_all_on_a_cross_reference_error(tmp_path):
    apps_dir = tmp_path / "apps"
    write_app(apps_dir, "pk", requires=("ghost",))
    manifest = parse_manifest((apps_dir / "pk" / "app.yml").read_text(encoding="utf-8"), "pk/app.yml")
    info = PackInfo("demo", "Demo", "1.0.0", "", ("pk",), "x", str(tmp_path / "packs"))
    state = PackState(dir=str(tmp_path / "packs"), packs=(info,), manifests={"pk": manifest},
                      dirs={"pk": apps_dir / "pk"})  # fmt: skip

    registry = Registry([])
    returned, updated = apply_packs(registry, state)
    assert returned is registry
    assert updated.manifests == {} and updated.dirs == {} and updated.packs == ()
    assert len(updated.problems) == 1 and "refused" in updated.problems[0] and "ghost" in updated.problems[0]


def test_apply_packs_without_manifests_is_a_noop():
    registry = Registry([])
    state = PackState(dir="/p")
    assert apply_packs(registry, state) == (registry, state)


def test_check_packs_states():
    def ctx(state):
        return CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None, packs=state)

    assert check_packs(ctx(None)) is None
    assert check_packs(ctx(PackState())) is None
    assert check_packs(ctx(PackState(dir="/p"))) is None

    info = PackInfo("demo", "Demo", "1.0.0", "", ("foo",), "x", "/p")
    ok = check_packs(ctx(PackState(dir="/p", packs=(info,))))
    assert ok is not None and ok.status == "ok" and "demo 1.0.0" in ok.summary

    failed = check_packs(ctx(PackState(dir="/p", problems=("demo: broken",))))
    assert failed is not None and failed.status == "fail"
    assert "demo: broken" in failed.summary and failed.hint == "Run: cs pack list"


def test_unpack_returns_a_directory_unchanged(tmp_path):
    src = tmp_path / "dir"
    src.mkdir()
    assert unpack(src, tmp_path / "into") == src


def test_unpack_zip_with_one_top_level_dir_returns_it(tmp_path):
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("demo/pack.yml", pack_yaml("demo"))
        zf.writestr("demo/apps/foo/app.yml", "id: foo\n")
    got = unpack(archive, tmp_path / "into")
    assert got.name == "demo" and (got / "pack.yml").is_file()


def test_unpack_zip_with_top_level_entries_returns_the_extraction_dir(tmp_path):
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("pack.yml", pack_yaml("demo"))
        zf.writestr("apps/foo/app.yml", "id: foo\n")
    got = unpack(archive, tmp_path / "into")
    assert (got / "pack.yml").is_file() and (got / "apps" / "foo").is_dir()


def test_unpack_refuses_zip_slip(tmp_path):
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../evil", "x")
    with pytest.raises(PackError, match="escapes"):
        unpack(archive, tmp_path / "into")
    assert not (tmp_path / "evil").exists()


def test_unpack_refuses_an_absolute_member(tmp_path):
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("/evil", "x")
    with pytest.raises(PackError, match="absolute"):
        unpack(archive, tmp_path / "into")


def test_unpack_refuses_a_symlink_member(tmp_path):
    archive = tmp_path / "pack.zip"
    info = zipfile.ZipInfo("link")
    info.external_attr = (0o120777 << 16)
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(info, "target")
    with pytest.raises(PackError, match="symlink"):
        unpack(archive, tmp_path / "into")


def test_unpack_refuses_an_archive_that_inflates_past_the_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(packs, "MAX_BYTES", 1 << 20)
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pack.yml", bytes(4 << 20))  # all zeros: a few KiB on disk, many MiB inflated
    assert archive.stat().st_size < packs.MAX_BYTES
    into = tmp_path / "into"
    tracemalloc.start()
    try:
        with pytest.raises(PackError, match="larger than"):
            unpack(archive, into)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < packs.MAX_BYTES
    assert list(into.iterdir()) == []  # a refused extraction leaves no partial files behind


class _InflatingMember:
    """A zip member reader that yields more bytes than its header declares."""

    def __init__(self, size: int) -> None:
        self._left = size

    def __enter__(self) -> _InflatingMember:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def read(self, n: int) -> bytes:
        take = min(n, self._left)
        self._left -= take
        return b"\0" * take


def test_unpack_stops_streaming_a_member_that_exceeds_its_declared_size(tmp_path, monkeypatch):
    monkeypatch.setattr(packs, "MAX_BYTES", 1 << 20)
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("pack.yml", b"x")  # the header fits; the reader below inflates past the cap
    real_open = zipfile.ZipFile.open

    def fake_open(zf, name, *args, **kwargs):
        if isinstance(name, zipfile.ZipInfo):
            return _InflatingMember(4 << 20)
        return real_open(zf, name, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "open", fake_open)
    into = tmp_path / "into"
    with pytest.raises(PackError, match="larger than"):
        unpack(archive, into)
    assert list(into.iterdir()) == []


def test_hook_loader_accepts_a_trusted_pack(tmp_path, no_safety):
    root = tmp_path / "packs"
    pack = build_pack(root, hooks={"foo": HOOKS})
    state = load_packs(root, bundled_ids=set())
    assert set(state.manifests) == {"foo"}

    registry = Registry([]).with_packs(state.manifests, state.dirs)
    assert registry.source_of("foo") == "pack"
    assert registry.app_root("foo") == pack / "apps"
    assert HookLoader(registry).function("foo", "pre_install") is not None


def test_hook_loader_still_refuses_a_fixture_and_a_custom_app(tmp_path, no_safety):
    root = tmp_path / "packs"
    pack = build_pack(root, hooks={"foo": HOOKS})
    state = load_packs(root, bundled_ids=set())
    fixture_registry = Registry([state.manifests["foo"]], fixtures={"foo": state.dirs["foo"]})
    with pytest.raises(HookLoadError, match="only bundled"):
        HookLoader(fixture_registry).module("foo")

    custom_text = (pack / "apps" / "foo" / "app.yml").read_text(encoding="utf-8").replace(
        "group: manage", "group: custom")
    custom_manifest = parse_manifest(custom_text, "foo/app.yml")
    custom_root = tmp_path / "customroot"
    (custom_root / "foo").mkdir(parents=True)
    (custom_root / "foo" / "hooks.py").write_text(HOOKS, encoding="utf-8")
    with pytest.raises(HookLoadError, match="only bundled"):
        HookLoader(Registry([custom_manifest]), root=custom_root).module("foo")


def test_registry_set_packs_refuses_a_shadow_and_swaps_in_pack_apps(tmp_path):
    base_dir = tmp_path / "base"
    write_app(base_dir, "foo")
    bundled = parse_manifest((base_dir / "foo" / "app.yml").read_text(encoding="utf-8"), "foo/app.yml")
    registry = Registry([bundled])
    with pytest.raises(RegistryError, match="taken"):
        registry.set_packs({"foo": bundled}, {"foo": base_dir / "foo"})
    assert registry.source_of("foo") == "bundled" and registry.get("foo") is bundled

    pack_root = tmp_path / "packs"
    (pack_root / "apps").mkdir(parents=True)
    write_app(pack_root / "apps", "pk")
    pack_manifest = parse_manifest((pack_root / "apps" / "pk" / "app.yml").read_text(encoding="utf-8"),
                                   "pk/app.yml")  # fmt: skip
    registry.set_packs({"pk": pack_manifest}, {"pk": pack_root / "apps" / "pk"})
    assert registry.source_of("pk") == "pack"
    assert registry.app_root("pk") == pack_root / "apps"
    assert registry.get("foo") is bundled


def test_registry_icon_file_reads_a_pack_icon(tmp_path, no_safety):
    root = tmp_path / "packs"
    pack = build_pack(root)
    icon = pack / "apps" / "foo" / "icon.svg"
    icon.write_text("<svg/>", encoding="utf-8")
    record_trust(root, "demo")
    state = load_packs(root, bundled_ids=set())
    registry = Registry([]).with_packs(state.manifests, state.dirs)
    found = registry.icon_file("foo")
    assert found is not None and found[1] == "svg"
    assert hashlib.sha256(Path(found[0]).read_bytes()).hexdigest() == hashlib.sha256(b"<svg/>").hexdigest()


# --- replace: the in-place upgrade (FU-3) ----------------------------------------------------------------------------


def source(tmp_path, name, pack_id="demo", apps=("foo",), *, version="2.0.0", app_text=None):
    """Write a pack source tree at ``tmp_path/<name>/<pack_id>``; ``app_text`` maps an app id to its app.yml."""
    src = tmp_path / name / pack_id
    (src / "apps").mkdir(parents=True)
    for app_id in apps:
        write_app(src / "apps", app_id)
        if app_text and app_id in app_text:
            (src / "apps" / app_id / "app.yml").write_text(app_text[app_id], encoding="utf-8")
    (src / "pack.yml").write_text(pack_yaml(pack_id, apps=apps, version=version), encoding="utf-8")
    return src


def do_replace(src, root, state_dir, installed=(), **kw):
    return packs.replace(src, root, reserved_ids=kw.pop("reserved_ids", set()), installed=lambda: set(installed),
                         paths=state_dir, lock_timeout=kw.pop("lock_timeout", 2), **kw)  # fmt: skip


def loaded(root):
    return load_packs(root, bundled_ids=set())


@pytest.fixture
def old_pack(tmp_path, no_safety):
    """``packs/demo`` 1.0.0 (apps foo, bar) installed and trusted; returns the packs root."""
    root = tmp_path / "packs"
    install(source(tmp_path, "v1", apps=("foo", "bar"), version="1.0.0"), root, reserved_ids=set())
    return root


def test_replace_swaps_the_tree_and_the_trust_together(old_pack, tmp_path, state_dir):
    src = source(tmp_path, "v2", apps=("foo", "bar"))
    done = do_replace(src, old_pack, state_dir, installed={"foo"})
    assert done.old.version == "1.0.0" and done.new.version == "2.0.0" and done.installed == ("foo",)
    assert read_trust(old_pack) == {"demo": pack_digest(src)} == {"demo": done.digest}
    state = loaded(old_pack)
    assert [p.version for p in state.packs] == ["2.0.0"] and state.problems == ()
    assert sorted(p.name for p in old_pack.iterdir()) == sorted(["demo", TRUST])


def test_replace_refuses_only_when_an_installed_app_vanishes(old_pack, tmp_path, state_dir):
    before = read_trust(old_pack)
    with pytest.raises(PackError, match="no longer provides installed apps: bar"):
        do_replace(source(tmp_path, "v2", apps=("foo",)), old_pack, state_dir, installed={"foo", "bar"})
    assert read_trust(old_pack) == before and [p.version for p in loaded(old_pack).packs] == ["1.0.0"]
    done = do_replace(source(tmp_path, "v3", apps=("foo", "baz")), old_pack, state_dir, installed={"foo"})
    assert done.new.apps == ["foo", "baz"]  # bar is not installed, so dropping it is fine
    assert set(loaded(old_pack).manifests) == {"foo", "baz"}


def test_replace_keeps_the_installed_apps_that_stay(old_pack, tmp_path, state_dir):
    done = do_replace(source(tmp_path, "v2", apps=("bar", "foo", "new")), old_pack, state_dir, installed={"foo", "bar"})
    assert done.installed == ("bar", "foo")
    assert set(loaded(old_pack).manifests) == {"foo", "bar", "new"}


def test_a_bad_digest_or_tree_leaves_the_old_pack_trusted(old_pack, tmp_path, state_dir, monkeypatch):
    before = read_trust(old_pack)
    bad = source(tmp_path, "bad", apps=("foo", "bar"))
    (bad / "apps" / "foo" / "app.yml").write_text("id: foo\n", encoding="utf-8")
    with pytest.raises(PackError):
        do_replace(bad, old_pack, state_dir)
    real = packs._normalize_modes

    def tamper(base):  # the staged copy differs from the source the operator saw
        real(base)
        (Path(base) / "pack.yml").write_text(pack_yaml("demo", apps=("foo", "bar"), version="6.6.6"), encoding="utf-8")

    monkeypatch.setattr(packs, "_normalize_modes", tamper)
    with pytest.raises(PackError, match="does not match the source"):
        do_replace(source(tmp_path, "v2", apps=("foo", "bar")), old_pack, state_dir)
    assert read_trust(old_pack) == before
    assert [p.version for p in loaded(old_pack).packs] == ["1.0.0"] and loaded(old_pack).problems == ()


def test_replace_rejects_an_app_id_another_pack_provides(old_pack, tmp_path, state_dir):
    install(source(tmp_path, "o", "other", apps=("shared",), version="1.0.0"), old_pack, reserved_ids=set())
    with pytest.raises(PackError, match="another app pack"):
        do_replace(source(tmp_path, "v2", apps=("foo", "bar", "shared")), old_pack, state_dir)
    assert {p.id: p.version for p in loaded(old_pack).packs} == {"demo": "1.0.0", "other": "1.0.0"}


def test_replace_rejects_a_set_the_registry_refuses(old_pack, tmp_path, state_dir):
    base_dir = tmp_path / "base"
    write_app(base_dir, "core")
    registry = Registry.load(base_dir)
    state = loaded(old_pack)
    registry.set_packs(state.manifests, state.dirs)
    ghost = source(tmp_path, "g", apps=("foo", "bar"))
    write_app(ghost / "apps", "foo", requires=("ghost",))
    before = read_trust(old_pack)
    with pytest.raises(PackError, match="registry refuses"):
        do_replace(ghost, old_pack, state_dir, registry=registry)
    assert read_trust(old_pack) == before and [p.version for p in loaded(old_pack).packs] == ["1.0.0"]
    assert registry.source_of("foo") == "pack"
    assert not [p for p in old_pack.iterdir() if p.name.startswith(".stage-")]


@pytest.mark.parametrize("step", ["aside", "stage_in", "trust"])
def test_a_failed_swap_restores_the_old_tree(old_pack, tmp_path, state_dir, monkeypatch, step):
    before, old_digest = read_trust(old_pack), pack_digest(old_pack / "demo")
    real_rename, real_trust = os.rename, packs.write_trust
    calls = []

    def rename(a, b):
        calls.append(Path(b).name)
        if (step == "aside" and Path(b).name.startswith(".replaced-")) or (step == "stage_in" and Path(b).name == "demo"
                                                                          and Path(a).name.startswith(".stage-")):
            raise OSError("injected")
        return real_rename(a, b)

    def trust(root, data):
        if step == "trust":
            raise OSError("injected")
        return real_trust(root, data)

    monkeypatch.setattr(packs.os, "rename", rename)
    monkeypatch.setattr(packs, "write_trust", trust)
    with pytest.raises(PackError, match="injected"):  # an OSError is a PackError naming it, the old pack back
        do_replace(source(tmp_path, "v2", apps=("foo", "bar")), old_pack, state_dir, installed={"foo"})
    monkeypatch.setattr(packs.os, "rename", real_rename)
    assert read_trust(old_pack) == before and pack_digest(old_pack / "demo") == old_digest
    assert sorted(p.name for p in old_pack.iterdir()) == sorted(["demo", TRUST])
    assert [p.version for p in loaded(old_pack).packs] == ["1.0.0"]


def test_staging_dirs_are_invisible_to_the_loader_but_reported(old_pack):
    stage = old_pack / ".stage-demo-0011aabb"
    shutil.copytree(old_pack / "demo", stage)
    aside = old_pack / ".replaced-demo-0011aabb"
    shutil.copytree(old_pack / "demo", aside)
    state = loaded(old_pack)
    assert [p.id for p in state.packs] == ["demo"] and set(state.manifests) == {"foo", "bar"}
    assert len(state.problems) == 2
    assert any(str(stage) in p and "safe to delete" in p for p in state.problems)
    assert any(str(aside) in p and "--replace" in p for p in state.problems)


def test_an_interrupted_replace_is_recovered(old_pack, tmp_path, state_dir):
    old_digest = pack_digest(old_pack / "demo")
    os.rename(old_pack / "demo", old_pack / ".replaced-demo-deadbeef")  # crashed after the first rename
    (old_pack / ".stage-demo-deadbeef").mkdir()  # and before the stage moved in
    state = loaded(old_pack)
    assert state.packs == () and len(state.problems) == 2
    assert packs.recover(old_pack, "demo") == old_pack / "demo"
    assert pack_digest(old_pack / "demo") == old_digest and [p.version for p in loaded(old_pack).packs] == ["1.0.0"]
    os.rename(old_pack / "demo", old_pack / ".replaced-demo-deadbeef")
    done = do_replace(source(tmp_path, "v2", apps=("foo", "bar")), old_pack, state_dir, installed={"foo"})
    assert done.old is not None and done.old.version == "1.0.0"  # restored first, then replaced
    assert sorted(p.name for p in old_pack.iterdir()) == sorted(["demo", TRUST])
    assert loaded(old_pack).problems == ()


def test_recover_refuses_an_ambiguous_set_aside(old_pack):
    os.rename(old_pack / "demo", old_pack / ".replaced-demo-00000001")
    shutil.copytree(old_pack / ".replaced-demo-00000001", old_pack / ".replaced-demo-00000002")
    with pytest.raises(PackError, match="several"):
        packs.recover(old_pack, "demo")
    assert packs.recover(old_pack, "other") is None


def test_replace_waits_for_the_app_lock_and_gives_up_cleanly(old_pack, tmp_path, state_dir):
    from stackhull.core import locks

    before = read_trust(old_pack)
    with locks.acquire("app:foo", timeout=1, owner="job:1", paths=state_dir):  # a running job on foo
        t = threading.Thread(target=lambda: errors.append(_try(old_pack, tmp_path, state_dir)))
        errors: list = []
        t.start()
        t.join(10)
    assert errors and isinstance(errors[0], PackError) and "app:foo" in str(errors[0])
    assert read_trust(old_pack) == before
    assert sorted(p.name for p in old_pack.iterdir()) == sorted(["demo", TRUST])


def _try(root, tmp_path, state_dir):
    try:
        do_replace(source(tmp_path, "v2", apps=("foo", "bar")), root, state_dir, installed={"foo"}, lock_timeout=0.3)
    except PackError as exc:
        return exc
    return None


def test_install_refuses_an_app_id_another_pack_provides(tmp_path, no_safety):
    root = tmp_path / "packs"
    install(source(tmp_path, "a", "first", apps=("shared",)), root, reserved_ids=set())
    with pytest.raises(PackError, match="another app pack"):
        install(source(tmp_path, "b", "second", apps=("shared",)), root, reserved_ids=set())
    assert not (root / "second").exists() and set(read_trust(root)) == {"first"}
    _manifest, _digest, dest = install(source(tmp_path, "c", "third", apps=("own",)), root, reserved_ids=set(),
                                       claimed_ids=set())  # fmt: skip
    assert dest == root / "third"


# --- FU-3 review fixes ---------------------------------------------------------------------------------------------


def names(root):
    return sorted(p.name for p in root.iterdir())


def test_leftovers_belong_to_their_exact_pack_id(tmp_path, state_dir, no_safety):
    """``foo``'s recover and cleanup never touch ``foo-bar``'s ``.replaced-foo-bar-*``/``.stage-foo-bar-*``."""
    root = tmp_path / "packs"
    install(source(tmp_path, "fb", "foo-bar", apps=("barapp",), version="1.0.0"), root, reserved_ids=set())
    fb_digest = pack_digest(root / "foo-bar")
    aside, stage = root / ".replaced-foo-bar-ab12cd34", root / ".stage-foo-bar-ab12cd34"
    os.rename(root / "foo-bar", aside)  # a foo-bar replace stopped after its first rename
    shutil.copytree(aside, stage)
    install(source(tmp_path, "f1", "foo", apps=("fooapp",), version="1.0.0"), root, reserved_ids=set())
    assert aside.is_dir() and stage.is_dir() and packs.recover(root, "foo") is None
    assert pack_pkg_version(root / "foo") == "1.0.0"  # foo's own tree, not foo-bar's restored under foo's name
    do_replace(source(tmp_path, "f2", "foo", apps=("fooapp",)), root, state_dir, installed={"fooapp"})
    assert aside.is_dir() and stage.is_dir()  # foo's stale-stage and set-aside cleanup left foo-bar's alone
    assert packs._leftovers_of(root, packs.REPLACED, "foo") == []
    assert packs._leftovers_of(root, packs.STAGE, "foo-bar") == [stage]
    assert packs.recover(root, "foo-bar") == root / "foo-bar" and pack_digest(root / "foo-bar") == fb_digest


def pack_pkg_version(pack_dir):
    return packs._parse_pack_manifest(pack_dir)[0].version


def test_a_failed_copy_leaves_no_stage_and_is_a_pack_error(old_pack, tmp_path, state_dir, monkeypatch):
    before = read_trust(old_pack)
    src, other = source(tmp_path, "v2", apps=("foo", "bar")), source(tmp_path, "n", "new", apps=("nw",))

    def broken(s, d, **kw):
        (Path(d) / "partial").write_text("x", encoding="utf-8")
        raise shutil.Error([(str(s), str(d), "No space left on device")])

    monkeypatch.setattr(packs.shutil, "copytree", broken)
    with pytest.raises(PackError, match="cannot copy the pack"):
        do_replace(src, old_pack, state_dir, installed={"foo"})
    assert names(old_pack) == sorted(["demo", TRUST]) and read_trust(old_pack) == before
    with pytest.raises(PackError, match="cannot copy the pack"):
        install(other, old_pack, reserved_ids=set())
    assert names(old_pack) == sorted(["demo", TRUST])


def test_a_trust_write_that_fails_after_it_landed_rolls_forward(old_pack, tmp_path, state_dir, monkeypatch):
    """The trust file was replaced, then the directory fsync raised: the new, trusted tree stands."""
    real = packs.write_trust

    def landed_then_failed(root, data):
        real(root, data)
        raise OSError(5, "fsync failed")

    monkeypatch.setattr(packs, "write_trust", landed_then_failed)
    src = source(tmp_path, "v2", apps=("foo", "bar"))
    done = do_replace(src, old_pack, state_dir, installed={"foo"})
    assert done.new.version == "2.0.0" and read_trust(old_pack) == {"demo": pack_digest(src)}
    state = loaded(old_pack)
    assert [p.version for p in state.packs] == ["2.0.0"] and state.problems == ()
    assert names(old_pack) == sorted(["demo", TRUST])


def test_an_interrupt_after_the_trust_write_keeps_the_new_trusted_tree(old_pack, tmp_path, state_dir, monkeypatch):
    real = packs.write_trust

    def landed_then_interrupted(root, data):
        real(root, data)
        raise KeyboardInterrupt

    monkeypatch.setattr(packs, "write_trust", landed_then_interrupted)
    with pytest.raises(KeyboardInterrupt):
        do_replace(source(tmp_path, "v2", apps=("foo", "bar")), old_pack, state_dir, installed={"foo"})
    monkeypatch.setattr(packs, "write_trust", real)
    state = loaded(old_pack)
    assert [p.version for p in state.packs] == ["2.0.0"] and len(state.problems) == 1  # the set-aside tree
    do_replace(source(tmp_path, "v3", apps=("foo", "bar"), version="3.0.0"), old_pack, state_dir, installed={"foo"})
    assert names(old_pack) == sorted(["demo", TRUST]) and loaded(old_pack).problems == ()


def test_a_source_changed_after_its_hash_was_shown_is_refused(old_pack, tmp_path, state_dir):
    src = source(tmp_path, "v2", apps=("foo", "bar"))
    shown = pack_digest(src)
    (src / "pack.yml").write_text(pack_yaml("demo", apps=("foo", "bar"), version="6.6.6"), encoding="utf-8")
    before = read_trust(old_pack)
    with pytest.raises(PackError, match="changed after its sha256 was shown"):
        do_replace(src, old_pack, state_dir, installed={"foo"}, expected_digest=shown)
    assert read_trust(old_pack) == before and [p.version for p in loaded(old_pack).packs] == ["1.0.0"]
    assert names(old_pack) == sorted(["demo", TRUST])
    new = source(tmp_path, "n", "new", apps=("nw",))
    with pytest.raises(PackError, match="changed after its sha256 was shown"):
        install(new, old_pack, reserved_ids=set(), expected_digest=shown)
    assert not (old_pack / "new").exists()
    done = do_replace(src, old_pack, state_dir, installed={"foo"}, expected_digest=pack_digest(src))
    assert done.new.version == "6.6.6"


def test_an_unreadable_old_manifest_still_guards_the_installed_apps(old_pack, tmp_path, state_dir):
    (old_pack / "demo" / "pack.yml").write_text("id: [\n", encoding="utf-8")
    with pytest.raises(PackError, match="no longer provides installed apps: bar"):
        do_replace(source(tmp_path, "v2", apps=("foo",)), old_pack, state_dir, installed={"bar"})
    done = do_replace(source(tmp_path, "v3", apps=("foo", "bar")), old_pack, state_dir, installed={"bar"})
    assert done.old is None and done.installed == ("bar",)


def test_remove_deletes_the_packs_own_replace_leftovers_only(old_pack, tmp_path):
    shutil.copytree(old_pack / "demo", old_pack / ".replaced-demo-0011aabb")  # a stopped replace's old tree
    (old_pack / ".stage-demo-0011aabb").mkdir()
    (old_pack / ".replaced-demo-x-0011aabb").mkdir()  # pack demo-x's, not demo's
    packs.remove_pack(old_pack, "demo")
    assert names(old_pack) == sorted([".replaced-demo-x-0011aabb", TRUST])
    install(source(tmp_path, "v3", apps=("foo",), version="3.0.0"), old_pack, reserved_ids=set())
    assert [p.version for p in loaded(old_pack).packs] == ["3.0.0"]  # the old tree was not restored


def test_leftovers_of_a_hex_lookalike_id_stay_apart(tmp_path):
    """``foo-12345678`` reads like ``foo`` plus a suffix; the fixed-width suffix still tells the two apart."""
    root = tmp_path / "packs"
    root.mkdir()
    own, lookalike = root / ".replaced-foo-ab12cd34", root / ".replaced-foo-12345678"  # both foo's set-aside trees
    other = root / ".replaced-foo-12345678-ab12cd34"  # pack foo-12345678's
    for path in (own, lookalike, other):
        path.mkdir()
    assert packs._leftovers_of(root, packs.REPLACED, "foo") == [lookalike, own]
    assert packs._leftovers_of(root, packs.REPLACED, "foo-12345678") == [other]


def test_a_failing_trust_reread_rolls_back_instead_of_skipping_the_undo(tmp_path, state_dir, no_safety, monkeypatch):
    """The roll-forward check must not escape: a re-read that raises counts as not landed and the undo runs."""
    root = tmp_path / "packs"
    install(source(tmp_path, "v1", "foo", apps=("fooapp",), version="1.0.0"), root, reserved_ids=set())
    old = pack_digest(root / "foo")

    def broken(*a, **kw):
        raise OSError(28, "No space left on device")

    def reread(*a, **kw):
        raise RecursionError("unexpected")

    monkeypatch.setattr(packs, "write_trust", broken)
    monkeypatch.setattr(packs, "read_trust", lambda r: {"foo": old})
    with pytest.raises(PackError, match="the old pack is back in place"):
        do_replace(source(tmp_path, "v2", "foo", apps=("fooapp",), version="2.0.0"), root, state_dir,
                   installed={"fooapp"})  # fmt: skip
    assert pack_pkg_version(root / "foo") == "1.0.0" and packs._leftovers(root) == []
    assert packs._trusted(root, "foo", "x") is False
    monkeypatch.setattr(packs, "read_trust", reread)
    assert packs._trusted(root, "foo", old) is False


def _installed_demo(tmp_path):
    src = tmp_path / "src" / "demo"
    (src / "apps").mkdir(parents=True)
    write_app(src / "apps", "foo")
    (src / "pack.yml").write_text(pack_yaml("demo"), encoding="utf-8")
    root = tmp_path / "packs"
    install(src, root, reserved_ids=set())
    return root


def test_remove_takes_the_tree_and_the_trust_entry(tmp_path, state_dir):
    root = _installed_demo(tmp_path)
    info = packs.remove(root, "demo", installed=lambda: [], paths=state_dir, lock_timeout=2)
    assert info.id == "demo" and not (root / "demo").exists() and read_trust(root) == {}


def test_remove_refuses_while_an_app_lock_is_held(tmp_path, state_dir):
    root = _installed_demo(tmp_path)
    held, release = threading.Event(), threading.Event()

    def holder():  # an install job holds ``app:foo`` and not ``packs``
        with packs.locks.acquire("app:foo", timeout=1, owner="job", paths=state_dir):
            held.set()
            release.wait(5)

    t = threading.Thread(target=holder)
    t.start()
    assert held.wait(2)
    try:
        with pytest.raises(PackError, match="nothing was changed, try again"):
            packs.remove(root, "demo", installed=lambda: [], paths=state_dir, lock_timeout=0.2)
    finally:
        release.set()
        t.join()
    assert (root / "demo").is_dir() and "demo" in read_trust(root)


def test_remove_checks_installed_apps_under_the_locks(tmp_path, state_dir):
    root = _installed_demo(tmp_path)
    seen = []

    def installed():
        seen.append(packs.locks._held.names[:])  # the locks this thread holds right now
        return ["foo"]

    with pytest.raises(PackError, match="its apps are installed: foo"):
        packs.remove(root, "demo", installed=installed, paths=state_dir, lock_timeout=2)
    assert seen == [["packs", "app:foo"]]
    assert (root / "demo").is_dir() and "demo" in read_trust(root)


def test_remove_runs_after_under_the_locks_and_returns_its_result(tmp_path, state_dir):
    root = _installed_demo(tmp_path)
    seen = []

    def after(info):
        seen.append((info.id, list(packs.locks._held.names)))
        return "reloaded"

    assert packs.remove(root, "demo", installed=lambda: [], paths=state_dir, lock_timeout=2, after=after) == "reloaded"
    assert seen == [("demo", ["packs", "app:foo"])] and not (root / "demo").exists()


def test_remove_locks_and_checks_the_extra_apps_and_names_the_installed_ones(tmp_path, state_dir):
    root = _installed_demo(tmp_path)
    seen = []

    def installed():
        seen.append(list(packs.locks._held.names))
        return ["loaded-only"]

    with pytest.raises(packs.PackInUse) as caught:
        packs.remove(root, "demo", installed=installed, paths=state_dir, lock_timeout=2, also=["loaded-only"])
    assert caught.value.apps == ["loaded-only"] and "its apps are installed: loaded-only" in str(caught.value)
    assert seen == [["packs", "app:foo", "app:loaded-only"]] and (root / "demo").is_dir()


# --- the custom- id prefix belongs to operator custom apps ----------------------------------------------------------


def test_installed_pack_with_reserved_prefix_still_loads(tmp_path, no_safety):
    build_pack(tmp_path / "packs", "demo", apps=("custom-old", "foo"))
    state = load_packs(tmp_path / "packs", bundled_ids=set())
    assert state.problems == () and set(state.manifests) == {"custom-old", "foo"}


def test_install_refuses_an_app_id_with_the_reserved_prefix(tmp_path):
    src = source(tmp_path, "v1", apps=("custom-new",))
    with pytest.raises(PackError, match="reserved"):
        install(src, tmp_path / "packs", reserved_ids=set())
    assert not (tmp_path / "packs" / "demo").exists()


def test_replace_keeps_a_reserved_prefix_id_the_old_version_has(tmp_path, state_dir, no_safety):
    root = tmp_path / "packs"
    build_pack(root, "demo", apps=("custom-old", "foo"))
    done = do_replace(source(tmp_path, "v2", apps=("custom-old", "foo")), root, state_dir, installed={"custom-old"})
    assert done.new.apps == ["custom-old", "foo"]
    assert set(loaded(root).manifests) == {"custom-old", "foo"}


def test_replace_refuses_a_new_app_id_with_the_reserved_prefix(tmp_path, state_dir, no_safety):
    root = tmp_path / "packs"
    build_pack(root, "demo", apps=("custom-old", "foo"))
    with pytest.raises(PackError, match="custom-new"):
        do_replace(source(tmp_path, "v2", apps=("custom-old", "custom-new")), root, state_dir)
    assert [p.version for p in loaded(root).packs] == ["1.0.0"]


def test_install_over_an_existing_pack_says_to_use_replace_first(tmp_path):
    root = tmp_path / "packs"
    install(source(tmp_path, "v1", apps=("foo",)), root, reserved_ids=set())
    with pytest.raises(PackError, match=r"--replace"):
        install(source(tmp_path, "v2", apps=("custom-new",)), root, reserved_ids=set())


def test_replace_keeps_a_reserved_prefix_id_when_the_old_manifest_does_not_parse(tmp_path, state_dir, no_safety):
    root = tmp_path / "packs"
    build_pack(root, "demo", apps=("custom-old", "foo"))
    (root / "demo" / "pack.yml").write_text("not: [valid", encoding="utf-8")
    done = do_replace(source(tmp_path, "v2", apps=("custom-old", "foo")), root, state_dir)
    assert done.new.apps == ["custom-old", "foo"]
