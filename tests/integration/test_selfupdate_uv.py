"""The self-update build against a real ``uv`` and real wheels (Linux; skipped without ``uv`` on PATH)."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from stackhull.updates import selfupdate as su

pytestmark = [
    pytest.mark.linux,
    pytest.mark.skipif(not shutil.which("uv"), reason="uv is not on PATH (install.sh puts it in /opt/stackhull/bin)"),
]
TS = "20261023T100000Z"
BOTH = "cs = stackhull.cli:main\nstackhull = stackhull.cli:main"
LONG_ONLY = "stackhull = stackhull.cli:main"


def make_wheel(dest: Path, name: str, version: str, files: dict[str, str], entry: str | None = None) -> Path:
    dist = f"{name}-{version}.dist-info"
    files = {**files, f"{dist}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
             f"{dist}/WHEEL": "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}  # fmt: skip
    if entry:
        files[f"{dist}/entry_points.txt"] = f"[console_scripts]\n{entry}\n"
    files[f"{dist}/RECORD"] = "".join(f"{n},,\n" for n in files) + f"{dist}/RECORD,,\n"
    path = dest / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as z:
        for n, text in files.items():
            z.writestr(n, text)
    return path


@pytest.fixture
def world(tmp_path):
    """An install root with venv-1.0.0 and bin/uv, a find-links directory and a 1.1.0 package whose lock pins ``hulldep``."""
    opt, links = tmp_path / "opt", tmp_path / "wheels"
    (opt / "bin").mkdir(parents=True)
    links.mkdir()
    os.symlink(shutil.which("uv"), opt / "bin" / "uv")
    subprocess.run([sys.executable, "-m", "venv", str(opt / "venv-1.0.0")], check=True)
    os.symlink("venv-1.0.0", opt / "current")
    dep = make_wheel(links, "hulldep", "1.0.0", {"hulldep/__init__.py": "VALUE = 7\n"})
    digest = hashlib.sha256(dep.read_bytes()).hexdigest()

    def package(lock_hash: str | None = digest, entry: str = BOTH) -> Path:
        pin = "hulldep==1.0.0" + (f" \\\n    --hash=sha256:{lock_hash}" if lock_hash else "") + "\n"
        return make_wheel(tmp_path, "stackhull", "1.1.0", {
            "stackhull/__init__.py": "__version__ = '1.1.0'\n",
            "stackhull/updates/__init__.py": "",
            "stackhull/updates/install_argv.py": Path(su.__file__).with_name("install_argv.py").read_text(encoding="utf-8"),
            "stackhull/updates/requirements.lock": "# test lock\n" + pin,
            "stackhull/cli.py": "def main():\n    print('selftest ok')\n    return 0\n",
        }, entry=entry)  # fmt: skip

    return opt, links, package


def build(world, state_dir, wheel):
    opt, links, _ = world
    plan = su.Plan(TS, "1.0.0", "1.1.0", str(wheel), str(links))
    su.build_venv(plan, opt, state_dir, python=str(opt / "venv-1.0.0" / "bin" / "python"))
    return opt


def test_a_real_build_installs_the_hashed_dependency_and_runs_the_new_selftest(world, state_dir):
    opt = build(world, state_dir, world[2]())
    new = opt / "venv-1.1.0"
    assert not (opt / "venv-1.1.0.tmp").exists()
    assert subprocess.run([new / "bin" / "python", "-c", "import hulldep; print(hulldep.VALUE)"], capture_output=True, text=True, check=True).stdout == "7\n"
    assert str(opt / "venv-1.1.0.tmp") not in (new / "bin" / "stackhull").read_text(encoding="utf-8").splitlines()[0]
    assert os.readlink(opt / "current") == "venv-1.0.0"  # building never swaps


def test_a_dependency_whose_hash_does_not_match_is_refused_by_the_real_uv(world, state_dir):
    with pytest.raises(su.SelfUpdateError, match="installing the dependencies failed"):
        build(world, state_dir, world[2]("0" * 64))
    opt = world[0]
    assert sorted(p.name for p in opt.glob("venv-*")) == ["venv-1.0.0"] and os.readlink(opt / "current") == "venv-1.0.0"


def test_a_lock_without_a_hash_never_reaches_uv(world, state_dir):
    with pytest.raises(su.SelfUpdateError, match="install argv failed"):  # the new package's own argv builder refuses
        build(world, state_dir, world[2](None))
    assert sorted(p.name for p in world[0].glob("venv-*")) == ["venv-1.0.0"]


def test_uv_itself_also_refuses_an_unhashed_requirement_under_require_hashes(world, tmp_path):
    opt, links, _ = world
    req = tmp_path / "req.txt"
    req.write_text("hulldep==1.0.0\n")
    py = str(opt / "venv-1.0.0" / "bin" / "python")
    done = subprocess.run([str(opt / "bin" / "uv"), "--no-config", "pip", "install", "--python", py, "--require-hashes",
                           "--no-deps", "--offline", "--find-links", str(links), "-r", str(req)],
                          capture_output=True, text=True, check=False)  # fmt: skip
    assert done.returncode != 0 and "hash" in (done.stdout + done.stderr).lower()


def test_the_real_swap_is_atomic_and_keeps_the_relative_link(world):
    opt = world[0]
    (opt / "venv-1.1.0").mkdir()
    su._swap(opt, "venv-1.1.0")
    assert os.readlink(opt / "current") == "venv-1.1.0" and not (opt / "current.new").exists()
    assert (opt / "current").resolve() == (opt / "venv-1.1.0").resolve()


def test_the_real_uv_installs_the_package_only_by_its_published_sha256(world, state_dir):
    opt, links, package = world
    wheel = Path(shutil.copy(package(), links))  # what the index serves
    py = str(opt / "venv-1.0.0" / "bin" / "python")
    plan = su.Plan(TS, "1.0.0", "1.1.0", None, str(links))
    with pytest.raises(su.SelfUpdateError, match="by its published sha256 failed"):
        su.build_venv(plan, opt, state_dir, python=py, hashes=lambda version: ["0" * 64])
    assert sorted(p.name for p in opt.glob("venv-*")) == ["venv-1.0.0"]
    su.build_venv(plan, opt, state_dir, python=py, hashes=lambda version: [hashlib.sha256(wheel.read_bytes()).hexdigest()])
    assert (opt / "venv-1.1.0" / "bin" / "stackhull").is_file() and os.readlink(opt / "current") == "venv-1.0.0"


def test_a_wheel_without_the_short_command_updates_an_install_that_has_both(world, state_dir):
    opt, _, package = world
    for name in ("cs", "stackhull"):  # the running release ships both commands
        script = opt / "venv-1.0.0" / "bin" / name
        script.write_text("#!/bin/sh\necho old\n")
        script.chmod(0o755)
    build(world, state_dir, package(entry=LONG_ONLY))  # the selftest starts the new venv's bin/stackhull
    new = opt / "venv-1.1.0"
    assert (new / "bin" / "stackhull").is_file() and not (new / "bin" / "cs").exists()
    su._swap(opt, "venv-1.1.0")
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}  # run the installed package, not the source tree
    done = subprocess.run([str(opt / "current" / "bin" / "stackhull")], capture_output=True, text=True, check=True, env=env)
    assert done.stdout == "selftest ok\n"
