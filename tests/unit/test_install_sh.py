"""``install.sh`` run for real under bash against a temp root, with stub commands (Linux only)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytestmark = pytest.mark.linux

INSTALL = Path(__file__).resolve().parents[2] / "install.sh"
VERSION = "1.2.3"
WHEEL = f"stackhull-{VERSION}-py3-none-any.whl"
UV_PIN = "0.12.23"

STUBS = {
    "id": 'echo "${STUB_UID:-0}"',
    "uname": 'echo "${STUB_ARCH:-x86_64}"',
    "docker": 'case "$1" in\n  version) echo "${STUB_DOCKER:-28.1.0}";;\n  compose) echo "${STUB_COMPOSE:-2.35.0}";;\nesac',
    "systemctl": 'echo "systemctl $*" >> "$STUB_LOG"\n'
                 'case "$1" in\n'
                 '  is-active) [ -e "$STUB_STATE/active" ];;\n'
                 '  enable) [ "$2" = "--now" ] && touch "$STUB_STATE/active"; true;;\n'
                 '  restart) touch "$STUB_STATE/active";;\n'
                 'esac',  # fmt: skip
    "curl": 'echo "curl $*" >> "$STUB_LOG"\n'
            'out=""; prev=""\n'
            'for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; done\n'
            'case "$*" in *api/health*) exit "${STUB_HEALTH:-0}";; esac\n'
            'case "$*" in *pypi.org/pypi/stackhull/*/json*)\n'
            '  [ -z "${STUB_PYPI_JSON:-}" ] || cat "$STUB_PYPI_JSON"; exit "${STUB_PYPI:-0}";; esac\n'
            '[ -n "$out" ] && echo "not a real archive" > "$out"\n'
            'exit 0',  # fmt: skip
    "journalctl": "exit 0",
    "sleep": "exit 0",
}


def _host_path() -> str:
    """The host PATH minus any dir that already has a ``stackhull`` (e.g. the CI venv's bin)."""
    dirs = os.environ["PATH"].split(os.pathsep)
    return os.pathsep.join(d for d in dirs if not os.access(os.path.join(d, "stackhull"), os.X_OK))


CS_STUB = """#!/bin/sh
echo "cs $*" >> "$STUB_LOG"
case "$1" in
  doctor) [ -e "$STUB_STATE/v1" ] && echo '{"checks": [{"id": "v1.detected", "status": "warn"}]}' || echo '{"checks": []}';;
  _install-unit) echo "changed: ${STUB_CHANGED:-nothing}";;
  setup) echo "setup token: AAAA-FAKE";;
esac
exit 0
"""

# The venv's python: ``-I -c`` is install.sh's version query (a fake version, STUB_PYVER) or, when the
# code reads ``digests``, its PyPI hash extraction (run by the real python3); anything else is
# ``-m stackhull.updates.install_argv``, which prints the lock argv.
PY_STUB = """#!/bin/sh
case "$3" in *digests*) exec python3 "$@";; esac
if [ "$2" = "-c" ]; then echo "${STUB_PYVER:-cpython 3.12.11}"; exit 0; fi
printf 'pip\\ninstall\\n--require-hashes\\n'
"""

UV_STUB = f"""#!/bin/sh
echo "uv $* [index=${{UV_INDEX_URL:-}}]" >> "$STUB_LOG"
prev=""; for a; do [ "$prev" = "-r" ] && sed 's/^/req: /' "$a" >> "$STUB_LOG"; prev="$a"; done
case "$1" in
  --version) echo "uv {UV_PIN}";;
  --no-config)
    if [ "$2" = "venv" ]; then
      for last; do :; done
      mkdir -p "$last/bin"
      cp "$STUB_PY" "$last/bin/python"
      ln -s /bin/sh "$last/bin/sh"
      {{ printf '#!%s/bin/sh\\n' "$last"; tail -n +2 "$STUB_CS"; }} > "$last/bin/stackhull"
      chmod 0755 "$last/bin/python" "$last/bin/stackhull"
      [ -n "${{STUB_NO_SHORT:-}}" ] || {{ cp "$last/bin/stackhull" "$last/bin/cs"; chmod 0755 "$last/bin/cs"; }}
    fi;;
esac
exit 0
"""


def _script(path: Path, body: str) -> None:
    path.write_text(body if body.startswith("#!") else f"#!/bin/bash\n{body}\n")
    path.chmod(0o755)


class Box:
    def __init__(self, tmp: Path):
        self.root = tmp / "root"
        self.bin = tmp / "stubs"
        self.state = tmp / "state"
        self.log = tmp / "calls.log"
        self.wheel = tmp / "dist" / WHEEL
        for d in (self.root / "run/systemd/system", self.bin, self.state, self.wheel.parent):
            d.mkdir(parents=True)
        self.log.write_text("")
        self.wheel.write_bytes(b"wheel one")
        for name, body in STUBS.items():
            _script(self.bin / name, body)
        _script(self.bin / "cs-stub", CS_STUB)
        _script(self.bin / "py-stub", PY_STUB)

    @property
    def opt(self) -> Path:
        return self.root / "opt/stackhull"

    def stub_uv(self) -> None:
        (self.opt / "bin").mkdir(parents=True, exist_ok=True)
        (self.opt / ".cs-root").write_text("stackhull\n")
        _script(self.opt / "bin/uv", UV_STUB)

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def run(self, *args: str, **env: str):
        argv = list(args) if args else ["--wheel", str(self.wheel)]
        full = {**os.environ, "PATH": f"{self.bin}:{_host_path()}", "CS_INSTALL_ROOT": str(self.root),
                "STUB_LOG": str(self.log), "STUB_STATE": str(self.state), "STUB_CS": str(self.bin / "cs-stub"),
                "STUB_PY": str(self.bin / "py-stub"),
                "UV_INDEX_URL": "https://evil.example.com/simple", **env}  # fmt: skip
        return subprocess.run(["bash", str(INSTALL), *argv], env=full, capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL)  # fmt: skip


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def tree(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")}


def test_script_syntax_pin_and_no_dev_table():
    assert subprocess.run(["bash", "-n", str(INSTALL)]).returncode == 0
    text = INSTALL.read_text()
    assert f'UV_VERSION="{UV_PIN}"' in text
    assert "fixture_apps_dir" not in text
    assert "[dev]" not in text


@pytest.mark.parametrize(
    ("env", "argv", "needle"),
    [
        ({"STUB_UID": "1000"}, None, "Run as root"),
        ({"STUB_ARCH": "armv7l"}, None, "CPU architecture armv7l is not supported"),
        ({"STUB_DOCKER": "27.5.1"}, None, "Docker Engine 27.5.1 is too old"),
        ({"STUB_COMPOSE": "2.30.0"}, None, "Docker Compose 2.30.0 is too old"),
        ({}, ["--wheel", "/x/not-a-wheel.whl"], "wheel not found"),
        ({}, ["--bogus"], "unknown option"),
        ({}, ["--port", "99999"], "--port must be"),
        ({}, ["--offline"], "--offline needs"),
    ],
)  # fmt: skip
def test_refusals_write_nothing(box, env, argv, needle):
    before = tree(box.root)
    res = box.run(*(argv or ["--wheel", str(box.wheel)]), **env)
    assert res.returncode == 1, res.stderr
    assert needle in res.stdout + res.stderr
    assert tree(box.root) == before


def test_no_systemd_writes_nothing(box):
    (box.root / "run/systemd/system").rmdir()
    before = tree(box.root)
    res = box.run()
    assert res.returncode == 1
    assert "systemd is required" in res.stderr
    assert tree(box.root) == before


def test_unparseable_docker_version_is_a_warning(box):
    res = box.run("--preflight-only", "--wheel", str(box.wheel), STUB_DOCKER="weird")
    assert res.returncode == 0, res.stderr
    assert "could not read the Docker Engine version" in res.stderr


def test_preflight_only_writes_nothing(box):
    before = tree(box.root)
    res = box.run("--preflight-only", "--wheel", str(box.wheel))
    assert res.returncode == 0, res.stderr
    assert tree(box.root) == before


def test_occupied_root_without_marker_is_refused(box):
    (box.root / "etc/stackhull").mkdir(parents=True)
    res = box.run()
    assert res.returncode == 1
    assert "install_root_occupied" in res.stderr


def test_busy_port_is_refused(box):
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        res = box.run("--wheel", str(box.wheel), "--port", str(s.getsockname()[1]))
    assert res.returncode == 1
    assert "is in use" in res.stderr


def test_min_version_does_not_apply_to_wheel(box):
    box.stub_uv()
    old = box.wheel.parent / "stackhull-0.1.5-py3-none-any.whl"
    old.write_bytes(b"old")
    assert box.run("--wheel", str(old)).returncode == 0


def test_wheel_sha256_mismatch_aborts(box):
    res = box.run("--wheel", str(box.wheel), "--wheel-sha256", "0" * 64)
    assert res.returncode == 1
    assert "does not match" in res.stderr
    assert not box.opt.exists()


def test_wheel_sha256_is_printed(box):
    box.stub_uv()
    res = box.run()
    assert hashlib.sha256(b"wheel one").hexdigest() in res.stdout


def test_happy_path(box):
    box.stub_uv()
    res = box.run()
    assert res.returncode == 0, res.stderr
    assert os.readlink(box.opt / "current") == f"venv-{VERSION}"
    assert (box.opt / f"venv-{VERSION}/bin/stackhull").is_file()
    assert not (box.opt / f"venv-{VERSION}.tmp").exists()
    shebang = (box.opt / f"venv-{VERSION}/bin/stackhull").read_text().splitlines()[0]
    assert shebang == f"#!{box.opt}/venv-{VERSION}/bin/sh"  # repointed at the final venv, not the .tmp build dir
    assert os.readlink(box.root / "usr/local/bin/cs") == "/opt/stackhull/current/bin/stackhull"
    assert os.readlink(box.root / "usr/local/bin/stackhull") == "/opt/stackhull/current/bin/stackhull"
    assert f"Installed StackHull {VERSION}" in res.stdout
    assert "AAAA-FAKE" in res.stdout
    calls = box.calls()
    assert "systemctl enable --now stackhull.service" in calls
    assert any(c.startswith("uv --no-config python install --no-bin 3.12") for c in calls)
    assert any("--no-deps" in c and str(box.wheel) in c for c in calls)
    assert any("--require-hashes" in c for c in calls)  # the lock install, built by install_argv
    assert "cs doctor --preflight --json" in calls


def _url_hosts(calls: list[str]) -> set[str]:
    """The hostnames the logged commands address over a scheme; parsed, never a substring match."""
    return {h for c in calls for t in c.split() if "://" in t if (h := urlsplit(t.strip("'\"")).hostname)}


def test_host_uv_settings_are_cleared(box):
    box.stub_uv()
    res = box.run()
    assert res.returncode == 0
    assert "evil.example.com" not in _url_hosts(box.calls())


WHEEL_SHA, SDIST_SHA = "a" * 64, "b" * 64


def _release(version=VERSION, wheel_sha=WHEEL_SHA, wheel=True):
    files = [{"packagetype": "sdist", "filename": f"stackhull-{version}.tar.gz", "digests": {"sha256": SDIST_SHA}}]
    if wheel:
        files.append({"packagetype": "bdist_wheel", "filename": f"stackhull-{version}-py3-none-any.whl",
                      "digests": {"sha256": wheel_sha}})  # fmt: skip
    return {"info": {"version": version}, "urls": files}


def _pypi(box, doc) -> dict[str, str]:
    path = box.state / "release.json"
    path.write_text(json.dumps(doc) if isinstance(doc, dict) else doc)
    return {"STUB_PYPI_JSON": str(path)}


def test_the_index_package_is_pinned_to_its_published_wheel_sha256(box):
    box.stub_uv()
    res = box.run("--version", VERSION, **_pypi(box, _release()))
    assert res.returncode == 0, res.stderr
    calls = box.calls()
    assert any(c.startswith("curl") and f"pypi.org/pypi/stackhull/{VERSION}/json" in c for c in calls)
    [install] = [c for c in calls if "--no-deps" in c]
    assert "--require-hashes -r" in install and install.split(" [index=")[0].endswith("package.req")
    assert f"req: stackhull=={VERSION} --hash=sha256:{WHEEL_SHA}" in calls  # the sdist is never admitted
    assert not any(SDIST_SHA in c for c in calls)


@pytest.mark.parametrize(
    ("doc", "env"),
    [(_release(wheel=False), {}), (_release(version="1.2.4"), {}), (_release(wheel_sha="A" * 64), {}),
     (_release(wheel_sha="a" * 63), {}), ("not json", {}), (None, {"STUB_PYPI": "22"})],
    ids=["no-wheel", "another-version", "upper-case-hash", "short-hash", "not-json", "curl-fails"],
)  # fmt: skip
def test_no_published_wheel_sha256_installs_nothing(box, doc, env):
    box.stub_uv()
    res = box.run("--version", VERSION, **(_pypi(box, doc) if doc is not None else {}), **env)
    assert res.returncode == 1
    assert f"could not read the wheel sha256 PyPI publishes for stackhull {VERSION}" in res.stderr
    assert not any("--no-deps" in c for c in box.calls())  # fails closed before the package installs
    assert not (box.opt / "current").exists() and not (box.opt / f"venv-{VERSION}").exists()


def test_an_operator_wheel_reads_no_published_hash(box):
    box.stub_uv()
    assert box.run().returncode == 0
    assert "pypi.org" not in _url_hosts([c for c in box.calls() if c.startswith("curl")])
    assert not any("--require-hashes -r" in c for c in box.calls())


def test_v1_host_gets_the_stackhull_link_too(box):
    box.stub_uv()
    (box.state / "v1").touch()
    res = box.run()
    assert res.returncode == 0, res.stderr
    assert (box.root / "usr/local/bin/cs").is_symlink()
    assert (box.root / "usr/local/bin/stackhull").is_symlink()


def test_foreign_stackhull_on_path_is_left(box):
    box.stub_uv()
    _script(box.bin / "stackhull", "exit 0")
    assert box.run().returncode == 0
    assert not (box.root / "usr/local/bin/stackhull").exists()


def _usr_bin(box):
    d = box.root / "usr/local/bin"
    d.mkdir(parents=True, exist_ok=True)
    return d


def test_a_dangling_foreign_stackhull_link_is_left(box):
    box.stub_uv()
    (_usr_bin(box) / "stackhull").symlink_to("/nonexistent/elsewhere")
    res = box.run()
    assert res.returncode == 0, res.stderr
    assert os.readlink(box.root / "usr/local/bin/stackhull") == "/nonexistent/elsewhere"
    assert (box.root / "usr/local/bin/cs").is_symlink()


def test_our_own_stackhull_link_is_kept(box):
    box.stub_uv()
    (_usr_bin(box) / "stackhull").symlink_to("/opt/stackhull/current/bin/stackhull")
    res = box.run()
    assert res.returncode == 0, res.stderr
    assert os.readlink(box.root / "usr/local/bin/stackhull") == "/opt/stackhull/current/bin/stackhull"


def test_links_an_earlier_install_made_are_pointed_at_the_long_command(box):
    box.stub_uv()
    for name in ("cs", "stackhull"):
        (_usr_bin(box) / name).symlink_to("/opt/stackhull/current/bin/cs")
    res = box.run()
    assert res.returncode == 0, res.stderr
    for name in ("cs", "stackhull"):
        assert os.readlink(box.root / "usr/local/bin" / name) == "/opt/stackhull/current/bin/stackhull"


def test_a_venv_without_the_short_entry_point_installs(box):
    box.stub_uv()
    res = box.run(STUB_NO_SHORT="1")
    assert res.returncode == 0, res.stderr
    assert not (box.opt / f"venv-{VERSION}/bin/cs").exists()
    assert os.readlink(box.root / "usr/local/bin/cs") == "/opt/stackhull/current/bin/stackhull"
    calls = box.calls()
    assert "cs _install-unit" in calls
    assert any(c.startswith("cs setup --issue-token") for c in calls)


def test_installer_accepts_any_install_marker_with_our_content(box):
    box.stub_uv()
    (box.opt / ".cs-root").rename(box.opt / ".other-root")
    res = box.run()
    assert res.returncode == 0, res.stderr
    assert (box.opt / ".cs-root").read_text() == "stackhull\n"


@pytest.mark.parametrize("content", ["something else\n", ""])
def test_an_install_marker_with_other_content_is_refused(box, content):
    box.stub_uv()
    (box.opt / ".cs-root").unlink()
    (box.opt / ".other-root").write_text(content)
    before = tree(box.root)
    res = box.run()
    assert res.returncode == 1
    assert "install_root_occupied" in res.stderr
    assert tree(box.root) == before


def test_a_foreign_executable_at_the_link_path_is_left(box):
    box.stub_uv()
    _script(_usr_bin(box) / "stackhull", "echo mine")
    res = box.run()
    assert res.returncode == 0, res.stderr
    assert not (box.root / "usr/local/bin/stackhull").is_symlink()
    assert "echo mine" in (box.root / "usr/local/bin/stackhull").read_text()


def test_a_directory_at_the_link_path_is_left_without_aborting(box):
    box.stub_uv()
    (_usr_bin(box) / "stackhull").mkdir()
    res = box.run()
    assert res.returncode == 0, res.stderr
    assert (box.root / "usr/local/bin/stackhull").is_dir()
    assert (box.root / "usr/local/bin/cs").is_symlink()


def test_second_run_changes_nothing_and_does_not_restart(box):
    box.stub_uv()
    assert box.run().returncode == 0
    first = tree(box.root)
    box.log.write_text("")
    res = box.run()
    assert res.returncode == 0, res.stderr
    calls = box.calls()
    assert not any(" venv " in c for c in calls)
    assert "systemctl restart stackhull.service" not in calls
    assert tree(box.root) == first


def test_other_version_is_handed_to_self_update(box):
    box.stub_uv()
    assert box.run().returncode == 0
    box.log.write_text("")
    newer = box.wheel.parent / "stackhull-1.3.0-py3-none-any.whl"
    newer.write_bytes(b"newer")
    res = box.run("--wheel", str(newer))
    assert res.returncode == 0, res.stderr
    assert f"cs self-update --yes --wheel {newer}" in box.calls()
    assert os.readlink(box.opt / "current") == f"venv-{VERSION}"


def test_bad_uv_hash_aborts_before_uv_runs(box):
    res = box.run()  # no stub uv: the pinned download is attempted
    assert res.returncode == 1
    assert "sha256" in res.stderr
    assert any(c.startswith("curl") and f"/{UV_PIN}/uv-x86_64-unknown-linux-gnu.tar.gz" in c for c in box.calls())
    assert not any(c.startswith("uv ") for c in box.calls())
    assert not (box.opt / "bin/uv").exists()
    assert not (box.opt / f"venv-{VERSION}").exists()
    assert not (box.opt / "current").exists()


def test_failed_preflight_in_python_leaves_no_install(box):
    box.stub_uv()
    cs = box.bin / "cs-stub"
    cs.write_text(CS_STUB.replace("doctor)", 'doctor) echo "{}"; exit 1;;\n  nope)'))
    res = box.run()
    assert res.returncode == 1
    assert not (box.opt / "current").exists()
    assert not (box.opt / f"venv-{VERSION}").exists()


def test_offline_needs_no_network(box):
    box.stub_uv()
    links = box.wheel.parent
    res = box.run("--offline", "--wheel", str(box.wheel), "--find-links", str(links), "--python", "/usr/bin/python3")
    py = subprocess.run(["/usr/bin/python3", "-c", "import sys;print(sys.implementation.name == 'cpython' and "
                         "(3, 12, 11) <= sys.version_info[:3] < (3, 13))"], capture_output=True, text=True).stdout.strip()  # fmt: skip
    if py == "True":
        assert res.returncode == 0, res.stderr
        assert not any(c.startswith("curl") and "pypi" in c for c in box.calls())
    else:  # e.g. a distro 3.12.3, or another line: below the floor
        assert "is not a CPython 3.12 interpreter at 3.12.11 or newer" in res.stderr


@pytest.mark.parametrize(
    ("found", "accepted"),
    [("cpython 3.12.10", False), ("cpython 3.12.11", True), ("cpython 3.12.13", True), ("cpython 3.11.13", False),
     ("cpython 3.13.5", False), ("pypy 3.12.11", False), (None, False)],
)  # fmt: skip
def test_the_python_floor_for_a_given_interpreter(box, found, accepted):
    fake = box.bin / "fake-python"
    _script(fake, f'echo "{found}"' if found else "exit 1")  # a fake version, no real interpreter
    before = tree(box.root)
    res = box.run("--preflight-only", "--wheel", str(box.wheel), "--python", str(fake))
    assert (res.returncode == 0) is accepted, res.stderr
    if not accepted:
        assert f"--python {fake} is not a CPython 3.12 interpreter at 3.12.11 or newer" in res.stderr
    assert tree(box.root) == before


def test_a_managed_python_below_the_floor_is_refused_before_the_package_installs(box):
    box.stub_uv()
    res = box.run(STUB_PYVER="cpython 3.12.10")
    assert res.returncode == 1
    assert "the venv's Python is cpython 3.12.10, below CPython 3.12.11" in res.stderr
    assert not any("--no-deps" in c for c in box.calls())  # no package code was installed or run
    assert not (box.opt / "current").exists() and not (box.opt / f"venv-{VERSION}").exists()


def test_a_rerun_rebuilds_a_venv_whose_python_is_below_the_floor(box):
    box.stub_uv()
    assert box.run().returncode == 0
    box.log.write_text("")
    res = box.run(STUB_PYVER="cpython 3.12.10")  # the kept venv's interpreter now reports an old patch level
    assert res.returncode == 1 and "below CPython 3.12.11" in res.stderr
    assert any(" venv " in c for c in box.calls())  # not kept: rebuilt, and the rebuild is refused
    assert os.readlink(box.opt / "current") == f"venv-{VERSION}"  # the working install is untouched


def test_unhealthy_service_prints_hint_and_keeps_install(box):
    box.stub_uv()
    res = box.run(STUB_HEALTH="22")
    assert res.returncode == 1
    assert "did not become healthy" in res.stderr
    assert (box.opt / "current").is_symlink()


def test_works_from_stdin(box):
    box.stub_uv()
    full = {**os.environ, "PATH": f"{box.bin}:{_host_path()}", "CS_INSTALL_ROOT": str(box.root),
            "STUB_LOG": str(box.log), "STUB_STATE": str(box.state), "STUB_CS": str(box.bin / "cs-stub"),
            "STUB_PY": str(box.bin / "py-stub")}  # fmt: skip
    res = subprocess.run(["bash", "-s", "--", "--wheel", str(box.wheel)], input=INSTALL.read_text(),
                         env=full, capture_output=True, text=True, timeout=60)  # fmt: skip
    assert res.returncode == 0, res.stderr
