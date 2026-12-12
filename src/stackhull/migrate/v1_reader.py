"""Reads a v0.1.5 install without changing it (WP-16, MIGRATION.md section 1, SECURITY S1).

Notes
-----
The v1 state is parsed as plain JSON, never by importing v1 code (D1). Allowlisted fields are kept
as values; every other key yields its name and a present flag only, and the value is dropped at once.
"""

from __future__ import annotations

import base64
import json
import os
import re
from shutil import which as _which
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from stackhull.migrate.ledger import Ledger
from stackhull.migrate.readonly import ReadOnlyDocker, read_file, run_readonly

V1_SCHEMA = 7
UPDATE_UNIT = "cognitivesystems-update.service"
MANAGER_DIRS = (
    "/var/lib/cognitivesystems",
    "/opt/cognitivesystems",
    "/etc/cognitivesystems",
)
ACME_NAMES = ("acme.json", "lets_encrypt_ssl.json")
_PROJECT_LABEL = {"com.docker.compose.project": "cognitivesystems"}
_VALUES = frozenset({
    "schema_version", "mode", "domain", "wildcard", "host_network_ipv4", "host_network_ipv6",
    "puid", "pgid", "installed", "site", "registries", "update_scheduler",
})  # fmt: skip
SECRET_KEYS = frozenset({
    "cf_dns_token", "passwords", "api_keys", "service_config", "image_registry_credentials",
    "dashboard", "admin_user", "catalog_sources", "image_registries", "network_assignments",
})  # fmt: skip
_OPAQUE = SECRET_KEYS  # the old private name, kept for existing imports
_SITE = {
    "paths": ("state_root", "install_root", "config_root", "storage_root", "docker_config",
              "workspace_root"),
    "network": ("subnet_v4", "subnet_v6", "enable_ipv6", "trusted_proxy_cidrs"),
    "dashboard": ("bind", "port"),
}  # fmt: skip
_SCHED = ("cadence", "interval", "schedule", "enabled", "time")


@dataclass(frozen=True)
class SecretRow:
    """One v1 secret and Stackhull secret it becomes (first present of ``v1_keys`` wins)."""

    new_name: str
    v1_keys: tuple[str, ...]


def _svc_password(v1_id: str) -> tuple[str, ...]:
    """v1's ``svc_password`` lookup order: qualified, bare, then the shared default."""
    return (f"passwords.svc.private/{v1_id}", f"passwords.svc.{v1_id}", "passwords.container_service")


# Only source secrets: derived ones are re-made by WP-05's ensure_derived(). Packs add app rows.
SECRET_MAP = (
    SecretRow("cloudflare.dns_token", ("cf_dns_token",)),
    SecretRow("crossseed.api_key", ("api_keys.crossseed",)),
    SecretRow("wg-easy.password", _svc_password("wg-easy")),
    SecretRow("portainer.admin_password", _svc_password("portainer")),
    SecretRow("paperless.admin_password", _svc_password("paperless")),
    SecretRow("code-server.password", _svc_password("code-server")),
    SecretRow("vaultwarden.admin_token", _svc_password("vaultwarden")),
    SecretRow("sftpgo.admin_password", _svc_password("sftpgo")),
)


@dataclass
class HostEnv:
    """The host facts the reader uses; tests replace each one."""

    run: Callable[..., tuple[int, str] | None] = run_readonly
    proc: Path = Path("/proc")
    home: Path = field(default_factory=Path.home)
    docker_config: Path = Path("/root/.docker/config.json")
    which: Callable[[str], str | None] = _which
    bin_dirs: tuple[Path, ...] = (Path("/usr/local/bin"), Path("/usr/bin"))
    manager_dirs: tuple[str, ...] = MANAGER_DIRS


@dataclass
class V1Install:
    """What ``detect_v1`` found; cheap to build and read-only."""

    state_path: Path | None
    version: str | None
    units: list[dict[str, str]]
    project_present: bool
    install_layout: dict[str, Any]
    probe_failed: bool = False  # the Docker query for v1 containers raised, so ``project_present`` is unknown


@dataclass
class V1Snapshot:
    """The parsed v1 state: allowlisted values, secret key names with present flags."""

    state_path: Path
    schema_version: Any = None
    values: dict[str, Any] = field(default_factory=dict)
    secret_flags: dict[str, bool] = field(default_factory=dict)
    unknown_keys: list[str] = field(default_factory=list)
    blockers: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _blocker(code: str, message: str, hint: str) -> dict[str, str]:
    return {"code": code, "message": message, "hint": hint}


def _unit_text(env: HostEnv) -> str | None:
    out = env.run(["systemctl", "cat", UPDATE_UNIT])
    return out[1] if out and out[0] == 0 else None


def _exec_start(env: HostEnv) -> tuple[bool, list[str]]:
    """Return ``(unit exists, ExecStart tokens)``."""
    text = _unit_text(env)
    if text is None:
        return False, []
    for line in text.splitlines():
        if line.startswith("ExecStart="):
            return True, line.removeprefix("ExecStart=").split()
    return True, []


def discover_state(
    flag: str | Path | None = None, env: HostEnv | None = None
) -> Path | None:
    """Find the v1 state file: the flag, then the update unit's ``--state``, then v1's default."""
    env = env or HostEnv()
    if flag:
        return Path(flag) if Path(flag).is_file() else None
    _, argv = _exec_start(env)
    for i, tok in enumerate(argv):
        cand = argv[i + 1] if tok == "--state" and i + 1 < len(argv) else None
        cand = tok.removeprefix("--state=") if tok.startswith("--state=") else cand
        if cand and Path(cand).is_file():
            return Path(cand)
    default = env.home / "cognitivesystems" / "state" / "state.json"
    return default if default.is_file() else None


def _scalar(v: Any) -> Any:
    if isinstance(v, str | int | float | bool) or v is None:
        return v
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str | int | bool)]
    return None


def _flags(prefix: str, value: Any, out: dict[str, bool], depth: int = 3) -> None:
    """Record ``prefix`` leaves as name -> non-empty; the values themselves are never kept."""
    if isinstance(value, dict) and depth:
        for k, v in value.items():
            _flags(f"{prefix}.{k}", v, out, depth - 1)
        out.setdefault(prefix, bool(value))
    else:
        out[prefix] = bool(value)


def _hosts(value: Any) -> list[str]:
    if isinstance(value, dict):
        return sorted(str(k) for k in value)
    return (
        sorted(x for x in value if isinstance(x, str))
        if isinstance(value, list)
        else []
    )


def _collision(paths: list[Path], env: HostEnv) -> list[dict[str, str]]:
    out = []
    for raw in paths:
        real = Path(os.path.realpath(raw))
        for mgr in env.manager_dirs:
            m = Path(os.path.realpath(mgr))
            if real == m or m in real.parents or real in m.parents:
                out.append(
                    _blocker(
                        "state_root_collision",
                        f"the v1 state root {real} overlaps the manager's {m}",
                        "move the v1 state root, then point the update unit's --state at it",
                    )
                )
    return out[:1]


def read_v1(state_path: str | Path, env: HostEnv | None = None) -> V1Snapshot:
    """Parse the v1 state at ``state_path``; unreadable or non-JSON state raises ``ValueError``."""
    env = env or HostEnv()
    path = Path(state_path)
    try:
        data = json.loads(read_file(path))
    except (OSError, ValueError) as exc:
        raise ValueError(f"unreadable v1 state ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ValueError("unreadable v1 state (not an object)")
    snap = V1Snapshot(path, data.get("schema_version"))
    for key, value in data.items():
        if key in _VALUES:
            continue
        if key not in _OPAQUE:
            snap.unknown_keys.append(key)
        _flags(key, value, snap.secret_flags)
    snap.values = {k: _scalar(data.get(k)) for k in _VALUES - {"installed", "site", "registries",
                                                            "update_scheduler"}}  # fmt: skip
    installed = data.get("installed")
    snap.values["installed"] = _hosts(installed)
    snap.values["registries"] = _hosts(data.get("registries"))
    sched = data.get("update_scheduler")
    snap.values["update_scheduler"] = (
        {k: _scalar(sched[k]) for k in _SCHED if k in sched}
        if isinstance(sched, dict)
        else {}
    )
    site = data.get("site") if isinstance(data.get("site"), dict) else {}
    snap.values["site"] = {
        grp: {k: _scalar(site[grp][k]) for k in keys if k in site[grp]}
        for grp, keys in _SITE.items() if isinstance(site.get(grp), dict)
    } | {k: _scalar(site[k]) for k in ("profile", "timezone") if k in site}  # fmt: skip
    for key in snap.unknown_keys:
        snap.warnings.append(f"unknown v1 state key {key!r} (name only, value dropped)")
    if snap.schema_version != V1_SCHEMA:
        snap.blockers.append(
            _blocker(
                "v1_schema",
                f"v1 state schema is {snap.schema_version!r}, expected {V1_SCHEMA}",
                "update v1 to v0.1.5 and run it once, then re-run the dry-run",
            )
        )
    roots = [path.parent]
    sroot = (snap.values["site"].get("paths") or {}).get("state_root")
    snap.blockers.extend(_collision(roots + ([Path(sroot)] if sroot else []), env))
    return snap


def secret_plan(
    flags: Mapping[str, bool], rows: tuple[SecretRow, ...] = SECRET_MAP
) -> list[dict[str, Any]]:
    """One ``{v1_key, new_name, present}`` per new name: the first present alternative wins."""
    out = []
    for row in rows:
        won = next((k for k in row.v1_keys if flags.get(k)), row.v1_keys[0])
        out.append(
            {"v1_key": won, "new_name": row.new_name, "present": bool(flags.get(won))}
        )
    return out


def env_key_names(directory: str | Path) -> list[str]:
    """Return the variable names in ``<directory>/.env``; values are never kept."""
    try:
        text = read_file(Path(directory) / ".env").decode("utf-8", "replace")
    except OSError:
        return []
    names = (ln.split("=", 1)[0].strip() for ln in text.splitlines() if "=" in ln)
    return sorted(n for n in names if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n))


def docker_registry_hosts(env: HostEnv) -> tuple[list[str], bool]:
    """Registry hosts from the docker config, and whether a credential helper is set."""
    try:
        cfg = json.loads(read_file(env.docker_config))
    except (OSError, ValueError):
        return [], False
    if not isinstance(cfg, dict):
        return [], False
    helper = bool(cfg.get("credsStore") or cfg.get("credHelpers"))
    return _hosts(cfg.get("auths")), helper


# ---------------------------------------------------------------- host: units, dashboard, layout


def _prop(env: HostEnv, unit: str) -> dict[str, str]:
    out = env.run(["systemctl", "show", unit, "--property=ActiveState,UnitFileState"])
    pairs = (
        ln.split("=", 1) for ln in (out[1] if out else "").splitlines() if "=" in ln
    )
    return {k: v for k, v in pairs}


_UNIT_NAME = r"cognitivesystems[\w@.\-]*\.(?:service|timer)"


def read_units(env: HostEnv) -> list[dict[str, str]]:
    """Return the ``cognitivesystems*`` units with their active and enabled state.

    ``list-units`` and ``list-timers`` show loaded units only, so a disabled timer that nothing
    references (and its static service) is found through ``list-unit-files`` (WP-130). Template
    unit files (``name@.service``) are not units and are left out.
    """
    names: set[str] = set()
    for verb in ("list-units", "list-timers"):
        out = env.run(
            ["systemctl", verb, "--all", "--plain", "--no-legend", "cognitivesystems*"]
        )
        names.update(re.findall(_UNIT_NAME, out[1] if out else ""))
    out = env.run(
        ["systemctl", "list-unit-files", "--plain", "--no-legend", "cognitivesystems*"]
    )
    names.update(
        n for n in re.findall(_UNIT_NAME, out[1] if out else "") if "@." not in n
    )
    rows = []
    for name in sorted(names):
        p = _prop(env, name)
        rows.append({"name": name, "active": p.get("ActiveState", "unknown"),
                     "enabled": p.get("UnitFileState", "unknown")})  # fmt: skip
    return rows


def listeners(env: HostEnv) -> list[tuple[int, int | None]]:
    """``(port, pid)`` for each TCP listener from ``ss -Htlnp``."""
    out = env.run(["ss", "-Htlnp"])
    found = []
    for line in (out[1] if out else "").splitlines():
        cols = line.split()
        if len(cols) < 4 or ":" not in cols[3]:
            continue
        pid = re.search(r"pid=(\d+)", line)
        found.append(
            (int(cols[3].rsplit(":", 1)[1] or 0), int(pid.group(1)) if pid else None)
        )
    return found


def dashboard(env: HostEnv, port: int = 8800) -> dict[str, Any]:
    """Classify the v1 dashboard as ``unit``, ``process`` or ``none``."""
    pid = next((p for q, p in listeners(env) if q == port), -1)
    if pid == -1:
        return {"kind": "none"}
    try:
        cg = read_file(env.proc / str(pid) / "cgroup").decode("utf-8", "replace")
    except (OSError, TypeError):
        cg = ""
    unit = re.search(r"/([^/\s]+\.service)\s*$", cg, re.M)
    return (
        {"kind": "unit", "unit": unit.group(1)}
        if unit
        else {"kind": "process", "pid": pid}
    )


def _venv_of(exe: Path) -> Path | None:
    # a venv's bin/python is a symlink to the base interpreter: find pyvenv.cfg before resolving the
    # exe, then resolve only the venv dir so every caller compares the same real path
    here = Path(os.path.abspath(exe))
    if here.parent.name in ("bin", "Scripts") and (here.parent.parent / "pyvenv.cfg").is_file():
        return Path(os.path.realpath(here.parent.parent))
    real = Path(os.path.realpath(exe))
    return real.parent.parent if real.parent.name in ("bin", "Scripts") else None


def install_layout(env: HostEnv) -> dict[str, Any]:
    """Find v1's venv, classify it and read its version from ``METADATA`` (v1 is never run)."""
    _, argv = _exec_start(env)
    exe = Path(argv[0]) if argv and "python" in Path(argv[0]).name else None
    exe = exe or (Path(w) if (w := env.which("cognitivesystems")) else None)
    venv = _venv_of(exe) if exe else None
    posix = venv.as_posix() if venv else ""
    if venv is None or any(
        posix == m or posix.startswith(m + "/") for m in env.manager_dirs
    ):
        return {"kind": "other", "venv": None, "links": [], "version": None}
    kind = (
        "pipx"
        if "pipx/venvs/cognitivesystems" in posix
        else ("venv" if (venv / "pyvenv.cfg").exists() else "other")
    )
    links = [str(d / "cognitivesystems") for d in env.bin_dirs
             if (d / "cognitivesystems").exists()
             and (_venv_of(d / "cognitivesystems") or Path("/")) == venv]  # fmt: skip
    meta = next(
        iter(
            sorted(
                venv.glob(
                    "lib/python*/site-packages/cognitivesystems-*.dist-info/METADATA"
                )
            )
            + sorted(
                venv.glob("Lib/site-packages/cognitivesystems-*.dist-info/METADATA")
            )
        ),
        None,
    )
    version = None
    if meta is not None:
        m = re.search(
            r"^Version:\s*(\S+)", read_file(meta).decode("utf-8", "replace"), re.M
        )
        version = m.group(1) if m else None
    return {"kind": kind, "venv": str(venv), "links": links, "version": version}


def detect_v1(
    docker: ReadOnlyDocker | None = None, env: HostEnv | None = None
) -> V1Install | None:
    """Return a ``V1Install`` when the update unit, the default state or the compose project exists."""
    env = env or HostEnv()
    unit, _ = _exec_start(env)
    state = discover_state(None, env)
    present = False
    failed = False
    if docker is not None:
        try:
            present = bool(docker.list_containers(_PROJECT_LABEL, True))
        except Exception:  # a missing daemon just means no signal
            present, failed = False, True
    if not (unit or state or present):
        return None
    layout = install_layout(env)
    return V1Install(state, layout["version"], read_units(env), present, layout, failed)


def retired_v1(
    v1: V1Install | None, env: HostEnv | None = None, roots: Iterable[Path | str] = ()
) -> Path | None:
    """Return the finalized ledger dir when ``v1`` is only a leftover state file, else ``None``.

    Retired means all of: a v1 state path was found; the Docker query ran and found no v1 compose containers;
    the ``systemctl cat`` probe ran and found no v1 update unit; and the newest ``<root>/migration/*/ledger.json``
    of some root is readable, of the current ledger version, ``finalized``, and its
    ``facts.finalize.state_root`` (the marker ``migrate/finalize.py`` writes) is present and equals the state
    file's directory, so a ledger can only retire the state dir it finalized. Any probe that could not run (systemctl
    missing or timed out, Docker raised) fails closed: not retired. Only the v1 update unit is checked, never
    ``v1.units``: that list also holds the predecessor product's own ``cognitivesystems.service``, which may
    legitimately outlive the migration. The state file is never opened: it holds v1 secrets, so only the path is
    compared.
    """
    if v1 is None or v1.state_path is None or v1.project_present or v1.probe_failed:
        return None
    probe = (env or HostEnv()).run(["systemctl", "cat", UPDATE_UNIT])
    if probe is None or probe[0] == 0:  # cannot tell, or the update unit exists
        return None
    here = Path(v1.state_path).parent
    for root in roots:
        base = Path(root) / "migration"
        try:
            names = sorted(p.name for p in base.iterdir() if (p / "ledger.json").is_file())
        except OSError:
            continue
        if not names:
            continue
        try:  # the newest ledger decides for this root; an unreadable or foreign-version one retires nothing
            data = Ledger.load(base / names[-1]).data
        except ValueError:
            continue
        if data.get("state") != "finalized":
            continue
        facts = data.get("facts")
        fin = facts.get("finalize") if isinstance(facts, dict) else None
        kept = fin.get("state_root") if isinstance(fin, dict) else None
        if _same_dir(kept, here):
            return base / names[-1]
    return None


def retired_v1_at(v1: V1Install | None, env: HostEnv | None = None, state_dir: Path | str | None = None) -> Path | None:
    """``retired_v1`` over the manager's own state dir (when known) and the default one: the CLI's and API's roots."""
    from stackhull.core.paths import DEFAULT_STATE_DIR

    roots: list[Path | str] = [DEFAULT_STATE_DIR]
    if state_dir is not None:
        roots.insert(0, state_dir)
    return retired_v1(v1, env, roots)


def _same_dir(a: Any, b: Path) -> bool:
    if not isinstance(a, str):
        return False
    try:
        return Path(a) == b or Path(a).resolve() == b.resolve()
    except OSError:
        return False


# ---------------------------------------------------------------- acme.json


def find_acme(mounts: list[dict]) -> Path | None:
    """Locate the ACME store through a container's mounts (the file, or a mounted directory)."""
    for m in mounts:
        src = Path(str(m.get("Source", "")))
        if src.name in ACME_NAMES and src.is_file():
            return src
        if src.is_dir():
            hit = next((src / n for n in ACME_NAMES if (src / n).is_file()), None)
            if hit:
                return hit
    return None


def read_acme(path: Path) -> list[dict[str, Any]]:
    """Cert metadata only. ``key`` and ``Account`` are never decoded."""
    from cryptography import x509

    try:
        doc = json.loads(read_file(path))
    except (OSError, ValueError):
        return []
    certs = []
    for resolver, body in doc.items() if isinstance(doc, dict) else ():
        for entry in (body.get("Certificates") or []) if isinstance(body, dict) else []:
            try:
                cert = x509.load_pem_x509_certificate(
                    base64.b64decode(entry["certificate"])
                )
                cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
                issuer = cn[0].value if cn else ""
                dom = entry.get("domain") or {}
                not_after: datetime = cert.not_valid_after_utc
            except (KeyError, ValueError, TypeError):
                continue
            certs.append({
                "resolver": resolver, "main": dom.get("main"), "sans": dom.get("sans") or [],
                "not_after": not_after.isoformat(), "issuer": str(issuer),
                "staging": "STAGING" in str(issuer).upper(),
            })  # fmt: skip
    return certs
