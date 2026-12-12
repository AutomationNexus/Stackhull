"""The phases of ``stalwart.upgrade`` (WP-215e): P1 snapshot + dump, P2 convert, P3 migrate, P4 cutover, P5 verify, R.

Directories. ``live`` is the generation-0 mount (``/opt/stalwart``: ``etc/config.toml`` and ``data/``) and is
never written from P1 to P5. ``work`` is ``<config_root>/.cs-stalwart-upgrade`` (0700: the dump holds secrets;
resolved and refused unless it sits directly under the resolved config root, wiped at the start of a run) with
the downloaded ``migrate_v016.py``, the dump, a copy of the 0.15 config tree (``opt``: what a
``%{file:/opt/stalwart/...}%`` macro may read), the 0.16 copy (``v016/etc``, ``v016/lib``), the CLI input and the
migrate state. ``g1`` is ``live/g1``,
the generation-1 store P3 writes (``g1/etc``, ``g1/data``); a pre-cutover rollback removes it again, so ``live``
is byte-for-byte what it was.

Secrets. The 0.15 admin password is the stored ``stalwart.admin_password`` (the fallback ``admin``); the 0.16
recovery password is random, in memory only, and goes to the daemon as the env of the one-shot 0.16 container and
of the CLI container (D33). Both are registered for redaction before any log line can carry them.

Network and HTTP are module-level seams (``_dump_015``, ``_wait_ready``, ``_verify_g1``) so the job is tested
against the fake controller; the real ones run on the VM gate.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from stackhull.apps import generations
from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade.guards import tree_hash  # the 0.15 dir proof (shared, WP-233a)
from stackhull.apps.stalwart.hooks import CERT_FILES, STORE_CONFIG
from stackhull.core import redaction
from stackhull.docker.controller import OneshotMount
from stackhull.docker.images import helper_image, pin_parts
from stackhull.links.stalwart_jmap import FORWARDED_HOPS, FORWARDED_IP_SOURCE

APP = su.APP
MAIN = "cs-stalwart"
RECOVERY = "cs-stalwart-upgrade"  # the one-shot 0.16.27 recovery container
# hookctx.HELPER_LABEL: the startup sweep (lifecycle/helper_sweep.py) removes a leftover helper and restarts the app
HELPER_LABELS = {"io.stackhull.helper": APP}
RECOVERY_USER = "recovery"
WORK_NAME = ".cs-stalwart-upgrade"
RECOVERY_ENV = "STALWART_RECOVERY_ADMIN"
ADMIN_USER = "cs-admin"
UID = "2000:2000"  # the 0.16, 1.x, migrate and CLI images run as 2000
READY_WAIT = 180.0
MIGRATE_TIMEOUT = 4 * 3600
CLI_TIMEOUT = 3600
SELECTOR = re.compile(r"^signature\..+\.selector$")  # the id holds the domain (``rsa-example.com``)
DOMAINKEY = re.compile(r"(?m)^\s*([A-Za-z0-9_-]+)\._domainkey\b")
UNMIGRATED_FILE = "unmigrated.txt"  # the converter's per-prefix summary of the 0.15 settings it could not map
UNMIGRATED_LINE = re.compile(r"^\s+(\S+)\s+(\d+) keys?$")  # ``  <first two key segments>   <n> keys``
UNMIGRATED_MAX = 100  # prefixes put in the job log; the rest is a count
ANSWERS = f"""version = 1

[global.categories]
include = ["settings", "principals", "mail", "calendars", "contacts", "files", "sieve", "identities",
           "push_subscriptions", "spam_samples", "reports", "archive", "spam_model", "queue", "tasks", "telemetry"]

[global.changed_defaults]
policy = "recommended"

[instance.http_forwarded."x:Http"]
source = "{FORWARDED_IP_SOURCE}"
hops = {FORWARDED_HOPS}
"""


class UpgradeError(RuntimeError):
    """A phase failed; the text names the phase and never carries a secret."""


@dataclass(frozen=True)
class Dirs:
    """Where each phase reads and writes (see the module docstring); build it with ``Dirs.at(live, root)``."""

    live: Path
    g1: Path
    work: Path
    script: Path
    dump: Path
    opt: Path
    v016_etc: Path
    v016_lib: Path
    cli: Path
    state: Path

    @classmethod
    def at(cls, live: str | Path, root: str | Path) -> Dirs:
        """Return the layout for the generation-0 dir ``live``, the work dir under the config ``root`` (S1).

        Raises ``UpgradeError`` when ``live`` is empty or the work dir is a symlink or resolves outside ``root``.
        """
        if not str(live or "").strip():
            raise UpgradeError("no Stalwart data directory is known")
        live, base = Path(live), Path(root).resolve()
        work = base / WORK_NAME
        if work.is_symlink() or work.resolve().parent != base:
            raise UpgradeError(f"the upgrade work dir {WORK_NAME} is not a plain directory under the config root")
        return cls(live, live / "g1", work, work / su.MIGRATE_V016_NAME, work / "dump", work / "opt",
                   work / "v016" / "etc", work / "v016" / "lib", work / "cli", work / "migrate-state")  # fmt: skip


def _chown_tree(path: Path, owner: str = UID) -> None:
    if os.name != "posix" or os.geteuid() != 0:  # a test or a dev box: nothing to hand over
        return
    uid, gid = (int(x) for x in owner.split(":"))
    for root, dirs, files in os.walk(path):
        for name in (root, *(os.path.join(root, n) for n in (*dirs, *files))):
            os.lchown(name, uid, gid)


def _mkdir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError as exc:  # the work dir holds secrets: never leave it more open than asked
        raise UpgradeError(f"cannot restrict {path.name} to mode {mode:o} ({type(exc).__name__})") from None
    return path


def container_ip(rt: Any, name: str) -> tuple[str, str]:
    """Return ``(network, ip)`` of a running container (its first network with an address)."""
    nets = ((rt.docker.inspect_container(name) or {}).get("NetworkSettings") or {}).get("Networks") or {}
    for net, info in nets.items():
        if (info or {}).get("IPAddress"):
            return net, str(info["IPAddress"])
    raise UpgradeError(f"{name} has no bridge address")


def admin_password(rt: Any) -> str:
    """Return the stored Stalwart admin password (the secret store registers it for redaction)."""
    return rt.secrets.get(f"{APP}.admin_password").reveal()


# ---- seams: HTTP to the containers -------------------------------------------------------------------------


def _status(url: str, timeout: float = 5.0) -> int:
    from urllib.parse import urlsplit

    u = urlsplit(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    try:
        conn.request("GET", u.path or "/")
        return conn.getresponse().status
    finally:
        conn.close()


def _wait_ready(url: str, wait: float = READY_WAIT) -> None:
    """Wait until ``url`` answers 200 (``/healthz/ready``)."""
    end = time.monotonic() + wait
    while time.monotonic() < end:
        with contextlib.suppress(OSError):
            if _status(url) == 200:
                return
        time.sleep(2)
    raise UpgradeError(f"no ready answer from {url} in {int(wait)}s")


def _dump_015(base_url: str, password: str, out: Path, script: Path) -> dict[str, Any]:
    """Dump the 0.15 settings and principals over its REST API (no JMAP) into ``out``; return names and selectors."""
    mod = su.load_migrate_v016(script)
    args = mod.build_parser().parse_args(["dump", "--url", base_url, "--username", "admin", "--password", password,
                                          "--settings", str(out / "settings.json"),
                                          "--principals", str(out / "principals.json")])  # fmt: skip
    err = io.StringIO()
    with contextlib.redirect_stderr(err):  # its progress names principals: only the last line, on a failure
        rc = mod.cmd_dump(args)
    if rc != 0:
        last = (err.getvalue().strip().splitlines() or [""])[-1]
        raise UpgradeError(f"the 0.15 dump failed (exit {rc}{': ' + redaction.redact(last) if last else ''})")
    return expectations(out)


def expectations(out: Path) -> dict[str, Any]:
    """Return ``{"accounts": [...], "dkim": [...]}`` from a dump: individual principal names, DKIM selectors."""
    settings = json.loads((out / "settings.json").read_text(encoding="utf-8"))
    principals = json.loads((out / "principals.json").read_text(encoding="utf-8"))
    accounts = sorted({_local(str(p.get("name"))) for p in principals
                       if isinstance(p, dict) and p.get("type") == "individual" and p.get("name")})  # fmt: skip
    dkim = sorted({str(v) for k, v in settings.items() if SELECTOR.match(k) and v})
    return {"accounts": accounts, "dkim": dkim}


def _local(name: str) -> str:
    return name.split("@", 1)[0].lower()


OPT_015 = PurePosixPath("/opt/stalwart")  # where generation 0 mounts ``live``
STDERR_TAIL = 20
MACRO = re.compile(r"%\{(cfg|env|file):([^}]*)\}%")  # upstream's _MACRO_RE
MACRO_FIX = ("replace the macro in the Stalwart 0.15 settings with its value (or point a %{file:...}% macro at a "
             "file under /opt/stalwart), then try again")  # fmt: skip


CERT_MOUNT = PurePosixPath(CERT_FILES[0]).parents[1]  # ``/opt/certs``: the Stackhull-managed certificate mount


def classify_macro(kind: str, arg: str) -> str:
    """Classify an ``env``/``file`` macro: ``"ok"``, ``"skip"`` (a certificate file) or the refusal reason.

    ``guard_macros`` (the job) and the preflight both call this, so the two cannot drift. ``cfg`` macros depend on
    the settings and are handled by the caller. ``"ok"`` for a file macro means the path is under /opt/stalwart
    (the caller still checks its real path).
    """
    if kind == "env":
        return f"%{{env:{arg}}}% would read the Stackhull process environment"
    if arg in CERT_FILES:
        return "skip"
    p = PurePosixPath(arg)
    if p.is_absolute() and ".." not in p.parts and CERT_MOUNT in p.parents:
        return "skip"  # a leftover certificate file in the Stackhull certificate mount
    if not p.is_absolute() or ".." in p.parts or OPT_015 not in p.parents:
        return f"%{{file:{arg}}}% is outside /opt/stalwart"
    return "ok"


def guard_macros(mod: Any, opt: Path, refusals: list[str], log: Any = None) -> None:
    """Replace ``mod.resolve_macros`` so ``convert`` can neither read the environment nor a file outside the copy.

    ``%{env:...}%`` refuses. ``%{file:PATH}%`` reads only a PATH under ``/opt/stalwart``, from the work copy ``opt``,
    and only when its real path stays inside that copy. A certificate file under ``/opt/certs`` (the two Stackhull-managed
    ones or a leftover from v1) is skipped: the 1.2.x ``configure`` installs the Stackhull certificate itself. Every refusal is appended to ``refusals``; the
    upstream code then skips that value, and ``p2_convert`` fails before the cutover.
    """
    base = opt.resolve()
    log = log or (lambda _msg: None)

    def refuse(errors: list[str], why: str) -> str:
        refusals.append(why)
        errors.append(why)
        return ""

    def resolve(value: str | None, settings: dict[str, str], _seen: frozenset[str] = frozenset()
                ) -> tuple[str | None, list[str]]:  # fmt: skip
        if value is None or "%{" not in value:
            return value, []
        errors: list[str] = []

        def repl(m: re.Match[str]) -> str:
            kind, arg = m.group(1), m.group(2).strip()
            if kind == "cfg":
                raw = None if arg in _seen else settings.get(arg)
                if raw is None:
                    return refuse(errors, f"%{{cfg:{arg}}}% is circular or names no setting")
                nested, more = resolve(raw, settings, _seen | {arg})
                errors.extend(more)
                return nested or ""
            verdict = classify_macro(kind, arg)
            if verdict == "skip":
                errors.append("a certificate file in the Stackhull certificate mount; the 1.2.x configure replaces it")
                log(f"skipped a certificate macro ({PurePosixPath(arg).name}): the 1.2.x configure installs the "
                    "Stackhull certificate")  # fmt: skip
                return ""
            if verdict != "ok":
                return refuse(errors, verdict)
            p = PurePosixPath(arg)
            real = Path(os.path.realpath(opt / p.relative_to(OPT_015)))
            if not real.is_relative_to(base):
                return refuse(errors, f"%{{file:{arg}}}% resolves outside the copy of /opt/stalwart")
            try:
                return real.read_text(encoding="utf-8")
            except OSError:
                return refuse(errors, f"%{{file:{arg}}}% cannot be read")

        prev = value
        for _ in range(8):
            cur = MACRO.sub(repl, prev)
            if cur == prev:
                break
            prev = cur
        return prev, errors

    mod.resolve_macros = resolve


def _verify_g1(rt: Any, base_url: str, zone: str, password: str, expect: dict[str, Any],
               cert_pem: Path | None, log: Any = None) -> list[str]:  # fmt: skip
    """Return what P5 found wrong on the 1.x server (empty when all holds).

    The problems are counts only (they reach the stored verdict and the API); the names go to ``log`` (the job
    log) through ``redact``.
    """
    from stackhull.links.stalwart_jmap import LISTENERS, JmapError, StalwartJmap

    problems: list[str] = []
    c = StalwartJmap(base_url, f"{ADMIN_USER}@{zone}", password)
    try:
        c.session()
    except JmapError as exc:
        return [f"{ADMIN_USER}@{zone} cannot log in ({exc})"]
    try:
        have = sorted({_local(str(a.get("name"))) for a in c.get("Account") if a.get("name")} - {ADMIN_USER})
        if have != expect["accounts"]:
            missing, extra = sorted(set(expect["accounts"]) - set(have)), sorted(set(have) - set(expect["accounts"]))
            problems.append(f"accounts: {len(have)} on 1.x, {len(expect['accounts'])} on 0.15 "
                            f"({len(missing)} account(s) missing, {len(extra)} unexpected)")  # fmt: skip
            if log:
                log(redaction.redact(f"P5 accounts missing: {', '.join(missing) or 'none'}; "
                                     f"unexpected: {', '.join(extra) or 'none'}"))
        zone_file = c.dns_zone_file(zone) or ""
        sel = sorted(set(DOMAINKEY.findall(zone_file)))
        lost, new = sorted(set(expect["dkim"]) - set(sel)), sorted(set(sel) - set(expect["dkim"]))
        # only a lost selector is data loss: a 0.15 store with no DKIM configured makes the migration generate
        # fresh selectors, and those must not fail the upgrade (the gate's fresh host, 2026-12-07)
        if lost:
            problems.append(f"DKIM selectors: {len(sel)} on 1.x, {len(expect['dkim'])} on 0.15 "
                            f"({len(lost)} DKIM selector(s) missing)")  # fmt: skip
            if log:
                log(redaction.redact(f"P5 DKIM selectors missing: {', '.join(lost)}"))
        elif new and log:
            log(redaction.redact(f"P5 DKIM selectors added by the migration (none on 0.15): {', '.join(new)}"))
        down = sorted(set(LISTENERS) - set(c.listeners()))
        if down:
            problems.append(f"listeners missing: {', '.join(down)}")
    except JmapError as exc:
        problems.append(f"the 1.x management API failed ({exc})")
    host = base_url.split("//", 1)[1].rsplit(":", 1)[0]
    want = _leaf(cert_pem) if cert_pem else None
    if cert_pem is not None and want is None:
        problems.append("the Stackhull certificate (fullchain.pem) cannot be read, so the served one cannot be compared")
    for port in (465, 993):
        got = _served(host, port, f"mail.{zone}")
        if got is None:
            problems.append(f"no TLS on {port}")
        elif want is not None and got != want:
            problems.append(f"port {port} serves another certificate than the Stackhull one")
    return problems


def _leaf(pem: Path) -> bytes | None:
    try:
        text = pem.read_text(encoding="ascii")
    except OSError:
        return None
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.S)
    return ssl.PEM_cert_to_DER_cert(m.group(0)) if m else None


PROXY_V2_LOCAL = b"\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00"  # PROXY v2 signature, LOCAL command, no addresses


def _served(host: str, port: int, sni: str) -> bytes | None:
    """Return the leaf served on ``port``, first behind a PROXY v2 LOCAL header, then plain.

    465 and 993 trust PROXY v2 from the Stackhull networks (``PROXIED``), and Stackhull reaches them from inside one, so Stalwart
    1.x resets a bare TLS hello there (proven on the pinned image); a listener without PROXY takes the plain one.
    """
    for header in (PROXY_V2_LOCAL, b""):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # the leaf is compared to the Stackhull certificate byte for byte instead
        try:
            with socket.create_connection((host, port), timeout=10) as raw:
                if header:
                    raw.sendall(header)
                with ctx.wrap_socket(raw, server_hostname=sni) as s:
                    return s.getpeercert(binary_form=True)
        except OSError:
            continue
    return None


# ---- phases ---------------------------------------------------------------------------------------------


def p1_dump(ctx: Any, d: Dirs, password: str) -> dict[str, Any]:
    """Fetch ``migrate_v016.py``; dump the running 0.15 (REST settings + principals, ``etc/config.toml``)."""
    rt = ctx.runtime
    _mkdir(d.work)
    _mkdir(d.dump)
    su.fetch_migrate_v016(d.work)  # pinned commit + sha256, checked again when it is loaded
    ctx.log(f"fetched migrate_v016.py at {su.MIGRATE_V016_COMMIT[:12]} (sha256 verified)")
    cfg = d.live / "etc" / "config.toml"
    if cfg.is_file():
        shutil.copy2(cfg, d.dump / "config.toml")
    _net, ip = container_ip(rt, MAIN)
    expect = _dump_015(f"http://{ip}:8080", password, d.dump, d.script)
    ctx.log(f"dumped 0.15: {len(expect['accounts'])} account(s), {len(expect['dkim'])} DKIM selector(s)")
    return expect


def p2_convert(ctx: Any, d: Dirs) -> None:
    """Copy the 0.15 data, convert the dump, and apply it to 0.16.27 in recovery mode on the copy."""
    convert_dump(ctx, d)
    apply_016(ctx, d)


def convert_dump(ctx: Any, d: Dirs) -> None:
    """Copy the 0.15 data and config tree into the work dir and convert the dump (macros guarded)."""
    for p in (d.v016_etc, d.v016_lib, d.cli):
        shutil.rmtree(p, ignore_errors=True)
        _mkdir(p)
    shutil.rmtree(d.opt, ignore_errors=True)
    ctx.step("copy the 0.15 data")
    src = d.live / "data"
    if src.is_dir():
        shutil.copytree(src, d.v016_lib / "data", symlinks=True)
    top = str(d.live)
    shutil.copytree(d.live, d.opt, symlinks=True,
                    ignore=lambda where, names: {"data", "g1"} & set(names) if where == top else set())  # fmt: skip
    ctx.step("convert the 0.15 dump")
    mod = su.load_migrate_v016(d.script)
    refusals: list[str] = []
    guard_macros(mod, d.opt, refusals, ctx.log)
    args = mod.build_parser().parse_args([
        "convert", "--settings", str(d.dump / "settings.json"), "--principals", str(d.dump / "principals.json"),
        "--config", str(d.v016_etc / "config.json"), "--output", str(d.cli / "export.json"),
        "--unmigrated-output", str(d.dump / "unmigrated.txt"), "--patch-paths", "/opt/stalwart=/var/lib/stalwart",
    ])  # fmt: skip
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = mod.cmd_convert(args)
    for line in err.getvalue().strip().splitlines()[-STDERR_TAIL:]:
        ctx.log("convert: " + redaction.redact(line))
    if refusals:
        raise UpgradeError("the 0.15 settings use a macro the upgrade refuses: "
                           f"{'; '.join(sorted(set(refusals)))} (fix: {MACRO_FIX})")  # fmt: skip
    if rc != 0:
        raise UpgradeError(f"the 0.15 -> 0.16 conversion failed (exit {rc})")
    log_unmigrated(ctx, d)
    for p in (d.v016_etc, d.v016_lib, d.cli):
        _chown_tree(p)


def log_unmigrated(ctx: Any, d: Dirs) -> int:
    """Put the 0.15 settings the converter could not map into the job log; return how many prefixes there were.

    The converter writes ``unmigrated.txt`` into the dump, and the whole work dir (the dump holds secrets) is
    deleted when the job ends or rolls back, so this is the only chance to keep the list. Only the setting-key
    prefixes and their counts are read, line by line; anything else in the file (a value, free text) is never
    logged, and every line goes through the redaction like the rest of the convert output.
    """
    path = d.dump / UNMIGRATED_FILE
    if not path.is_file():
        return 0
    found = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = UNMIGRATED_LINE.match(line)
        if m:
            found.append((m.group(1), int(m.group(2))))
    if not found:
        return 0
    total = sum(n for _prefix, n in found)
    ctx.log(f"convert: {total} v0.15 setting key(s) in {len(found)} group(s) were not migrated; recreate them by "
            "hand (names only, grouped by the first two key segments; the converter's file is removed with the work dir)")  # fmt: skip
    for prefix, n in found[:UNMIGRATED_MAX]:
        ctx.log(redaction.redact(f"convert: not migrated: {prefix} ({n} key(s))"))
    if len(found) > UNMIGRATED_MAX:
        ctx.log(f"convert: ... and {len(found) - UNMIGRATED_MAX} more group(s)")
    return len(found)


CLI_LOG_LINES = 30  # the last lines of a failed ``stalwart-cli apply`` that go to the job log (redacted)


def apply_016(ctx: Any, d: Dirs) -> None:
    """Apply the converted export to 0.16.27 in recovery mode, on the copy (D33: the admin is only its env)."""
    rt = ctx.runtime
    ctx.step("apply to 0.16.27 (recovery mode, on the copy)")
    password = secrets.token_urlsafe(32)
    redaction.register_secret_value(password)
    ref, cli = helper_image("stalwart-016"), helper_image("stalwart-cli")
    for name, r in (("stalwart-016", ref), ("stalwart-cli", cli)):
        _repo, _tag, digest = pin_parts(name)
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest) or not r.endswith("@" + digest):
            raise UpgradeError(f"the {name} helper pin is not a digest-pinned ref")
    rt.docker.pull_image(ref)
    net = container_ip_net(rt)
    with contextlib.suppress(Exception):  # a leftover of a run that died
        rt.docker.remove_container(RECOVERY, force=True)
    rt.docker.start_helper(RECOVERY, ref, network=net, env={"STALWART_RECOVERY_MODE": "1",
                                                            RECOVERY_ENV: f"{RECOVERY_USER}:{password}"},
                           mounts=[OneshotMount(str(d.v016_etc), "/etc/stalwart", False),
                                   OneshotMount(str(d.v016_lib), "/var/lib/stalwart", False)],
                           labels=HELPER_LABELS, user=UID)  # fmt: skip
    try:
        _n, ip = container_ip(rt, RECOVERY)
        url = f"http://{ip}:8080"
        _wait_ready(url + "/healthz/ready")
        res = rt.docker.run_oneshot(cli, ["apply", "--file", "/work/export.json"], network=net, user=UID,
                                    # rw + HOME: the CLI writes a cache under $HOME and the rootfs is
                                    # read-only; d.cli is a throwaway work copy
                                    mounts=[OneshotMount(str(d.cli), "/work", False)],
                                    env={"STALWART_URL": url, "STALWART_USER": RECOVERY_USER,
                                         "STALWART_PASSWORD": password, "HOME": "/work"},
                                    labels=HELPER_LABELS, timeout=CLI_TIMEOUT)  # fmt: skip
        if res.timed_out or res.exit_code != 0:
            log_tail(ctx, "stalwart-cli", res)
            raise UpgradeError(f"stalwart-cli apply failed (exit {res.exit_code}{', timed out' if res.timed_out else ''})")
    finally:
        with contextlib.suppress(Exception):
            rt.docker.stop_container(RECOVERY, timeout=30)
        rt.docker.remove_container(RECOVERY, force=True)


def container_ip_net(rt: Any) -> str | None:
    """Return the network the main container is on (the helpers join it), or ``None``."""
    nets = ((rt.docker.inspect_container(MAIN) or {}).get("NetworkSettings") or {}).get("Networks") or {}
    return next(iter(nets), None)


def log_tail(ctx: Any, tool: str, res: Any) -> None:
    """Log the last ``CLI_LOG_LINES`` lines of a failed helper (redacted): the operator's only view of the cause."""
    lines = [ln for ln in f"{res.stdout}\n{res.stderr_tail}".splitlines() if ln.strip()]
    for line in lines[-CLI_LOG_LINES:]:
        ctx.log(f"{tool}: " + redaction.redact(line))


def p3_migrate(ctx: Any, d: Dirs) -> None:
    """Run ``stalwart-migrate`` from the 0.16 copy into ``g1/etc`` and ``g1/data``; fix the store path for 1.2.x."""
    rt = ctx.runtime
    shutil.rmtree(d.g1, ignore_errors=True)
    shutil.rmtree(d.state, ignore_errors=True)
    etc, data = _mkdir(d.g1 / "etc", 0o750), _mkdir(d.g1 / "data", 0o750)
    _mkdir(d.state)
    (d.state / "answers.toml").write_text(ANSWERS, encoding="utf-8")
    # ``--target`` must already define the new, empty v1 store (the tool reads it, it does not create it)
    store = dict(STORE_CONFIG, path=str(STORE_CONFIG["path"]).replace("/var/lib/stalwart", "/var/lib/stalwart-v1", 1))
    (etc / "config.json").write_text(json.dumps(store, indent=2) + "\n", encoding="utf-8")
    for p in (d.g1, d.state):
        _chown_tree(p)
    argv = ["run", "--final", "--yes", "--source", "/etc/stalwart/config.json",
            "--target", "/etc/stalwart-v1/config.json", "--state", "/var/lib/stalwart-migrate",
            "--target-path-map", "/var/lib/stalwart=/var/lib/stalwart-v1"]  # fmt: skip
    res = rt.docker.run_oneshot(helper_image("stalwart-migrate"), argv, network=None, user=UID, mounts=[
        OneshotMount(str(d.v016_etc), "/etc/stalwart", True), OneshotMount(str(d.v016_lib), "/var/lib/stalwart", True),
        OneshotMount(str(etc), "/etc/stalwart-v1", False), OneshotMount(str(data), "/var/lib/stalwart-v1", False),
        OneshotMount(str(d.state), "/var/lib/stalwart-migrate", False),
    ], env={"HOME": "/var/lib/stalwart-migrate"}, labels=HELPER_LABELS, timeout=MIGRATE_TIMEOUT)  # fmt: skip
    if res.timed_out or res.exit_code != 0:
        log_tail(ctx, "stalwart-migrate", res)
        why = {1: "failed", 2: "refused", 130: "interrupted"}.get(res.exit_code or -1, "timed out" if res.timed_out else "failed")
        raise UpgradeError(f"stalwart-migrate {why} (exit {res.exit_code})")
    target = etc / "config.json"
    if not target.is_file():
        raise UpgradeError("stalwart-migrate wrote no config.json")
    text = target.read_text(encoding="utf-8").replace("/var/lib/stalwart-v1", "/var/lib/stalwart")
    target.write_text(text, encoding="utf-8")  # the 1.2.x container mounts g1/data at /var/lib/stalwart


def running_images(rt: Any) -> dict[str, dict[str, Any]]:
    """Return the active (0.15.5) deployment's image refs, recorded at P1 for a rollback's redeploy."""
    from stackhull.lifecycle import records

    active = records.active_deployment(rt.db, APP)
    refs = {k: dict(r) for k, r in (active.image_refs if active else {}).items() if isinstance(r, dict) and r.get("digest")}
    if "main" not in refs:
        raise UpgradeError("the running Stalwart deployment has no recorded image ref to roll back to")
    return refs


def cutover_images(rt: Any) -> dict[str, dict[str, str]]:
    """Return the generation-1 manifest's pinned refs (repo, tag, the digest of that tag) for every container.

    P4 passes them as ``images=``: without them ``_pin_or_running`` keeps the running 0.15.5 tag and digest of a
    container with an ``update:`` block in the same repository, so the 1.2.x manifest would render 0.15.5.
    """
    m = rt.registry.get_generation(APP, 1)
    return {key: {"repo": spec.image, "tag": spec.tag, "digest": rt.images.resolve(spec.image, spec.tag).digest}
            for key, spec in m.all_containers.items()}  # fmt: skip


def p4_cutover(ctx: Any, images: dict[str, dict[str, str]]) -> None:
    """Record generation 1 and deploy the 1.2.x manifest: its ``configure`` (WP-215c) and the Stackhull admin (WP-215d)."""
    from stackhull.lifecycle import redeploy

    generations.set_generation(ctx.runtime.db, APP, 1, job_id=str(ctx.job_id))
    # install mode: pre_install writes config.json and configure bootstraps cs-admin@<zone> through a one-shot
    # recovery container when it cannot log in yet (the 0.15 fallback admin is no account)
    redeploy.redeploy_app(ctx, APP, installing=True, images=images)


def _cert_expected(rt: Any) -> bool:
    """Whether a Stackhull certificate exists for the app, so a 1.2.x render carries the ``/opt/certs`` mount.

    A host that never issued a certificate has no mount to require: its mail TLS is not managed here, and the
    upgrade must not roll back over it (the gate's fresh host, 2026-12-07).
    """
    from stackhull.apps.registry import RegistryError
    from stackhull.certs import swap
    from stackhull.certs.store import CertStore
    from stackhull.render.files import RenderError

    try:
        name = swap.cert_for(rt, rt.registry.get(APP))
    except (RenderError, RegistryError, AttributeError):
        return False
    return bool(name) and swap.current_version(CertStore(rt), name) is not None


def p5_verify(ctx: Any, password: str, expect: dict[str, Any]) -> list[str]:
    """Check the 1.x server against the 0.15 dump and the SnappyMail link; return the problems."""
    from stackhull.apps.stalwart_upgrade.preflight import mail_domain
    from stackhull.links import reconcile

    rt = ctx.runtime
    _net, ip = container_ip(rt, MAIN)
    mounts = (rt.docker.inspect_container(MAIN) or {}).get("Mounts") or []
    src = next((m.get("Source") for m in mounts if m.get("Destination") == "/opt/certs"), None)
    cert = _cert_expected(rt)
    problems = [] if src or not cert else ["the 1.2.x container has no /opt/certs mount: the Stackhull certificate is not served"]  # fmt: skip
    pem = Path(src) / "current" / "fullchain.pem" if src else None
    if src and cert and (pem is None or not pem.is_file()):
        problems.append("the 1.2.x container mounts /opt/certs but its fullchain.pem is missing")
    problems += _verify_g1(rt, f"http://{ip}:8080", mail_domain(rt), password, expect,
                           pem if cert else None, ctx.log)  # fmt: skip
    rep = reconcile.sync(ctx, {"provider": APP}, lock=False)
    problems += [f"link {r.consumer} <- {r.provider}: {r.status}" for r in rep.results if r.status != "ok"]
    return problems


def wipe_stale(d: Dirs) -> None:
    """Remove a work dir and a ``g1`` store a run that died left behind (generation 0 is checked first)."""
    if d.g1.is_symlink():
        raise UpgradeError("the leftover g1 store is a symlink: remove it by hand")
    shutil.rmtree(d.work, ignore_errors=True)
    shutil.rmtree(d.g1, ignore_errors=True)


def drop_work(d: Dirs) -> None:
    """Remove the work dir (the dump holds secrets)."""
    shutil.rmtree(d.work, ignore_errors=True)


def rollback_before(ctx: Any, d: Dirs, before: str | None) -> bool | None:
    """Exact rollback before the cutover: drop the work dir and ``g1``, prove the 0.15 dir, then start 0.15.5.

    ``before`` is the ``tree_hash`` taken right after the P1 stop (``None`` when the failure came earlier). The
    hash is compared before 0.15.5 starts (S5): ``True`` unchanged and started, ``None`` never stopped (started
    again), ``False`` changed: 0.15.5 is NOT started and the caller asks for the snapshot restore.
    """
    from stackhull.lifecycle import redeploy

    rt = ctx.runtime
    with contextlib.suppress(Exception):
        rt.docker.remove_container(RECOVERY, force=True)
    drop_work(d)
    shutil.rmtree(d.g1, ignore_errors=True)
    generations.clear_generation(rt.db, APP)
    same = None if before is None else tree_hash(d.live) == before
    if same is False:
        ctx.log("the 0.15 dir changed while Stalwart was stopped: 0.15.5 is not restarted; restore the snapshot")
        return False
    redeploy.start_app(ctx, APP)
    return same


def restore_message(set_id: str) -> str:
    """Return the operator line of a rollback after the cutover."""
    return (f"rolling back through backup.restore of {set_id}: mail received on Stalwart 1.x since the cutover "
            "is lost (the restore puts the 0.15 store of the snapshot back)")  # fmt: skip


def _restore(ctx: Any, restore: Any, set_id: str) -> None:
    """Run the ``backup.restore`` job body in this job (it takes ``app:stalwart`` itself, so none is held here)."""
    restore._job(ctx, {"set": set_id, "app": APP, "actor": "operator"})  # the same code path


def rollback_after(ctx: Any, d: Dirs, set_id: str, locks: tuple[str, ...], images: dict[str, Any]) -> None:
    """Rollback after the cutover, only through ``backup.restore`` of the P1 snapshot, then 0.15.5 again.

    ``images`` are the 0.15.5 refs recorded at P1: the redeploy pins them (as the switch restore does), never the
    running 1.2.x digest over the restored 0.15 store.
    """
    from stackhull.backups import restore
    from stackhull.lifecycle import redeploy

    rt = ctx.runtime
    if not images.get("main"):
        raise UpgradeError("no 0.15.5 image ref was recorded for this upgrade: restore the snapshot by hand")
    ctx.log(restore_message(set_id))
    with ctx.locked(*locks):
        with contextlib.suppress(Exception):  # it may be down already
            redeploy.stop_app(ctx, APP)
        generations.clear_generation(rt.db, APP)
    _restore(ctx, restore, set_id)
    with ctx.locked(*locks):
        # S6: the restore ran unlocked, so an update or redeploy may have landed since the first block. Only the
        # generation part of the recheck applies: the 1.2.x tag is still the active one until the redeploy below.
        from stackhull.apps.stalwart_upgrade import preflight as pf

        late = [r for r in pf.recheck(rt) if r.code == "generation"]
        if late:
            raise UpgradeError(f"{late[0].message} since the restore started: redeploy 0.15.5 by hand")
        from stackhull.lifecycle import records

        # the stop above (or P1's) recorded `stopped`: a cancel before the cutover re-rendered leaves the 0.15.5
        # render unchanged, and an unchanged render of a stopped app is a no-op (WP-215g clone drill A)
        records.set_desired_state(rt.db, APP, "running")
        redeploy.redeploy_app(ctx, APP, images=images)  # re-render 0.15.5 (generation 0) and start it
    drop_work(d)
