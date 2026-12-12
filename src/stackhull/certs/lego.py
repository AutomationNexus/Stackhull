"""The lego runner: one digest-pinned one-shot container per issue.

lego never binds a port (HTTP-01 writes into ``acme/webroot/``, which the ACME route serves) and is
always run with ``run``, into a fresh store version. The Cloudflare token reaches the container as
a read-only file, never as an argv or env value.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackhull.certs import store
from stackhull.core.paths import ensure_dir
from stackhull.core.redaction import redact
from stackhull.docker.controller import OneshotMount
from stackhull.docker.images import helper_image

log = logging.getLogger(__name__)

TOKEN_SECRET = "cloudflare.dns_token"
LEGO_UID = LEGO_GID = 65534
TIMEOUT = 600  # a DNS-01 order waits for propagation
TOKEN_FILE = "/run/cs/cf_token"
CSR_FILE = "/run/cs/cert.csr"  # a CSR from a StackHull-held key (DANE); lego then writes no .key
LEGO_DATA = "/data"  # not /lego: the image's entrypoint binary lives there
LE_SERVERS = ("letsencrypt", "letsencrypt-staging")  # the CAs lego_argv can pick (its default and --server)


class LegoError(RuntimeError):
    """lego failed; the message is already redacted and short enough to store."""


@dataclass(frozen=True)
class LegoRequest:
    """One issue: the names, the account email, the challenge and the CA."""

    names: tuple[str, ...]
    email: str
    challenge: str  # "http01" | "dns01_cloudflare"
    staging: bool
    network: str
    job_id: int
    name: str = store.DEFAULT
    provider_ref: str | None = None  # the DNS token's secret name; None is the shared token
    csr: bytes | None = None  # a PEM CSR from a StackHull-held key (public data; the key never enters lego)


@dataclass(frozen=True)
class LegoOutput:
    """The full chain and private key lego wrote (``key`` is ``b""`` for a CSR issue: StackHull holds that key)."""

    fullchain: bytes
    key: bytes


def lego_argv(req: LegoRequest) -> list[str]:
    """Build the argv (a pure function). v5: every issue option follows ``run``.

    With ``req.csr`` the names come from the CSR: lego v5.5.2 refuses ``--domains`` together with ``--csr``
    (``cmd/internal/flags/validation.go``); ``--cert.name`` still names the output file.
    """
    argv = ["--log.format", "text", "run", "--accept-tos", "--email", req.email, "--path", LEGO_DATA,
            "--key-type", "RSA2048", "--cert.name", req.name]  # fmt: skip
    if req.csr is not None:
        argv += ["--csr", CSR_FILE]
    else:
        for n in req.names:
            argv += ["--domains", n]
    argv += ["--http", "--http.webroot", "/webroot"] if req.challenge == "http01" else ["--dns", "cloudflare"]
    return argv + (["--server", "letsencrypt-staging"] if req.staging else [])


def acme_server(rt: Any) -> str | None:
    """Return the ACME server StackHull issues from (``letsencrypt`` or ``letsencrypt-staging``), or ``None``.

    ``None`` means StackHull issues nothing (no challenge set). ``lego_argv`` never passes another ``--server``, so
    every StackHull issue is from Let's Encrypt; CAA is emitted only for a server in ``LE_SERVERS``.
    """
    certs = rt.settings.certs
    if not certs.challenge:
        return None
    return "letsencrypt-staging" if certs.staging else "letsencrypt"


def acme_dirs(rt: Any) -> Path:
    """Create ``acme/`` and its subdirectories (the base tree does not), lego's parts owned by 65534.

    The challenge path is made here too: a root-owned ``.well-known/acme-challenge`` (the
    preflight's self-probe would create one) stops lego writing the HTTP-01 token.
    """
    root = ensure_dir(rt.paths.root / "acme")
    ensure_dir(root / "run")
    lego = ensure_dir(root / "lego")
    store.chown(lego, LEGO_UID, LEGO_GID)
    web = root / "webroot"
    for d in (web, web / ".well-known", web / ".well-known" / "acme-challenge"):
        d.mkdir(mode=0o755, exist_ok=True)
        d.chmod(0o755)  # nosec B103 - the public HTTP-01 token, written as 65534
        store.chown(d, LEGO_UID, LEGO_GID)
    return root


def clean_certificates(rt: Any, name: str = store.DEFAULT) -> None:
    """Delete lego's copies of one certificate's key and chain, keeping ``accounts/``.

    Per certificate, not the whole of ``archives/``: two issues of different certificates hold
    different ``cert:<name>`` locks and may run at the same time, and removing the directory
    whole would delete the other one's archive mid-issue.
    """
    lego = rt.paths.root / "acme" / "lego"
    for pattern in (f"certificates/{name}.*", f"archives/{name}.*"):
        for p in lego.glob(pattern):
            p.unlink(missing_ok=True)


def _failure_detail(result: Any) -> str:
    """Lego v5 logs everything, its fatal ``level=ERROR`` line included, to stdout and leaves stderr empty."""
    lines = [ln for ln in result.stdout.splitlines() if ln.strip()]
    errors = [ln for ln in lines if "level=ERROR" in ln]
    if errors:
        found = re.search(r'error="((?:[^"\\]|\\.)*)"', errors[-1])
        return found.group(1) if found else errors[-1]
    return result.stderr_tail or (lines[-1] if lines else "")


def _put_run_file(run_dir: Path, name: str, data: bytes) -> None:
    """Write one 0400 file for lego (65534) into the job's run directory (mounted read-only)."""
    ensure_dir(run_dir)
    fd = os.open(run_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    store.chown(run_dir / name, LEGO_UID, LEGO_GID)


def run_lego(rt: Any, req: LegoRequest) -> LegoOutput:
    """Run lego to completion and return its bundle; raises ``LegoError`` on any failure."""
    root = acme_dirs(rt)
    clean_certificates(rt, req.name)  # v5 `run` renews: a leftover copy could be reported "not due"
    mounts = [OneshotMount(str(root / "lego"), LEGO_DATA, read_only=False),
              OneshotMount(str(root / "webroot"), "/webroot", read_only=False)]  # fmt: skip
    env: dict[str, str] = {}
    run_dir = root / "run" / str(req.job_id)
    try:
        if req.challenge == "dns01_cloudflare":
            try:  # a named certificate may keep its own token; accounts/ stays shared
                token = rt.secrets.get(req.provider_ref or TOKEN_SECRET).reveal()
            except KeyError:
                raise LegoError("the Cloudflare token is not stored") from None
            _put_run_file(run_dir, "cf_token", token.encode())
            env["CLOUDFLARE_DNS_API_TOKEN_FILE"] = TOKEN_FILE
        if req.csr is not None:
            _put_run_file(run_dir, "cert.csr", req.csr)
        if run_dir.is_dir():
            mounts.append(OneshotMount(str(run_dir), "/run/cs"))  # read-only
            store.chown(run_dir, LEGO_UID, LEGO_GID)
        result = rt.docker.run_oneshot(
            helper_image("lego"), lego_argv(req), network=req.network, user=f"{LEGO_UID}:{LEGO_GID}",
            mounts=mounts, env=env, timeout=TIMEOUT,
        )  # fmt: skip
    finally:
        try:
            for f in ("cf_token", "cert.csr"):
                try:
                    if (run_dir / f).exists():
                        (run_dir / f).chmod(0o600)  # Windows cannot delete a read-only file
                        (run_dir / f).write_bytes(b"\0" * (run_dir / f).stat().st_size)  # shred before the delete
                except OSError as exc:  # best effort: the rmtree below still runs
                    log.warning("lego: the run file %s could not be shredded (%s)", f, type(exc).__name__)
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)
    if result.timed_out:
        raise LegoError(f"lego timed out after {TIMEOUT} s")
    if result.exit_code != 0:
        raise LegoError(redact(f"lego exited {result.exit_code}: {_failure_detail(result)}")[:500])
    out = root / "lego" / "certificates"
    if req.csr is not None:  # lego wrote no .key: StackHull holds the key the CSR was built from
        try:
            return LegoOutput((out / f"{req.name}.crt").read_bytes(), b"")
        except OSError:
            found = sorted(p.name for p in out.glob("*.crt")) if out.is_dir() else []
            raise LegoError(f"lego exited 0 after a --csr run but wrote no certificates/{req.name}.crt"
                            f" (found: {', '.join(found[:5]) or 'none'}); the --csr output name needs"
                            " checking") from None  # fmt: skip
    try:
        return LegoOutput((out / f"{req.name}.crt").read_bytes(), (out / f"{req.name}.key").read_bytes())
    except OSError:
        raise LegoError("lego exited 0 but wrote no certificate") from None
