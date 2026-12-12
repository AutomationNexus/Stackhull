"""The certificate swap, the consumer restart fan-out, attach and the safety net.

A renewal is only done when the new leaf is *served*: Traefik is pointed at the new version and
handshaken, ``current`` flips, then every consumer gets its ``on_cert_renew`` hook or a real
``restart_container`` (a ``compose up`` with an unchanged file restarts nothing), the
health gate and a handshake on each of its ``verify_ports``.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shutil
import ssl
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from stackhull.apps.manifest import AppManifest
from stackhull.apps.registry import RegistryError
from stackhull.certs.store import DEFAULT, PFX_SECRET, CertStore, covers, parse_bundle, serving
from stackhull.certs.verify import Leaf, fetch_leaf, leaf_of, wait_for_leaf
from stackhull.core import naming
from stackhull.core import activity, locks as lock_state
from stackhull.core.jobs import LOCK_ATTEMPTS, JobCancelled, JobConflict, register_kind
from stackhull.docker.controller import RestartNotObserved
from stackhull.lifecycle import alloc, edge, records
from stackhull.lifecycle.health import _address, container_name, health_gate, running
from stackhull.lifecycle.hookctx import run_phase
from stackhull.lifecycle.hooks import CertInfo
from stackhull.notify import emit
from stackhull.render.files import RenderError

log = logging.getLogger(__name__)

EDGE_WAIT = 30.0
APP_WAIT = 60.0
PROBE_WAIT = 5.0
_FILES = {"fullchain": "fullchain.pem", "privkey": "privkey.pem", "pfx": "cert.pfx"}
_LINK = re.compile(r"^v(\d+)$")


class SwapError(RuntimeError):
    """A certificate did not reach an endpoint; the message is short and safe to store."""


# ------------------------------------------------------------------ the consumer set


def cert_rows(rt: Any) -> list[dict[str, Any]]:
    """Return every ``certs`` row that references a version."""
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM certs WHERE version>0 ORDER BY name")]


def choose_cert(rt: Any, m: AppManifest) -> str:
    """Return the cert an app uses: its assignment, else the most specific cover, else the only cert."""
    if (assigned := CertStore(rt).assigned(m.id)) != DEFAULT:
        return assigned
    rows = cert_rows(rt)
    host = f"{m.http_host}.{rt.settings.edge.domain}" if rt.settings.edge.domain else m.http_host
    sans = {r["name"]: json.loads(r["domains_json"]) for r in rows}
    cover = [n for n, s in sans.items() if covers(s, host)]
    if cover:
        return min(cover, key=lambda n: (host not in sans[n], len(sans[n]), n))
    if len(rows) == 1:
        log.warning("no certificate covers %s; using %s", host, rows[0]["name"])
        return rows[0]["name"]
    raise RenderError(f"app {m.id}: no certificate covers {host}")


def cert_for(rt: Any, m: AppManifest) -> str | None:
    """Return the cert name for the render's ``certs`` mount, or None when ``m`` is not a consumer."""
    if "certs" not in m.capabilities or m.id not in rt.settings.certs.consumers:
        return None
    return choose_cert(rt, m)


def consumers_of(rt: Any, name: str = DEFAULT) -> list[str]:
    """Return the installed consumers of cert ``name``, sorted."""
    out = []
    for app_id in records.installed_apps(rt.db):
        try:
            if cert_for(rt, rt.registry.get(app_id)) == name:
                out.append(app_id)
        except (RegistryError, RenderError):
            continue
    return out


def validate_consumers(rt: Any, ids: Any) -> None:
    """Raise ``ValueError`` unless ``ids`` is a unique list of registry apps with the certs capability."""
    if not isinstance(ids, list) or len(set(ids)) != len(ids):
        raise ValueError("consumers must be a list of unique app ids")
    for app_id in ids:
        try:
            m = rt.registry.get(app_id)
        except (RegistryError, KeyError):
            raise ValueError(f"{app_id}: unknown app") from None
        if "certs" not in m.capabilities:
            raise ValueError(f"{app_id} does not use certificates")
    # a row a failed issue left 'failed' still serves its valid production version ('pending' never does)
    if ids and not any(r["status"] == "active" or (r["status"] == "failed" and serving(r)) for r in cert_rows(rt)):
        raise ValueError("issue a certificate first: no certificate is active")


def queue_membership(rt: Any, before: list[str], after: list[str], actor: str = "operator") -> list[int]:
    """Queue a redeploy of every installed app whose membership changed (``attach_cert`` for added)."""
    ids = []
    for app_id in sorted(set(before) ^ set(after)):
        rec = records.get_app(rt.db, app_id)
        if rec is not None and rec.installed:
            params = {"app": app_id, "attach_cert": app_id in after}
            ids.append(rt.runner.submit("app.redeploy", params, app_id=app_id, actor=actor))
    return ids


# ------------------------------------------------------------------ what the endpoints serve


def current_version(store: CertStore, name: str) -> int | None:
    """Return the version the ``current`` link points at, or None."""
    try:
        m = _LINK.match(os.readlink(store.root / name / "current"))
    except OSError:
        return None
    return int(m.group(1)) if m else None


def expected_leaf(store: CertStore, name: str, n: int) -> Leaf:
    """Return the leaf of version ``n`` (the first certificate of its chain)."""
    chain = x509.load_pem_x509_certificates((store.version_dir(name, n) / "fullchain.pem").read_bytes())
    return leaf_of(chain[0].public_bytes(serialization.Encoding.DER))


def cert_info(rt: Any, name: str, n: int, m: AppManifest) -> CertInfo:
    """Describe version ``n`` for an app's hook: versioned paths in the first container with the mount."""
    d = CertStore(rt).version_dir(name, n)
    target = next(mt.target for c in m.all_containers.values() for mt in c.mounts if mt.kind == "certs")
    leaf = expected_leaf(CertStore(rt), name, n)
    return CertInfo(
        name, n, {k: (d / f).as_posix() for k, f in _FILES.items()},
        {k: f"{target.rstrip('/')}/v{n}/{f}" for k, f in _FILES.items()}, leaf.serial, leaf.not_after,
        PFX_SECRET if m.certs is not None and m.certs.pfx else None,
    )  # fmt: skip


def edge_addresses(rt: Any) -> list[str]:
    """Return where to handshake Traefik's HTTPS port: loopback when it listens on all addresses."""
    found: list[str] = []
    rec = records.get_app(rt.db, edge.TRAEFIK)
    if rec is not None:
        try:
            binds = alloc.desired_binds(rt.registry.get(edge.TRAEFIK), rec.options, rec.exposure, rt.settings,
                                        publish_legacy=bool(rec.publish_legacy))  # fmt: skip
        except Exception:
            binds = []
        for b in binds:
            if b.proto == "tcp" and b.container_port == 443:
                ip = ipaddress.ip_address(b.host_ip)
                found.append(("::1" if ip.version == 6 else "127.0.0.1") if ip.is_unspecified else b.host_ip)
    return found or ["127.0.0.1"]


def _mount_keys(m: AppManifest) -> list[str]:
    return [k for k, c in m.all_containers.items() if any(mt.kind == "certs" for mt in c.mounts)]


def _running(rt: Any, m: AppManifest) -> bool:
    """Whether a container with the certs mount runs (``docker restart`` would start a stopped one)."""
    keys = _mount_keys(m)
    for key in keys:
        info = rt.docker.inspect_container(container_name(m.id, key)) or {}
        if (info.get("State") or {}).get("Running"):
            return True
    return not keys


def _bridge_ip(rt: Any, m: AppManifest, port: int) -> tuple[str, int]:
    """Return the bridge address and port that serve ``port`` as the app runs now.

    A VPN member has no bridge address: it listens on its gluetun's, as the health probe finds it,
    and on ``cs-vpn`` a main port may have moved.
    """
    for key in _mount_keys(m):
        c = m.all_containers[key]
        if port == c.web_port or port in {p.container for p in c.ports}:
            break
    else:
        raise SwapError(f"{m.id}: port {port} is not on a container with the certs mount")
    name = container_name(m.id, key)
    if not (ip := _address(rt, name, rt.docker.inspect_container(name))):
        raise SwapError(f"{m.id}: {name} has no address this host can reach (no bridge IPv4 on any of its networks)")
    now = running(rt, m).all_containers[key]
    moved = dict(zip((c.web_port, *(p.container for p in c.ports)), (now.web_port, *(p.container for p in now.ports)),
                     strict=True))  # fmt: skip
    return ip, moved.get(port, port)


def _passthrough(rt: Any, m: AppManifest, port: int) -> Any:
    """Return the ``tls: passthrough`` + PROXY v2 route to ``port``, or None."""
    named = rt.settings.edge.tcp_entrypoints
    return next((r for r in m.routes.tcp if r.port == port and r.tls == "passthrough"
                 and r.proxy_protocol == 2 and r.entrypoint in named), None)  # fmt: skip


def _endpoint(rt: Any, m: AppManifest, port: int) -> tuple[str, int, str]:
    """Return ``(address, port, sni)`` to handshake for one ``verify_ports`` entry.

    A backend that expects the PROXY header Traefik adds would reject a direct handshake, so a
    passthrough PROXY-v2 port is checked through its edge entrypoint; any other port on the bridge.
    """
    host = f"{m.http_host}.{rt.settings.edge.domain}"
    if route := _passthrough(rt, m, port):
        sni = host if route.host_sni == "*" else f"{route.host_sni}.{rt.settings.edge.domain}"
        return edge_addresses(rt)[0], rt.settings.edge.tcp_entrypoints[route.entrypoint], sni
    return *_bridge_ip(rt, m, port), host


def _emit(ctx: Any, event: str, **fields: Any) -> None:
    """Record and send an event through the notify seam."""
    ctx.emitted.add(event)
    try:
        emit(event, job_id=ctx.job_id, **fields)
    except Exception:
        log.exception("%s sink failed", event)


def _check_edge(ctx: Any, name: str, expected: Leaf, wait: float) -> str | None:
    """Handshake Traefik; return a failure message (after emitting) or None."""
    rt = ctx.runtime
    sans = json.loads(CertStore(rt).row(name)["domains_json"])
    plain = [s for s in sans if not s.startswith("*.")]
    sni = plain[0] if plain else f"{naming.VERIFY_LABEL}.{rt.settings.edge.domain}"
    port = rt.settings.edge.https_port
    for address in edge_addresses(rt):
        res = wait_for_leaf(address, port, sni=sni, expected=expected, deadline=wait)
        if not res.ok:
            msg = f"edge:{port} serves {res.served_serial or 'nothing'}, expected {res.expected_serial}"
            ctx.log(f"{msg} ({res.error})")
            _emit(ctx, "cert_verify_failed", name=name, endpoint=f"edge:{port}",
                  served=res.served_serial, expected=res.expected_serial)  # fmt: skip
            return msg
    return None


def _verify_ports(ctx: Any, name: str, m: AppManifest, expected: Leaf, wait: float) -> list[str]:
    """Handshake each ``verify_ports`` entry on the container's bridge address; return failures."""
    rt, out = ctx.runtime, []
    for port in m.certs.verify_ports if m.certs else ():
        endpoint = f"{m.id}:{port}"
        try:
            address, at, sni = _endpoint(rt, m, port)
            res = wait_for_leaf(address, at, sni=sni, expected=expected, deadline=wait)
        except SwapError as exc:
            res, served = None, None
            msg = str(exc)
        else:
            served, msg = res.served_serial, f"{endpoint} serves {res.served_serial or 'nothing'}, expected {expected.serial}"
        if res is None or not res.ok:
            ctx.log(msg)
            _emit(ctx, "cert_verify_failed", name=name, endpoint=endpoint, served=served, expected=expected.serial)
            out.append(msg)
    return out


def _renew_step(ctx: Any, name: str, m: AppManifest, info: CertInfo, mode: str) -> str | None:
    """Run ``on_cert_renew`` or restart every container with the mount, then gate; return a failure."""
    rt = ctx.runtime
    res = run_phase(ctx, m.id, "on_cert_renew", info, mode=mode, pfx=info.pfx_passphrase_secret)
    if res.status != "skipped":
        return None if res.ok else f"{m.id}: on_cert_renew {res.status}: {res.message}"
    try:
        for key in _mount_keys(m):
            rt.docker.restart_container(container_name(m.id, key))
        health_gate(ctx, m)
    except JobCancelled:
        raise
    except RestartNotObserved as exc:
        return f"{m.id}: restart not observed ({exc})"
    except Exception as exc:
        return f"{m.id}: {type(exc).__name__}: {exc}"
    return None


def _unlocked(ctx: Any, app_id: str, enabled: bool) -> bool:
    """Say whether ``app_id`` is a consumer this swap does not hold ``app:<id>`` for.

    An install takes ``network`` and its own app lock but not ``edge``, so it can attach a consumer after the swap
    resolved its lock set. That app is skipped (the install's own attach covers it) rather than restarted mid-install.
    Only callers that opt in are checked: the swap paths (``complete``, ``safety_net``), which hold ``edge``. The
    migration's edge cutover also holds ``edge`` (and no app locks) but must restart every consumer, so it does not.
    """
    if not enabled:
        return False
    held = lock_state.held()
    if "edge" not in held or f"app:{app_id}" in held:
        return False
    log.info("cert swap: %s is not locked by this swap (installing?); skipped", app_id)
    ctx.log(f"{app_id} joined the consumers after the swap took its locks: skipped, its install attaches it")
    return True


def _consumer(ctx: Any, name: str, app_id: str, n: int, mode: str = "renew",
              skip_unlocked: bool = False) -> list[str]:
    """Run one consumer's step and its handshakes; return its failures (events already emitted)."""
    rt = ctx.runtime
    if _unlocked(ctx, app_id, skip_unlocked):
        return []
    m = rt.registry.get(app_id)
    if not _running(rt, m):
        ctx.log(f"{app_id} is stopped: left stopped, it reads current/ when it next starts")
        return []
    expected = expected_leaf(CertStore(rt), name, n)
    if failure := _renew_step(ctx, name, m, cert_info(rt, name, n, m), mode):
        ctx.log(failure)
        _emit(ctx, "cert_verify_failed", name=name, endpoint=f"{app_id}:restart", expected=expected.serial)
        return [failure]
    return _verify_ports(ctx, name, m, expected, APP_WAIT)


def _probe(address: str, port: int, sni: str, expected: Leaf) -> dict[str, Any]:
    try:
        served = fetch_leaf(address, port, sni=sni, timeout=PROBE_WAIT).serial
    except (OSError, ssl.SSLError):
        served = None
    state = "unreachable" if served is None else "ok" if served == expected.serial else "mismatch"
    return {"served": served, "expected": expected.serial, "state": state}


def verify_all(rt: Any, name: str = DEFAULT) -> list[dict[str, Any]]:
    """Read-only: handshake the edge and every consumer port once against the ``current`` leaf."""
    store, n = CertStore(rt), current_version(CertStore(rt), name)
    if n is None:
        return []
    expected = expected_leaf(store, name, n)
    sans = json.loads(store.row(name)["domains_json"])
    plain = [x for x in sans if not x.startswith("*.")]
    sni, port = (plain[0] if plain else f"{naming.VERIFY_LABEL}.{rt.settings.edge.domain}"), rt.settings.edge.https_port
    out = [{"endpoint": f"edge:{port}", **_probe(edge_addresses(rt)[0], port, sni, expected)}]
    for app_id in consumers_of(rt, name):
        m = rt.registry.get(app_id)
        for p in m.certs.verify_ports if m.certs else ():
            try:
                row = _probe(*_endpoint(rt, m, p), expected)
            except SwapError:
                row = {"served": None, "expected": expected.serial, "state": "unreachable"}
            out.append({"endpoint": f"{app_id}:{p}", **row})
    return out


# ------------------------------------------------------------------ the swap


def locks(rt: Any) -> list[str]:
    """Return the swap's lock set: the edge plus every consumer of every cert."""
    ids = {a for r in cert_rows(rt) for a in consumers_of(rt, r["name"])}
    return ["edge", *(f"app:{a}" for a in sorted(ids | {edge.TRAEFIK}))]


@contextmanager
def locked(ctx: Any, extra: tuple[str, ...] = ()) -> Iterator[None]:
    """Take the edge and every consumer in one cancellable wait that is released on failure.

    the consumer set is read before the wait and an install (which does not take ``edge``) can add one
    meanwhile, so it is re-read under the locks; a consumer that appeared releases everything and retries, at most
    ``LOCK_ATTEMPTS`` rounds, then the swap is refused (nothing is touched).
    """
    for attempt in range(1, LOCK_ATTEMPTS + 1):
        names = locks(ctx.runtime)
        with ctx.locked(*names, *extra):
            if new := sorted(set(locks(ctx.runtime)) - set(names)):
                ctx.log(f"{', '.join(new)} joined the certificate consumers while the swap waited for its locks "
                        f"(attempt {attempt}/{LOCK_ATTEMPTS}); taking them again")  # fmt: skip
                continue
            yield
            return
    raise SwapError(f"the certificate consumers kept changing for {LOCK_ATTEMPTS} attempts; nothing was swapped")


def run(ctx: Any, name: str, fullchain: bytes, key: bytes, names: tuple[str, ...] = ()) -> int:
    """Write a version, point the edge at it and finish the swap; return the version."""
    from stackhull.certs import tlsa_keys

    store = CertStore(ctx.runtime)
    try:  # never a key that no published TLSA pins into Stalwart
        tlsa_keys.check_swap(ctx.runtime, name, key)
    except tlsa_keys.TlsaHold as hold:
        raise SwapError(str(hold)) from None
    prev = store.active(name)
    n = store.write_version(name, fullchain, key, names)
    store.point(ctx, name, n)
    complete(ctx, name, n, prev)
    return n


def _revert(ctx: Any, name: str, n: int, prev: int | None) -> None:
    store = CertStore(ctx.runtime)
    if prev is not None:
        store.point(ctx, name, prev)
    else:
        with ctx.runtime.db.transaction() as conn:
            conn.execute("DELETE FROM certs WHERE name=?", (name,))
        edge.apply_edge(ctx)
    shutil.rmtree(store.version_dir(name, n), ignore_errors=True)


def complete(ctx: Any, name: str, n: int, prev: int | None) -> None:
    """Swap steps 3-6 for version ``n`` (the edge already references it)."""
    rt, store = ctx.runtime, CertStore(ctx.runtime)
    expected = expected_leaf(store, name, n)
    ctx.log(f"swap {name} v{n}: serial {expected.serial}")
    if failure := _check_edge(ctx, name, expected, EDGE_WAIT):
        _revert(ctx, name, n, prev)
        raise SwapError(f"the edge does not serve the new certificate: {failure}")
    store.activate(name, n)  # before the consumers: they read current/ when they restart
    d = store.version_dir(name, n)
    store.record_issued(name, n, parse_bundle((d / "fullchain.pem").read_bytes(), (d / "privkey.pem").read_bytes()))
    failed, results = [], {}
    for app_id in consumers_of(rt, name):
        ctx.check_cancel()
        if _unlocked(ctx, app_id, True):  # an install attached it after the swap took its locks
            results[app_id] = "skipped"
            continue
        errs = _consumer(ctx, name, app_id, n, skip_unlocked=True)
        results[app_id] = "ok" if not errs else "; ".join(errs)
        failed += errs
    if failed:
        raise SwapError(f"{len(failed)} consumer check(s) failed: " + "; ".join(failed))
    if prev is not None:
        _emit(ctx, "cert_renewed", name=name, version=n, serial=expected.serial)
    activity.record(rt.db, actor="system", action="cert.swapped", target=name,
                    detail={"version": n, "serial": expected.serial, "consumers": results})  # fmt: skip


# ------------------------------------------------------------------ attach at install


def attach(ctx: Any, app_id: str) -> None:
    """Install-time attach of a consumer: ``on_cert_renew`` in mode install, then its handshakes."""
    rt = ctx.runtime
    m = rt.registry.get(app_id)
    try:
        name = cert_for(rt, m)
    except RenderError:  # no certificate yet: nothing to attach
        return
    store = CertStore(rt)
    n = current_version(store, name) if name else None
    if name is None or n is None:
        return
    expected = expected_leaf(store, name, n)
    res = run_phase(ctx, app_id, "on_cert_renew", cert_info(rt, name, n, m), mode="install",
                    pfx=PFX_SECRET if m.certs is not None and m.certs.pfx else None)  # fmt: skip
    if res.status != "skipped" and not res.ok:
        _emit(ctx, "cert_verify_failed", name=name, endpoint=f"{app_id}:hook", expected=expected.serial)
        raise SwapError(f"{app_id}: on_cert_renew {res.status}: {res.message}")
    if failed := _verify_ports(ctx, name, m, expected, APP_WAIT):
        raise SwapError("; ".join(failed))


# ------------------------------------------------------------------ resume and the safety net


def resume_interrupted(ctx: Any) -> list[str]:
    """Finish swaps whose row version is newer than ``current`` (steps 3-6); return the names."""
    store, done = CertStore(ctx.runtime), []
    for row in cert_rows(ctx.runtime):
        cur = current_version(store, row["name"])
        if cur is None or cur < row["version"]:
            ctx.log(f"resuming the interrupted swap of {row['name']} v{row['version']}")
            try:
                complete(ctx, row["name"], row["version"], cur)
            except SwapError as exc:
                from stackhull.certs.jobs import _record_failure

                _record_failure(ctx, row["name"], exc)
                raise
            done.append(row["name"])
    return done


def _stale(ctx: Any, name: str, m: AppManifest, link: float) -> bool:
    """Whether a container with the mount started before ``current`` was flipped."""
    for key in _mount_keys(m):
        info = ctx.runtime.docker.inspect_container(container_name(m.id, key)) or {}
        started = (info.get("State") or {}).get("StartedAt") or ""
        try:
            when = datetime.fromisoformat(started.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when.replace(tzinfo=when.tzinfo or UTC).timestamp() < link:
            return True
    return False


def _repair_edge(ctx: Any, name: str, expected: Leaf) -> str | None:
    """One real Traefik restart when the leaf on :443 is wrong; return the failure after the recheck."""
    rt = ctx.runtime
    state = (rt.docker.inspect_container(container_name(edge.TRAEFIK, "main")) or {}).get("State") or {}
    if state and not state.get("Running"):  # `docker restart` would start what the operator stopped
        ctx.log("Traefik is stopped: left stopped, it reads the certificate when it next starts")
        return None
    if _check_edge_quiet(ctx, name, expected):
        return None
    ctx.log("the edge serves an old certificate: restarting Traefik")
    try:
        rt.docker.restart_container(container_name(edge.TRAEFIK, "main"))
        health_gate(ctx, rt.registry.get(edge.TRAEFIK))
    except JobCancelled:
        raise
    except Exception as exc:
        ctx.log(f"traefik restart failed: {type(exc).__name__}: {exc}")
    return _check_edge(ctx, name, expected, EDGE_WAIT)


def _check_edge_quiet(ctx: Any, name: str, expected: Leaf) -> bool:
    emitted = set(ctx.emitted)
    msgs: list[str] = []
    real_log, ctx.log = ctx.log, msgs.append
    try:
        ok = _check_edge(ctx, name, expected, PROBE_WAIT) is None
    finally:
        ctx.log = real_log
    ctx.emitted.intersection_update(emitted)
    return ok


def _check_consumer(ctx: Any, name: str, app_id: str, n: int, link: float) -> list[str]:
    """Verify one consumer, repair it once when it is wrong, and return what is still wrong."""
    rt = ctx.runtime
    m = rt.registry.get(app_id)
    if not _running(rt, m):
        return []  # an operator-stopped consumer stays stopped; it reads current/ when it starts
    expected = expected_leaf(CertStore(rt), name, n)
    if m.certs is not None and m.certs.verify_ports:
        bad = []
        for p in m.certs.verify_ports:
            try:
                address, at, sni = _endpoint(rt, m, p)
                ok = wait_for_leaf(address, at, sni=sni, expected=expected, deadline=PROBE_WAIT).ok
            except SwapError:
                ok = False  # no bridge address: the consumer step below restarts it and reports
            if not ok:
                bad.append(p)
    else:
        bad = [] if not _stale(ctx, name, m, link) else ["restart"]
    if not bad:
        return []
    ctx.log(f"{app_id} serves an old certificate on {bad}: running the consumer step")
    errs = _consumer(ctx, name, app_id, n, skip_unlocked=True)
    if not errs:
        activity.record(rt.db, actor="system", action="cert.consumer_repaired", target=app_id,
                        detail={"cert": name, "version": n, "endpoints": [str(b) for b in bad]})  # fmt: skip
    return errs


def safety_net(ctx: Any, params: dict[str, Any] | None = None) -> None:
    """Resume an interrupted swap, then repair any endpoint serving a certificate other than ours."""
    rt, store, resume = ctx.runtime, CertStore(ctx.runtime), []
    problems: dict[str, list[str]] = {}  # per cert: one cert's problem never keeps another's last_error
    try:
        resume_interrupted(ctx)
    except SwapError as exc:
        resume.append(str(exc))
    for row in cert_rows(rt):
        name = row["name"]
        n = current_version(store, name)
        if n is None:
            continue
        ctx.check_cancel()
        mine = problems.setdefault(name, [])
        if fail := _repair_edge(ctx, name, expected_leaf(store, name, row["version"])):
            mine.append(fail)
        link = (store.root / name / "current").lstat().st_mtime
        skipped = 0
        for app_id in consumers_of(rt, name):
            ctx.check_cancel()
            if _unlocked(ctx, app_id, True):
                skipped += 1
                continue
            mine += _check_consumer(ctx, name, app_id, n, link)
        # a skipped consumer may be stale, so its skip keeps a prior SwapError visible rather than clearing it
        if not mine and not resume and not skipped and (row["last_error"] or "").startswith("SwapError:"):
            with rt.db.transaction() as conn:
                conn.execute("UPDATE certs SET status='active', last_error=NULL WHERE name=?", (name,))
    found = [*resume, *(f"{name}: {p}" for name, ps in problems.items() for p in ps)]
    for name, ps in problems.items():
        ctx.log(f"{name}: {len(ps)} problem(s)" if ps else f"{name}: every endpoint serves the current certificate")
    if found:
        raise SwapError("; ".join(found))


def queue_safety_net(rt: Any, actor: str = "scheduler") -> int | None:
    """Queue ``cert.safety_net`` unless one is already queued or running."""
    try:
        return rt.runner.submit("cert.safety_net", {}, actor=actor)
    except JobConflict:
        return None


def start_safety_net(rt: Any) -> None:
    """Daemon-start hook: one safety net run, whose resume goes first."""
    queue_safety_net(rt, "system")


def register_schedule(scheduler: Any) -> None:
    """Schedule the daily safety net."""
    from stackhull.core.scheduler import Daily

    scheduler.register("certs.safety_net", Daily("05:40", jitter=600), queue_safety_net)


def _safety_net_job(ctx: Any, params: dict[str, Any] | None = None) -> None:
    """``safety_net`` under the swap's locks, the consumer set verified once they are held."""
    ok, _ = ctx.run_locked(lambda: locks(ctx.runtime), lambda: safety_net(ctx, params), label="cert safety net")
    if not ok:
        raise SwapError("the certificate consumers kept changing; nothing was repaired, the next run retries")


register_kind("cert.safety_net", _safety_net_job, locks=lambda params, rt: [], single_flight=True)
