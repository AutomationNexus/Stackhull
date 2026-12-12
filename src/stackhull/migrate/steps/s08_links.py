"""Step 8, link takeover (MIGRATION section 5 step 8, WP-40 part c).

Before any write the v1 link entries the plan marks ``takeover`` or ``remove`` are read live from each
arr app and saved to ``<run>/v1/links/<app>.json`` (0600, the one place entry bodies are kept; the
ledger and the log carry names only, S1), and crossseed's v1 ``config.js`` is saved beside them. Then the
rarrnomore entries are deleted and ``links.reconcile.sync(takeover=True)`` adopts the rest, which also
writes qBittorrent's webhook sinks and AutoRun and fills crossseed's managed block. The two post-checks
fail the step when either did not happen. ``undo`` puts the saved entries back (PUT while the id exists,
otherwise POST) and restores ``config.js`` in place.

Prowlarr's indexer proxies are one of those kinds: the ``cf-solver`` link renames v1's FlareSolverr proxy, retargets it
and tags it ``cs-cf`` (WP-139); any other v1 solver proxy is retargeted under its own name and tags (WP-140), so the
snapshot saves every proxy the hook's ``_solver_proxy`` names, whether the plan lists it or not. Its restore PUT passes
``forceSave``, because Prowlarr tests a proxy on save and v1's solver is not running while step 8 is undone. The
snapshot also keeps prowlarr's tags, so the undo deletes a ``cs-cf`` tag v1 did not have once nothing uses it
(``tag/detail``), the rule of the hook's ``unlink_cf_solver``.

crossseed's config mount is v1's own directory (in place, D13), so step 5's ``configure`` has already split
the live ``config.js`` when this step starts. The saved copy is therefore the pre-migration file from step
0's archive of that mount (WP-118), never the split one: the undo and a rollback (``restore_config_js``)
leave v1's file byte-identical to the snapshot. A step re-run after that undo splits the file again first.

The split and every link edit replace the file with the hook writer's managed secret (a new ``0:<pgid>`` 0640
inode), which the ownership passes skip (WP-74). So the restore gives that inode the D19 owner 911:911 and v1's
mode from the archive; a file Stackhull did not write keeps its owner and mode (MIGRATION section 6, WP-137).
"""

from __future__ import annotations

import errno
import json
import os
import stat
import tarfile
from pathlib import Path
from typing import Any

from stackhull.apps.prowlarr import hooks as prowlarr_hooks
from stackhull.core.atomic import atomic_write
from stackhull.lifecycle.hookctx import build_context, run_phase
from stackhull.links import crossseed as cs_cfg
from stackhull.links import reconcile
from stackhull.links.markers import is_ours_tag
from stackhull.migrate.apply import Env, Step, StepError
from stackhull.migrate.dryrun import TARGET_OWNER
from stackhull.migrate.snapshot import config_archive
from stackhull.migrate.v1_probes import ARR_API
from stackhull.storage import ownership

TRANSPORT: Any = None  # a test seam: the ``ctx.http`` transport for the arr calls
RESOURCES = {"download_clients": "downloadclient", "notifications": "notification", "applications": "applications",
             "indexer_proxies": "indexerProxy"}  # fmt: skip
PROXIES = "indexerProxy"
FORCE_SAVE = frozenset({PROXIES})  # restored without the app's connection test (Prowlarr tests a proxy on save)
TAGS = "tag"  # prowlarr's tags, saved beside its entries (the ``cs-cf`` tag of the cf-solver link)
ARR_TIMEOUT = 120.0
SAVED = "links"
CONFIG_JS_MAX = 1 << 20  # a v1 config.js is a few KiB; a bigger archive member is not read
FCHOWN: Any = None  # a test seam: ``(fd, uid, gid)`` of the restored config.js (None is os.fchown, as root only)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _dir(env: Env) -> Path:
    return env.ledger.run_dir / "v1" / SAVED


def _client(env: Env, aid: str) -> Any:
    """Return an authenticated bridge client for one arr app (reconcile mode, so writes are allowed)."""
    c = build_context(env.ctx, aid, mode="reconcile", transport=TRANSPORT)
    c.arm(ARR_TIMEOUT)
    key = c.secrets.get("api_key").reveal()
    c.remember(key)
    c.http.headers["X-Api-Key"] = key
    return c.http


def _base(aid: str) -> str:
    return f"/api/{ARR_API[aid]}"


def _wanted(env: Env, aid: str, *classes: str) -> dict[str, set[str]]:
    """Return ``{resource: names}`` of the plan's links of ``aid`` in ``classes`` (arr apps only)."""
    out: dict[str, set[str]] = {}
    for link in env.plan.get("links", []):
        if link["app"] == aid and link["class"] in classes and link["kind"] in RESOURCES:
            out.setdefault(RESOURCES[link["kind"]], set()).add(link["name"])
    return out


def _live(http: Any, aid: str, res: str) -> list[dict[str, Any]]:
    r = http.get(f"{_base(aid)}/{res}")
    if r.status != 200:
        raise StepError("links_read")
    return [x for x in r.json() if isinstance(x, dict)]


def _arr_apps(env: Env) -> list[str]:
    return [a["app_id"] for a in env.plan.get("apps", []) if a["app_id"] in ARR_API and a.get("manifest") == "present"
            and env.ledger.data["apps"].get(a["app_id"], {}).get("state") == "configured"]  # fmt: skip


def _config_js(env: Env) -> Path | None:
    app = next((a for a in env.plan.get("apps", []) if a["app_id"] == "crossseed"), None)
    for host in (app or {}).get("config_mounts", {}).values():
        if (Path(host) / "config.js").is_file():
            return Path(host) / "config.js"
    return None


def _crossseed_migrated(env: Env) -> bool:
    """Whether step 5 cut crossseed over: only then is its ``config.js`` split, so only then is it checked.

    A crossseed the plan skipped (stopped in v1, no manifest) or never selected keeps v1's own unsplit file
    in its config mount; nothing here may split it or fail on it (WP-133).
    """
    return env.ledger.data["apps"].get("crossseed", {}).get("state") == "configured"


def _v1_member(env: Env) -> tuple[bytes, int] | None:
    """Return the bytes and mode of the ``config.js`` step 0 archived from crossseed's v1 config mount, or ``None``."""
    app = next((a for a in env.plan.get("apps", []) if a["app_id"] == "crossseed"), None)
    for key, host in (app or {}).get("config_mounts", {}).items():
        if not (Path(host) / "config.js").is_file():
            continue
        try:
            with tarfile.open(env.ledger.run_dir / "v1" / "configs" / config_archive("crossseed", key), "r:gz") as tf:
                member = tf.getmember("config.js")
                f = tf.extractfile(member) if member.isreg() and member.size <= CONFIG_JS_MAX else None
                return (f.read(), stat.S_IMODE(member.mode)) if f is not None else None
        except (OSError, KeyError, tarfile.TarError):
            return None
    return None


def _v1_config_js(env: Env) -> bytes | None:
    """Return the ``config.js`` that step 0 archived from crossseed's v1 config mount, or ``None``."""
    got = _v1_member(env)
    return got[0] if got is not None else None


def _snapshot(env: Env) -> None:
    """Save the entries about to change; a snapshot that already exists (a resumed run) is kept."""
    out = _dir(env)
    out.mkdir(mode=0o700, exist_ok=True)
    for aid in _arr_apps(env):
        if (out / f"{aid}.json").exists():
            continue
        http, saved, wanted = _client(env, aid), {}, _wanted(env, aid, "takeover", "remove")
        if aid == "prowlarr":  # every proxy the cf-solver takeover may change, listed in the plan or not (WP-140)
            wanted.setdefault(PROXIES, set())
        for res, names in wanted.items():
            saved[res] = [e for e in _live(http, aid, res) if e.get("name") in names
                          or (res == PROXIES and prowlarr_hooks._solver_proxy(e))]  # fmt: skip
        if aid == "prowlarr":
            saved[TAGS] = [{"id": t.get("id"), "label": t.get("label")} for t in _live(http, aid, TAGS)]
        atomic_write(out / f"{aid}.json", json.dumps(saved).encode(), 0o600)
        env.ctx.log(f"links: saved {sum(len(v) for k, v in saved.items() if k != TAGS)} entries of {aid}")
    src = _config_js(env)
    if src is not None and not (out / "crossseed-config.js").exists():
        v1 = _v1_config_js(env)
        if v1 is None and cs_cfg.parse(src.read_text("utf-8", "replace")) is None:
            v1 = src.read_bytes()  # no archive, and the live file is still v1's own
        if v1 is not None:
            atomic_write(out / "crossseed-config.js", v1, 0o600)
        else:
            env.ctx.log("links: crossseed's v1 config.js is not in the snapshot; the undo cannot restore it")


def _resplit(env: Env) -> None:
    """Split crossseed's ``config.js`` again when an earlier undo put v1's file back (``configure`` is idempotent)."""
    src = _config_js(env)
    if src is None or not _crossseed_migrated(env):
        return
    if cs_cfg.parse(src.read_text("utf-8", "replace")) is None and not run_phase(env.ctx, "crossseed", "configure", mode="install").ok:
        raise StepError("crossseed_split")


def _remove_rarrnomore(env: Env) -> None:
    for aid in _arr_apps(env):
        http = _client(env, aid)
        for res, names in _wanted(env, aid, "remove").items():
            for entry in (e for e in _live(http, aid, res) if e.get("name") in names):
                r = http.request("DELETE", f"{_base(aid)}/{res}/{entry['id']}")
                if r.status not in (200, 202, 204, 404):  # 404: already gone
                    raise StepError("links_remove")
                env.ctx.log(f"links: removed {entry.get('name')} from {aid}")


def _check_results(env: Env) -> None:
    rt, state = env.rt, env.ledger.data["apps"]
    if state.get("qbittorrent", {}).get("state") == "configured" and any(r["consumer"] == "qbittorrent" for r in reconcile.rows(rt)):
        files = rt.paths.stacks / "qbittorrent" / "files"
        refs = [x for r in reconcile.rows(rt, "qbittorrent") if r["consumer"] == "qbittorrent" for x in reconcile.stored_refs(r)]
        if not ((files / "sinks.json").is_file() and (files / "ext_webhooks.sh").is_file()
                and any(x.kind == "pref" and x.id == "autorun" for x in refs)):  # fmt: skip
            raise StepError("qbit_autorun")
    if _crossseed_migrated(env) and (src := _config_js(env)) is not None and cs_cfg.parse(src.read_text("utf-8")) is None:
        raise StepError("crossseed_split")


def do(env: Env) -> None:
    """Snapshot, remove the rarrnomore links, take the rest over, then verify the two file edits."""
    _snapshot(env)
    _resplit(env)
    _remove_rarrnomore(env)
    report = reconcile.sync(env.ctx, takeover=True)
    bad = [r for r in report.results if r.status == "error"]
    for r in bad:
        env.ctx.log(f"links: {r.consumer} <- {r.provider} ({r.capability}) failed")
    deferred = [r for r in report.results if r.status == "deferred"]  # a v1-line consumer (WP-116)
    for r in deferred:
        env.ctx.log(f"links: {r.consumer} <- {r.provider} ({r.capability}) deferred until its upgrade")
    if bad:
        raise StepError("links_error")
    _check_results(env)
    env.ledger.note("links", {"synced": len(report.results), **({"deferred": len(deferred)} if deferred else {}), "removed": sum(len(v) for a in _arr_apps(env) for v in _wanted(env, a, "remove").values())})


def _restore_app(env: Env, aid: str, saved: dict[str, list[dict[str, Any]]]) -> None:
    http = _client(env, aid)
    for res, entries in saved.items():
        if res == TAGS:
            continue
        live, q = {e["id"] for e in _live(http, aid, res)}, "?forceSave=true" if res in FORCE_SAVE else ""
        for e in entries:
            if e["id"] in live:
                r = http.request("PUT", f"{_base(aid)}/{res}/{e['id']}{q}", json=e)
            else:
                r = http.request("POST", f"{_base(aid)}/{res}{q}", json={k: v for k, v in e.items() if k != "id"})
            if r.status >= 300:
                raise StepError("links_restore")
    _drop_cf_tag(http, aid, saved)


def _drop_cf_tag(http: Any, aid: str, saved: dict[str, list[dict[str, Any]]]) -> None:
    """Delete each manager tag (either spelling) v1 did not have and nothing uses any more; no saved tags, none deleted."""
    if TAGS not in saved:
        return
    v1 = {t["id"] for t in saved[TAGS]}
    for t in _live(http, aid, f"{TAGS}/detail"):  # indexerIds, indexerProxyIds, applicationIds, notificationIds
        if not is_ours_tag(t.get("label")) or t.get("id") in v1 or any(v for k, v in t.items() if k.endswith("Ids")):
            continue
        r = http.request("DELETE", f"{_base(aid)}/{TAGS}/{t['id']}")
        if r.status >= 300 and r.status != 404:  # 404: already gone
            raise StepError("links_restore")


def undo(env: Env) -> None:
    """Put the saved entries and crossseed's ``config.js`` back; a no-op when nothing was saved.

    While crossseed is still Stackhull's (step 5 not undone), v1's file is split again at once, so the running
    ``cs-crossseed`` keeps a valid file: the same one step 5 left. A rollback's step 5 undo then writes v1's bytes.
    """
    out = _dir(env)
    if not out.is_dir():
        return
    for aid in _arr_apps(env):
        try:
            _restore_app(env, aid, json.loads((out / f"{aid}.json").read_text("utf-8")))
        except (OSError, ValueError, StepError, KeyError, RuntimeError, ConnectionError):
            env.ledger.add_checklist(f"{aid}: could not restore its v1 links from the saved copy; see {out}")
    if _crossseed_migrated(env):  # a crossseed left in v1 keeps its own file, even if edited since step 0 (WP-141)
        restore_config_js(env)
    try:
        _resplit(env)
    except StepError:
        env.ledger.add_checklist("crossseed: its config.js could not be split again after the undo; re-run the migration")


def _fchown(fd: int, uid: int, gid: int) -> None:
    if FCHOWN is not None:
        FCHOWN(fd, uid, gid)
    elif os.name == "posix" and os.geteuid() == 0:
        os.fchown(fd, uid, gid)


def _put_back(dest: Path, data: bytes, mode: int | None) -> bool:
    """Write ``data`` into ``dest``'s own inode (never through a symlink); return whether anything changed.

    A file Stackhull wrote (``ownership.managed_secret``: ``0:<pgid>`` 0640, the hook writer's ``secret=True`` render) is
    also given the D19 owner and v1's ``mode`` (when known), even when it already holds ``data``; any other file
    keeps its owner and mode.
    """
    fd = os.open(dest, os.O_RDWR | _NOFOLLOW | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "r+b") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        same, cs = f.read(len(data) + 1) == data, ownership.managed_secret(st, TARGET_OWNER[1])
        if same and not cs:
            return False
        if not same:
            f.seek(0)
            f.truncate()
            f.write(data)
            f.flush()
        if cs:  # chown first: a chown can clear mode bits
            _fchown(f.fileno(), *TARGET_OWNER)
            if mode is not None and hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    return True


def restore_config_js(env: Env) -> bool:
    """Write crossseed's v1 ``config.js`` back in place; return whether the file changed.

    The source is this step's saved copy, else step 0's archive, so a rollback that never reached step 8 still
    undoes step 5's split. Nothing is written when neither exists or the live file already holds those bytes and
    is not Stackhull's. The file Stackhull's split and link edits left (a ``0:<pgid>`` 0640 managed secret, which the ownership
    passes skip) ends 911:911 with v1's archived mode (MIGRATION section 6, WP-137); any other keeps its owner and mode.
    """
    saved, dest = _dir(env) / "crossseed-config.js", _config_js(env)
    if dest is None:
        return False
    try:
        member = _v1_member(env)
        data = saved.read_bytes() if saved.is_file() else member[0] if member is not None else None
        if data is None or not _put_back(dest, data, member[1] if member is not None else None):
            return False
    except OSError:
        env.ledger.add_checklist(f"crossseed: could not restore v1's config.js; the original is in {_dir(env).parent / 'configs'}")
        return False
    env.ctx.log("links: crossseed's v1 config.js restored")
    return True


STEP = Step("s8", "take the links over", do, undo)
