"""``cs backup``: run, list and restore (an app through the local API, the manager in this process)."""

from __future__ import annotations

import argparse
import contextlib
import getpass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job
from stackhull.core import naming

ENCRYPTION = "/api/backups/encryption"


def backup(client: LocalClient, a: Any) -> int:
    """``cs backup run``, ``list``, ``restore``, ``verify``, ``export``, ``encryption ...`` and ``recovery-key``."""
    if a.action == "restore":
        return _restore_app(client, a)
    if a.action == "verify":
        return _verify_set(client, a)
    if a.action == "export":
        return _export_set(client, a)
    if a.action == "encryption":
        return _encryption(client, a)
    if a.action == "recovery-key":
        return _reveal_recovery(client, a)
    if a.action == "run":
        body: dict[str, Any] = {}
        if a.app:
            body["apps"] = a.app
        if a.pin:
            body["pinned"] = True
        if a.label:
            body["label"] = a.label
        job = client.post("/api/backups/run", body)
        return _show_job(client, job, "backup.run", SimpleNamespace(app=None, no_wait=a.no_wait))
    rows = client.get("/api/backups")
    if a.json:
        say_json(rows)
        return 0
    for r in rows:
        say(f"{r['id']:<22} {r['status']:<10} {r['size']:>12} {r['retention_class']:<8} "
            f"{'pinned ' if r['pinned'] else ''}apps={','.join(r['apps'] or []) or '-'}")  # fmt: skip
    if not rows:
        say("no backups")
    on = False
    with contextlib.suppress(Exception):
        on = bool(client.get("/api/settings")["backups"]["values"]["encrypt"])
    say(f"encryption: {'on, AES-256-GCM' if on else 'none'} (see docs/updates-and-backups.md)")
    return 0


def _print_recovery(text: str) -> None:
    """Print the recovery key on its own line; ``say()`` would redact it, as in ``cs setup``."""
    print(text, flush=True)


def _encryption(client: LocalClient, a: Any) -> int:
    """``cs backup encryption status|on|off``: the state, then the switch (``on`` prints a new key once)."""
    if a.encryption_action == "status":
        s = client.get(ENCRYPTION)
        say(f"encryption: {'on, AES-256-GCM' if s['encrypt'] else 'off'} (see docs/updates-and-backups.md)")
        if s["key_id"]:
            say(f"key id {s['key_id']}: recovery key "
                f"{'saved' if s['recovery_key_saved'] else 'NOT saved (' + naming.cmd('backup', 'recovery-key') + ')'}")  # fmt: skip
        return 0
    on = a.encryption_action == "on"
    out = client.put(ENCRYPTION, {"encrypt": on})
    say(f"encryption: {'on, AES-256-GCM' if on else 'off'} (see docs/updates-and-backups.md)")
    if out.get("recovery_key"):
        say("save this recovery key away from this host; it is the only way into the sets made with it:")
        _print_recovery(out["recovery_key"])
        say(f"then run `{naming.cmd('backup', 'recovery-key', '--ack')}`")
    elif out.get("key_id"):
        say("the key is kept, so the sets made with it stay readable")
    return 0


def _reveal_recovery(client: LocalClient, a: Any) -> int:
    """``cs backup recovery-key [--ack]``: print the key again, and record that it was saved."""
    out = client.post(f"{ENCRYPTION}/recovery-key")
    say(f"recovery key for {out['key_id']}:")
    _print_recovery(out["recovery_key"])
    if a.ack:
        say(f"acknowledged {client.post(f'{ENCRYPTION}/recovery-key/ack')['key_id']}: {naming.CLI} doctor stops warning")
    else:
        say("keep it away from this host; add --ack once you have")
    return 0


def _restore_app(client: LocalClient, a: Any) -> int:
    """Preview, confirm and queue an app restore; ``--manager`` never gets here (see ``restore_manager``)."""
    if not a.app:
        warn("restore needs --app ID or --manager")
        return 2
    if a.key_file:
        warn("--key-file works with --manager, which imports the key; an app restore then uses it")
        return 2
    base = f"/api/backups/{a.set}/restore"
    p = client.post(f"{base}/preview", {"app": a.app})
    say(f"restore {a.app} from {p['set_id']}: sha256 {'ok' if p['sha256_ok'] else 'MISMATCH'}, "
        f"{p['size']} bytes to write, {p['free']} free")  # fmt: skip
    for key, label in (("excluded", "kept from the live dir"), ("restarts", "restarted after"),
                       ("rotated_secrets", "secrets rotated since the set")):  # fmt: skip
        if p[key]:
            say(f"{label}: {', '.join(p[key])}")
    for w in p["warnings"]:
        warn(w)
    if a.dry_run:
        say("dry run: nothing was changed")
        return 0
    if not p["sha256_ok"]:
        return 1
    if not a.yes and not (_common.interactive() and ask(f"Restore {a.app} from {a.set}? [y/N] ")):
        warn("not restored; confirm with --yes")
        return _common.DECLINED
    job = client.post(f"{base}/apply", {"app": a.app})
    return _show_job(client, job, "backup.restore", SimpleNamespace(app=a.app, no_wait=a.no_wait))


def _recovery_key(key_file: str | None) -> bytes | None:
    """Return the recovery key of an encrypted set: from ``--key-file``, else typed on the terminal (never an argument)."""
    from stackhull.backups import keys

    if key_file:
        return keys.read_key_file(Path(key_file))
    if _common.interactive():
        return keys.parse_recovery(getpass.getpass("This set is encrypted. Recovery key: "))
    return None


def _verify_set(client: LocalClient, a: Any) -> int:
    """Queue a restore drill (every archive read back) and follow it; the per-archive result is in the log."""
    from stackhull.backups import keys

    body: dict[str, Any] = {}
    if a.key_file:
        try:
            body["recovery_key"] = keys.recovery_text(keys.read_key_file(Path(a.key_file)))
        except (OSError, ValueError) as exc:
            warn(f"cannot read the recovery key: {exc}")
            return 2
    job = client.post(f"/api/backups/{a.set}/verify", body)
    return _show_job(client, job, "backup.verify", SimpleNamespace(app=None, no_wait=a.no_wait))


def _export_set(client: LocalClient, a: Any) -> int:
    """Download a whole set as one tar (``--out``, default ``<set>.tar``) for an off-site copy."""
    out = Path(a.out or f"{a.set}.tar")
    if out.exists() and not a.yes:
        warn(f"{out} exists; pass --yes to overwrite it")
        return 1
    n = client.download(f"/api/backups/{a.set}/export", out)
    say(f"wrote {out} ({n} bytes); unpack it, then `{naming.cmd('backup', 'restore', '<the set dir>', '--manager')}` on the new host")
    return 0


def restore_manager(a: Any) -> int:
    """``cs backup restore SET --manager``: runs in this process with the service stopped."""
    from stackhull.backups import restore as _restore

    cfg = _common.load_bootstrap_config()
    host = _restore.ManagerHost(state=cfg.state_dir, is_root=_common.is_root, healthy=_restore.health_probe(cfg.port),
                                recovery=lambda: _recovery_key(a.key_file),
                                defined=lambda state: _restore.defined_ids(state, cfg))  # fmt: skip
    with contextlib.suppress(Exception):
        host.docker = _common.make_docker()

    def confirm(info: dict[str, Any]) -> bool:
        if not _common.interactive():
            warn("not confirmed; pass --yes to restore without a terminal")
            return False
        say(f"This replaces cs.db, secrets, stacks, traefik and certs with set {info['set_id']}.")
        try:
            return input(f"Type the set id ({info['set_id']}) to continue: ").strip() == info["set_id"]
        except EOFError:
            return False

    return _restore.restore_manager(a.set, dry_run=a.dry_run, confirm=None if a.yes else confirm, host=host, out=say)


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs backup`` parser and its actions."""
    s = sub.add_parser("backup", help="back up the manager and the apps' config")
    act = s.add_subparsers(dest="action", required=True)
    r = act.add_parser("run", help="run a backup now")
    r.add_argument("--app", action="append", help="only this app (repeatable); default: everything")
    r.add_argument("--pin", action="store_true", help="keep this set out of the retention rotation")
    r.add_argument("--label", help="a note stored in the set's index")
    r.add_argument("--no-wait", action="store_true", help="print the job id and return")
    act.add_parser("list", help="the backup sets").add_argument("--json", action="store_true")
    e = act.add_parser("encryption",
                       help="show or switch the at-rest encryption of new sets (docs/updates-and-backups.md)")
    ea = e.add_subparsers(dest="encryption_action", required=True)
    ea.add_parser("status", help="the setting, the key id and whether the recovery key was saved")
    ea.add_parser("on", help="encrypt new sets from now on (prints the recovery key the first time)")
    ea.add_parser("off", help="write plain sets from now on; the key is kept")
    k = act.add_parser("recovery-key", help="print the backup recovery key again")
    k.add_argument("--ack", action="store_true", help="record that you saved it, which stops the doctor warning")
    r = act.add_parser("restore", help="restore one app's config, or the manager, from a set")
    r.add_argument("set", help="the backup set id (the manager restore also takes a set directory)")
    r.add_argument("--app", help="restore this app's config (a job; the app is stopped and started)")
    r.add_argument("--manager", action="store_true", help="restore cs.db, secrets, stacks, traefik, certs (offline)")
    r.add_argument("--dry-run", action="store_true", help="check the set and report; change nothing")
    r.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    r.add_argument("--key-file", help="file holding the recovery key of an encrypted set (with --manager)")
    r.add_argument("--no-wait", action="store_true", help="print the job id and return")
    v = act.add_parser("verify", help="restore drill: read every archive of a set back and check it")
    v.add_argument("set", help="the backup set id")
    v.add_argument("--key-file", help="file holding the recovery key of an encrypted set")
    v.add_argument("--no-wait", action="store_true", help="print the job id and return")
    x = act.add_parser("export", help="download a whole set as one tar, for an off-site copy")
    x.add_argument("set", help="the backup set id")
    x.add_argument("--out", help="write here (default: <set>.tar)")
    x.add_argument("--yes", action="store_true", help="overwrite an existing file")


CLIENT_HANDLERS = {"backup": backup}
