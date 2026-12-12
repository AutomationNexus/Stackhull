"""``cs dns``: DNS management through the local API: status, plan, review, manual rows, import, restore.

The human output masks nothing (the operator's own terminal) and never prints the token (no answer carries it).
``old-zone`` and ``restamp`` are the exceptions: they mask the zone name in what they print, like the other DNS
output.
"""

from __future__ import annotations

import argparse
import ipaddress
from collections import Counter
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.core import naming
from stackhull.dns import old_zone as _old_zone
from stackhull.dns.model import fqdn
from stackhull.dns.plan import RESTAMP_NOTE, mask

_P = "/api/dns"
EXIT_TIMEOUT = 3  # the call outlived the client's wait; the server may still be working
_EXIT3 = f"exit 3: no answer in time; the server may still be applying (check `{naming.cmd('dns', 'status')}`)"
_RESTORE_TIMEOUT = 300.0
_READS = ("status", "plan", "pending", "backups", "verify", "import")


def _rec(r: dict[str, Any] | None, proxied: bool | None = None) -> str:
    if not r:
        return "-"
    prio = f" {r['priority']}" if r.get("priority") is not None else ""
    return f"{r['type']} {r['name']}{prio} {r['content']}" + (" (proxied)" if proxied else "")


def _run_line(r: dict[str, Any]) -> str:
    line = f"{r['status']}: {r['applied']} applied, {r['failed']} failed, {r['skipped']} skipped"
    if r.get("backup_id"):
        line += f" (backup {r['backup_id']})"
    return line + (f" - {r['reason']}" if r.get("reason") else "")


def _manual_line(m: dict[str, Any]) -> str:
    if m["kind"] == "host":
        v4 = m["v4_fixed"] if m["v4_mode"] == "fixed" else m["v4_mode"]
        what = f"v6 {m['v6_suffix'] or '-'} v4 {v4}" + (f" lan {m['lan_addr']}" if m["lan_addr"] else "")
    else:
        what = (f"{m['priority']} " if m["priority"] is not None else "") + str(m["value"])
    return f"{m['id']:>4} {m['name']:<24} {m['kind']:<6} {what}" + ("" if m["enabled"] else " (disabled)")


def _status(r: dict[str, Any]) -> None:
    f = r["facts"]
    v4 = f["public_v4"]
    say(f"mode: {r['mode']}  domain: {'set' if r['domain_set'] else 'not set'}  zone: "
        f"{'known' if r['zone_known'] else 'unknown'}  {'token stored' if r['cloudflare_configured'] else 'no token stored'}")  # fmt: skip
    say(f"public IPv4: {v4['value'] or '-'} ({'fresh' if v4['fresh'] else 'stale' if v4['stale'] else 'unknown'}"
        f"{', at ' + v4['at'] if v4['at'] else ''})")  # fmt: skip
    say(f"host IPv6: {f['host_v6'] or '-'}")
    for n in f["nat4"]:
        say(f"  v4 forward {n['port']}/{n['proto']}: {n['state']}")
    last = r["last_run"]
    if last:
        counts = ", ".join(f"{k} {v}" for k, v in last["counts"].items())
        say(f"last run: {last['status']} at {last['at'] or '-'}" + (f" ({counts})" if counts else "")
            + (f" - {last['reason']}" if last["reason"] else ""))  # fmt: skip
    else:
        say("last run: never")
    say(f"pending review: {r['pending']}")


def _plan(r: dict[str, Any]) -> None:
    say(f"plan ({'fresh' if r['fresh'] else 'last run'}{', at ' + r['at'] if r['at'] else ''})")
    for i in r["items"]:
        say(f"  {i['class']:<7} {i['action']:<8} {_rec(i['record'], i.get('proxied'))}  ({i['reason']})")
    if not r["items"]:
        say("  no items" + ("" if r["fresh"] else f" (run `{naming.cmd('dns', 'plan', '--fresh')}` for a new plan)"))
    for n in r.get("notes") or []:
        say(f"  note: {n}")


def _import(r: dict[str, Any]) -> None:
    owners = ", ".join(f"{k} {v}" for k, v in sorted(r["counts"].get("owner", {}).items()))
    say(f"{len(r['records'])} live records ({owners or 'none'}); {r['queued']} adopt(s) queued for review")
    for i in r["adopt"]:
        say(f"  adopt {_rec(i['record'])}")
    if r["suggestions"]:
        say(f"suggested manual rows (accept with `{naming.cmd('dns', 'accept', '<id...>')}`):")
    for s in r["suggestions"]:
        if s["kind"] == "host":
            v4 = s["v4_fixed"] if s["v4_mode"] == "fixed" else s["v4_mode"]
            what = f"v6 {s['v6_suffix'] or '-'} v4 {v4}"
        else:
            what = (f"{s['priority']} " if s.get("priority") is not None else "") + str(s["value"])
        say(f"  {s['id']} {s['name']} {s['kind']} {what}" + (f"  ({s['note']})" if s.get("note") else ""))
    for n in r["notes"]:
        say(f"note: {n}")


def _manual_body(a: Any, *, create: bool) -> dict[str, Any]:
    body: dict[str, Any] = {}
    if create:
        body.update(name=a.name, kind=a.kind)
    elif a.rename is not None:
        body["name"] = a.rename
    if not create and a.kind is not None:
        body["kind"] = a.kind
    if a.v4 is not None:
        if a.v4 in ("nat", "none"):
            body.update(v4_mode=a.v4, v4_fixed=None)
        else:
            body.update(v4_mode="fixed", v4_fixed=a.v4)
    for k, v in (("v6_suffix", a.v6_suffix), ("lan_addr", a.lan), ("value", a.value), ("priority", a.priority),
                 ("enabled", a.enabled)):  # fmt: skip
        if v is not None:
            body[k] = v
    return body


def _manual(client: LocalClient, a: Any) -> int:
    if a.manual_action == "ls":
        rows = client.get(f"{_P}/manual")
        if a.json:
            say_json(rows)
            return 0
        for m in rows:
            say(_manual_line(m))
        if not rows:
            say("no manual rows")
        return 0
    if a.manual_action == "rm":
        client.call("DELETE", f"{_P}/manual/{a.id}")
        say(f"removed manual row {a.id}")
        return 0
    if a.manual_action == "add":
        say(f"added {_manual_line(client.post(f'{_P}/manual', _manual_body(a, create=True)))}")
        return 0
    body = _manual_body(a, create=False)
    if not body:
        warn("nothing to change: give --kind, --v6-suffix, --v4, --lan, --value, --priority, --enable or --disable")
        return 2
    say(f"updated {_manual_line(client.put(f'{_P}/manual/{a.id}', body))}")
    return 0


def _long_call(client: LocalClient, path: str, body: dict[str, Any], timeout: float) -> Any:
    """POST a long write; on a client-side timeout, say so, show the last run if known, and return None."""
    try:
        return client.post(path, body, timeout=timeout)
    except TimeoutError:
        warn(f"no answer within {timeout:.0f}s; the server may still be applying; run `{naming.cmd('dns', 'status')}`")
        try:
            last = client.get(f"{_P}/status")["last_run"]
        except Exception:  # best effort: the status read must not mask the timeout
            last = None
        if last:
            say(f"last run: {last['status']} at {last['at'] or '-'}")
        return None


def _restamp(client: LocalClient, a: Any) -> int:
    """``cs dns restamp [--apply] [--yes]``: the queued adopts that only swap a previous owner's note for ours.

    Without ``--apply`` it only lists them (count, per-type totals, masked names). ``--apply`` approves exactly
    the listed items by their item key through ``/pending/restamp`` (never by queue id: a row dropped while the
    list is read frees its id for another change), after a confirmation unless ``--yes``. The server takes a backup,
    re-checks each row against the live record and refuses any row that is not a re-stamp. Every row not applied is
    printed with its reason, and the exit is 1 unless all were applied. While DNS is off nothing is approved, so
    no Cloudflare call is made.
    """
    settings = client.get("/api/settings")
    zone = fqdn((settings.get("edge") or {}).get("values", {}).get("domain") or "")
    if (settings.get("dns") or {}).get("values", {}).get("mode") == "off":
        say("DNS management is off, so nothing is re-stamped and Cloudflare is not called. "
            "Switch DNS to review, let a run queue the records, then try again.")  # fmt: skip
        return 1 if a.apply else 0
    rows = [p for p in client.get(f"{_P}/pending") if p["action"] == "adopt" and p.get("item")
            and str(p.get("reason") or "").startswith(RESTAMP_NOTE)]  # fmt: skip
    if not rows:
        say(f"no queued record carries a previous owner's note (run `{naming.cmd('dns', 'run')}` to refresh the queue)")
        return 0
    types = Counter((p.get("record") or {}).get("type", "?") for p in rows)
    say(f"{len(rows)} record(s) carry a previous owner's note and match what StackHull wants "
        f"({', '.join(f'{t} {n}' for t, n in sorted(types.items()))}); re-stamping changes only the note:")  # fmt: skip
    label: dict[str, str] = {}
    for p in rows:
        rec = p.get("record") or {}
        label[p["item"]] = f"{rec.get('type', '?'):<6} {mask(fqdn(rec.get('name') or ''), zone)}"
        say(f"  {p['id']:>4} {label[p['item']]}")
    if not a.apply:
        say(f"nothing written; run `{naming.cmd('dns', 'restamp', '--apply')}` to re-stamp them")
        return 0
    if not a.yes:
        if not _common.interactive():
            warn("not confirmed; pass --yes to re-stamp without a terminal")
            return _common.DECLINED
        if not ask(f"Re-stamp {len(rows)} record(s) with StackHull's note? [y/N] "):
            warn("not confirmed; nothing written")
            return _common.DECLINED
    items = list(label)
    r = _long_call(client, f"{_P}/pending/restamp", {"items": items}, min(600, 30 + 3 * len(items)))
    if r is None:
        return EXIT_TIMEOUT
    say(_run_line(r))
    for row in r.get("rows") or []:
        if row.get("status") != "applied":
            say(f"  {row.get('status')} {label.get(row.get('item') or '', row.get('item') or '?')}: "
                f"{row.get('reason') or '-'}")  # fmt: skip
    return 0 if r["status"] == "ok" and not r["failed"] and not r["skipped"] and r["applied"] else 1


def dns(client: LocalClient, a: Any) -> int:
    """``cs dns <action>``; every read takes ``--json``."""
    act = a.action
    if act == "manual":
        return _manual(client, a)
    if act == "restamp":
        return _restamp(client, a)
    if act in _READS:
        path = {"status": "/status", "plan": "/plan?fresh=true" if getattr(a, "fresh", False) else "/plan",
                "pending": "/pending", "backups": "/backups", "verify": "/token/verify"}.get(act)  # fmt: skip
        r = client.post(f"{_P}/import") if act == "import" else client.get(f"{_P}{path}")
        if a.json:
            say_json(r)
            if act == "verify":
                return 0 if r["valid"] and r["zone_found"] else 1
        elif act == "status":
            _status(r)
        elif act == "plan":
            _plan(r)
        elif act == "import":
            _import(r)
        elif act == "pending":
            for p in r:
                live = p.get("live") or {}
                say(f"{p['id']:>4} {p['action']:<14} {_rec(p['record'], live.get('proxied'))}  ({p['reason']})")
            if not r:
                say("nothing pending")
        elif act == "backups":
            for b in r:
                say(f"{b['id']:>4} {b['taken_at']}  {b['reason']:<12} {b['record_count']} records")
            if not r:
                say("no backups")
        else:
            say(f"the token is {'valid' if r['valid'] else 'not valid'}; zone: {'found' if r['zone_found'] else 'not found'}")
            return 0 if r["valid"] and r["zone_found"] else 1
        return 0
    if act == "apply":
        ids = list(a.ids) if not a.all else [p["id"] for p in client.get(f"{_P}/pending")]
        if not ids:
            warn(f"nothing to approve: give queue ids (see `{naming.cmd('dns', 'pending')}`) or --all")
            return 2
        r = _long_call(client, f"{_P}/pending/apply", {"ids": ids}, min(600, 30 + 3 * len(ids)))
        if r is None:
            return EXIT_TIMEOUT
        say(_run_line(r))
        return 0 if r["status"] in ("ok",) else 1
    if act == "reject":
        r = client.post(f"{_P}/pending/reject", {"ids": list(a.ids)})
        say(f"rejected {r['rejected']} item(s); they come back only if their content changes")
        return 0
    if act == "accept":
        rows = client.post(f"{_P}/import/accept", {"ids": a.ids})
        for m in rows:
            say(f"added {_manual_line(m)}")
        if rows:
            say("the next run queues the adopt of the matching record for review")
        else:
            warn(f"no suggestion matched (run `{naming.cmd('dns', 'import')}` again)")
        return 0
    if act == "restore":
        r = _long_call(client, f"{_P}/backups/{int(a.id)}/restore", {"force": a.force}, _RESTORE_TIMEOUT)
        if r is None:
            return EXIT_TIMEOUT
        say(_run_line(r))
        return 0 if r["status"] == "ok" else 1
    r = client.post(f"{_P}/run")
    say(f"queued dns.reconcile as job {r['job_id']}")
    return 0


def dns_old_zone(rt: Any, a: Any) -> int:
    """``cs dns old-zone`` (in-process; writes nothing to Cloudflare): the records the previous zone still holds with our note.

    ``--export FILE`` writes them as JSON (mode 0600, no token); ``--forget`` clears the remembered zone.
    Nothing here writes to Cloudflare.
    """
    if a.forget and not a.export:
        say("forgot the previous zone" if _old_zone.forget(rt) else "no previous zone is remembered")
        return 0
    got = _old_zone.read(rt)
    if got is None:
        say("no previous zone is remembered (it is noted when the domain changes)")
        return 0
    if got["off"]:
        say(f"DNS management is off, so nothing is read; the previous zone has id {got['zone_id']} "
            f"(noted {got['at'] or '-'}). Switch DNS to review to list its records.")  # fmt: skip
        return 0
    if not got["readable"]:
        warn(f"the previous zone has id {got['zone_id']} (noted {got['at'] or '-'}), but StackHull could not read "
             "it (no token stored, or Cloudflare refused or did not answer); open that zone in Cloudflare")  # fmt: skip
        return 1
    say(f"previous zone {got['zone_id']} (noted {got['at'] or '-'}): {len(got['masked'])} record(s) with our note")
    for r in got["masked"]:
        say(f"  {r['type']:<6} {r['name']}  {r['content']}")
    if a.export:
        _old_zone.export(a.export, got)
        say(f"wrote {a.export} (owner-only; it names the zone)")
    if a.forget:
        _old_zone.forget(rt)
        say("forgot the previous zone")
    elif got["masked"]:
        say(f"remove what you no longer want in Cloudflare; then run `{naming.cmd('dns', 'old-zone', '--forget')}`")
    return 0


def _v4(text: str) -> str:
    if text in ("nat", "none"):
        return text
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        raise argparse.ArgumentTypeError("nat, none or an IPv4 address") from None


def _row_opts(p: argparse.ArgumentParser, *, create: bool) -> None:
    kinds = ("host", "cname", "txt", "mx", "srv", "caa")
    p.add_argument("--kind", choices=kinds, default="host" if create else None, help="the row kind (default host)")
    p.add_argument("--v6-suffix", dest="v6_suffix", metavar="IID", help="host: the IPv6 interface id, e.g. ::1")
    p.add_argument("--v4", type=_v4, metavar="nat|none|IPV4", help="host: the A record (nat = the public IPv4)")
    p.add_argument("--lan", metavar="ADDR", help="host: the LAN address (for the LAN rewrites)")
    p.add_argument("--value", help="the value (srv: '<weight> <port> <target>'; caa: '<flags> <tag> \"<value>\"')")
    p.add_argument("--priority", type=int, help="mx/srv priority")
    p.add_argument("--enable", dest="enabled", action="store_const", const=True, help="publish the row")
    p.add_argument("--disable", dest="enabled", action="store_const", const=False, help="keep it, publish nothing")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs dns`` parser and its actions."""
    s = sub.add_parser("dns", help="DNS records: status, plan, review, manual rows, import, restore")
    act = s.add_subparsers(dest="action", required=True)

    def read(name: str, help_: str) -> argparse.ArgumentParser:
        p = act.add_parser(name, help=help_)
        p.add_argument("--json", action="store_true", help="print the API answer as JSON")
        return p

    read("status", "mode, token, facts, the last run and the review count")
    read("plan", "the last run's plan").add_argument("--fresh", action="store_true",
                                                      help="compute a new plan now (no write)")  # fmt: skip
    read("pending", "the review queue")
    ap = act.add_parser("apply", help="approve review items (writes the zone)",
                        epilog=_EXIT3)
    ap.add_argument("ids", nargs="*", type=int, metavar="id", help="queue ids, as `cs dns pending` shows them")
    ap.add_argument("--all", action="store_true", help="approve everything pending")
    rj = act.add_parser("reject", help="reject review items (not queued again unless they change)")
    rj.add_argument("ids", nargs="+", type=int, metavar="id")
    m = act.add_parser("manual", help="manual records: ls, add, set, rm")
    mact = m.add_subparsers(dest="manual_action", required=True)
    mact.add_parser("ls", help="the manual rows").add_argument("--json", action="store_true",
                                                               help="print the API answer as JSON")  # fmt: skip
    add = mact.add_parser("add", help="add a row: <name> relative to the zone, @ for the apex")
    add.add_argument("name")
    _row_opts(add, create=True)
    st = mact.add_parser("set", help="change a row")
    st.add_argument("id", type=int)
    st.add_argument("--name", dest="rename", help="a new name")
    _row_opts(st, create=False)
    rm = mact.add_parser("rm", help="remove a row")
    rm.add_argument("id", type=int)
    read("import", "read the zone: queue exact-match adopts, suggest manual rows (no write)")
    acc = act.add_parser("accept", help="create manual rows from import suggestions")
    acc.add_argument("ids", nargs="+", metavar="id")
    read("backups", "the zone backups")
    rs = act.add_parser("restore", help="restore the StackHull records of a backup", epilog=_EXIT3)
    rs.add_argument("id", type=int)
    rs.add_argument("--force", action="store_true", help="go past the write cap")
    act.add_parser("run", help="queue a reconcile now")
    read("verify", "check the Cloudflare token and the zone")
    oz = act.add_parser("old-zone",
                        help="list the records the previous zone still holds (writes nothing to Cloudflare)")  # fmt: skip
    oz.add_argument("--export", metavar="FILE", help="write them as JSON (mode 0600, no token)")
    oz.add_argument("--forget", action="store_true", help="clear the remembered previous zone")
    rt = act.add_parser("restamp", help="re-stamp records a previous owner's note marks (lists; --apply writes)",
                        epilog=_EXIT3)  # fmt: skip
    rt.add_argument("--apply", action="store_true", help="approve them now (writes the zone; only the note changes)")
    rt.add_argument("--yes", action="store_true", help="do not ask for confirmation")


CLIENT_HANDLERS = {"dns": dns}
