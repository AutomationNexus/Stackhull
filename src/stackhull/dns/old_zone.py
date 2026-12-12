"""``stackhull dns old-zone``: what the zone left behind by a domain change still holds.

Reads Cloudflare and writes only a local export, when asked.

A domain change makes ``dns.reconcile`` manage the new zone; the records StackHull created in the old one stay
there. ``reconcile`` remembers the old zone (name, id, time) in ``dns_state``; this module lists the records of
it whose note parses as ours. It only ever reads from Cloudflare: there is no delete, no update, no create. The
operator removes what they want in Cloudflare. ``forget`` clears the note. ``export`` writes the listing to a
local file and touches nothing in the zone.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from stackhull.core.atomic import atomic_write
from stackhull.dns import reconcile, store
from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient, CloudflareError, LiveRecord
from stackhull.dns.model import fqdn, is_ours
from stackhull.dns.plan import mask, record_dict


def note(rt: Any) -> dict[str, str] | None:
    """Return the remembered previous zone (``zone``, ``id``, ``at``), or ``None``.

    A note that names the zone currently managed is stale (the domain moved back) and is ignored.
    """
    got = reconcile.previous_zone(rt)
    if got is None or got["zone"] == fqdn(rt.settings.edge.domain or ""):
        return None
    return got


def mask_content(content: str, zone: str) -> str:
    """Replace the zone name in a record's content (an MX, CNAME or SRV target) with ``<zone>``."""
    return re.sub(re.escape(zone), "<zone>", content, flags=re.IGNORECASE) if zone else content


def forget(rt: Any) -> bool:
    """Clear the note; ``False`` when there was none."""
    had = note(rt) is not None
    if had:
        store.set_state(rt.db, reconcile.PREVIOUS_ZONE, None)
    return had


def _ours(live: list[LiveRecord]) -> list[LiveRecord]:
    return [lv for lv in live if is_ours(lv.record.owner)]


def read(rt: Any, client: CloudflareClient | None = None) -> dict[str, Any] | None:
    """List the old zone's records that carry our note, or ``None`` without a note.

    ``off`` is true while ``dns.mode`` is ``off``: nothing is read then (no Cloudflare call at all).
    ``readable`` is false when no token is stored or the zone could not be read (the zone id is still returned). The records are the full ones (for ``--export``); ``masked`` has the printable names.
    """
    n = note(rt)
    if n is None:
        return None
    out: dict[str, Any] = {"zone": n["zone"], "zone_id": n["id"], "at": n.get("at"), "readable": False,
                           "off": False, "records": [], "masked": []}  # fmt: skip
    if rt.settings.dns.mode == "off":
        out["off"] = True
        return out
    if client is None:
        if not rt.secrets.exists(TOKEN_SECRET):
            return out
        client = CloudflareClient(rt.secrets.get(TOKEN_SECRET).reveal())
    try:
        mine = _ours(client.list_records(n["id"]))  # one GET per page: the only call this module makes
    except CloudflareError:
        return out
    out["readable"] = True
    out["records"] = [{**record_dict(lv.record), "id": lv.id, "comment": lv.comment} for lv in mine]
    out["masked"] = [{"type": lv.record.type, "name": mask(lv.record.name, n["zone"]), "content": mask_content(lv.record.content, n["zone"])}
                     for lv in mine]  # fmt: skip
    return out


def export(path: str | Path, result: dict[str, Any]) -> None:
    """Write the listing as JSON, mode 0600 (it carries the zone and record names); never a token.

    The document is serialised first and written through the shared atomic writer, so a serialisation or write
    error leaves an existing export byte-identical instead of truncating it.
    """
    doc = {"zone": result["zone"], "zone_id": result["zone_id"], "noted_at": result["at"],
           "records": result["records"]}  # fmt: skip
    data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write(path, data)
