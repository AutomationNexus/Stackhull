"""The IPv6 drop watch behind ``vpn_ipv6_drop``.

It reuses the ``vpn.ipv6`` doctor probe: after a tunnel comes up and on a schedule. A tunnel that has an
IPv6 address and passes IPv4 but not IPv6 raises ONE notification per drop episode. The episode state is the
latest ``vpn.ipv6.*`` activity row of the tunnel (so it survives a restart). Detection only: nothing here
changes the tunnel's addresses or sysctls, and a failure never fails a job.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any

from stackhull.core import activity
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.scheduler import Interval
from stackhull.net import preflight
from stackhull.notify import events

log = logging.getLogger(__name__)

KIND = "vpn.ipv6_watch"
EVERY_S = 6 * 3600
DROP, RECOVERED = "vpn.ipv6.drop", "vpn.ipv6.recovered"


def _dropping(db: Any, tunnel: str) -> bool:
    rows = activity.list_recent(db, 1, action="vpn.ipv6.*", target=tunnel)
    return bool(rows) and rows[0].action == DROP


def watch(ctx: Any, only: str | None = None) -> list[str]:
    """Probe the running IPv6 tunnels (just ``only`` when given); return the tunnels that raised a notification."""
    raised: list[str] = []
    try:
        rt = ctx.runtime
        cc = SimpleNamespace(db=rt.db, docker=rt.docker)  # all the probe reads (as the doctor tests do)
        tunnels = preflight._tunnels(cc)
        names = [n for n in preflight._v6_running(cc, tunnels) if only is None or n == only]
        for name in names:
            res = preflight._probe_tunnel(cc, name)
            if res is None or not res[0]:
                continue  # the probe says nothing, or the tunnel is down on both families
            was = _dropping(rt.db, name)
            if res[1]:
                if was:
                    activity.record(rt.db, actor="system", action=RECOVERED, target=name)
                    ctx.log(f"{name}: IPv6 passes through the tunnel again")
                continue
            owner = tunnels[name][0]
            ctx.log(f"warning: {name} drops IPv6 (IPv4 connects, IPv6 does not); apps that try IPv6 first stall. "
                    "Run cs doctor for the fix")  # fmt: skip
            if was:
                continue
            activity.record(rt.db, actor="system", action=DROP, target=name, detail={"app": owner})
            events.emit("vpn_ipv6_drop", tunnel=name, **({"app": owner} if owner else {}))
            raised.append(name)
    except Exception:
        log.exception("vpn ipv6 watch failed")
    return raised


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    raised = watch(ctx)
    ctx.log(f"vpn ipv6 watch done, {len(raised)} new drop(s)")


def register_schedule(scheduler: Any) -> None:
    """Run the watch every six hours; the actor is ``scheduler``."""
    scheduler.register(KIND, Interval(EVERY_S, jitter=300),
                       lambda rt: rt.runner.submit(KIND, {}, actor="scheduler"))  # fmt: skip


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
