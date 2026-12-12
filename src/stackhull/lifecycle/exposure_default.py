"""Where a NEW install lives when the operator made no choice (WP-262, D36).

With a domain, an app installs on its manifest default. With no domain an app whose default is ``domain`` has no
route (``edge.app_fqdn`` is ``None``), so it would be unreachable: it falls back to ``lan`` when the manifest allows
that and the app does not need https, and otherwise "needs a domain" (``install_exposure`` is ``None``).

Only a first install asks. A re-install, the migration/cutover and its dry run keep the stored or manifest
exposure they use today, and an app that is installed keeps what it has.

This module also owns the risk of a NEW placement (WP-261c, WP-261g): ``exposure_risks`` names it, ``require_acknowledged``
refuses an unacknowledged one, and ``placement`` says where a first install lands. One helper serves the API gate, the
install job, the setup plan, the CLI and the panel's dialogs, so they cannot disagree.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal


def install_exposure(m: Any, settings: Any) -> str | None:
    """Return the exposure a first install of ``m`` takes when nothing is chosen; ``None`` means "needs a domain".

    A ``lan`` or ``internal`` default is unchanged, and so is every default once the host has a domain.
    """
    default = m.exposure.default
    if default != "domain" or settings.edge.domain:
        return default
    if "lan" in m.exposure.allowed and not m.exposure.needs_https:
        return "lan"
    return None


def needs_domain(m: Any, settings: Any) -> bool:
    """Report whether ``m`` cannot be installed (without an explicit choice) until the host has a domain."""
    return install_exposure(m, settings) is None


def placement(m: Any, settings: Any, existing: Any,
              choices: Mapping[str, Any] | None) -> tuple[str | None, str, dict[str, Any]]:  # fmt: skip
    """Return ``(exposure, auth_mode, options)`` a first install of ``m`` takes (WP-261g, WP-323a); ``None`` is "needs a domain".

    The operator's explicit choice wins, then the stored row's (``existing``: a row ``mark_removed`` kept, or one
    ``PUT options`` created, still decides), then ``install_exposure``. The auth mode follows the same order, the
    manifest default last. The options are the pure merge of the stored row's and the request's (see
    ``options.effective``), so the risk gate judges the ports the request would publish. The install job and the
    request gate both resolve the placement here, so a risk is judged where the app will really land.
    """
    from stackhull.lifecycle import options  # options imports alloc, which imports this module

    c = choices or {}
    if "exposure" in c:
        exposure = c["exposure"]
    elif existing is not None:
        exposure = existing.exposure
    else:
        exposure = install_exposure(m, settings)
    if "auth_mode" in c:
        auth = c["auth_mode"]
    elif existing is not None:
        auth = m.effective_auth_mode(existing.auth_mode)
    else:
        # a login-policy app starts behind the Stackhull sign-in (WP-261i); a fixture or an empty stand-in has no such mode
        auth = getattr(m, "install_auth_mode", None) or m.auth.default
    merged = options.effective(getattr(existing, "options", None) if existing is not None else None,
                               c.get("options") or {})  # fmt: skip
    return exposure, auth, merged


NO_LOGIN = "no_login"
FIRST_VISITOR_ADMIN = "first_visitor_admin"
NEEDS_HTTPS = "needs_https"
INTERNAL_PORTS_CLOSED = "internal_ports_closed"
RISK_CODES = (NO_LOGIN, FIRST_VISITOR_ADMIN, NEEDS_HTTPS, INTERNAL_PORTS_CLOSED)
# RISK_CODES, as a type for the API models
LanRisk = Literal["no_login", "first_visitor_admin", "needs_https", "internal_ports_closed"]


def internal_ports(m: Any, options: Any, settings: Any, exposure: str | None) -> tuple[Any, ...]:
    """Return the binds an ``internal`` landing would stop publishing (WP-323a, D52); ``()`` anywhere else.

    They are the binds that the rule before WP-323a published at internal (manifest ``default_host`` ports and
    operator ``network.binds``): the ports a grandfathered app still publishes, and the ones a fresh install at
    internal would not get. A malformed stored entry is refused by the allocation that follows the gate, so it
    contributes no risk here.
    """
    if exposure != "internal" or settings is None:
        return ()
    from stackhull.lifecycle import alloc  # alloc imports this module

    try:
        return tuple(alloc.desired_binds(m, options or {}, "internal", settings, publish_legacy=True))
    except (alloc.PortError, KeyError, TypeError, ValueError, AttributeError):
        return ()


def exposure_risks(m: Any, exposure: str | None, auth_mode: str | None = None, *,
                   publishes: Iterable[Any] = ()) -> tuple[str, ...]:  # fmt: skip
    """Return the risks of putting ``m`` on ``exposure`` (WP-261c, WP-261g, WP-323a), in ``RISK_CODES`` order.

    A LAN port skips Stackhull's sign-in and speaks plain http, so three things can go wrong there: ``no_login`` (the app has
    no login of its own, so anyone on the network is in), ``first_visitor_admin`` (its own login is not set up yet:
    whoever opens it first takes control, as the administrator or with the first API key) and ``needs_https`` (the
    app wants a secure context).

    On a ``domain`` only ``first_visitor_admin`` can apply, and only when ``auth_mode`` is ``app``: with no Stackhull sign-in
    in front, whoever opens the page first takes control, anywhere on the internet. An app behind SSO (any other
    ``auth_mode``, or ``None``: the caller did not say) is not exposed that way. ``internal`` publishes nothing, so
    it has no risk of its own: only ``internal_ports_closed``, when ``publishes`` names the ports the landing would
    stop publishing (WP-323a: nothing is closed silently, D49).
    """
    first = bool(getattr(m, "first_visitor_admin", False))
    if exposure == "internal":
        return (INTERNAL_PORTS_CLOSED,) if tuple(publishes) else ()
    if exposure == "domain":
        return (FIRST_VISITOR_ADMIN,) if auth_mode == "app" and first else ()
    if exposure != "lan":
        return ()
    found = (
        (NO_LOGIN, not m.own_login),
        (FIRST_VISITOR_ADMIN, first),
        (NEEDS_HTTPS, bool(m.exposure.needs_https)),
    )
    return tuple(code for code, hit in found if hit)


def lan_without_login(m: Any, exposure: str | None) -> bool:
    """Report whether ``m`` at ``exposure`` is a LAN port with no login behind it (a LAN port skips Stackhull's sign-in)."""
    return NO_LOGIN in exposure_risks(m, exposure)


def _ports_text(ports: Iterable[Any]) -> str:
    """Return the published host ports of ``ports`` (a bind list), one ``host/proto`` each, sorted and deduped."""
    return ", ".join(sorted({f"{b.host_port}/{b.proto}" for b in ports}))


def _required_ports_text(m: Any, ports: Sequence[Any]) -> str:
    """Return the published ports of ``m`` that need a router forward, one ``container/proto`` each."""
    out = []
    for key, spec in getattr(m, "all_containers", {}).items():
        for p in spec.ports:
            if p.forward == "required" and p.container in {b.container_port for b in ports
                                                           if b.container == key and b.proto == p.proto}:  # fmt: skip
                out.append(f"{p.container}/{p.proto}")
    return ", ".join(out)


def risk_message(m: Any, code: str, exposure: str | None = "lan", *, ports: Sequence[Any] = ()) -> str:
    """Return the one plain sentence for risk ``code`` of ``m`` on ``exposure``; the API and the panel show it as it is.

    ``first_visitor_admin`` reads differently on a ``domain``: anyone on the internet, not only on the network.
    ``internal_ports_closed`` names the host ports the landing stops publishing (``ports``), and says which of them
    needs a router forward, so it cannot work while internal; a message never names more than the app and its ports.
    """
    name = m.name
    if code == NO_LOGIN:
        return (f"{name} has no login of its own, and a LAN port skips the Stackhull sign-in: "
                "anyone on your network can open it.")  # fmt: skip
    if code == INTERNAL_PORTS_CLOSED:
        if not ports:
            return (f"{name} would stop publishing its host ports on internal, where it is reachable only inside "
                    "its stack.")
        text = (f"{name} would stop publishing host ports {_ports_text(ports)} on internal, where it is reachable "
                "only inside its stack.")
        required = _required_ports_text(m, ports)
        if required:
            text += (f" A router forward is needed for {required}, so it cannot work while internal: "
                     "choose lan or domain instead.")
        return text
    if code == FIRST_VISITOR_ADMIN and exposure == "domain":
        return (f"Anyone on the internet who opens {name} before you finish its setup becomes its admin. "
                "Finish setup right after install.")  # fmt: skip
    if code == FIRST_VISITOR_ADMIN:
        return (f"On a LAN port, {name}'s own login is not set up yet, so whoever opens it first takes control, and "
                "that can be anyone on your network: set it up right after the install.")  # fmt: skip
    if code == NEEDS_HTTPS:
        return (f"{name} needs https and a LAN port is plain http, so its web page may not work properly there: "
                "set a domain to use it fully.")  # fmt: skip
    raise ValueError(f"unknown risk {code!r}")


def risk_messages(m: Any, exposure: str | None, auth_mode: str | None = None, *,
                  publishes: Sequence[Any] = ()) -> dict[str, str]:  # fmt: skip
    """Return ``{code: message}`` for every risk of ``m`` at ``exposure`` (empty when there is none)."""
    return {code: risk_message(m, code, exposure, ports=publishes)
            for code in exposure_risks(m, exposure, auth_mode, publishes=publishes)}  # fmt: skip


def domain_risk_messages(m: Any) -> dict[str, str]:
    """Return ``{code: message}`` of the risks ``m`` has on a ``domain`` once it runs on its own login (WP-261g).

    Empty for an app that cannot (it has no login of its own to choose). The panel shows these when the operator picks
    ``auth_mode: app`` on a domain; an app whose default auth is ``app`` has them in ``exposure_risks`` already.
    """
    return risk_messages(m, "domain", "app") if "app" in m.auth_allowed else {}


class LanRiskUnacknowledged(ValueError):
    """A new install would land where it is risky and the request did not acknowledge it (the route answers 422).

    The name is the historical one (WP-261c: a LAN port); a ``domain`` with no SSO in front and an ``internal``
    landing that closes host ports are covered too (WP-261g, WP-323a). ``apps`` are the app ids, ``risks`` maps each
    to its codes and ``messages`` to the sentence of each code. ``found`` holds ``(manifest, exposure, codes)`` rows;
    ``messages`` may be given by the caller when a sentence needs more than the code (the closed ports).
    """

    def __init__(self, found: Sequence[tuple[Any, str | None, tuple[str, ...]]],
                 messages: Mapping[str, Mapping[str, str]] | None = None):  # fmt: skip
        self.apps = [m.id for m, _, _ in found]
        self.risks = {m.id: list(codes) for m, _, codes in found}
        self.messages = {m.id: dict((messages or {}).get(m.id)
                                    or {code: risk_message(m, code, exposure) for code in codes})
                         for m, exposure, codes in found}  # fmt: skip
        notes = " ".join(note for per_app in self.messages.values() for note in per_app.values())
        super().__init__(f"Acknowledge the risk first. {notes}")


def require_acknowledged(rows: Iterable[tuple[Any, str | None, str | None, Any]], acknowledge: Iterable[str], *,
                         settings: Any, publishes: Mapping[str, Sequence[Any]] | None = None) -> None:  # fmt: skip
    """Raise ``LanRiskUnacknowledged`` for each ``(manifest, exposure, auth_mode, options)`` row that is not acknowledged.

    ``rows`` are the NEW placements of one request or job (an app that is installed already keeps what it has, so it
    is not in them). The ports a landing on ``internal`` would stop publishing come from ``publishes`` (the caller
    knows them: a move, a test) or else from ``internal_ports`` of the row's options; that is what makes
    ``internal_ports_closed`` a risk (WP-323a, D49). An acknowledgement for an app with no risk, or for one that is
    not in ``rows``, is ignored.
    """
    have = publishes or {}
    ok = set(acknowledge)
    found, messages = [], {}
    for m, exposure, auth, opts in rows:
        ports = have.get(m.id)
        if ports is None:
            ports = internal_ports(m, opts or {}, settings, exposure)
        codes = exposure_risks(m, exposure, auth, publishes=ports)
        if codes and m.id not in ok:
            found.append((m, exposure, codes))
            messages[m.id] = {code: risk_message(m, code, exposure, ports=ports) for code in codes}
    if found:
        raise LanRiskUnacknowledged(found, messages)


def skip_without_domain(m: Any, settings: Any, apps: Mapping[str, Any]) -> bool:
    """Report whether a stack's install leaves ``m`` unticked on a host with no domain.

    True when ``m`` needs a domain, or when it consumes a capability whose ``prefer`` list is not empty and every
    preferred app needs a domain (SnappyMail prefers Stalwart): it would only use a provider that cannot be there.
    It stays tickable by hand, since it can use an outside provider. ``apps`` maps an app id to its manifest; a
    preferred app that is not in it is not known to need a domain.
    """
    if needs_domain(m, settings):
        return True
    return any(
        (preferred := c.prefer or ()) and all(p in apps and needs_domain(apps[p], settings) for p in preferred)
        for c in m.consumes
    )


def needs_domain_message(m: Any) -> str:
    """Return the refusal text of an install that needs a domain (a LifecycleError in the job, a 422 on the route)."""
    return f"{m.name} needs a domain: set one in Networking → Domain & certs, or choose an exposure"


def plan_message(manifests: Sequence[Any]) -> str:
    """Return the refusal text of an install plan that picks apps needing a domain (the plan stores no exposure)."""
    names = ", ".join(m.name for m in manifests)
    return f"{names} {'needs' if len(manifests) == 1 else 'need'} a domain: set one in Networking → Domain & certs first"
