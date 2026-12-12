"""v1 Traefik's ACME resolver, read for the migration's certificate settings.

v1 renewed its certificate through a Traefik ``certificatesResolvers`` entry: a DNS-01 challenge through
Cloudflare (the ``wildcard`` variant) or TLS-ALPN-01 (the ``websecure`` variant), with the ACME account
email in the same resolver. Step 4 imports v1's certificate; without the resolver's challenge and email
carried into the ``certs`` settings group, StackHull could never renew it (the daily check's issue fails its
preflight). Traefik takes its static config from one source: the config file when it finds one
(``--configFile``, else ``/etc/traefik/traefik.{yml,yaml,toml}``), else the CLI flags. This module
reads the same source, through the container's mounts (``read_file``): a YAML file, else the flags
(``Args`` and ``Config.Cmd``). A TOML file is not parsed; it is named as the reason instead. The
container env is never read: it carries ``CF_DNS_API_TOKEN``. Neither is ``acme.json``'s ``Account``.

The email is returned to the caller in process only. The dry-run and the ledger see whether it was
found, never the address (``summary``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from stackhull.migrate.v1_file_routes import _STATIC, _STATIC_TOML, _argv, _ci, _flags, _yaml, host_path

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")  # the settings model's own rule (core.settings)
_EP_RESOLVER = "entrypoints.websecure.http.tls.certresolver"

#: what each v1 challenge kind becomes in ``certs.challenge``; a kind StackHull has no equivalent for maps to None
CHALLENGES = {"dns:cloudflare": "dns01_cloudflare", "http": "http01"}


@dataclass(frozen=True)
class V1Acme:
    """What v1's resolver says: its name, challenge kind, StackHull challenge, email (in process only) and why not."""

    resolver: str | None = None
    kind: str | None = None  # ``dns:<provider>``, ``http`` or ``tls``
    challenge: str | None = None  # the ``certs.challenge`` value, or None when StackHull has no equivalent
    email: str | None = field(default=None, repr=False)  # in process only: never in a repr, log or traceback
    reason: str | None = None  # why nothing (or no challenge) was derived; names only

    def summary(self) -> dict[str, Any]:
        """Return the report/ledger form: names and booleans, the email only as found or not."""
        return {"resolver": self.resolver, "kind": self.kind, "challenge": self.challenge,
                "email": self.email is not None, "reason": self.reason}  # fmt: skip


def _resolvers_from_flags(flags: dict[str, str]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for key, value in flags.items():
        parts = key.split(".")
        if len(parts) < 4 or parts[0] != "certificatesresolvers" or parts[2] != "acme":
            continue
        r = out.setdefault(parts[1], {})
        rest = ".".join(parts[3:])
        if rest == "email":
            r["email"] = value
        elif rest == "dnschallenge" and value.lower() != "false":
            r.setdefault("dns", "")
        elif rest == "dnschallenge.provider":
            r["dns"] = value
        elif rest.startswith("httpchallenge") and value.lower() != "false":
            r["http"] = True
        elif rest == "tlschallenge" and value.lower() != "false":
            r["tls"] = True
    return out


def _resolvers_from_doc(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    found = _ci(doc, "certificatesResolvers")
    for name, body in found.items() if isinstance(found, dict) else ():
        acme = _ci(body, "acme")
        if not isinstance(acme, dict):
            continue
        r = out.setdefault(str(name).lower(), {})
        if (email := _ci(acme, "email")) is not None:
            r["email"] = str(email)
        if (dns := _ci(acme, "dnsChallenge")) is not None:
            r["dns"] = str(_ci(dns, "provider") or "")
        if _ci(acme, "httpChallenge") is not None:
            r["http"] = True
        if _has(acme, "tlsChallenge"):  # ``tlsChallenge: {}`` or a bare ``tlsChallenge:`` (null) turns it on
            r["tls"] = True
    return out


def _has(d: Any, key: str) -> bool:
    """Whether ``d`` carries ``key`` (case-insensitive), even with a null value."""
    return isinstance(d, dict) and any(str(k).lower() == key.lower() for k in d)


def _static(info: dict[str, Any],
            mounts: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], str | None, str | None]:  # fmt: skip
    """Return ``({resolver: fields}, websecure's certResolver, why not read)`` from the source Traefik uses.

    The config file wins when Traefik would find one (it then ignores the flags), else the flags.
    """
    flags = _flags(_argv(info))
    cfgs = [flags["configfile"]] if flags.get("configfile") else [*_STATIC, _STATIC_TOML]
    for cfg in cfgs:
        host = host_path(mounts, cfg)
        if host is None or not host.is_file():
            continue
        if cfg.lower().endswith(".toml"):
            return {}, None, "v1 Traefik's TOML static config is not read"
        try:
            doc = _yaml(host)
        except (OSError, yaml.YAMLError):
            return {}, None, "v1 Traefik's static config file is not readable YAML"
        if isinstance(doc, dict):
            tls = _ci(_ci(_ci(_ci(doc, "entryPoints"), "websecure"), "http"), "tls")
            ep = _ci(tls, "certResolver")
            return _resolvers_from_doc(doc), str(ep).lower() if ep else None, None
    ep = flags.get(_EP_RESOLVER)
    return _resolvers_from_flags(flags), ep.lower() if ep else None, None


def _kind(fields: dict[str, Any]) -> str | None:
    if "dns" in fields:
        return f"dns:{str(fields['dns']).lower() or 'unknown'}"
    if fields.get("http"):
        return "http"
    return "tls" if fields.get("tls") else None


def derive(info: dict[str, Any] | None, mounts: list[dict[str, Any]] | None = None,
           prefer: str | None = None) -> V1Acme:  # fmt: skip
    """Read v1 Traefik's resolver: ``prefer`` (the imported certificate's), else websecure's, else the only one."""
    if not info:
        return V1Acme(reason="no v1 Traefik container")
    resolvers, ep, why = _static(info, mounts if mounts is not None else info.get("Mounts") or [])
    if not resolvers:
        return V1Acme(reason=why or "no ACME resolver in v1 Traefik's static config")
    name = next((n for n in (prefer and prefer.lower(), ep) if n and n in resolvers), None)
    if name is None:
        if len(resolvers) != 1:
            return V1Acme(reason=f"{len(resolvers)} ACME resolvers and none is websecure's")
        name = next(iter(resolvers))
    fields = resolvers[name]
    kind = _kind(fields)
    email = str(fields.get("email") or "").strip()
    email_ok = email if _EMAIL.fullmatch(email) else None
    challenge = CHALLENGES.get(kind or "")
    reason = None
    if kind is None:
        reason = "the resolver names no challenge"
    elif challenge is None:
        reason = ("TLS-ALPN-01 has no StackHull equivalent" if kind == "tls"
                  else f"the {kind[4:]} DNS provider has no StackHull equivalent")  # fmt: skip
    return V1Acme(name, kind, challenge, email_ok, reason)


__all__ = ["CHALLENGES", "V1Acme", "derive"]
