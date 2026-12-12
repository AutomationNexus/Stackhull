"""App options for the panel: validate, store, and say whether the stored render would change (WP-34a1)."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Mapping
from typing import Any

from stackhull.apps import generations, vpn
from stackhull.apps.profilarr import pcd
from stackhull.core.gpu import GPU_MODES
from stackhull.lifecycle import alloc, app_env, gpu, records, stack_net
from stackhull.net import extra
from stackhull.net.preflight import supports_gw_priority
from stackhull.render.compose import (
    RenderContext,
    config_root_problems,
    render_app,
    render_tags,
    v1_image_fields,
)
from stackhull.render.files import load_templates
from stackhull.updates.policy import install_default

log = logging.getLogger(__name__)

# keys the API never accepts: only a migration or a job writes them (WP-27d pcd_state, WP-30b mount_sources)
FORBIDDEN = frozenset({*records.PRIVATE_OPTIONS, "mount_sources"})
# write-only credential fields per option group: kept in the SecretStore as <app>.<group>_<field>
SECRET_FIELDS: dict[str, tuple[str, ...]] = {"vpn": vpn.SECRET_FIELDS, "pcd": ("token",)}
SECRET_KIND = {"vpn": "password", "pcd": "token"}
KEYS = frozenset({"network", "gpu", "vpn", "pcd", "auth_mode", "exposure", "workspace_configs", "settings", "extra_env"})
# profilarr's profile-database mirror (ADR-015): the non-secret keys the hooks read from options.pcd
PCD_KEYS = frozenset({"repo_url", "branch", "git_user_name", "git_user_email", "expected_profiles",
                      "upstream_names", "expected_tweaks"})


def secret_name(app_id: str, group: str, field: str) -> str:
    """Return the SecretStore name of a credential option."""
    return f"{app_id}.{group}_{field}"


def view(rt: Any, app_id: str, options: dict[str, Any]) -> dict[str, Any]:
    """Return ``options`` for the panel: each credential field is ``{"set": bool}``, never a value."""
    out = {k: v for k, v in options.items() if k not in records.PRIVATE_OPTIONS}  # mount_sources is read-only, shown
    if isinstance(out.get("vpn"), dict):  # D22; ``mode: shared`` keeps the panel's shared view (it reads mode)
        out["vpn"] = {**vpn.app_group(out["vpn"]), "mode": "shared"}
    if "extra_env" in out:  # WP-238: a secret entry shows ``{"set": bool}`` only
        out["extra_env"] = app_env.view(rt, app_id, out["extra_env"])
    for group, fields in SECRET_FIELDS.items():
        if isinstance(out.get(group), dict) or any(rt.secrets.exists(secret_name(app_id, group, f)) for f in fields):
            out[group] = {**(out.get(group) or {}),
                          **{f: {"set": rt.secrets.exists(secret_name(app_id, group, f))} for f in fields}}  # fmt: skip
    return out


def needs_reauth(rt: Any, m: Any, incoming: Any) -> bool:
    """Say whether a body sets a credential or moves a kept one (the VPN endpoint, the pcd mirror; S8, AUD-2)."""
    if not isinstance(incoming, dict):
        return False
    app = records.get_app(rt.db, m.id)
    old = dict(app.options) if app else {}
    body = incoming.get("vpn")
    if isinstance(body, dict):  # an empty value is the panel's clear, not an endpoint change (D22)
        body = {k: v for k, v in body.items() if not vpn.is_empty(v)}
    if vpn.needs_reauth(old.get("vpn"), body):
        return True
    if app_env.changed(old.get("extra_env"), incoming.get("extra_env")):
        return True  # WP-238: any extra variable change (it can inject code or carry a credential)
    if incoming.get("workspace_configs") is True and old.get("workspace_configs") is not True:
        return True  # ADR-084: mounting the config root (every app's config) needs a recent login
    pcd_in, pcd_old = incoming.get("pcd"), old.get("pcd") or {}
    return isinstance(pcd_in, dict) and (isinstance(pcd_in.get("token"), str) or (
        "repo_url" in pcd_in and pcd_in["repo_url"] != pcd_old.get("repo_url")))  # fmt: skip


def validate(rt: Any, m: Any, incoming: dict[str, Any], *, installing: bool = False) -> dict[str, list[str]]:
    """Return ``{field path: [messages]}`` for a ``PUT`` body (empty when valid).

    ``installing``: the body is an install request, so ``auth_mode`` and ``exposure`` choose the first values.
    """
    errs: dict[str, list[str]] = {}

    def bad(path: str, msg: str) -> None:
        if msg not in (got := errs.setdefault(path, [])):  # the network and vpn keys can both find one
            got.append(msg)

    app = records.get_app(rt.db, m.id)
    for key, value in incoming.items():
        if key in FORBIDDEN:
            bad(key, "set by migration only" if key == "mount_sources" else "written by Stackhull jobs only")
        elif key not in KEYS:
            bad(key, "unknown option")
        elif key == "network":
            if not isinstance(value, dict):
                bad(key, "must be an object")
            else:
                errs.update(alloc.validate_network_options(rt, m, value))
                stored = (app.options.get("vpn") if app else None) or {}
                new = vpn.merge_app(stored, incoming["vpn"]) if isinstance(incoming.get("vpn"), dict) else stored
                if vpn.is_shared(stored) or vpn.is_shared(new):  # ADR-074: a member has no address of its own
                    from stackhull.lifecycle import shared_vpn  # shared_vpn imports redeploy

                    for path, msg in shared_vpn.address_problems({"network": value}):
                        bad(path, msg)
        elif key == "gpu":
            if not isinstance(value, str) or value not in GPU_MODES:
                bad(key, "must be none, dri or nvidia")
            elif value != "none" and "gpu" not in m.capabilities:
                bad(key, f"{m.id} does not support a GPU")
            elif why := gpu.refusal(rt, value):  # the host cannot serve it: nothing is stored
                bad(key, why)
        elif key == "vpn":
            if not isinstance(value, dict):
                bad(key, "must be an object")
                continue
            stored = (app.options.get("vpn") if app else None) or {}
            attach = extra.attachments_of({"network": incoming["network"]} if "network" in incoming
                                          else (app.options if app else {}))  # fmt: skip
            for path, msgs in vpn.validate(m, value, stored, lambda f: rt.secrets.exists(secret_name(m.id, "vpn", f)),
                                           bool(attach)).items():  # fmt: skip
                for msg in msgs:
                    bad(path, msg)
            if vpn.is_shared(vpn.merge_app(stored, value)):  # ADR-074: the tunnel exists and the member's ports fit
                from stackhull.lifecycle import shared_vpn  # shared_vpn imports redeploy

                net = incoming["network"] if "network" in incoming else (app.options if app else {}).get("network")
                for path, msg in shared_vpn.member_problems(rt, m, {"network": net or {}}):
                    bad(path, msg)
        elif key == "settings":
            app_env.check_settings(m, value, bad)
        elif key == "extra_env":
            app_env.check_extra(rt, m, value, bad)
        elif key == "workspace_configs":
            _validate_workspace_configs(rt, m, value, bad)
        elif key == "pcd":
            _validate_pcd(rt, m, value, bad)
        elif key == "auth_mode":
            if value not in m.auth_allowed:
                bad(key, f"{value!r} is not allowed for {m.id}; allowed: {', '.join(m.auth_allowed)}")
            elif app and not installing and value != m.effective_auth_mode(app.auth_mode):
                bad(key, "change the login with PUT /api/apps/{id}/auth-mode")
        elif key == "exposure":
            if value not in m.exposure.allowed:
                bad(key, f"{value!r} is not allowed for {m.id}; allowed: {', '.join(m.exposure.allowed)}")
            elif app and not installing and value != app.exposure:
                bad(key, "exposure is changed from its own card, not here")
    return errs


def _resolve_endpoint(value: dict[str, Any], stored: Any, bad: Any) -> None:
    """Resolve a custom provider's endpoint hostname in place and pin the IP it returned (ADR-064).

    The IP is always derived from the host: one sent beside a host is ignored. A host that does not
    resolve is an error and nothing is pinned; a blank host clears the field and keeps the stored IP.
    ``endpoint_family`` picks the address (ADR-075); changing it alone re-resolves the stored host.
    """
    stored = stored or {}
    raw = (value if "endpoint_host" in value or "endpoint_family" not in value else stored).get("endpoint_host")
    family = (value if "endpoint_family" in value else stored).get("endpoint_family")
    family = "auto" if family is None else family  # None deletes the key: back to the default
    if not isinstance(raw, str) or family not in ("auto", "ipv4", "ipv6"):
        return  # vpn.validate reports a bad family; never resolve with one
    provider = value.get("provider") if value.get("provider") is not None else stored.get("provider")
    if provider != "custom":
        return  # only a custom provider takes a host; problems() reports the field on a named one
    try:
        host = vpn.hostname(raw)
    except ValueError:
        return  # vpn.validate reports the syntax error; never resolve a name that cannot be one
    if not host:
        return
    ip = vpn.resolve_endpoint(host, family)
    if ip is None:
        bad("vpn.endpoint_host", f"{host} does not resolve")
        return
    value["endpoint_host"] = host
    value["endpoint_ip"] = ip


def _validate_workspace_configs(rt: Any, m: Any, value: Any, bad: Any) -> None:
    """Check code-server only: a boolean, and ``config_root`` must be safe to mount (ADR-084)."""
    if not any(mo.kind == "config_root" for c in m.all_containers.values() for mo in c.mounts):
        bad("workspace_configs", f"{m.id} cannot mount the config root")
    elif not isinstance(value, bool):
        bad("workspace_configs", "must be true or false")
    elif value:
        from stackhull.updates.selfupdate import install_root

        state = rt.paths.root.as_posix()
        for why in config_root_problems(state_root=state, install_root=install_root().as_posix(),
                                        secrets_dir=f"{state}/secrets", config_root=rt.settings.paths.config_root,
                                        data_root=rt.settings.paths.data_root):
            bad("workspace_configs", f"refused: {why}")


def _validate_pcd(rt: Any, m: Any, value: Any, bad: Any) -> None:
    """Check profilarr only: known keys, a write-only ``token``, and the merged group must parse (ADR-034)."""
    if m.id != "profilarr":
        bad("pcd", f"{m.id} has no profile database")
    elif not isinstance(value, dict):
        bad("pcd", "must be an object")
    else:
        for k in sorted(set(value) - PCD_KEYS - {"token"}):
            bad(f"pcd.{k}", "unknown option")
        tok = value.get("token")
        if tok is not None and not isinstance(tok, dict) and (not isinstance(tok, str) or not tok.strip()):
            bad("pcd.token", "must be a non-empty string; leave it out to keep the stored value")
        app = records.get_app(rt.db, m.id)
        merged = {**((app.options.get("pcd") if app else None) or {}), **{k: v for k, v in value.items() if k in PCD_KEYS}}
        try:
            pcd.parse(merged)
        except ValueError as exc:
            bad("pcd", str(exc))


def _duplicate_key_apps(rt: Any, app_id: str) -> list[str]:
    """Return the other apps whose stored WireGuard private key equals this app's (compared by hash)."""
    field, shared = "vpn_wireguard_private_key", "vpn.wireguard_private_key"  # the shared tunnel's (ADR-074)
    digests = {meta.name: hashlib.sha256(rt.secrets.get(meta.name).reveal().encode()).digest()
               for meta in rt.secrets.list() if meta.name.endswith("." + field) or meta.name == shared}  # fmt: skip
    mine = digests.get(f"{app_id}.{field}")
    return sorted("the shared VPN" if n == shared else n.removesuffix("." + field)
                  for n, d in digests.items() if d == mine and n != f"{app_id}.{field}")  # fmt: skip


def _hash(rt: Any, m: Any, options: dict[str, Any], exposure: str, *, no_domain: bool = False) -> str | None:
    """Render ``m`` with the active digests and these options (no secret values); None if it cannot.

    ``no_domain`` renders as if no edge domain were set (``app.url``/``app.fqdn`` empty): the render an app deployed
    before the domain existed has (:func:`pending_reason`).
    """
    if records.active_deployment(rt.db, m.id) is None:  # outside the try, as before: a database error propagates
        return None
    try:
        return _render_hash(rt, m, options, exposure, no_domain=no_domain)
    except Exception:
        log.debug("dry render of %s failed", m.id, exc_info=True)
        return None


def _render_hash(rt: Any, m: Any, options: dict[str, Any], exposure: str, *, no_domain: bool = False) -> str | None:
    """:func:`_hash`, but a render that fails raises; ``None`` only when the app has no active deployment."""
    active = records.active_deployment(rt.db, m.id)
    if active is None:
        return None
    peers = m.mounts_from_apps() | {eh.target for c in m.all_containers.values() for eh in c.extra_hosts
                                    if eh.target != "gateway"}  # fmt: skip
    plan = alloc.rendered_plan(rt, m, options, exposure)
    # redeploy._prepare's own inputs, read here too so the dry render matches the running deployment: the
    # certificate/route host (a named cert moves the host app.fqdn renders) and the gw_priority gate (WP-272).
    from stackhull.lifecycle.edge import render_routes  # edge imports this module's tree

    cert, domain = render_routes(rt, m)
    settings = rt.settings
    if no_domain:  # a deploy with no edge domain: the certificate stays, the route host is its domain only
        from stackhull.lifecycle.edge import _cert_domain

        domain = _cert_domain(rt, m.id) or None
        settings = settings.model_copy(update={"edge": settings.edge.model_copy(update={"domain": None})})
    gw_ok = not any(a.gw_priority is not None for a in plan.attachments) or supports_gw_priority(rt.docker)
    ctx = RenderContext(
        settings=settings, state=rt.paths, rev=max(active.rev, 1), vpn_secrets=vpn.set_fields(rt.secrets, m.id),
        digests={k: r["digest"] for k, r in active.image_refs.items()},
        app_names={a: rt.registry.get(a).name for a in peers}, options=options, exposure=exposure,
        binds=plan.binds, addresses=plan.addresses,
        app_addresses=stack_net.peer_addresses(
            rt, m, [eh.target for c in m.all_containers.values() for eh in c.extra_hosts if eh.target != "gateway"]),
        attachments=plan.attachments, supports_gw_priority=gw_ok, cert=cert, route_domain=domain,
        gpu_gids=gpu.gids(rt, options),
        vpn_subnets=alloc.vpn_subnets(rt.db, m.id), tags=render_tags(m, active.image_refs),
        stack_net=stack_net.app_network(rt.db, m), stack_nets=stack_net.edge_nets(rt.db, m),
        trusted_subnets=stack_net.app_subnets(rt.db, m), extra_nets=stack_net.extra_nets_by_container(rt, m),
        **v1_image_fields(m, active.image_refs),
    )  # fmt: skip
    return render_app(m, ctx, load_templates(m.id, rt.registry.app_root(m.id))).render_hash


def pending_redeploy(rt: Any, m: Any, old: dict[str, Any], new: dict[str, Any], exposure: str) -> bool:
    """Say whether the new options render differently (an unrenderable option counts as a change)."""
    if records.active_deployment(rt.db, m.id) is None or old == new:
        return False
    before, after = _hash(rt, m, old, exposure), _hash(rt, m, new, exposure)
    return before != after if before and after else True


def new_containers(m: Any, active: Any) -> list[str]:
    """Return the containers ``m`` renders that the running deployment has no image ref for (D49).

    A Stackhull update that adds a sidecar leaves the app's active deployment without that container's ref until the
    app's next redeploy resolves one. The dry render cannot pin a digest it does not have, so this is how the
    update shows: such an app is pending a redeploy even though its dry render raises instead of differing.
    """
    return [k for k in m.all_containers if k not in active.image_refs]


def running_manifest(rt: Any, m: Any) -> Any:
    """Return the generation of ``m`` this host runs (D32): ``m`` itself when it is that one.

    A caller usually holds ``registry.get`` (generation 0); an app installed at a later generation (a fresh Stalwart
    takes ``app.g1.yml``) must be compared in that generation, or its dry render never matches its deployment. A
    generation the registry cannot give (a fake registry, one it no longer ships) keeps ``m``.
    """
    n = generations.generation_for(rt, m.id)
    if n == getattr(m, "generation", 0):
        return m
    try:
        return rt.registry.get_generation(m.id, n)
    except (AttributeError, ValueError):  # RegistryError is a ValueError
        return m


def has_pending(rt: Any, m: Any) -> bool:
    """Say whether the app runs something other than what Stackhull renders now (never for an app that is not deployed).

    True for a container the current manifest renders that the active deployment lacks (a sidecar a Stackhull update
    added: :func:`new_containers`), and for stored options (or a route, a certificate) that render differently
    from the running deployment. An app that cannot be dry-rendered otherwise reads as not pending. ``m`` may be
    any generation of the app: the one the host runs is compared (:func:`running_manifest`).
    """
    app, active = records.get_app(rt.db, m.id), records.active_deployment(rt.db, m.id)
    if app is None or active is None:
        return False
    m = running_manifest(rt, m)
    if new_containers(m, active):
        return True
    now = _hash(rt, m, dict(app.options), app.exposure)
    return bool(now) and now != active.render_hash


def pending_reason(rt: Any, m: Any) -> str | None:
    """Say why ``m`` is pending: ``"edge_domain"``, ``"definition"``, or ``None`` when it is not pending.

    The domain in effect at the last deploy is not stored, so the reason is read from the render: an app whose
    current render differs from the running deployment, but whose render with no edge domain equals it, was deployed
    before the domain was set (it embeds ``app.url``/``app.fqdn``), and a redeploy applies the new URL. Anything else
    is the definition (a Stackhull update, a new container, changed options). Report-only (ADR-051).

    Known limits, both from the old domain not being stored: a domain changed from one value to another (A to B), or
    cleared, reads as ``definition``; and a definition change confined to a domain-gated template branch on a
    pre-domain deploy reads ``edge_domain`` (the no-domain render still matches the stored hash).
    """
    app, active = records.get_app(rt.db, m.id), records.active_deployment(rt.db, m.id)
    if app is None or active is None:  # not installed or never deployed (or uninstalled meanwhile)
        return None
    m = running_manifest(rt, m)
    if new_containers(m, active):
        return "definition"
    now = _hash(rt, m, dict(app.options), app.exposure)
    if not now or now == active.render_hash:
        return None
    if not (rt.settings.edge.domain or ""):
        return "definition"
    before = _hash(rt, m, dict(app.options), app.exposure, no_domain=True)
    return "edge_domain" if before and before == active.render_hash else "definition"


def pending_verdict(rt: Any, m: Any) -> tuple[str | None, str | None]:
    """:func:`pending_reason`, telling a dry render that fails apart from "not pending": ``(reason, error)``.

    ``error`` is ``None``, or the exception type when the current definition does not dry-render (``reason`` is
    then ``None``: whether a redeploy is pending cannot be told). For a report that must not claim "no redeploy
    pending" when it does not know (``cs pack add --replace``); :func:`pending_reason` keeps its contract.
    """
    app, active = records.get_app(rt.db, m.id), records.active_deployment(rt.db, m.id)
    if app is None or active is None:
        return None, None
    m = running_manifest(rt, m)
    if new_containers(m, active):
        return "definition", None
    try:
        now = _render_hash(rt, m, dict(app.options), app.exposure)
    except Exception as exc:  # reported to the caller by type
        log.debug("dry render of %s failed", m.id, exc_info=True)
        return None, type(exc).__name__
    if not now or now == active.render_hash:
        return None, None
    if not (rt.settings.edge.domain or ""):
        return "definition", None
    before = _hash(rt, m, dict(app.options), app.exposure, no_domain=True)
    return ("edge_domain" if before and before == active.render_hash else "definition"), None


def _default_gateway(rt: Any) -> str | None:
    """Return the host's IPv4 default gateway, or ``None`` when it cannot be read (WP-152)."""
    host = getattr(rt, "host", None)
    try:
        rows = host.ip_json("-4", "route", "show", "default") if host is not None else None
    except Exception:  # a warning input only
        return None
    return next((str(r["gateway"]) for r in rows or [] if isinstance(r, dict) and r.get("gateway")), None)


def _default_gateway6(rt: Any) -> str | None:
    """Return the host's IPv6 default gateway, or ``None`` when it cannot be read (WP-345a)."""
    host = getattr(rt, "host", None)
    try:
        rows = host.ip_json("-6", "route", "show", "default") if host is not None else None
    except Exception:  # a warning input only
        return None
    return next((str(r["gateway"]) for r in rows or [] if isinstance(r, dict) and r.get("gateway")), None)


def clear_legacy_credentials(rt: Any, app_id: str) -> list[str]:
    """Delete the app's ``<app>.vpn_*`` credentials of the removed own tunnel (D22); return ``vpn.<field>`` names.

    The clear of ``PUT {"vpn": {"legacy_own": null}}``: an existence check and a delete per field, never a read.
    """
    out = []
    for f in vpn.SECRET_FIELDS:
        name = secret_name(app_id, "vpn", f)
        if rt.secrets.exists(name) and rt.secrets.delete(name):
            log.info("%s: deleted the old per-app VPN credential %s", app_id, name)
            out.append(f"vpn.{f}")
    return out


def effective(old: Mapping[str, Any] | None, incoming: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return the options a store of ``incoming`` over ``old`` leaves, as a pure value (WP-323a, D52).

    It never writes anything: a credential field (the pcd token) and ``extra_env`` values live in the SecretStore and
    never enter the result, and ``auth_mode``/``exposure`` have their own routes. Only value merges are here: ``vpn``
    through ``vpn.merge_app``, ``pcd`` as old plus the non-secret keys, ``settings`` as old plus the new values with
    ``None`` dropping a key, and every other non-secret key as the incoming value. ``store`` applies its side effects
    and then takes each value from here, and the install risk gate uses the same merge, so the two cannot disagree
    about where a body publishes a port.
    """
    old = old or {}
    out = dict(old)
    for key, value in (incoming or {}).items():
        if key in ("auth_mode", "exposure", "extra_env"):
            continue  # validated only / side-effecting (SecretStore) / routes of their own
        if key in SECRET_FIELDS:
            if not isinstance(value, Mapping):
                continue  # validate() refuses it; the risk gate still needs no crash
            stored = old.get(key) if isinstance(old.get(key), Mapping) else None
            if key == "vpn":
                out[key] = vpn.merge_app(stored, value)
            else:  # pcd: the token is write-only, so only the value keys are merged
                kept = {k: v for k, v in value.items() if k not in SECRET_FIELDS[key]}
                out[key] = {**stored, **kept} if stored else dict(kept)
        elif key == "settings":
            if not isinstance(value, Mapping):
                continue
            merged = {**(old.get("settings") or {}), **value}
            out[key] = {k: v for k, v in merged.items() if v is not None}
        else:
            out[key] = value
    return out


def store(rt: Any, m: Any, incoming: dict[str, Any]) -> dict[str, Any]:
    """Apply a validated body; return ``{"changed": [...], "pending_redeploy": bool}``. No redeploy."""
    app = records.get_app(rt.db, m.id)
    old = dict(app.options) if app else {}
    new, secrets_set, clear_legacy = dict(old), [], False
    for key, value in incoming.items():
        if key in ("auth_mode", "exposure"):
            continue  # validated only: each has its own route
        if key in SECRET_FIELDS:
            for f in SECRET_FIELDS[key]:
                if key != "vpn" and isinstance(value.get(f), str):  # an app never stores a VPN credential (D22)
                    rt.secrets.set(secret_name(m.id, key, f), value[f], kind=SECRET_KIND[key], owner_app=m.id)
                    secrets_set.append(f"{key}.{f}")
            clear_legacy |= key == "vpn" and vpn.LEGACY_KEY in value and value[vpn.LEGACY_KEY] is None
        elif key == "extra_env":  # the whole list; secret values go to the SecretStore, never into ``new``
            new[key], touched = app_env.apply_extra(rt, m, old.get(key), value)
            secrets_set += touched
            continue
        merged = effective(old, {key: value})
        if key in merged:
            new[key] = merged[key]
    exposure = app.exposure if app else alloc.exposure_of(rt, m)
    pending = pending_redeploy(rt, m, old, new, exposure)
    warnings: list[str] = []
    if "vpn.wireguard_private_key" in secrets_set and (twins := _duplicate_key_apps(rt, m.id)):
        warnings.append(f"{m.id} uses the same WireGuard key as {', '.join(twins)}; most providers allow one device per key")
        log.warning("%s shares its WireGuard private key with %s", m.id, ", ".join(twins))
    if isinstance(new.get("vpn"), dict):
        warnings.extend(vpn.warnings(m, new["vpn"], _default_gateway(rt), rt.settings.network.trusted_proxy_cidrs,
                                     gateway6=_default_gateway6(rt)))  # fmt: skip
    if new != old or app is None:
        fresh = records.get_app(rt.db, m.id)  # re-read: a job (e.g. app.pcd_check) may have written during the render
        merged = {**(fresh.options if fresh else {}), **{k: new[k] for k in incoming if k in new}}
        records.upsert_app(rt.db, m.id, options=merged, exposure=fresh.exposure if fresh else exposure,
                           auth_mode=fresh.auth_mode if fresh else m.auth.default)  # fmt: skip
        if app is None:  # the row's creator sets the install default; a later install keeps the operator's toggle
            records.set_auto_update(rt.db, m.id, install_default(m, rt.settings))
    if clear_legacy:  # only once the row no longer carries legacy_own: a failed write keeps both (REV-614 re-review #4)
        secrets_set += clear_legacy_credentials(rt, m.id)
    changed = sorted({k for k in new if new[k] != old.get(k)} | set(secrets_set))
    if any(x.startswith("vpn.") for x in secrets_set) and vpn.is_on((new.get("vpn") or {}).get("enabled")):
        pending = pending or records.active_deployment(rt.db, m.id) is not None  # .env changes, the hash does not
    if any(x.startswith("extra_env.") for x in secrets_set):
        pending = pending or records.active_deployment(rt.db, m.id) is not None  # a new secret value: same
    return {"changed": changed, "pending_redeploy": pending, "warnings": warnings}
