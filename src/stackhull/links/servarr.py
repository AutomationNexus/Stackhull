"""Servarr link helpers: schema-driven bodies and the managed-entry rules.

Notes
-----
Used by the Sonarr and Prowlarr link hooks (and later the other Servarr consumers).
Requests go through ``ctx.http`` (the consumer's own API key must already
be in ``ctx.http.headers``); a request body is built from the app's own ``/schema`` so the field
names are never guessed.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from stackhull.lifecycle.hooks import AdoptResult, ExistsUnmanaged, LinkFailed, ManagedRef
from stackhull.links.formats import poll_until
from stackhull.links.harvest import ensure_secret, servarr_config_key, servarr_set_config_key
from stackhull.links.markers import is_ours_name, strip_suffix, with_suffix

MASK = "********"
ADMIN_USER = "admin"  # the username StackHull's own Forms login is given (see ``configure``)
READY_WAIT_S = 60.0  # how long a tested save waits for the app's own test of the entry to pass
READY_POLL_S = 5.0


def _check(ctx: Any, r: Any, what: str) -> Any:
    """Return the response, or raise ``LinkFailed`` carrying the status and the first validation message."""
    if r.status < 400:
        return r
    reason = None
    if r.status in (401, 403):
        reason = "Re-harvest key"
    elif r.status == 400:
        try:
            body = r.json()
            first = body[0] if isinstance(body, list) and body else body
            reason = first.get("errorMessage") or first.get("message") if isinstance(first, dict) else None
        except ValueError:
            reason = None
    raise LinkFailed(f"{what} returned {r.status}", r.status, ctx.scrub(reason) if reason else None)


def build_body(schema: list[dict], implementation: str, name: str, values: dict[str, Any],
               top: dict[str, Any], current: dict | None = None) -> dict:  # fmt: skip
    """Fill the schema template of ``implementation``; fields not in ``values`` keep the current value."""
    tpl = next((s for s in schema if s.get("implementation") == implementation), None)
    if tpl is None:
        raise LinkFailed(f"this app does not offer the {implementation} implementation")
    have = {f["name"]: f for f in tpl.get("fields", [])}
    if missing := sorted(set(values) - set(have)):
        raise LinkFailed(f"the {implementation} schema has no field {missing[0]!r}")
    cur = {f["name"]: f.get("value") for f in (current or {}).get("fields", [])}
    fields = [{**f, "value": values[n]} if n in values else {**f, **({"value": cur[n]} if n in cur else {})}
              for n, f in have.items()]  # fmt: skip
    body = {k: v for k, v in tpl.items() if k not in ("id", "presets", "infoLink")}
    body.update(top, name=name, fields=fields)
    if current:
        body["id"] = current["id"]
    return body


def _differs(cur: dict, name: str, values: dict[str, Any], top: dict[str, Any], force: bool) -> bool:
    """Return True when the entry needs a PUT; masked fields count only under ``force``."""
    if cur.get("name") != name or any(cur.get(k) != v for k, v in top.items()):
        return True
    have = {f["name"]: f.get("value") for f in cur.get("fields", [])}
    for k, v in values.items():
        if have.get(k) == MASK:
            if force:
                return True
        elif have.get(k) != v:
            return True
    return False


def ensure_entry(ctx: Any, api: str, resource: str, kind: str, *, implementation: str, name: str,
                 values: dict[str, Any], top: dict[str, Any] | None = None,
                 points_here: Callable[[dict], bool] = lambda item: True,
                 save: Callable[[str, str, dict], Any] | None = None) -> list[ManagedRef]:  # fmt: skip
    """Create or repair the one managed entry; return its ref. A second call makes no write.

    ``save(method, path, body)`` sends the one POST/PUT (default: a plain request); ``tested_save`` is the Prowlarr proxy's.
    """
    link, top = ctx.link, top or {}
    send = save or (lambda method, p, body: ctx.http.request(method, p, json=body))
    path = f"{api}/{resource}"
    items = _check(ctx, ctx.http.get(path), f"GET {path}").json()
    mine = [r for r in link.managed_refs if r.kind == kind]
    by_id = {str(i["id"]): i for i in items}
    cur = next((by_id[r.id] for r in mine if r.id in by_id), None)
    base = strip_suffix(name)  # an orphaned entry of ours may carry either spelling; the lowest id wins
    if cur is None:
        cur = next(iter(sorted((i for i in items if is_ours_name(i.get("name"))
                                and strip_suffix(i["name"]) == base), key=lambda i: i["id"])), None)  # fmt: skip
    if cur is None:
        foreign = sorted((i for i in items if i.get("implementation") == implementation
                          and not is_ours_name(i.get("name")) and points_here(i)), key=lambda i: i["id"])  # fmt: skip
        if foreign:
            if not link.takeover:
                raise ExistsUnmanaged(f"{ctx.app.name} already has a {implementation} entry "
                                      f"{foreign[0]['name']!r} that StackHull did not create")  # fmt: skip
            cur = foreign[0]  # take over: renamed and rewritten below
    schema = _check(ctx, ctx.http.get(f"{path}/schema"), f"GET {path}/schema").json()
    body = build_body(schema, implementation, name, values, top, cur)
    if cur is None:
        made = _check(ctx, send("POST", path, body), f"POST {path}").json()
        cur = made
        if mine:
            ctx.activity.log("link.recreated", {"text": f"re-created {name} in {ctx.app.id} (deleted outside StackHull)"})
    elif _differs(cur, name, values, top, link.force_secrets):
        _check(ctx, send("PUT", f"{path}/{cur['id']}", body), f"PUT {path}/{cur['id']}")
    return [ManagedRef(kind, str(cur["id"]), name)]


def tested_save(ctx: Any, api: str, resource: str, *, wait: float = READY_WAIT_S,
                poll: float = READY_POLL_S) -> Callable[[str, str, dict], Any]:  # fmt: skip
    """Return a ``save`` for an entry the app tests on save (Prowlarr's indexer proxy).

    Before the write it polls the app's own ``POST <resource>/test`` with the body for up to ``wait`` seconds, so the
    app's on-save test meets a provider that answers. A save the app still refuses with 400 waits once more and is sent
    exactly once again; its answer is returned as is, so a second refusal fails closed in ``_check``. Never ``forceSave``.
    """
    def ready(body: dict) -> bool:
        def probe() -> bool | None:
            try:
                r = ctx.http.post(f"{api}/{resource}/test", json=body, auth=True)  # auth=True: a test changes nothing
            except OSError:  # the app's test outran the client timeout: not ready yet
                return None
            return True if r.status < 300 else None

        return poll_until(probe, timeout=wait, poll=poll) is not None

    def send(method: str, path: str, body: dict) -> Any:
        if ctx.dry_run:
            return ctx.http.request(method, path, json=body)
        if not ready(body):
            ctx.progress(f"{ctx.app.id}: the {resource} test did not pass within {wait:g}s; saving anyway")
        r = ctx.http.request(method, path, json=body)
        if r.status == 400:
            ctx.progress(f"{ctx.app.id}: {method} {path} answered 400 (the app's own test); waiting, then one retry")
            ready(body)
            r = ctx.http.request(method, path, json=body)
        return r

    return send


def ensure_download_client(ctx: Any, api: str, *, name: str, implementation: str,
                           values: dict[str, Any]) -> list[ManagedRef]:  # fmt: skip
    """Ensure a download client (``enable`` on); ``api`` is ``/api/v3``."""
    return ensure_entry(ctx, api, "downloadclient", "downloadclient", implementation=implementation,
                        name=name, values=values, top={"enable": True})  # fmt: skip


def _category_field(ctx: Any, api: str, implementation: str) -> str:
    """Return the one ``*Category`` field of a download client's schema (``tvCategory``, ``movieCategory``, ...).

    A name with ``Imported`` in it (qBittorrent's post-import category) is not it. Anything but exactly one match
    raises ``LinkFailed``: the field name is never guessed.
    """
    schema = _check(ctx, ctx.http.get(f"{api}/downloadclient/schema"), f"GET {api}/downloadclient/schema").json()
    tpl = next((s for s in schema if s.get("implementation") == implementation), {})
    names = [f["name"] for f in tpl.get("fields", []) if f["name"].endswith("Category") and "Imported" not in f["name"]]
    if len(names) != 1:
        raise LinkFailed(f"the {implementation} schema has no single category field")
    return names[0]


def link_qbit(ctx: Any, provider: Any, api: str, category: str) -> list[ManagedRef]:
    """Ensure the managed qBittorrent client; the category field is read from the app's own schema."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    field = _category_field(ctx, api, "QBittorrent")
    password = provider.secret("webui_password").reveal()
    ctx.remember(password)
    values = {"host": provider.alias, "port": provider.port, "useSsl": False, field: category,
              "username": provider.secret("webui_username").reveal(), "password": password}  # fmt: skip
    return ensure_download_client(ctx, api, name=with_suffix("Qbittorrent"), implementation="QBittorrent", values=values)


def link_sab(ctx: Any, provider: Any, api: str, category: str) -> list[ManagedRef]:
    """Ensure the managed ``SABnzbd (CS)`` client; the category field is read from the app's own schema.

    SABnzbd is reached on its bridge alias over plain HTTP with its API key (no UI login: the key is what the arrs
    send). The category is one of ``media.categories``; the provider's ``configure`` has already created it.
    """
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    field = _category_field(ctx, api, "Sabnzbd")
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    values = {"host": provider.alias, "port": provider.port, "useSsl": False, field: category, "apiKey": key}
    return ensure_download_client(ctx, api, name=with_suffix("SABnzbd"), implementation="Sabnzbd", values=values)


def link_plex(ctx: Any, provider: Any, api: str, *, import_flag: str = "onDownload") -> list[ManagedRef]:
    """Ensure the managed ``Plex (CS)`` notification; an operator ``PlexServer`` entry on the alias blocks it.

    ``import_flag`` is the app's own name for "a download was imported": ``onDownload`` for Sonarr, Radarr and
    Whisparr, ``onReleaseImport`` for Lidarr (its schema has no ``onDownload``, so Plex would never be told).
    """
    if provider.id != "plex":  # the notification is Plex's; another media server has no entry here
        ctx.progress(f"{ctx.app.id}: the media server is not Plex; the Plex notification is skipped")
        return []
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    token = provider.secret("token").reveal()
    ctx.remember(token)

    def on_alias(item: dict) -> bool:
        host = {f["name"]: f.get("value") for f in item.get("fields", [])}.get("host")
        return str(host or "").lower() == provider.alias.lower()

    values = {"host": provider.alias, "port": provider.port, "useSsl": False, "authToken": token,
              "updateLibrary": True}  # fmt: skip
    return ensure_entry(ctx, api, "notification", "notification", implementation="PlexServer",
                        name=with_suffix("Plex"), values=values, points_here=on_alias,
                        top={import_flag: True, "onUpgrade": True, "onRename": True})  # fmt: skip


def unlink_plex(ctx: Any, api: str) -> None:
    """Delete the managed ``Plex (CS)`` notification only."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, api, "notification", "notification", ctx.link.managed_refs)


def ensure_application(ctx: Any, api: str, *, name: str, implementation: str, values: dict[str, Any],
                       sync_level: str = "fullSync") -> list[ManagedRef]:  # fmt: skip
    """Ensure a Prowlarr application; ``api`` is ``/api/v1``."""
    return ensure_entry(ctx, api, "applications", "application", implementation=implementation,
                        name=name, values=values, top={"syncLevel": sync_level})  # fmt: skip


def delete_refs(ctx: Any, api: str, resource: str, kind: str, refs: tuple[ManagedRef, ...]) -> None:
    """Delete the managed entries only; an already-deleted one (404) counts as done."""
    for ref in refs:
        if ref.kind != kind:
            continue
        r = ctx.http.request("DELETE", f"{api}/{resource}/{ref.id}")
        if r.status != 404:
            _check(ctx, r, f"DELETE {api}/{resource}/{ref.id}")


# -- the app's own hooks (sonarr, prowlarr; radarr and whisparr join them) ------------------

CONFIG_XML = "config.xml"


def harvest(ctx: Any, api: str) -> None:
    """``api_key``/``ui_password``: preseed, readback with a ``config.xml`` fallback, rotate."""
    raw = ctx.files.read("config", CONFIG_XML)
    xml = raw.decode("utf-8", "replace") if raw else ""
    if ctx.stage == "preseed":
        ensure_secret(ctx, "api_key", kind="api_key", existing=servarr_config_key(xml))
        ensure_secret(ctx, "ui_password", kind="password")
    elif ctx.stage == "rotate":
        if raw:  # the env var changes with the redeploy; the file must agree
            ctx.files.write("config", CONFIG_XML, servarr_set_config_key(xml, ctx.secrets.get("api_key").reveal()))
    elif ctx.stage == "readback":
        key = ctx.secrets.get("api_key").reveal()
        if ctx.http.get(f"{api}/system/status", headers={"X-Api-Key": key}).status != 401:
            return
        disk = servarr_config_key(xml)  # the app kept another key: adopt it, never overwrite the file
        if not disk or ctx.http.get(f"{api}/system/status", headers={"X-Api-Key": disk}).status != 200:
            raise LinkFailed("the stored API key is refused and config.xml has no usable one", 401, "Re-harvest key")
        ctx.secrets.put("api_key", disk)
        ctx.activity.log("secret.readback", {"secret": "api_key", "source": CONFIG_XML})


def adopt(ctx: Any, v1: Any) -> Any:
    """Store the ``<ApiKey>`` of the v1 app's ``config.xml``; no key means a checklist note (read-only)."""
    raw = ctx.files.read("config", CONFIG_XML)
    key = servarr_config_key(raw.decode("utf-8", "replace")) if raw else None
    if not key:
        return AdoptResult(checklist=[f"{ctx.app.id}: no API key found in config.xml; re-harvest it after the start"])
    ctx.secrets.adopt("api_key", key)
    return AdoptResult(secrets_adopted=["api_key"])


def configure(ctx: Any, api: str) -> None:
    """Forms login, required for all addresses; the password goes only where it must.

    A login the operator chose stays theirs. External authentication (their own proxy answers for the app) and an
    identity-provider (OIDC) login are never written, a rotation included: there is no password of ours to set and
    ``OidcClientSecret`` is theirs to keep. A Forms or Basic login that already has a username keeps its method and
    credentials; only the "required" flag is brought to ``enabled``, because ``disabledForLocalAddresses`` lets the
    edge's own requests in without a login. An app with no login yet (``none``, or no username) gets Forms,
    ``admin`` and the generated password. A rotation rewrites the credentials of a Forms or Basic login (as Forms), as
    before.
    """
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    cur = _check(ctx, ctx.http.get(f"{api}/config/host"), f"GET {api}/config/host").json()
    method = str(cur.get("authenticationMethod") or "").lower()
    if method == "external":  # in every stage, a rotation included: there is no password of ours to write
        ctx.secrets.kept("ui_password")
        return
    if method == "oidc":  # the operator's IdP login is theirs: never overwritten, ``OidcClientSecret`` untouched
        ctx.secrets.kept("ui_password")
        return
    own = method in ("forms", "basic") and bool(cur.get("username"))
    if own and cur.get("authenticationRequired") == "enabled" and ctx.stage != "rotate":
        ctx.secrets.kept("ui_password")  # the app's own login stays
        return
    body = {**cur, "authenticationRequired": "enabled"}
    applied = not own or ctx.stage == "rotate"
    if applied:
        pw = ctx.secrets.get("ui_password").reveal()
        body.update(authenticationMethod="forms", username=ADMIN_USER, password=pw, passwordConfirmation=pw)
    _check(ctx, ctx.http.request("PUT", f"{api}/config/host/{cur['id']}", json=body), f"PUT {api}/config/host")
    if applied:
        ctx.secrets.applied("ui_password")
    else:
        ctx.secrets.kept("ui_password")


MEDIA = "/homeserver/data/media"  # ``media/<library>`` under the ``data`` mount


def ensure_root_folder(ctx: Any, api: str, library: str, *,
                       more_fields: Callable[[Any], dict[str, Any] | None] | None = None) -> None:  # fmt: skip
    """Give an arr with no root folder ``<data>/media/<library>``; one with any root folder is left alone.

    The folder itself comes from the data tree (``storage.layout``, ``media.libraries``). A library missing from
    ``media.libraries`` or a refused request adds nothing and fails nothing: Seerr's link then names the missing
    root folder. ``more_fields(ctx)`` adds the fields an app's root folder requires beyond ``path``
    (Lidarr: ``name`` and the default profile ids); ``None`` from it adds nothing.
    """
    if library not in ctx.settings.libraries:
        return
    path = f"{api}/rootfolder"
    got = ctx.http.get(path)
    if got.status != 200 or got.json():
        return
    body: dict[str, Any] = {"path": f"{MEDIA}/{library}"}
    if more_fields is not None:
        more = more_fields(ctx)
        if more is None:
            ctx.progress(f"{ctx.app.id}: no profile to give {MEDIA}/{library} yet; no root folder added")
            return
        body.update(more)
    r = ctx.http.post(path, json=body)
    if r.status >= 400:
        ctx.progress(f"{ctx.app.id}: POST {path} ({MEDIA}/{library}) answered {r.status}; no root folder added")


def verify(ctx: Any, api: str) -> dict[str, Any]:
    """``verify_credentials``: the key on ``config/host``, then one login with ``ui_password``.

    Forms: ``POST <urlBase>/login`` answers a redirect; ``loginFailed`` in it is a refusal, a new cookie a
    success. Basic: one ``system/status`` with the header only (never when local addresses skip auth). External
    or no authentication checks nothing: the password is not what guards the app. An identity-provider login, or a
    Forms/Basic login under a name StackHull does not write, is the operator's own: the stored password is not the
    app's, so the login is not tried and the row is recorded as operator-managed (never a refusal).
    """
    from stackhull.links import verify as v

    def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        key, pw = v.stored(ctx, "api_key"), v.stored(ctx, "ui_password")
        if key is None:
            return {"ui_password": v.unknown("api key not stored")} if pw is not None else {}
        r = ctx.http.get(f"{api}/config/host", headers={"X-Api-Key": key})
        if r.status != 200:
            out["api_key"] = v.by_status(r.status, refused=(401,))
            return {**out, **({"ui_password": v.unknown("config unreadable", r.status)} if pw is not None else {})}
        out["api_key"] = v.accepted(r.status, "api key accepted")
        if pw is None:
            return out
        cfg = v.json_or_none(r)
        cfg = cfg if isinstance(cfg, dict) else {}
        method, user = str(cfg.get("authenticationMethod") or "").lower(), cfg.get("username")
        base = "/" + str(cfg.get("urlBase") or "").strip("/") if str(cfg.get("urlBase") or "").strip("/") else ""
        if method == "external":  # the operator's proxy answers for the app: no password of ours to try
            out["ui_password"] = v.unknown(v.OPERATOR_MANAGED)
        elif method in ("none", ""):
            out["ui_password"] = v.unknown("auth disabled")
        elif method == "oidc":
            out["ui_password"] = v.unknown(v.OPERATOR_MANAGED)  # the IdP login is the operator's, not ours to try
        elif not isinstance(user, str) or not user:
            out["ui_password"] = v.unknown("no username")
        elif method in ("forms", "basic") and user != ADMIN_USER:
            out["ui_password"] = v.unknown(v.OPERATOR_MANAGED)  # the operator's own login: never a refusal
        elif method == "forms":
            before = set(ctx.http.cookies)
            r = ctx.http.post(f"{base}/login", data=v.form({"username": user, "password": pw, "rememberMe": "false"}),
                              headers=v.FORM, auth=True)  # fmt: skip
            loc = r.headers.get("location", "")
            if 300 <= r.status < 400 and "loginfailed" in loc.lower():
                out["ui_password"] = v.rejected(r.status)
            elif 300 <= r.status < 400 and set(ctx.http.cookies) - before:
                out["ui_password"] = v.accepted(r.status)
            else:
                out["ui_password"] = v.other(r.status) if r.status >= 400 else v.unknown("unexpected reply", r.status)
        elif method == "basic":
            if cfg.get("authenticationRequired") != "enabled":
                out["ui_password"] = v.unknown("auth off for local addresses")
            else:
                r = ctx.http.get(f"{base}{api}/system/status", headers=v.basic(user, pw))
                out["ui_password"] = v.by_status(r.status, refused=(401,))
        else:
            out["ui_password"] = v.unknown("auth method unsupported")
        return out

    return v.guard(("api_key", "ui_password"), run)
