"""qBittorrent hooks: PBKDF2 credential preseed, categories, login health."""

from __future__ import annotations

import json
import re

from stackhull.apps.qbittorrent.sinks import DELIVERY_DIR, has_fields
from stackhull.lifecycle.hooks import AdoptResult, LinkFailed, ManagedRef, ScopeError, SlotConflict
from stackhull.links.harvest import ConfEditor, ensure_secret, qbit_hash_valid, qbit_pbkdf2, qbit_verify
import stackhull.links.verify as cv

CONF = "qBittorrent/qBittorrent.conf"
HASH_KEY = r"WebUI\Password_PBKDF2"
USER_KEY = r"WebUI\Username"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
HINT = "enter the current qBittorrent password or reset it (Credentials)"
SAVE_ROOT = "/homeserver/data/torrents"


def _enc(text):
    return re.sub(r"[^A-Za-z0-9_.~-]", lambda m: "".join(f"%{b:02X}" for b in m.group().encode()), text)


def harvest(ctx):
    """Preseed, read back or rotate the app's credentials."""
    user = ensure_secret(ctx, "webui_username", kind="password", existing="admin")
    password = ensure_secret(ctx, "webui_password", kind="password")
    raw = ctx.files.read("config", CONF)
    conf = ConfEditor(raw.decode("utf-8", "replace") if raw else "")
    stored = conf.get(HASH_KEY)
    if ctx.stage != "rotate":  # rotate writes unconditionally; the app is stopped
        if stored is not None and qbit_verify(password, stored):
            return  # the conf already carries our credentials (an adopted host, or the readback pass)
        if stored is not None:
            raise RuntimeError(f"qBittorrent already has a different WebUI password: {HINT}")
        if ctx.stage != "preseed":
            raise RuntimeError("qBittorrent.conf has no WebUI password hash after the first start")
    conf.set(r"WebUI\Username", user)
    conf.set(HASH_KEY, '"' + qbit_pbkdf2(password) + '"')
    if ctx.stage == "preseed":
        for key, value in ((r"WebUI\Port", "8080"), (r"WebUI\HostHeaderValidation", "false"),
                           (r"WebUI\ReverseProxySupportEnabled", "true"),
                           (r"Downloads\SavePath", SAVE_ROOT + "/")):  # fmt: skip
            conf.set(key, value)
        if ctx.settings.subnets:  # Traefik's bridge address, so the auth ban hits the real client
            conf.set(r"WebUI\TrustedReverseProxiesList", ";".join(ctx.settings.subnets))
            _remember_trusted(ctx, ctx.settings.subnets)
    ctx.files.write("config", CONF, conf.text())


def adopt(ctx, v1):
    """Take over the v1 credentials: the conf's user plus a password already verified offline (read-only)."""
    raw = ctx.files.read("config", CONF)
    conf = ConfEditor(raw.decode("utf-8", "replace") if raw else "")
    stored, password = conf.get(HASH_KEY), v1.picked_password
    if not (stored and password and qbit_verify(password, stored)):
        return AdoptResult(checklist=["qbittorrent: enter (current) or reset the qBittorrent password (Credentials)"])
    ctx.secrets.adopt("webui_username", conf.get(USER_KEY) or "admin")
    ctx.secrets.adopt("webui_password", password)
    return AdoptResult(secrets_adopted=["webui_username", "webui_password"])


def _login(ctx):
    user = ctx.secrets.get("webui_username").reveal()
    password = ctx.secrets.get("webui_password").reveal()
    r = ctx.http.request("POST", "/api/v2/auth/login", headers=FORM, auth=True,
                         data=f"username={_enc(user)}&password={_enc(password)}")  # fmt: skip
    # 5.2 answers 204 with no body; before 5.0 it was 200 "Ok." (a bad login: 401, or 200 "Fails.")
    if r.status == 204 or (r.status == 200 and r.text.strip() == "Ok."):
        return
    if r.status == 403:  # qBittorrent bans an address after repeated failed logins
        raise RuntimeError(f"qBittorrent login banned (HTTP 403): this address is banned for a while; not retrying: {HINT}")
    if r.status == 401 or (r.status == 200 and r.text.strip() == "Fails."):  # a clear no: more tries earn a ban
        raise RuntimeError(f"qBittorrent login refused (HTTP {r.status}); not retrying: {HINT}")
    raise RuntimeError(f"qBittorrent login failed (HTTP {r.status}); not retrying: {HINT}")


def health(ctx):
    """Log in, then ask for the version; no login retries."""
    _login(ctx)
    r = ctx.http.get("/api/v2/app/version")
    if r.status != 200:
        raise RuntimeError(f"qBittorrent answered {r.status} to /api/v2/app/version")


def configure(ctx):
    """Apply the app's own settings (idempotent)."""
    _login(ctx)
    have = ctx.http.get("/api/v2/torrents/categories").json()
    for cat in ctx.settings.categories:  # create what is missing; never edit or delete one
        if cat not in have and re.fullmatch(r"[A-Za-z0-9._-]+", cat):
            r = ctx.http.post("/api/v2/torrents/createCategory", headers=FORM,
                              data=f"category={cat}&savePath={SAVE_ROOT}/{cat}")  # fmt: skip
            if r.status != 200:
                raise RuntimeError(f"qBittorrent refused category {cat}: HTTP {r.status}")
    if not _prefs(ctx).get("auto_tmm_enabled"):  # manual mode ignores every category's save path
        _set_prefs(ctx, {"auto_tmm_enabled": True})
    _sync_forwarded_port(ctx)
    _sync_trusted_proxies(ctx)


def listen_port(ctx):
    """Return qBittorrent's actual ``listen_port`` (read-only: the doctor compares it with the forwarded port)."""
    _login(ctx)
    port = _prefs(ctx).get("listen_port")
    return port if isinstance(port, int) and not isinstance(port, bool) else None


def _sync_forwarded_port(ctx):
    """Set ``listen_port`` to the VPN provider's forwarded port when one is known and differs.

    ``TORRENTING_PORT`` stays the default; with no forwarded port nothing is touched.
    """
    port = getattr(ctx.settings, "forwarded_port", None)
    if port and _prefs(ctx).get("listen_port") != port:
        _set_prefs(ctx, {"listen_port": port})


TRUSTED = "trusted_proxies.json"  # the subnets StackHull last wrote into the reverse-proxy list


def _wrote(ctx):
    raw = ctx.files.read("stack", TRUSTED)
    try:
        data = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [x for x in data if isinstance(x, str)] if isinstance(data, list) else []


def _remember_trusted(ctx, subnets):
    ctx.files.write("stack", TRUSTED, json.dumps(list(subnets)) + "\n", reread=True)


def _sync_trusted_proxies(ctx):
    """Keep Traefik's subnets in the reverse-proxy list: add what is missing, drop only what StackHull wrote before."""
    want = list(dict.fromkeys(ctx.settings.subnets))
    if not want:  # nothing known: keep whatever the operator has
        return
    prefs = _prefs(ctx)
    have = [x for x in re.split(r"[;,\s]+", prefs.get("web_ui_reverse_proxies_list") or "") if x]
    stale = set(_wrote(ctx)) - set(want)
    merged = [x for x in have if x not in stale]
    merged += [x for x in want if x not in merged]  # an operator's own entries stay where they are
    change = {}
    if not prefs.get("web_ui_reverse_proxy_enabled"):
        change["web_ui_reverse_proxy_enabled"] = True
    if merged != have:
        change["web_ui_reverse_proxies_list"] = ";".join(merged)
    if change:
        _set_prefs(ctx, change)
    _remember_trusted(ctx, want)


SCRIPT = "/scripts/ext_webhooks.sh"
PROGRAM = f'{SCRIPT} "%F" "%L" "%N" "%T" "%I" "%Z"'
KEY_OK = re.compile(r"^[A-Za-z0-9._~+/=-]+$")  # sourced from a file inside single quotes: no quote can occur


def _sinks(ctx):
    raw = ctx.files.read("stack", "sinks.json")
    return {s["id"]: s for s in json.loads(raw)} if raw else {}


def _env(ctx):
    raw = ctx.files.read("stack", "webhooks.env")
    lines = (raw or b"").decode("utf-8", "replace").splitlines()
    return {m.group(1): m.group(2) for x in lines if (m := re.fullmatch(r"(CS_SINK_[A-Z0-9_]+_KEY)='([^']*)'", x))}


def _var(sink_id):
    return "CS_SINK_" + re.sub(r"[^A-Z0-9]", "_", sink_id.upper()) + "_KEY"


def _store(ctx, sinks, env):
    """Write the three files; each is a no-op when its bytes are unchanged. No qBittorrent restart (reread).

    A row without form fields stays in ``sinks.json`` (the doctor names it) but is left out of the script: without
    fields curl would send a body-less GET that the sink refuses. The sink's own link sync rewrites the row whole.
    """
    rows = [sinks[i] for i in sorted(sinks)]
    ctx.files.write("stack", "sinks.json", json.dumps(rows, indent=2) + "\n", reread=True)
    ctx.files.write("stack", "webhooks.env", "".join(f"{k}='{env[k]}'\n" for k in sorted(env)),
                    secret=True, reread=True)  # fmt: skip
    for row in rows:
        if not has_fields(row):
            ctx.progress(f"qbittorrent: webhook sink {row.get('id')} has no form fields and is not called: "
                         "sync its link to restore it")  # fmt: skip
    ctx.files.render("stack", "ext_webhooks.sh", "ext_webhooks.sh.j2", executable=True, reread=True,
                     sinks=[r for r in rows if has_fields(r)])  # fmt: skip


def _prefs(ctx):
    return ctx.http.get("/api/v2/app/preferences").json()


def _set_prefs(ctx, prefs):
    r = ctx.http.post("/api/v2/app/setPreferences", headers=FORM, data="json=" + _enc(json.dumps(prefs)))
    if r.status != 200:
        raise RuntimeError(f"qBittorrent refused the preference change: HTTP {r.status}")


def _ours(program):
    first = (program or "").strip().split(None, 1)[:1]
    return bool(first) and first[0].strip("\"'") == SCRIPT


def link_webhook_sink(ctx, provider):
    """Add the sink to the script set, its key to ``webhooks.env`` and turn AutoRun on."""
    entry = provider.provides
    spec = provider.webhook
    if spec is None or not spec.fields:
        raise LinkFailed(f"{provider.name} does not declare the webhook fields qBittorrent must send")
    auth = entry.auth if entry else None
    if auth is not None and auth.value:  # the script sends the bare key or "<scheme> <key>", nothing else
        raise LinkFailed(f"{provider.name}: a webhook-sink credential with its own header value is not supported")
    key = provider.secret(auth.secret).reveal() if auth else None
    if key is not None:
        ctx.remember(key)
        if not KEY_OK.fullmatch(key):
            raise LinkFailed(f"the {provider.name} API key has characters that cannot be handed to a shell: "
                             "rotate the sink's API key")  # fmt: skip
    _login(ctx)
    prefs = _prefs(ctx)
    program = prefs.get("autorun_program") or ""
    if program.strip() and not _ours(program) and not ctx.link.takeover:
        raise SlotConflict(f"qBittorrent already runs {program.split(None, 1)[0]} on a new torrent")
    sinks, env = _sinks(ctx), _env(ctx)
    sinks[provider.id] = {"id": provider.id, "alias": provider.alias, "port": entry.port or provider.port,
                          "path": entry.path or "/", "header": auth.header if auth else None,
                          "scheme": auth.scheme if auth else None,
                          "fields": dict(spec.fields), "require": list(spec.require)}  # fmt: skip
    if key is None:
        env.pop(_var(provider.id), None)
    else:
        env[_var(provider.id)] = key
    _store(ctx, sinks, env)
    if not (prefs.get("autorun_enabled") and program == PROGRAM):
        _set_prefs(ctx, {"autorun_enabled": True, "autorun_program": PROGRAM})
    refs = [ManagedRef("pref", "autorun", "AutoRun program"), ManagedRef("file", f"sinks.json#{provider.id}", "sinks.json")]
    return refs + ([ManagedRef("file", f"webhooks.env#{provider.id}", "webhooks.env")] if key is not None else [])


def unlink_webhook_sink(ctx, provider):
    """Remove the sink from the script set and the env file; the last sink turns AutoRun off."""
    sinks, env = _sinks(ctx), _env(ctx)
    sinks.pop(provider.id, None)
    env.pop(_var(provider.id), None)
    _store(ctx, sinks, env)
    try:  # the sink's last failed call is no longer news; best effort, an unlink never fails on it
        ctx.files.remove("config", f"{DELIVERY_DIR}/{provider.id}.failed")
    except (ScopeError, OSError):
        pass
    if not sinks:
        _login(ctx)
        prefs = _prefs(ctx)
        if prefs.get("autorun_enabled") and _ours(prefs.get("autorun_program")):
            _set_prefs(ctx, {"autorun_enabled": False})


def verify_credentials(ctx):
    """At most ONE ``/api/v2/auth/login``, never retried: qBittorrent bans an address after failed logins.

    A login is only sent when the conf says it can succeed: the conf names the stored username and its PBKDF2
    hash matches the stored password. Anything else is unknown with no request at all; the conf may be stale
    (qBittorrent flushes it on a timer), so a file alone never records a refusal. Only a real login decides.
    """
    names = ("webui_username", "webui_password")

    def run():
        user, pw = cv.stored(ctx, "webui_username"), cv.stored(ctx, "webui_password")
        if user is None or pw is None:
            return {}
        raw = ctx.files.read("config", CONF)
        if not raw:
            return dict.fromkeys(names, cv.unknown("config unreadable"))
        conf = ConfEditor(raw.decode("utf-8", "replace"))
        conf_user, stored = conf.get(USER_KEY), conf.get(HASH_KEY)
        # qBittorrent's built-in default username is ``admin``: a conf without the key (or with an empty value,
        # which it treats the same way) logs in as admin
        conf_user = conf_user or "admin"
        if conf_user != user:
            return dict.fromkeys(names, cv.unknown("username differs"))
        if not qbit_hash_valid(stored):
            return dict.fromkeys(names, cv.unknown("conf hash unreadable"))
        if not qbit_verify(pw, stored):
            return dict.fromkeys(names, cv.unknown("conf hash differs"))
        r = ctx.http.get("/api/v2/app/version")
        if r.status == 200:
            return dict.fromkeys(("webui_username", "webui_password"), cv.unknown("auth bypassed", r.status))
        if r.status != 403:
            return dict.fromkeys(("webui_username", "webui_password"), cv.other(r.status))
        r = ctx.http.request("POST", "/api/v2/auth/login", headers=FORM, auth=True,
                             data=f"username={_enc(user)}&password={_enc(pw)}")  # fmt: skip
        body = r.text.strip() if r.status == 200 else ""
        if r.status == 204 or body == "Ok.":
            return dict.fromkeys(("webui_username", "webui_password"), cv.accepted(r.status))
        if r.status == 401 or body == "Fails.":  # the conf matched, the app refused: the conf was stale
            return {"webui_username": cv.unknown("login refused", r.status), "webui_password": cv.rejected(r.status)}
        if r.status == 403:
            return dict.fromkeys(("webui_username", "webui_password"), cv.unknown("address banned", r.status))
        return dict.fromkeys(("webui_username", "webui_password"), cv.other(r.status))

    return cv.guard(names, run)
