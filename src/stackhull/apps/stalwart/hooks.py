"""Stalwart hooks: PROXY trust, the fallback admin and the shared certificate in ``etc/config.toml``.

Notes
-----
Owning work package: WP-30 (part a). Expected, unverified (WP-38 proves them on the pinned image; sources:
the Stalwart v0.15 docs "Configuration" / "Listeners" / "Proxy protocol" and the stalwartlabs/stalwart
``resources/config`` first-boot file): a first-boot ``etc/config.toml`` with ``[table]`` headers (v0.15, seen on the VM in WP-38a); the keys edited here live in
``config.local-keys`` (so the web UI never overrides them); listener ids ``smtp`` / ``submissions`` /
``imaptls``; the ``%{env:NAME}%`` and ``%{file:PATH}%`` macros; an argon2id hash accepted as
``authentication.fallback-admin.secret``; ``server.http.use-x-forwarded``; and 911:911 binding the low ports.
No secret value is ever written: the hash arrives through ``CS_FALLBACK_ADMIN_HASH``.

WP-200 (verified against the v0.15.5 source): the MTA-STS policy is ``session.mta-sts.mode`` / ``.mx`` /
``.max-age`` (``crates/common/src/config/smtp/resolver.rs`` ``Policy::try_parse``). ``session.*`` is not in
Stalwart's default local keys (``crates/common/src/manager/config.rs`` ``Patterns::parse``), but a key in the
file still wins over the database copy (``ConfigManager::build_config`` loads the file first and only adds
database keys that are missing), so the keys are set in the file like the others and no ``config.local-keys``
list is written (one would replace Stalwart's whole default list). ``dkim_records`` reads
``GET /api/dns/records/<zone>`` (``crates/http/src/management/dns.rs``, ``{"data": [{type, name, content}]}``,
permission ``DomainGet``) as the fallback admin.

WP-215c (generation 1, Stalwart 1.x, D32/D33): ``ctx.app.generation`` is 1 on a host the upgrade moved (or a
fresh install that unlocked it). ``config.toml`` and ``/api/*`` are gone there, so ``configure``,
``verify_credentials`` and ``dkim_records`` talk JMAP (``links/stalwart_jmap.py``) as the Stackhull admin
``cs-admin@<zone>`` with the stored ``admin_password``; the client sends through ``ctx.http`` (``_bridge``). The
recovery admin of a bootstrap never appears here: it only lives inside a job. Generation 0 is untouched.

WP-215d (fresh generation-1 install, D33): ``pre_install`` writes ``config.json``; ``configure`` in ``install``
mode, when ``cs-admin@<zone>`` cannot log in yet, stops the app, starts a one-shot copy of it with a random
recovery admin (``ctx.docker.helper``: the value goes to the daemon only and is scrubbed from every log), creates
the domain, the admin account and the managed configuration over JMAP, removes the copy and starts the app again.
A host where the admin already works is left alone.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, UTC

from stackhull.lifecycle.hooks import AdoptResult, HookRevoked, LinkFailed, ScopeError
from stackhull.links.formats import edit_config, toml_del, toml_get, toml_set, trusted_networks
from stackhull.links.mail_policy import mail_host, mta_sts_jmap, mta_sts_keys
from stackhull.links.stalwart_jmap import LISTENERS, JmapError, JmapPlan, JmapRefused, StalwartJmap
import stackhull.links.stalwart_roles as roles
import stackhull.links.verify as cv

CFG = "etc/config.toml"
STS_ROW = "stalwart.mta_sts"  # activity ``hook.stalwart.mta_sts``: the MTA-STS mode configure wrote (WP-203)
FALLBACK_SECRET = "%{env:CS_FALLBACK_ADMIN_HASH}%"
PROXY_LISTENERS = ("smtp", "submissions", "imaptls")  # 143 and 587 take internal clients, no PROXY header
CERT_KEYS = {
    "certificate.cs.cert": "%{file:/opt/certs/current/fullchain.pem}%",
    "certificate.cs.private-key": "%{file:/opt/certs/current/privkey.pem}%",
}
CERT_FILES = ("/opt/certs/current/fullchain.pem", "/opt/certs/current/privkey.pem")
JMAP_BASE = "http://stalwart"  # a placeholder: ctx.http only takes the path, the bridge address is its own
ADMIN_USER = "cs-admin"  # the Stackhull-managed admin Account of generation 1 is ``cs-admin@<zone>`` (D33)
PROXIED = ("smtp", "submissions", "imaps")  # PROXY v2 from Traefik; 143 and 587 take internal clients, no PROXY header
RECOVERY_ENV = "STALWART_RECOVERY_ADMIN"  # ``user:password``, plaintext, full access: only inside the helper (D33)
RECOVERY_USER = "recovery"
STORE_CONFIG = {"@type": "RocksDb", "path": "/var/lib/stalwart/"}  # ``config.json`` of a generation-1 store
MAIN = "cs-stalwart"
BOUND_AT_START = ("listener ", "certificate", "system settings")  # plan lines a running 1.1.1 ignores
READY_WAIT = 120.0  # seconds a started Stalwart gets to answer on 8080
MIN_BOOTSTRAP = 90.0  # seconds the hook must still have before it stops the app for the first-start setup
TIMEOUTS = {"configure": 600, "post_update": 600, "exchange": 600}  # two starts (the helper's and the app's) each get READY_WAIT
# Stackhull owns certificates and DNS, not Stalwart; 1.1.1 takes these as typed objects (a bare "Manual" is invalidPatch)
MANUAL = {"certificateManagement": {"@type": "Manual"}, "dnsManagement": {"@type": "Manual"}}
# WP-348a (Stalwart 1.2): the default roles gain permissions only through one start with this variable. The marker file
# records the release the step last ran for (config root, so a snapshot restore takes it back with the store); no probe
# of Stalwart's state decides the step. Which releases add permissions lives in ``links/stalwart_roles.py``. The shapes
# behind it are modelled on the 1.2.0 release notes: UNVERIFIED (gate).
ROLE_ENV = "STALWART_UPDATE_ROLE_PERMISSIONS"
ROLE_MARK = "cs-role-permissions"
ROLE_FAIL = "cs-role-permissions-failed"  # "<epoch> <attempts>": the last failed role step (L1 back-off, doctor)
ROLE_FAIL_ROW = "stalwart.role_migration_failed"  # activity ``hook.stalwart.role_migration_failed`` (N4)
BACKOFF_FIRST, BACKOFF_MAX = 3600, 86400  # seconds: the first retry wait, doubling per failure up to a day
AUTODISCOVER = "/autodiscover/autodiscover.xml"
ROLE_ROW = "stalwart.role_migration"  # activity ``hook.stalwart.role_migration`` {"ran": True}: the step ran once
TAG_LABEL = "io.stackhull.tag"  # the tag a container was rendered with (the image reference is a digest)
# a hook may import only the allowlist (``updates.versions`` is not on it), so the one release-tag shape lives here
_TAG = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
RETRY = "cs redeploy stalwart"  # always runs configure (``cs links sync`` only does per link row)
# no variable name or value in this text: ``Docker.helper`` registers its env values for redaction, so a literal one
# would reach the operator, the audit rows and the job log scrubbed
MANUAL_ROLES = ("Stalwart's default role permissions could not be migrated automatically. In Stalwart's admin UI, open "
                "Roles and add sysMailRule*, sysBlockedSender*, sysSafeSender* and sysCalendarSettings* to the User, "
                "Group and Administrator roles, and sysExchangeGet, sysExchangeUpdate, sysBrandingGet, sysBrandingUpdate "
                f"and sysMessagingGateway* to Administrator; or retry the automatic step with `{RETRY}`")


def _ver(tag):
    """Return ``(major, minor, patch)`` of a release tag, or ``None`` when it is not one."""
    m = _TAG.fullmatch(str(tag or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def _certs_mounted(ctx):
    mounts = (ctx.docker.inspect("cs-stalwart") or {}).get("Mounts") or []
    return any(m.get("Destination") == "/opt/certs" for m in mounts)


def _other_defaults(text):
    """Return the ids of every ``certificate.<id>`` other than ``cs`` that sets ``default = true`` (a v1 block)."""
    certs = toml_get(text, "certificate")
    return sorted(i for i, c in certs.items() if i != "cs" and isinstance(c, dict) and c.get("default") is True) if isinstance(certs, dict) else []


def _generation(ctx):
    """Return the manifest generation this host runs (0 for a context that carries none)."""
    return getattr(getattr(ctx, "app", None), "generation", 0)


def _zone(ctx):
    return (ctx.settings.domain or "").strip().lower().rstrip(".")


def _sts_zone(ctx):
    """Return the zone whose MTA-STS policy Stackhull keeps, or ``""``: none while ``dns.mode`` is ``off`` (WP-205).

    Off means Stackhull leaves the file's ``session.mta-sts.*`` keys as they are, so nothing changes after an upgrade
    until the operator turns DNS management on.
    """
    return _zone(ctx) if getattr(ctx.settings, "dns_mode", "off") != "off" else ""


def _managed(text, nets, certs, zone="", mode=None):
    """Return ``text`` with the managed keys set; a second run on its output changes nothing.

    With a domain (``zone`` is empty while ``dns.mode`` is ``off``), the MTA-STS policy names the real MX host (``mail.<zone>``, 7 days, WP-200); its mode is
    ``settings.dns.mta_sts_mode`` (``testing`` by default).

    With the certificates mounted, ``certificate.cs`` is the one default: any other block's
    ``default = true`` (v1's ``certificate.traefik``) loses that flag but keeps its block (WP-115).
    """
    for listener in PROXY_LISTENERS:
        text = toml_set(text, f"server.listener.{listener}.proxy.trusted-networks", nets)
    text = toml_set(text, "authentication.fallback-admin.user", "admin")
    text = toml_set(text, "authentication.fallback-admin.secret", FALLBACK_SECRET)
    text = toml_set(text, "server.http.use-x-forwarded", True)
    for key, value in (mta_sts_keys(zone, mode) if zone else {}).items():
        text = toml_set(text, key, value)
    if certs:
        for key, value in CERT_KEYS.items():
            text = toml_set(text, key, value)
        for other in _other_defaults(text):
            text = toml_del(text, f"certificate.{other}.default")
        return toml_set(text, "certificate.cs.default", True)
    for key in (*CERT_KEYS, "certificate.cs.default"):
        text = toml_del(text, key)
    return text


def pre_install(ctx):
    """Give a generation-1 store its ``config.json`` (Stalwart 1.x starts from it); generation 0 has nothing to do."""
    if _generation(ctx) >= 1:
        ctx.files.write("config", "config.json", json.dumps(STORE_CONFIG, indent=2) + "\n")


def configure(ctx):
    """Keep the managed keys; the app is stopped around a real change and left as it was."""
    if _generation(ctx) >= 1:
        return _configure_g1(ctx)
    if ctx.files.read("config", CFG) is None:
        raise LinkFailed("Stalwart has not written etc/config.toml")
    nets = trusted_networks(ctx.settings.subnets)
    certs, zone = _certs_mounted(ctx), _sts_zone(ctx)

    def edit(text):
        try:
            return _managed(text, nets, certs, zone, ctx.settings.mta_sts_mode)
        except ValueError as exc:
            raise LinkFailed(f"Stalwart's {CFG} cannot be edited ({exc}); use flat dotted keys or plain [table] headers") from None

    edit_config(ctx, CFG, edit)
    ctx.secrets.applied("admin_password")  # WP-190: the fallback admin is always the Stackhull hash (env)
    if zone and not getattr(ctx, "dry_run", False):  # WP-203: the DNS id follows the mode this run rendered
        ctx.activity.log(STS_ROW, {"mode": mta_sts_keys(zone, ctx.settings.mta_sts_mode)["session.mta-sts.mode"]})


def adopt(ctx, v1):
    """Read-only: say what changes for the operator when the v1 Stalwart becomes a Stackhull app."""
    raw = ctx.files.read("config", CFG)
    seen, defaults, zone, sts = None, [], _sts_zone(ctx), False
    if raw is not None:
        try:
            text = raw.decode("utf-8", "replace")
            seen, defaults = toml_get(text, "authentication.fallback-admin.user"), _other_defaults(text)
            want = mta_sts_keys(zone, ctx.settings.mta_sts_mode) if zone else {}
            sts = bool(zone) and any(toml_get(text, k) != v for k, v in want.items())
        except ValueError:
            seen, defaults, sts = None, [], False
    notes = [
        "PROXY trust is new: v1 never delivered the PROXY header, Stackhull sends it on 25, 465 and 993",
        "v1 trusted only the IPv6 /80; Stackhull trusts the IPv4 and IPv6 network subnets, minus each network's"
        " gateway address, on three listeners",
        "internal clients must use 143 and 587, which take no PROXY header",
        "the fallback admin becomes Stackhull-managed; the new password is in Credentials"
        + (f" (v1 used {seen!r})" if isinstance(seen, str) else "")
        + "; authentication.fallback-admin.secret is replaced by the Stackhull hash, so v1's fallback password stops working",
    ]
    notes += [f"certificate.{i}.default is removed (its block stays): Stackhull's shared certificate becomes the one default"
              for i in defaults]  # fmt: skip
    if sts:
        mode = mta_sts_keys(zone, ctx.settings.mta_sts_mode)["session.mta-sts.mode"]
        notes.append(f"the MTA-STS policy mx becomes {mail_host(zone)} (mode {mode}, max-age 7d)")
    return AdoptResult(notes=notes)


def verify_credentials(ctx):
    """One ``GET /api/principal`` with Basic as the fallback ``admin`` (WP-192).

    Only while ``etc/config.toml`` has the managed fallback admin (``admin``, the Stackhull hash from the environment);
    any other config is not checked (no request).
    """

    def run():
        pw = cv.stored(ctx, "admin_password")
        if pw is None:
            return {}
        if _generation(ctx) >= 1:
            return {"admin_password": _verify_g1(ctx, pw)}
        if why := _admin_problem(ctx):
            return {"admin_password": cv.unknown(why)}
        r = ctx.http.get("/api/principal?limit=1", headers=cv.basic("admin", pw))
        return {"admin_password": cv.by_status(r.status, refused=(401,))}

    return cv.guard(("admin_password",), run)


def _admin_problem(ctx):
    """Return why the managed fallback admin cannot log in (a reason keyword), or ``None``."""
    raw = ctx.files.read("config", CFG)
    if raw is None:
        return "config unreadable"
    try:
        text = raw.decode("utf-8", "replace")
        user = toml_get(text, "authentication.fallback-admin.user")
        secret = toml_get(text, "authentication.fallback-admin.secret")
    except ValueError:
        return "config unreadable"
    if user != "admin" or secret != FALLBACK_SECRET:
        return "fallback admin not managed"
    return None


def dkim_records(ctx, zone):
    """Read-only (WP-200): Stalwart's recommended DNS records for ``zone``, as ``{"data": [...]}``.

    One ``GET /api/dns/records/<zone>`` with Basic as the managed fallback admin. Any failure is
    ``{"reason": <keyword>}`` (never a value or a body); the core keeps the DKIM records then.
    """
    pw = cv.stored(ctx, "admin_password")
    if pw is None:
        return {"reason": "no admin stored"}
    if _generation(ctx) >= 1:
        return _dkim_g1(ctx, zone, pw)
    if not zone or not all(c.isascii() and (c.isalnum() or c in "-.") for c in zone):
        return {"reason": "bad zone"}  # a plain host name: nothing to escape in the path
    if why := _admin_problem(ctx):
        return {"reason": why}
    try:
        r = ctx.http.get("/api/dns/records/" + zone, headers=cv.basic("admin", pw))
        if r.status != 200:
            return {"reason": f"http {r.status}"}
        body = r.json()
    except (ScopeError, HookRevoked):
        raise
    except Exception:  # a network or parse failure; the error text is not kept (it may quote a reply)
        return {"reason": "request failed"}
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, list) or not all(isinstance(d, dict) for d in data):
        return {"reason": "unexpected shape"}
    return {"data": [{k: d.get(k) for k in ("type", "name", "content")} for d in data]}


# ---- generation 1 (Stalwart 1.x): JMAP as the Stackhull admin ------------------------------------------------------


def _bridge(ctx, http=None):
    """Return a ``StalwartJmap`` transport that sends through ``ctx.http`` (hooks cannot open sockets themselves).

    ``http`` is another client (the bootstrap helper's) used instead.

    A JMAP read is a POST too; only a call batch with an ``x:<Object>/set`` counts as a write (it is held back in
    a dry run and counted in ``writes``), everything else goes as a login-style request that changes nothing.
    """

    def send(method, url, headers, body, timeout):
        path = url[len(JMAP_BASE):] if url.startswith(JMAP_BASE) else url
        r = (http or ctx.http).request(method, path, data=body, headers=headers, auth=not (body and b'/set"' in body))
        return r.status, list(r.headers.items()), r.body

    return send


def _client(ctx, zone, pw):
    return StalwartJmap(JMAP_BASE, f"{ADMIN_USER}@{zone}", pw, transport=_bridge(ctx))


def _g1_plan(ctx, c, zone, apply):
    """Return the ``JmapPlan`` of everything Stackhull keeps in a 1.x Stalwart (an applied run changes it to match)."""
    nets = trusted_networks(ctx.settings.subnets)
    plan = JmapPlan()
    for name, (port, protocol, implicit, use_tls) in LISTENERS.items():
        plan.merge(c.set_listener(name, [f"[::]:{port}"], protocol, implicit_tls=implicit, use_tls=use_tls,
                                  proxy_trusted=nets if name in PROXIED else (), apply=apply))  # fmt: skip
    plan.merge(c.set_http(apply=apply))
    dom = c.domain(zone)  # Stalwart's own ACME and DNS management stay off: Stackhull issues the certificate and the DNS
    # the host Autodiscover advertises as the Exchange server; a fresh 1.2 store has no defaultDomainId and that
    # SystemSettings patch validates the required field, so the zone's Domain id goes in the same update
    plan.merge(c.set_hostname(mail_host(zone), default_domain_id=str(dom["id"]) if dom else None, apply=apply))
    if _certs_mounted(ctx):
        plan.merge(c.set_certificate(*CERT_FILES, apply=apply))
    if dom is not None:  # update_object raises on notUpdated (a bare c.call hid a refused patch)
        plan.merge(c.update_object("Domain", dom, MANUAL, f"domain {zone}", apply=apply))
    if sts := _sts_zone(ctx):
        want = mta_sts_jmap(sts, ctx.settings.mta_sts_mode)
        plan.merge(c.set_mta_sts(want["mode"], want["mxHosts"], want["maxAge"], apply=apply))
    return plan


def _configure_g1(ctx):
    zone = _zone(ctx)
    pw = cv.stored(ctx, "admin_password")
    if ctx.mode == "install" and not zone:
        raise LinkFailed("set the mail domain (Settings, domain) before installing Stalwart: the first-start "
                         "setup creates its mail domain and admin from it")
    if not zone or pw is None:
        ctx.progress("stalwart: no mail domain or no admin password yet; nothing to configure over JMAP")
        return
    if ctx.mode == "install" and _login(ctx, zone, pw) == 401:  # a fresh store: nobody has an account yet
        if ctx.dry_run:
            ctx.progress(f"stalwart: would create {ADMIN_USER}@{zone} through a one-shot recovery container")
            return
        hop = not _bootstrap(ctx, zone, pw)  # an existing store (g0 -> g1): its roles are the old ones
    else:
        hop = False
    c = _client(ctx, zone, pw)
    try:
        plan = _g1_plan(ctx, c, zone, apply=not ctx.dry_run)
    except JmapRefused:
        raise LinkFailed(f"Stalwart refused {ADMIN_USER}@{zone}; check the admin password in Credentials") from None
    except JmapError as exc:
        raise LinkFailed(f"Stalwart's management API failed ({exc})") from None
    for line in plan.changes:
        ctx.progress(f"stalwart: {line}")
    ctx.secrets.applied("admin_password")  # the login just worked: the stored password is the app's
    if ctx.dry_run:
        return
    if any(line.startswith(BOUND_AT_START) for line in plan.changes):
        # 1.1.1 binds listeners (and their PROXY/TLS settings) at start only: a JMAP change waits for a restart
        ctx.progress("stalwart: restarting so the listener and certificate changes take effect")
        ctx.docker.restart(MAIN)
        _wait_ready(ctx, ctx.http)
    if _sts_zone(ctx):  # WP-203: the DNS id follows the mode this run applied
        ctx.activity.log(STS_ROW, {"mode": mta_sts_jmap(zone, ctx.settings.mta_sts_mode)["mode"]})
    if hop:  # the cutover's budget is spent: the upgrade job runs the step once its verify passed
        ctx.progress("stalwart: the default role permissions are migrated once the upgrade has verified")
        return
    try:  # WP-348a: the backstop of post_update (a host that skipped it); it never fails a configure
        auto = ctx.mode == "reconcile"  # the nightly link reconcile: nobody is watching the pause
        _ensure_roles(ctx, zone, pw, crossing=False, backoff=auto, unattended=auto)
    except (HookRevoked, ScopeError):
        raise
    except Exception as exc:  # a verify that fails rolls an upgrade back and loses mail
        ctx.progress(f"stalwart: warning: {exc}")  # the distinct failure row was written by _ensure_roles


def _marked(ctx, running):
    """Say whether the marker records the role-permission step for the newest release ``running`` needs."""
    raw = ctx.files.read("config", ROLE_MARK)
    try:
        return raw is not None and roles.is_current(raw.decode("ascii"), running)
    except ValueError:
        return False


def _has_marker(ctx):
    """Say whether a readable role-permission marker exists, whatever release it names."""
    raw = ctx.files.read("config", ROLE_MARK)
    try:
        return raw is not None and roles.parse(raw.decode("ascii")) is not None
    except ValueError:
        return False


def _mark_roles(ctx, running):
    """Record the step as done for ``running``; an unreadable tag leaves the marker absent, never a forward claim."""
    marker = roles.marker_for(running)
    if marker is None:
        ctx.progress("stalwart: the running release's tag cannot be read, so the role-permission marker is left "
                     "absent; the step runs again on the next deploy that reports its tag")
        return
    ctx.files.write("config", ROLE_MARK, marker + "\n", reread=True)


def _running_tag(ctx):
    """Return the tag the running container was rendered with, or ``None`` when the container is not there.

    The container is looked up in the app's own list first: inspecting a missing one would be a scope violation.
    """
    if MAIN not in ctx.docker.containers():
        return None
    labels = ((ctx.docker.inspect(MAIN) or {}).get("Config") or {}).get("Labels") or {}
    return labels.get(TAG_LABEL)


def _roles_due(ctx, crossing, *, unattended=False):
    """Say whether the role-permission start must run now.

    A crossing (an update from below 1.2.0 to 1.2.0 or later) always runs it. Otherwise it runs when the running
    release can be read, is 1.2.0 or later and the marker is absent or older than the newest release that added
    permissions, so an in-series update to such a release runs it again. A tag that cannot be read is never guessed
    at: the step waits for a deploy that reports its tag, rather than running blind and recording a false marker.

    ``unattended`` (a link reconcile, which also runs nightly) only runs the step when no marker exists, as before
    markers named a release. A marker that is present but older is not rerun there: an older StackHull wrote ``1.2``
    whichever 1.2.x it ran on, so on a 1.2.4 host that marker cannot tell a step that is due from one that already ran,
    and the step pauses the mail server for minutes. An update, ``cs redeploy stalwart`` or turning Exchange on runs it.
    """
    if crossing:
        return True
    running = _ver(_running_tag(ctx))
    if running is None:
        ctx.progress("stalwart: the running release's tag cannot be read; the role-permission step waits for the "
                     "next deploy that reports its tag")
        return False
    if running < roles.FIRST:
        return False  # still on 1.1.x: the update that crosses 1.2.0 runs post_update
    if _marked(ctx, running):
        return False
    if unattended and _has_marker(ctx):
        ctx.progress(f"stalwart: the role permissions were last migrated for an older release; the step for this "
                     f"release pauses the mail server, so a reconcile leaves it to the next update or `{RETRY}`")
        return False
    return True


def _now():
    return datetime.now(UTC).timestamp()


def _failure(ctx):
    """Return ``(epoch, attempts)`` of the last failed role step, or ``None``.

    An unreadable file, or one whose epoch is not a finite plausible time (``nan``, ``inf``, a clock far in the
    future), counts as none: a broken marker must not suppress the step for ever (fix round 1).
    """
    raw = ctx.files.read("config", ROLE_FAIL)
    try:
        at, n = (raw or b"").decode("ascii").split()
        at = float(at)
        if at != at or not -1e12 < at < 1e12:  # nan, inf, or a clock no host has: a damaged file
            return None
        return at, max(1, int(n))
    except ValueError:
        return None


def _wait_after(attempts):
    return min(BACKOFF_MAX, BACKOFF_FIRST * 2 ** max(0, attempts - 1))


def _backed_off(ctx):
    """Return the seconds a reconcile configure still waits before it retries a failed role step (0 when none)."""
    fail = _failure(ctx)
    if fail is None:
        return 0
    return int(min(BACKOFF_MAX, max(0, fail[0] + _wait_after(fail[1]) - _now())))


def _record_failure(ctx, reason):
    """L1/N4: remember the failure (bounded retry time) and write the distinct audit row; never a secret."""
    prev = _failure(ctx)
    n = (prev[1] if prev else 0) + 1
    ctx.files.write("config", ROLE_FAIL, f"{int(_now())} {n}\n", reread=True)
    ctx.activity.log(ROLE_FAIL_ROW, {"attempts": n, "retry_in": _wait_after(n), "reason": str(reason)[:800],
                                     "retry": RETRY})  # fmt: skip
    notify = getattr(ctx, "notify", None)
    if notify is not None:  # a notification when the daemon has sinks; the seam never raises
        notify("role_migration_failed", app="stalwart", attempts=str(n))


def _ensure_roles(ctx, zone, pw, *, crossing, backoff=False, unattended=False):
    """Run Stalwart once with the role-migration variable set when it is due, then record it (WP-348a).

    Nothing is asked of Stalwart afterwards but that it answers again. One attempt per run, never a loop. ``backoff``
    (a reconcile configure) skips the step while the last failure is younger than its bounded wait (L1): the helper
    pauses Stalwart for minutes. An operator-initiated run never sets it. The Exchange toggle does not force it: on a
    1.2.x host a missing marker already makes it due, and below 1.2.0 ``exchange`` refuses before this runs (the
    role step cannot succeed there). ``unattended`` (a reconcile configure) never reruns it over an older marker
    (``_roles_due``).
    """
    if getattr(ctx, "dry_run", False) or not _roles_due(ctx, crossing, unattended=unattended):
        return
    if backoff and (left := _backed_off(ctx)):
        ctx.progress(f"stalwart: the role-permission step failed recently; not retried for {left // 60 + 1} more "
                     f"minute(s) (`{RETRY}` retries it now)")
        return
    ctx.progress("stalwart: migrating the default role permissions with one start of the image (the app is paused)")
    try:
        try:
            with ctx.docker.helper({ROLE_ENV: "true"}, 8080, pause=MAIN, min_time=MIN_BOOTSTRAP) as http:
                _wait_ready(ctx, http)  # the migration runs at this start; nothing else is asked of it
        except (HookRevoked, ScopeError):
            raise
        except TimeoutError:
            raise LinkFailed(f"too little time left to migrate the role permissions; run `{RETRY}`") from None
        except LinkFailed:
            raise
        except Exception:  # the text of a daemon error is not kept
            raise LinkFailed(MANUAL_ROLES) from None
        try:  # L2: the helper is gone; the app must answer again, or the step is a visible failure
            _wait_ready(ctx, ctx.http)
        except LinkFailed:
            raise LinkFailed(f"Stalwart did not answer again after the role-permission step; check `cs logs stalwart` "
                             f"and run `{RETRY}`") from None
    except (HookRevoked, ScopeError):
        raise
    except LinkFailed as exc:
        _record_failure(ctx, exc)
        raise
    _mark_roles(ctx, _ver(_running_tag(ctx)))
    if _failure(ctx) is not None:
        ctx.files.write("config", ROLE_FAIL, "", reread=True)
    ctx.activity.log(ROLE_ROW, {"ran": True})


def post_update(ctx, previous):
    """After an applied update (never a rollback): run the 1.2 role-permission step when this update crossed 1.2.0."""
    if _generation(ctx) < 1 or getattr(ctx, "dry_run", False):
        return
    zone, pw = _zone(ctx), cv.stored(ctx, "admin_password")
    if not zone or pw is None:
        ctx.progress("stalwart: no mail domain or admin password yet; nothing to migrate")
        return
    before = _ver((previous or {}).get("main"))
    running = _ver(_running_tag(ctx))
    crossing = "main" in (previous or {}) and (before is None or before < roles.FIRST) and (
        running is None or running >= roles.FIRST)
    if not _roles_due(ctx, crossing):
        if running is not None:  # an unreadable tag already logged why the step waits
            ctx.progress("stalwart: the role permissions are already migrated; nothing to migrate")
        return
    _ensure_roles(ctx, zone, pw, crossing=crossing)


def _login(ctx, zone, pw):
    """Return the HTTP status of one Basic login as the Stackhull admin."""
    return ctx.http.get("/jmap/session", headers=cv.basic(f"{ADMIN_USER}@{zone}", pw)).status


def _wait_ready(ctx, http):
    try:
        http.wait_ready("/jmap/session", READY_WAIT)
    except (OSError, LookupError):
        raise LinkFailed("Stalwart did not start answering in time") from None


def _bootstrap(ctx, zone, pw):
    """Create the domain, ``cs-admin@<zone>`` and the managed configuration through a one-shot recovery admin.

    Return True when this setup created the mail domain (a fresh install); False for an existing store.

    The recovery password is random, lives in this function and the helper's environment only, and the helper is
    gone before the app starts again; a failure in between removes it too.
    """
    password, fresh = secrets.token_urlsafe(32), False
    env = {RECOVERY_ENV: f"{RECOVERY_USER}:{password}"}
    ctx.remember(password)
    ctx.progress("stalwart: first start: creating the Stackhull admin through a one-shot recovery container")
    try:
        # the helper stops the app (the store takes one writer) and starts it again, whatever happens here
        with ctx.docker.helper(env, 8080, pause=MAIN, min_time=MIN_BOOTSTRAP) as http:
            _wait_ready(ctx, http)
            c = StalwartJmap(JMAP_BASE, RECOVERY_USER, password, transport=_bridge(ctx, http))
            try:
                plan = c.ensure_domain(zone)
                c.ensure_account(ADMIN_USER, plan.ids[zone], pw, admin=True)
                _g1_plan(ctx, c, zone, True)
                if plan.changed:  # WP-348a: this setup made the domain, so it is a fresh install: Exchange on
                    c.set_exchange(True)
                    fresh = True
            except JmapError as exc:
                raise LinkFailed(f"the first-start setup of Stalwart failed ({exc})") from None
    except TimeoutError:
        raise LinkFailed("too little time left for the first-start setup; run the install again") from None
    _wait_ready(ctx, ctx.http)
    if _login(ctx, zone, pw) != 200:
        raise LinkFailed(f"{ADMIN_USER}@{zone} cannot log in after the first-start setup")
    if fresh:  # a new store starts with current roles: nothing to migrate
        _mark_roles(ctx, _ver(_running_tag(ctx)))
    return fresh


def _verify_g1(ctx, pw):
    zone = _zone(ctx)
    if not zone:
        return cv.unknown("no domain")
    r = ctx.http.get("/jmap/session", headers=cv.basic(f"{ADMIN_USER}@{zone}", pw))
    return cv.by_status(r.status, refused=(401,))


def _dkim_g1(ctx, zone, pw):
    """Return the zone file of ``zone`` (``{"zone_file": text}``) or a ``{"reason": keyword}``; ``dns.mail`` parses it."""
    if not zone or not all(c.isascii() and (c.isalnum() or c in "-.") for c in zone):
        return {"reason": "bad zone"}
    try:
        text = _client(ctx, zone, pw).dns_zone_file(zone)
    except JmapRefused:
        return {"reason": "http 401"}
    except JmapError:
        return {"reason": "request failed"}  # the text is not kept (it may quote a reply)
    return {"zone_file": text or ""}


def _running_version(ctx):
    """Return the running release's ``(major, minor, patch)``, or ``None`` when the tag cannot be read."""
    return _ver(_running_tag(ctx))


def _prereq(ctx):
    """Return ``(zone, pw)``, or raise the operator text when Exchange cannot be toggled here."""
    running = _running_version(ctx)
    if running is not None and running < roles.FIRST:
        raise LinkFailed("Stalwart 1.2 is needed for Exchange: run `cs update stalwart` first")
    zone, pw = _zone(ctx), cv.stored(ctx, "admin_password")
    if _generation(ctx) < 1:
        raise LinkFailed("Exchange needs Stalwart 1.x: upgrade Stalwart first (`cs stalwart upgrade`)")
    if not zone:
        raise LinkFailed("set the mail domain (Settings, domain) before turning Exchange on")
    if pw is None:
        raise LinkFailed("Stalwart has no admin password yet: run `cs redeploy stalwart` first")
    return zone, pw


def exchange(ctx, enable):
    """Turn Stalwart's Exchange (ActiveSync) service on or off (WP-348b); on needs current role permissions.

    On: the role step runs first when the marker says it never ran (a 1.2.x host: below that the toggle refuses before
    any helper boot). Then read ``x:Exchange`` (a forbidden read means the roles are old: nothing is written, the
    manual text is the answer), set the flag, restart (Stalwart binds it at start) and wait until it answers. Already
    in the asked state: nothing is written and nothing restarts.
    """
    enable = bool(enable)
    zone, pw = _prereq(ctx)
    if ctx.dry_run:
        ctx.progress(f"stalwart: would turn Exchange {'on' if enable else 'off'}")
        return
    if enable:
        _ensure_roles(ctx, zone, pw, crossing=False)
    c = _client(ctx, zone, pw)
    try:
        if enable and c.exchange_readable() is False:
            raise LinkFailed(MANUAL_ROLES)
        if c.exchange_state() is enable:
            ctx.progress(f"stalwart: Exchange is already {'on' if enable else 'off'}")
            return
        c.set_exchange(enable)
    except JmapRefused:
        raise LinkFailed(f"Stalwart refused {ADMIN_USER}@{zone}; check the admin password in Credentials") from None
    except JmapError as exc:
        raise LinkFailed(f"Stalwart's management API failed ({exc})") from None
    ctx.progress("stalwart: restarting so the Exchange change takes effect")
    ctx.docker.restart(MAIN)
    _wait_ready(ctx, ctx.http)
    ctx.activity.log("stalwart.exchange", {"enabled": enable})


def exchange_status(ctx):
    """Return what the toggle and the doctor show: the flag, the role marker, the last failure and Autodiscover.

    On a release before 1.2 it answers ``applicable: False`` (mirroring the doctor): there is no Exchange and no role
    step, and the retry advice would never work.
    """
    zone, pw = _zone(ctx), cv.stored(ctx, "admin_password")
    running = _running_version(ctx)
    out = {"enabled": None, "roles_current": _marked(ctx, running), "role_failure": None, "autodiscover": None,
           "applicable": running is None or running >= roles.FIRST}  # fmt: skip
    if not out["applicable"]:
        return out
    fail = _failure(ctx)
    if fail is not None:
        out["role_failure"] = {"attempts": fail[1], "retry_in": _backed_off(ctx)}
    if _generation(ctx) < 1 or not zone or pw is None:
        return out
    if MAIN not in ctx.docker.containers():  # nothing to ask: the same plain answer the toggle gives
        out["message"] = f"Stalwart's main container {MAIN} is missing: run `{RETRY}`"
        return out
    try:
        out["enabled"] = _client(ctx, zone, pw).exchange_state()
    except (JmapError, LookupError):  # stopped or restarting: no bridge address yet, so the state is unknown
        pass
    if out["enabled"]:
        try:
            out["autodiscover"] = ctx.http.get(AUTODISCOVER).status
        except (OSError, LookupError):  # mid-restart: unknown, never a failed status call or a hook.failed row
            out["autodiscover"] = "unreachable"
    return out
