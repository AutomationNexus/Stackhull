"""AdGuard Home hooks: the first-run wizard, DNS-over-TLS/QUIC on the Stackhull certificate, and the read-only adoption.

The wizard body (``web`` and ``dns`` as ``{ip, port}``, ``username``, ``password``) matches the
``InitialConfiguration`` schema of ``POST /control/install/configure`` in the pinned AdGuardHome v1.0.2's
``openapi/openapi.yaml`` (the same shape as v0.107.80's; WP-261f; ``language`` is optional, a 422 means the password is
too weak).

DoT and DoQ (WP-170, ADR-081): AdGuard terminates them itself on container port 853 (tcp and udp), with the
Stackhull certificate under ``/opt/certs/current/`` and ``server_name`` set to the app's own host
(``adguard.<domain>``, WP-357), so a client's ``<clientid>.adguard.<domain>`` SNI is its ClientID (the
default certificate carries that nested SAN, ``certs.store``). The TLS settings go through AdGuard's own API
(``GET /control/tls/status`` then ``POST /control/tls/configure``, AdGuardHome v0.107 openapi and
``internal/home/tls.go``); ``AdGuardHome.yaml`` is never edited while AdGuard runs (only read, to see whether a
Stackhull-owned setup needs releasing). Stackhull applies them only on ``domain`` exposure with the certificate mounted. It
takes over TLS that is off with no certificate of its own, on with Stackhull's files, or on with no certificate or key
at all (a setup that never served anything); a setup with its own certificate or key is foreign and never
overwritten. It never touches the access lists. A TLS failure is logged (``hook.adguard.tls``) for the doctor
instead of failing the job; only an AdGuard that does not come back after the renewal restart fails the step.
The web UI and DoH stay on port 3000 behind Traefik (``port_https`` 0).

DoH (WP-171): Traefik terminates TLS and hands DoH to AdGuard over plain HTTP on port 3000, which AdGuard only
answers when ``http.doh.insecure_enabled`` is true (404 otherwise; no API sets it). ``post_install`` sets it on a
fresh install, and ``configure`` applies it on the management path too (an adopted or migrated v1 gets it after a
redeploy) together with ``dns.trusted_proxies``, the Traefik subnets, so DoH clients keep their own addresses
instead of all looking like Traefik and sharing one login bucket. The yaml is only edited with AdGuard
stopped (it never reads a half-written config) and only when a value must change. ``configure`` logs
``hook.adguard.doh`` (``insecure_enabled`` and a live ``/dns-query`` probe), which the ``apps.adguard_doh`` doctor
reads: DoH answers 404 until it is enabled.

Fresh-install marker (WP-173, ADR-082 g): the wizard path of ``post_install`` logs ``hook.adguard.fresh``; the core
job ``adguard.dot_reconcile`` (``certs/adguard_dot.py``) then sets up the wildcard certificate, the consumer and
the 853 binds. Hooks cannot change settings or ports, so this hook only marks. The login path and ``adopt`` never
write it, so an adopted or migrated v1 is never touched.

LAN rewrites (WP-202, ``dns/lan.py``): ``dns_rewrites`` lists, adds or deletes rewrite pairs through
``GET /control/rewrite/list`` and ``POST /control/rewrite/add`` / ``/control/rewrite/delete`` (AdGuardHome
openapi, ``RewriteEntry``: ``domain``, ``answer`` and an optional ``enabled`` that defaults to true on add). The
core decides which pairs are Stackhull's (a ledger); this hook only carries them. Failures are reasons, never values.

WP-229: the same phase also carries the user rules (``rules_get`` / ``rules_set``, ``/control/filtering/status``
and ``/control/filtering/set_rules``); the scoped ``$dnsrewrite`` rules replace plain rewrites, which answered
remote clients too. The core owns the marked block; this hook writes the full list it is handed.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import (
    AdoptResult,
    HookRevoked,
    RenewResult,
    ScopeError,
)
from stackhull.links.formats import poll_until, yaml_dump, yaml_load
import stackhull.links.verify as cv

WEB_PORT = 3000
CONF = "AdGuardHome.yaml"
ENTER = "Enter current value"
CONTAINER = "cs-adguard"

# DoT/DoQ (WP-170): the doctor's ``apps.adguard_tls`` check reads the newest ``hook.adguard.tls`` row
TLS = "adguard.tls"
TLS_FAILED = "cs-tls.failed"
# WP-173 (ADR-082 g): written only on the wizard path of post_install; certs/adguard_dot.py reads it
FRESH = "adguard.fresh"
# the doctor's ``apps.adguard_doh`` check reads the newest ``hook.adguard.doh`` row (insecure_enabled + probe)
DOH = "adguard.doh"
DOH_PATH = "/dns-query"
# a minimal RFC 1035 query for example.com A (id 0, RD): a 200 proves AdGuard serves the plain-HTTP DoH endpoint
DOH_QUERY = (
    b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"  # header: id 0, RD, one question
    b"\x07example\x03com\x00\x00\x01\x00\x01"  # QNAME example.com, QTYPE A, QCLASS IN
)
CERTS = "/opt/certs"
CHAIN = f"{CERTS}/current/fullchain.pem"
KEY = f"{CERTS}/current/privkey.pem"
DOT_PORT = 853
DOQ_PORT = 853
# read-only fields of the status response; everything else is echoed back so a field Stackhull does not set is kept
STATUS_KEYS = frozenset({"valid_cert", "valid_chain", "valid_key", "valid_pair", "dns_names", "not_after",
                         "not_before", "subject", "issuer", "key_type", "warning_validation"})  # fmt: skip
LOGIN_WAIT = 120.0  # seconds AdGuard gets to serve its login again after a restart
UP_WAIT = 120.0  # seconds AdGuard gets to answer HTTP again after the renewal restart


class AmbiguousAdmin(RuntimeError):
    """Several users are listed and none is ``admin``: the owner of the stored password cannot be told apart."""


def _admin_name(ctx):
    """Return the user name the stored password belongs to.

    ``admin`` (the user StackHull's wizard answer creates) when ``AdGuardHome.yaml`` lists it or cannot be read; a v1
    install that kept its own admin has another name, and when exactly one user is listed that is the one whose
    password was recorded. Several users and no ``admin`` leave the owner unknown: guessing the first would break
    every hook login, so ``AmbiguousAdmin`` is raised and the caller skips instead. AdGuard logs in by name.
    """
    files = getattr(ctx, "files", None)  # a context without file access has no config to read
    try:
        raw = files.read("config", CONF) if files is not None else None
        conf = yaml_load(raw.decode("utf-8", "replace")) if raw else {}
    except ValueError:
        return "admin"
    if not isinstance(conf, dict):  # a hand-edited file that is a list or a scalar lists no users
        return "admin"
    users = conf.get("users")
    names = []
    for user in users if isinstance(users, list) else []:
        if isinstance(user, dict) and isinstance(user.get("name"), str) and user["name"]:
            names.append(user["name"])
    if not names or "admin" in names:
        return "admin"
    if len(names) > 1:
        raise AmbiguousAdmin(
            f"AdGuard lists {len(names)} users and none is named admin, so the owner of the stored password cannot "
            "be told apart; rename one of them admin or keep a single user"
        )
    return names[0]


def _login(ctx, *, wait=False):
    """Log in with the stored password as ``admin``, or as the config's own admin (the cookie stays in the run's jar)."""
    password = ctx.secrets.get("admin_password").reveal()
    ctx.remember(password)
    name = _admin_name(ctx)

    def attempt():
        try:
            return ctx.http.post(
                "/control/login", json={"name": name, "password": password}
            ).status
        except (HookRevoked, ScopeError):
            raise
        except OSError:
            return None  # not listening yet

    status = poll_until(lambda: (s if (s := attempt()) is not None and s < 500 else None),
                        timeout=LOGIN_WAIT) if wait else attempt()  # fmt: skip
    if status is None or status >= 400:
        raise RuntimeError(
            f"AdGuard's login returned {status if status is not None else 'no answer'}"
        )


def post_install(ctx):
    """Answer the first-run wizard as ``admin``; an already configured app must accept the stored password."""
    password = ctx.secrets.get("admin_password").reveal()
    ctx.remember(password)
    if (
        ctx.http.get("/control/install/get_addresses").status == 200
    ):  # the wizard is still open
        # in-container listen addresses AdGuard's wizard asks for; the host publishes nothing by default (ADR-018)
        any_ip = "0.0.0.0"  # nosec B104
        body = {"web": {"ip": any_ip, "port": WEB_PORT}, "dns": {"ip": any_ip, "port": 53},
                "username": "admin", "password": password}  # fmt: skip
        r = ctx.http.post("/control/install/configure", json=body)
        if r.status >= 400:
            raise RuntimeError(f"AdGuard's setup returned {r.status}")
        ctx.activity.log(FRESH, {"wizard": True})  # WP-173: only this path marks a fresh install
        _enable_plain_doh(ctx)
        return
    try:
        name = _admin_name(ctx)
    except AmbiguousAdmin as exc:  # never guess a name: that would break every hook login
        ctx.progress(f"adguard: {exc}; the existing login is not checked")
        return
    r = ctx.http.post("/control/login", json={"name": name, "password": password})
    if r.status >= 400:
        raise RuntimeError(
            "AdGuard is already configured with another admin: use Enter current value, "
            "or remove the app with its config and reinstall"
        )


def _subnets(ctx):
    """Return the subnets hooks trust as Traefik's (``SettingsView.subnets``); empty when the context has none."""
    return tuple(getattr(getattr(ctx, "settings", None), "subnets", ()) or ())


def _doh_config(conf, subnets):
    """Turn on plain-HTTP DoH and add ``subnets`` to ``dns.trusted_proxies``; return whether the config changed.

    The operator's own ``trusted_proxies`` entries are kept where they are and ours are appended in order (never
    removed, never reordered), so a hand-managed list survives. Nothing is created when there is nothing to add.
    """
    http = conf.get("http")
    if not isinstance(http, dict):
        http = conf["http"] = {}
    doh = http.get("doh")
    if not isinstance(doh, dict):
        doh = http["doh"] = {}
    changed = False
    if doh.get("insecure_enabled") is not True:
        doh["insecure_enabled"] = True
        changed = True
    dns = conf.get("dns")
    have = []
    if isinstance(dns, dict):
        current = dns.get("trusted_proxies")
        have = [str(x) for x in current] if isinstance(current, list) else []
    merged = list(dict.fromkeys([*have, *subnets]))  # keep the operator's entries, add Traefik's in order
    if merged and merged != have:
        if not isinstance(dns, dict):
            dns = conf["dns"] = {}
        dns["trusted_proxies"] = merged
        changed = True
    return changed


def _doh_on(conf):
    """Return ``http.doh.insecure_enabled`` as a bool (a malformed or missing block reads as off)."""
    http = conf.get("http") if isinstance(conf.get("http"), dict) else {}
    doh = http.get("doh") if isinstance(http.get("doh"), dict) else {}
    return doh.get("insecure_enabled") is True


def _load_conf(raw, *, wizard=False):
    """Parse and validate ``AdGuardHome.yaml``; raise when it is missing, empty or not a mapping."""
    conf = yaml_load(raw.decode("utf-8", "replace")) if raw else None
    if not isinstance(conf, dict) or not conf:
        where = " after the setup wizard" if wizard else ""
        raise RuntimeError(f"AdGuard's {CONF} is missing or empty{where}")
    return conf


def _write_conf(ctx, conf, *, running):
    """Write the edited yaml with AdGuard stopped (it never reads a half-written config); start it again if it ran."""
    if running:
        ctx.docker.stop(CONTAINER)
    try:
        ctx.files.write("config", CONF, yaml_dump(conf))
    finally:
        if running:
            ctx.docker.start(CONTAINER)  # a failed write must not leave the LAN's DNS stopped
    if running:
        _wait_up(ctx)


def _enable_plain_doh(ctx):
    """Set ``http.doh.insecure_enabled`` and ``dns.trusted_proxies`` after the wizard: stop, edit, start, wait."""
    conf = _load_conf(ctx.files.read("config", CONF), wizard=True)
    if not _doh_config(conf, _subnets(ctx)):
        return
    _write_conf(ctx, conf, running=True)
    ctx.progress("adguard: plain-HTTP DoH enabled for Traefik (http.doh.insecure_enabled) and Traefik trusted "
                 "for client addresses (dns.trusted_proxies)")


def _doh_probe(ctx):
    """Send one DNS query to ``/dns-query``; return ``(answered, status)`` (``status`` None when it did not answer)."""
    try:
        r = ctx.http.post(DOH_PATH, data=DOH_QUERY,
                          headers={"Content-Type": "application/dns-message"}, auth=True)  # fmt: skip
    except (HookRevoked, ScopeError):
        raise
    except Exception:  # refused, reset or a timeout: DoH did not answer
        return False, None
    return r.status == 200, r.status


def _doh(ctx):
    """Apply the DoH/trusted-proxy settings and probe DoH; return the ``hook.adguard.doh`` state.

    A write stops AdGuard first and re-reads the yaml on the stopped container, so a settings save made in
    the UI between the first read and the stop is not overwritten; the config is recomputed on that fresh
    read and the container is started again even when the write fails.
    """
    running = bool(((ctx.docker.inspect(CONTAINER) or {}).get("State") or {}).get("Running"))
    conf = _load_conf(ctx.files.read("config", CONF))
    changed = _doh_config(conf, _subnets(ctx))
    if changed and running:
        ctx.docker.stop(CONTAINER)
        try:
            conf = _load_conf(ctx.files.read("config", CONF))  # re-read after the stop: a UI save may have landed
            if _doh_config(conf, _subnets(ctx)):
                ctx.files.write("config", CONF, yaml_dump(conf))
        finally:
            ctx.docker.start(CONTAINER)  # a failed read or write must not leave the LAN's DNS stopped
        _wait_up(ctx)
    elif changed:
        _write_conf(ctx, conf, running=False)
    answers, status = _doh_probe(ctx) if running else (None, None)
    return {"insecure_enabled": _doh_on(conf), "doh_answers": answers, "probe_status": status}


def _doh_logged(ctx):
    """Run ``_doh`` on a ``domain`` app and log ``hook.adguard.doh``; a failure is recorded, never raised."""
    if getattr(getattr(ctx, "app", None), "exposure", None) != "domain":
        return
    try:
        detail = _doh(ctx)
    except (HookRevoked, ScopeError):
        raise
    except Exception as exc:  # DNS on 53 and DoT/DoQ matter more than this setting
        error = ctx.scrub(str(exc))
        ctx.progress(f"adguard: the DoH setting was not applied: {error}")
        try:
            ctx.activity.log(DOH, {"insecure_enabled": None, "error": error})
        except (HookRevoked, ScopeError):
            raise
        except Exception as again:  # nothing else to report it through
            ctx.progress(f"adguard: the DoH state could not be recorded: {again}")
        return
    ctx.activity.log(DOH, detail)


def configure(ctx):
    """Apply plain-HTTP DoH and Traefik trust, then DoT/DoQ on the Stackhull certificate (WP-170)."""
    _doh_logged(ctx)
    _tls_logged(ctx)


def on_cert_renew(ctx, cert):
    """Restart AdGuard so it reads the renewed ``current/`` files, then re-apply and check the TLS settings.

    The restart moves ``StartedAt`` past the ``current`` flip, so the daily safety net does not repair it
    again. An AdGuard that does not answer HTTP again within ``UP_WAIT`` fails the step (the swap reports it);
    a TLS failure after that is only logged for the doctor, like in ``configure``.
    """
    if not ((ctx.docker.inspect(CONTAINER) or {}).get("State") or {}).get("Running"):
        return RenewResult(restarted=False)  # an operator-stopped adguard stays stopped
    res = ctx.docker.restart(CONTAINER)
    _wait_up(ctx)
    _tls_logged(ctx, wait=True)
    return RenewResult(True, res.started_before, res.started_after)


def _wait_up(ctx):
    """Wait for AdGuard's web server (any answer below 500, no login); raise when it does not come back."""

    def answer():
        try:
            s = ctx.http.get("/").status
        except (HookRevoked, ScopeError):
            raise
        except Exception:  # refused, reset or no bridge address yet: not up
            return None
        return s if s < 500 else None

    if poll_until(answer, timeout=UP_WAIT) is None:
        raise RuntimeError(
            f"AdGuard did not answer HTTP within {int(UP_WAIT)}s of the restart"
        )


def _certs_mounted(ctx):
    mounts = (ctx.docker.inspect(CONTAINER) or {}).get("Mounts") or []
    return any(m.get("Destination") == CERTS for m in mounts)


def _cs_path(path):
    """Whether ``path`` is a plain path under ``/opt/certs/`` (no ``.``/``..``/empty segment can climb out)."""
    path = str(path or "")
    if not path.startswith(f"{CERTS}/"):
        return False
    return all(
        part not in ("", ".", "..") for part in path[len(CERTS) + 1 :].split("/")
    )


def _owner(tls):
    """Who owns AdGuard's TLS settings (a status answer or the yaml ``tls`` block): ``cs``, ``none`` or ``foreign``.

    ``foreign``: a certificate or key of its own, enabled or not (a path outside ``/opt/certs/``, a pasted PEM, or
    a saved key). ``none``: switched on with no certificate and no key at all, a setup that never served anything,
    which Stackhull takes over (a v1 shape: on, a server name, 443/853/853, every certificate field empty). ``cs``: off
    with nothing of its own, or on with Stackhull's files.
    """
    cert, key = tls.get("certificate_path"), tls.get("private_key_path")
    own_cert = bool(tls.get("certificate_chain")) or (bool(cert) and not _cs_path(cert))
    own_key = (
        bool(tls.get("private_key"))
        or bool(tls.get("private_key_saved"))
        or (bool(key) and not _cs_path(key))
    )
    if own_cert or own_key:
        return "foreign"
    if tls.get("enabled") and not cert:
        return "none"
    return "cs"


def _cs_enabled(tls):
    """Whether TLS is on with Stackhull's own files (what needs releasing once the certificate is unmounted)."""
    return (
        bool(tls.get("enabled"))
        and _owner(tls) == "cs"
        and _cs_path(tls.get("certificate_path"))
    )


def _client_parent(ctx):
    """Return the name clients put one label in front of (``<clientid>.<parent>``).

    The app's own host when it is exactly one label under the zone (``adguard.example.com``); the zone
    apex otherwise (a host override outside the zone, or a hook context that does not carry the host).
    """
    domain = str(ctx.settings.domain or "")
    host = str(getattr(ctx.app, "host", "") or "")
    if domain and host.endswith("." + domain) and host.count(".") == domain.count(".") + 1:
        return host
    return domain


def _want(parent):
    return {"enabled": True, "server_name": parent, "force_https": False, "port_https": 0,
            "port_dns_over_tls": DOT_PORT, "port_dns_over_quic": DOQ_PORT,
            "certificate_path": CHAIN, "private_key_path": KEY,
            "certificate_chain": "", "private_key": "", "private_key_saved": False}  # fmt: skip


# released: off, and no certificate fields left, so AdGuard's load (run even for a disabled config) has nothing
# to read and the configure applies
RELEASED = {"enabled": False, "certificate_path": "", "private_key_path": "", "certificate_chain": "",
            "private_key": "", "private_key_saved": False}  # fmt: skip

# compared to decide whether a POST is needed; the pasted-data fields are never echoed as set
COMPARED = ("enabled", "server_name", "force_https", "port_https", "port_dns_over_tls", "port_dns_over_quic",
            "certificate_path", "private_key_path")  # fmt: skip


def _status(ctx):
    r = ctx.http.get("/control/tls/status")
    if r.status != 200:
        raise RuntimeError(f"AdGuard's TLS status returned {r.status}")
    cur = r.json()
    if not isinstance(cur, dict):
        raise RuntimeError("AdGuard's TLS status is not an object")
    return cur


def _post(ctx, body):
    r = ctx.http.post("/control/tls/configure", json=body)
    if r.status >= 400:
        text = ctx.scrub(r.body[:200].decode("utf-8", "replace"))
        raise RuntimeError(f"AdGuard's TLS configure returned {r.status}: {text}")
    got = r.json() if r.body else {}
    return got if isinstance(got, dict) else {}


def _merge(cur, want):
    """GET, then merge: every non-status field AdGuard returned is kept, Stackhull's own fields win."""
    body = {k: v for k, v in cur.items() if k not in STATUS_KEYS}
    body.update(want)
    return body


def _yaml_tls(ctx):
    """Return the ``tls`` block of the stored ``AdGuardHome.yaml`` (read only), or ``{}``."""
    raw = ctx.files.read("config", CONF)
    conf = (yaml_load(raw.decode("utf-8", "replace")) if raw else {}) or {}
    tls = conf.get("tls") if isinstance(conf, dict) else None
    return tls if isinstance(tls, dict) else {}


def _release(ctx):
    """Switch a Stackhull-owned TLS setup off once the certificate is unmounted; None when there is nothing to do.

    Decided from the stored yaml first, so an adguard that is no certificate consumer (an adopted v1 whose
    password may not be recorded yet) is never logged into.
    """
    if not _cs_enabled(_yaml_tls(ctx)):
        return None
    try:
        _login(ctx)
        cur = _status(ctx)
        if not _cs_enabled(cur):
            return None
        _post(ctx, _merge(cur, RELEASED))
        after = _status(
            ctx
        )  # the configure answer echoes the request even when nothing was applied
        if after.get("enabled") or after.get("certificate_path"):
            raise RuntimeError(
                "AdGuard did not apply the change (TLS is still on with the unmounted files)"
            )
    except (HookRevoked, ScopeError):
        raise
    except Exception as exc:
        raise ReleaseFailed(f"switching DoT/DoQ off failed: {exc}") from exc
    ctx.progress("adguard: the certificate is no longer mounted, so DoT/DoQ are off")
    return {"ok": True, "enabled": False}


def _tls(ctx, *, wait=False):
    """Apply the TLS settings; return the activity detail (None when there is nothing to do or report)."""
    if not _certs_mounted(ctx):
        return _release(ctx)
    domain = ctx.settings.domain
    if ctx.app.exposure != "domain" or not domain:
        return None
    parent = _client_parent(ctx)
    _login(ctx, wait=wait)
    cur = _status(ctx)
    owner = _owner(cur)
    if owner == "foreign":
        raise ForeignTLS(f"AdGuard already serves TLS with its own certificate or key (server name "
                         f"{cur.get('server_name') or 'unset'}); Stackhull leaves it as it is")  # fmt: skip
    if owner == "none":
        ctx.progress("adguard: TLS had no certificate; Stackhull now provides it")
    want = _want(parent)
    status = cur
    if any(cur.get(k) != want[k] for k in COMPARED) or not cur.get("valid_pair"):
        status = _post(ctx, _merge(cur, want))
    if not status.get("valid_pair"):
        why = status.get("warning_validation") or "the certificate or key did not load"
        raise RuntimeError(f"AdGuard did not accept {CHAIN}: {why}")
    names = [str(n) for n in status.get("dns_names") or []]
    clientid_names = f"*.{parent}" in names
    if not clientid_names and parent != str(domain):
        # The mounted certificate predates the nested SAN (an upgrade awaiting its reissue, WP-357): keep the
        # old apex server name so existing <clientid>.<domain> clients keep working; on_cert_renew switches to
        # the app host once the reissued certificate carries *.<host>. Transitional, never a setting.
        flat = _want(str(domain))
        if any(status.get(k) != flat[k] for k in COMPARED):
            status = _post(ctx, _merge(status, flat))
            if not status.get("valid_pair"):
                why = status.get("warning_validation") or "the certificate or key did not load"
                raise RuntimeError(f"AdGuard did not accept {CHAIN}: {why}")
        ctx.progress(f"adguard: the certificate does not cover *.{parent} yet, so it serves the old "
                     f"<clientid>.{domain} naming until the certificate reissues")  # fmt: skip
    elif not clientid_names:
        ctx.progress(f"adguard: the certificate does not cover *.{parent}, so <clientid>.{parent} fails on clients; "
                     "turn on the wildcard certificate")  # fmt: skip
    detail = {"ok": True, "enabled": True, "server_name": parent, "not_after": status.get("not_after"),
              "clientid_names": clientid_names}  # fmt: skip
    if owner == "none":
        detail["took_over"] = True
    return detail


class ForeignTLS(RuntimeError):
    """AdGuard's TLS has its own certificate or key: reported as a warning, never overwritten."""


class ReleaseFailed(RuntimeError):
    """A Stackhull-owned TLS setup could not be switched off after the certificate was unmounted."""


def _tls_logged(ctx, *, wait=False):
    """Run ``_tls``; a failure is logged and recorded for the doctor, never raised (the Plex pattern).

    ``HookRevoked`` and ``ScopeError`` (a hook bug, already audited) are re-raised, not turned into a marker.
    """
    try:
        detail = _tls(ctx, wait=wait)
    except (HookRevoked, ScopeError):
        raise
    except Exception as exc:  # DNS on 53 and DoH matter more than DoT/DoQ
        foreign = isinstance(exc, ForeignTLS)
        error = ctx.scrub(str(exc))
        msg = f"DoT/DoQ were not set: {error}"
        ctx.progress(
            f"adguard: {msg}" + ("" if foreign else "; the next configure retries")
        )
        try:
            row = {"ok": False, "foreign": foreign, "error": error}
            if isinstance(exc, ReleaseFailed):
                row["release"] = True
            ctx.activity.log(TLS, row)
            ctx.files.write("config", TLS_FAILED, ctx.scrub(msg))
        except (HookRevoked, ScopeError):
            raise
        except Exception as again:  # nothing else to report it through
            ctx.progress(f"adguard: the failure could not be recorded: {again}")
        return
    if detail is None:
        return
    if ctx.files.read("config", TLS_FAILED) is not None:
        ctx.files.remove("config", TLS_FAILED)
    ctx.activity.log(TLS, detail)


def adopt(ctx, v1):
    """Read-only: the web UI must already be on 3000; the v1 admin is kept; a v1 TLS setup is noted, never changed."""
    raw = ctx.files.read("config", CONF)
    conf = (yaml_load(raw.decode("utf-8", "replace")) if raw else {}) or {}
    http = conf.get("http") or {} if isinstance(conf, dict) else {}
    address = http.get("address") if isinstance(http, dict) else None
    port = str(address).rpartition(":")[2] if address else ""
    if port.isdigit() and int(port) != WEB_PORT:
        raise RuntimeError(
            f"AdGuard's web UI is on port {port}; set it to 3000 in AdGuard first"
        )
    checklist = [f"AdGuard: the v1 admin is kept; record its password with {ENTER}"]
    ctx.secrets.kept("admin_password")  # WP-190: a generated value is not AdGuard's login
    tls = conf.get("tls") if isinstance(conf, dict) else None
    if isinstance(tls, dict) and _owner(tls) == "foreign":
        checklist.append("AdGuard: v1 already serves TLS with its own certificate, so Stackhull leaves it; "
                         "to use the Stackhull certificate for DoT/DoQ, turn encryption off in AdGuard and redeploy")  # fmt: skip
    return AdoptResult(checklist=checklist)


def verify_credentials(ctx):
    """One ``/control/login`` as ``admin`` (WP-192); an open first-run wizard checks nothing.

    Only when ``AdGuardHome.yaml``'s ``users`` list has ``admin`` (the user Stackhull's wizard answer creates): a v1
    install kept its own admin, so another name is not checked (no request).
    """

    def run():
        pw = cv.stored(ctx, "admin_password")
        if pw is None:
            return {}
        raw = ctx.files.read("config", CONF)
        conf = yaml_load(raw.decode("utf-8", "replace")) if raw else None
        users = conf.get("users") if isinstance(conf, dict) else None
        names = {u.get("name") for u in users if isinstance(u, dict)} if isinstance(users, list) else set()
        if "admin" not in names:
            return {"admin_password": cv.unknown("admin user differs" if names else "no users in config")}
        if ctx.http.get("/control/install/get_addresses").status == 200:
            return {"admin_password": cv.unknown("setup wizard open")}
        r = ctx.http.post("/control/login", json={"name": "admin", "password": pw}, auth=True)
        return {"admin_password": cv.by_status(r.status, refused=(401, 403))}

    return cv.guard(("admin_password",), run)


REWRITE_ACTIONS = ("list", "add", "delete")
RULE_ACTIONS = ("rules_get", "rules_set")


def _user_rules(ctx, action, lines):
    """Read or replace AdGuard's user rules (WP-229).

    ``rules_get`` returns ``{"rules": [...]}`` (AdGuard's user rules, ``/control/filtering/status``
    ``user_rules``); ``rules_set`` replaces them all with ``lines`` (``/control/filtering/set_rules``) and returns
    ``{"ok": True}``. The core swaps only its marked block, so every other rule is written back unchanged.
    """
    try:
        if action == "rules_get":
            r = ctx.http.get("/control/filtering/status")
            if r.status != 200:
                return {"reason": f"http {r.status}"}
            body = r.json()
            rules = body.get("user_rules") if isinstance(body, dict) else None
            rules = [] if rules is None else rules
            if not isinstance(rules, list) or not all(isinstance(x, str) for x in rules):
                return {"reason": "unexpected shape"}
            return {"rules": rules}
        if not isinstance(lines, list) or not all(isinstance(x, str) for x in lines):
            return {"reason": "bad rules"}
        r = ctx.http.post("/control/filtering/set_rules", json={"rules": lines})
        return {"ok": True} if r.status == 200 else {"reason": f"http {r.status}"}
    except (HookRevoked, ScopeError):
        raise
    except Exception:
        return {"reason": "request failed"}


def _rewrite_pairs(pairs):
    out = []
    for p in pairs or []:
        if not (isinstance(p, (list, tuple)) and len(p) == 2 and all(isinstance(x, str) and x for x in p)):
            raise ValueError("bad pair")
        out.append((p[0], p[1]))
    return out


def dns_rewrites(ctx, action, pairs):
    """List, add or delete AdGuard rewrites (WP-202); ``pairs`` are ``[domain, answer]`` lists.

    ``list`` returns ``{"rewrites": [[domain, answer], ...]}`` (every entry, enabled or not); ``add``/``delete``
    return ``{"done": [[domain, answer], ...]}`` with a ``reason`` for the first failure. Any failure before a
    request is ``{"reason": <keyword>}``.
    """
    if action not in REWRITE_ACTIONS + RULE_ACTIONS:
        return {"reason": "bad action"}
    if action in RULE_ACTIONS:
        try:
            _login(ctx)
        except (HookRevoked, ScopeError):
            raise
        except AmbiguousAdmin as exc:  # never guess a name: that would break every hook login
            ctx.progress(f"adguard: {exc}; the rule sync is skipped until the config names a single admin")
            return {"reason": "admin user ambiguous"}
        except Exception:  # the error text is not kept
            return {"reason": "login failed"}
        return _user_rules(ctx, action, pairs)
    try:
        todo = _rewrite_pairs(pairs)
    except ValueError:
        return {"reason": "bad pairs"}
    try:
        _login(ctx)
    except (HookRevoked, ScopeError):
        raise
    except AmbiguousAdmin as exc:  # never guess a name: that would break every hook login
        ctx.progress(f"adguard: {exc}; the rewrite sync is skipped until the config names a single admin")
        return {"reason": "admin user ambiguous"}
    except Exception:  # the error text is not kept
        return {"reason": "login failed"}
    if action == "list":
        try:
            r = ctx.http.get("/control/rewrite/list")
            if r.status != 200:
                return {"reason": f"http {r.status}"}
            body = r.json()
        except (HookRevoked, ScopeError):
            raise
        except Exception:
            return {"reason": "request failed"}
        if not isinstance(body, list) or not all(isinstance(e, dict) for e in body):
            return {"reason": "unexpected shape"}
        rows = [[e.get("domain"), e.get("answer")] for e in body]
        if not all(isinstance(d, str) and isinstance(a, str) for d, a in rows):
            return {"reason": "unexpected shape"}
        return {"rewrites": rows}
    done, reason = [], None
    for domain, answer in todo:
        entry = {"domain": domain, "answer": answer}
        if action == "add":
            entry["enabled"] = True
        try:
            r = ctx.http.post(f"/control/rewrite/{action}", json=entry)
            status = r.status
        except (HookRevoked, ScopeError):
            raise
        except Exception:
            status = None
        if status == 200:
            done.append([domain, answer])
        elif reason is None:
            reason = "request failed" if status is None else f"http {status}"
    out = {"done": done}
    if reason:
        out["reason"] = reason
    return out
