"""Per-app v1 config readers, the GET-only app client and the offline qbit check (WP-16 part b1).

Notes
-----
Strictly read-only (RISKS R14): files go through ``read_file``, SQLite only through
``private_copy`` (the live file is never opened), and app APIs through ``ProbeClient``, which
can only ``GET``. A key is a ``Secret`` held just long enough to use (S1): the report gets
``present | missing | unreadable`` and never a value. ``config.js`` is parsed statically and never
executed. qBittorrent is never logged in to: its credential candidates are checked offline.
"""

from __future__ import annotations

import base64
import configparser
import hashlib
import hmac
import json
import re
import sqlite3
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from stackhull.apps.prowlarr import hooks as prowlarr_hooks
from stackhull.core.auth import argon2id_verify
from stackhull.core.secrets import Secret
from stackhull.links.markers import NAMES, is_ours_name, strip_suffix, with_suffix
from stackhull.migrate.readonly import private_copy, read_file
from stackhull.migrate.v1_names import V1_PROJECT

PRESENT, MISSING, UNREADABLE = "present", "missing", "unreadable"
DATA_PREFIX = "/homeserver/data"
ADGUARD_PORT = 3000
ARR_API = {"sonarr": "v3", "radarr": "v3", "whisparr": "v3", "prowlarr": "v1"}
PORTS = {"sonarr": 8989, "radarr": 7878, "whisparr": 6969, "prowlarr": 9696, "plex": 32400}
_STR = r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"""
_JS_KEYS = ("apiKey", "dataDirs", "linkDirs", "torrentDir", "outputDir", "torrentClients")
QBIT_CONF = ("qBittorrent/qBittorrent.conf", "qBittorrent.conf")
_PLEX_PREFS = ("Library/Application Support/Plex Media Server/Preferences.xml", "Preferences.xml")
_ALLOWED_KEYS = frozenset({
    "id", "name", "implementation", "path", "fields", "MediaContainer", "Directory", "Location", "title",
})  # fmt: skip
_ALLOWED_FIELDS = frozenset({"host", "port", "url", "baseUrl", "prowlarrUrl"})
_SQL = {
    "DownloadClients": "SELECT Name, Implementation, Settings FROM DownloadClients",
    "Notifications": "SELECT Name, Implementation, Settings FROM Notifications",
    "Applications": "SELECT Name, Implementation, Settings FROM Applications",
    "IndexerProxies": "SELECT Name, Implementation, Settings FROM IndexerProxies",
    "RootFolders": "SELECT Path FROM RootFolders",
}  # fmt: skip
_ENDPOINTS = {  # kind -> (API path, table)
    "download_clients": ("downloadclient", "DownloadClients"),
    "notifications": ("notification", "Notifications"),
    "applications": ("applications", "Applications"),
    "indexer_proxies": ("indexerProxy", "IndexerProxies"),  # step 8's prowlarr link takes v1's FlareSolverr over (WP-139)
    "root_folders": ("rootfolder", "RootFolders"),
}  # fmt: skip
_PROWLARR_ONLY = ("applications", "indexer_proxies")
# autobrr's api_key(name, key) is assumed until WP-28; a predecessor host names its key under an earlier spelling.
_AUTOBRR = (f"SELECT name, key FROM api_key WHERE name IN ({','.join('?' * len(NAMES))})",  # nosec B608 - only ? marks
            "autobrr.db")


class ProbeError(Exception):
    """An app API call failed; the message never holds a key."""


# ---------------------------------------------------------------- reading files and copies

def find_path(dirs: Sequence[Path], names: Sequence[str]) -> Path | None:
    """Return the first existing file named in ``names`` under ``dirs``."""
    for d in dirs:
        for n in names:
            if (Path(d) / n).exists() or (Path(d) / n).is_symlink():
                return Path(d) / n
    return None


def read_text(dirs: Sequence[Path], names: Sequence[str]) -> str | None:
    """Return the first matching file's text, or ``None`` when absent or unreadable."""
    path = find_path(dirs, names)
    try:
        return read_file(path).decode("utf-8", "replace") if path else None
    except OSError:
        return None


def query(dirs: Sequence[Path], name: str | Sequence[str], tmp: Path, sql: str, args: tuple = ()) -> list[tuple] | None:
    """Run a read-only query on a private copy of ``name`` (or the first of several); ``None`` when unreadable."""
    src = find_path(dirs, (name,) if isinstance(name, str) else name)
    copy = private_copy(src, tmp) if src else None
    if copy is None:
        return None
    try:
        conn = sqlite3.connect(str(copy))
    except sqlite3.Error:
        return None
    try:
        return conn.execute(sql, args).fetchall()
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def _dig(doc: Any, path: str) -> Any:
    for part in path.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def _rx(pattern: str) -> Callable[[str], str | None]:
    return lambda t: (m.group(1) if (m := re.search(pattern, t)) else None)


def _ini(text: str) -> str | None:
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    return cp.get("General", "api_key", fallback=None)


def _js_key(text: str) -> str | None:
    parsed = parse_config_js(text)
    return parsed["values"].get("apiKey") if parsed else None


_FILE_KEYS: dict[str, tuple[tuple[str, ...], Callable[[str], Any]]] = {
    **{a: (("config.xml",), _rx(r"<ApiKey>([^<]*)</ApiKey>")) for a in ARR_API},
    "bazarr": (("config/config.yaml", "config.yaml"), lambda t: _dig(yaml.safe_load(t), "auth.apikey")),
    "jackett": (("Jackett/ServerConfig.json", "ServerConfig.json"), lambda t: json.loads(t).get("APIKey")),
    "tautulli": (("config.ini",), _ini),
    "crossseed": (("config.js",), _js_key),
    "seerr": (("settings.json",), lambda t: _dig(json.loads(t), "main.apiKey")),
    "plex": (_PLEX_PREFS, _rx(r'PlexOnlineToken="([^"]*)"')),
    "qbittorrent": (QBIT_CONF, _rx(r"^WebUI\\Password_PBKDF2=(.+)$".replace("^", "(?m)^", 1))),
}  # fmt: skip
KEY_APPS = frozenset(_FILE_KEYS) | {"autobrr"}


def read_key(app: str, dirs: Sequence[Path], tmp: Path) -> tuple[str, Secret | None]:
    """Read the app's LINKS section 3 key: ``(present | missing | unreadable, Secret or None)``."""
    try:
        if app == "autobrr":
            sql, db = _AUTOBRR
            rows = query(dirs, db, tmp, sql, NAMES)
            if rows is None:
                return UNREADABLE, None
            found = {str(name): key for name, key in rows}
            raw = next((found[name] for name in NAMES if name in found and found[name] is not None), None)
        else:
            names, fn = _FILE_KEYS[app]
            text = read_text(dirs, names)
            if text is None:
                return UNREADABLE, None
            raw = fn(text)
    except (ValueError, TypeError, AttributeError, yaml.YAMLError, configparser.Error):
        return UNREADABLE, None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    if raw is None:
        return MISSING, None
    if not isinstance(raw, str):
        return UNREADABLE, None  # a stored value of another type is not a key this reader can trust
    val = raw.strip()
    return (PRESENT, Secret(f"{app}.api_key", val)) if val else (MISSING, None)


# ---------------------------------------------------------------- crossseed config.js (static)


def _lit(token: str) -> str:
    return json.loads(token) if token.startswith('"') else token[1:-1]


def parse_config_js(text: str) -> dict[str, Any] | None:
    """Read the known string and array literals of ``module.exports = {...}``; never executes it.

    ``None`` when the file is not that shape. Keys whose value is not a plain literal (an env
    lookup, a template with ``${``) are listed under ``unparsed``.
    """
    bare = re.sub(_STR + r"|//[^\n]*|/\*.*?\*/", lambda m: m.group(1) or "", text, flags=re.S)
    if not re.search(r"module\.exports\s*=\s*\{", bare) or bare.count("{") != bare.count("}"):
        return None
    values: dict[str, Any] = {}
    unparsed = []
    for key in _JS_KEYS:
        m = re.search(rf"\b{key}\s*:\s*(\[[^\]]*\]|{_STR})", bare, re.S)
        if not m:
            if re.search(rf"\b{key}\s*:", bare):
                unparsed.append(key)
            continue
        raw = m.group(1)
        try:
            lits = re.findall(_STR, raw)
            if any("${" in t for t in lits):
                raise ValueError(key)
            values[key] = [_lit(t) for t in lits] if raw.startswith("[") else _lit(raw)
        except ValueError:
            unparsed.append(key)
    return {"values": values, "unparsed": unparsed}


def file_info(path: Path | None, parse: Callable[[str], Any] | None = None) -> dict[str, Any]:
    """Whether a file exists and parses, plus its sha256 (never its content)."""
    try:
        raw = read_file(path) if path else None
    except OSError:
        raw = None
    if raw is None:
        return {"exists": False, "parses": None, "sha256": None}
    ok = None if parse is None else parse(raw.decode("utf-8", "replace")) is not None
    return {"exists": True, "parses": ok, "sha256": hashlib.sha256(raw).hexdigest()}


# ---------------------------------------------------------------- the app API client (GET only)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a followed redirect would carry the key header to wherever it points


# No environment proxy (it would receive the key header) and no redirects.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def urllib_get(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
    """Send one direct ``GET`` (plain HTTP only, no proxy, no redirect) and return the status and body."""
    if not url.startswith("http://"):
        raise ProbeError("only http targets are probed")
    req = urllib.request.Request(url, headers=dict(headers), method="GET")  # noqa: S310
    try:
        with _OPENER.open(req, timeout=timeout) as resp:  # nosec B310
            return resp.status, resp.read(5 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except (OSError, ValueError):
        raise ProbeError("request failed") from None


def _strip_userinfo(value: Any) -> Any:
    if isinstance(value, str) and "@" in value and "://" in value:
        u = urlsplit(value)
        return value.replace(u.netloc, u.netloc.rpartition("@")[2], 1)
    return value


def _allow(obj: Any) -> Any:
    """Keep only allowlisted fields; ``password``, ``apiKey`` and the like never pass."""
    if isinstance(obj, list):
        return [_allow(x) for x in obj]
    if not isinstance(obj, dict):
        return obj
    out = {k: _allow(v) for k, v in obj.items() if k in _ALLOWED_KEYS and k != "fields"}
    if isinstance(obj.get("fields"), list):
        out["fields"] = [
            {"name": f["name"], "value": _strip_userinfo(f.get("value"))}
            for f in obj["fields"] if isinstance(f, dict) and f.get("name") in _ALLOWED_FIELDS
        ]  # fmt: skip
    return out


class ProbeClient:
    """A ``get`` method and nothing else. Keys travel in headers, never in the URL."""

    def __init__(self, base: str, headers: Mapping[str, str],
                 transport: Callable[..., tuple[int, bytes]] = urllib_get, timeout: float = 5.0) -> None:  # fmt: skip
        """Hold the base URL, the headers (with the key) and the transport."""
        self._base, self._headers, self._transport, self._timeout = base, dict(headers), transport, timeout

    def get(self, path: str) -> Any:
        """GET ``path`` and return the allowlisted JSON; any failure is a ``ProbeError``."""
        status, body = self._transport(self._base + path, dict(self._headers), self._timeout)
        if status != 200:
            raise ProbeError(f"GET {path}: HTTP {status}")
        try:
            return _allow(json.loads(body))
        except ValueError:
            raise ProbeError(f"GET {path}: not JSON") from None


def base_url(app: str, info: Mapping[str, Any]) -> str | None:
    """Return the container's probe URL: its v1 network IP and internal port, or loopback in host mode."""
    port = PORTS.get(app)
    if not port:
        return None
    if (info.get("HostConfig") or {}).get("NetworkMode") == "host":
        return f"http://127.0.0.1:{port}"
    nets = (info.get("NetworkSettings") or {}).get("Networks") or {}
    ip = (nets.get(V1_PROJECT) or {}).get("IPAddress")
    return f"http://{ip}:{port}" if ip else None


def make_client(app: str, info: Mapping[str, Any], key: Secret | None, transport: Callable[..., Any]) -> ProbeClient | None:
    """Return a client for ``app`` when it has a target and a key."""
    base = base_url(app, info)
    if not base or key is None:
        return None
    header = "X-Plex-Token" if app == "plex" else "X-Api-Key"
    return ProbeClient(base, {header: key.reveal(), "Accept": "application/json"}, transport)


# ---------------------------------------------------------------- *arr links and root folders


def _item(name: Any, impl: Any, fields: Mapping[str, Any]) -> dict[str, Any]:
    host, port = fields.get("host"), fields.get("port")
    for k in ("baseUrl", "url", "prowlarrUrl"):
        if not host and fields.get(k):
            try:
                u = urlsplit(str(fields[k]))
                host, port = u.hostname, u.port
            except ValueError:
                continue
    return {"name": name, "implementation": impl, "host": host, "port": int(port) if str(port).isdigit() else None}


def _from_api(kind: str, data: Any) -> list[dict[str, Any]]:
    rows = [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
    if kind == "root_folders":
        return [{"path": r.get("path")} for r in rows]
    return [_item(r.get("name"), r.get("implementation"), {f["name"]: f.get("value") for f in r.get("fields") or []})
            for r in rows]  # fmt: skip


def _from_db(kind: str, rows: list[tuple]) -> list[dict[str, Any]]:
    if kind == "root_folders":
        return [{"path": r[0]} for r in rows]
    out = []
    for name, impl, settings in rows:
        try:
            fields = json.loads(settings or "{}")
        except ValueError:
            fields = {}
        out.append(_item(name, impl, fields if isinstance(fields, dict) else {}))
    return out


def arr_data(app: str, dirs: Sequence[Path], tmp: Path, client: ProbeClient | None) -> dict[str, dict[str, Any]]:
    """Download clients, notifications and root folders (applications and indexer proxies for prowlarr).

    Each kind is read by GET first and falls back to a copy of the app's DB; ``source`` says which.
    """
    out: dict[str, dict[str, Any]] = {}
    for kind, (path, table) in _ENDPOINTS.items():
        if (kind in _PROWLARR_ONLY) != (app == "prowlarr") and kind in (*_PROWLARR_ONLY, "root_folders"):
            continue
        items, source = [], "none"
        try:
            if client is None:
                raise ProbeError("no client")
            items, source = _from_api(kind, client.get(f"/api/{ARR_API[app]}/{path}")), "api"
        except ProbeError:
            rows = query(dirs, f"{app}.db", tmp, _SQL[table])
            if rows is not None:
                items, source = _from_db(kind, rows), "db"
        out[kind] = {"source": source, "items": items}
    return out


def bazarr_config(dirs: Sequence[Path]) -> tuple[list[dict[str, Any]], list[str]] | None:
    """Bazarr's *arr links and path-mapping targets from ``config.yaml``; ``None`` if unreadable."""
    text = read_text(dirs, _FILE_KEYS["bazarr"][0])
    try:
        doc = yaml.safe_load(text) if text else None
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict):
        return None
    links = [
        _item(f"bazarr -> {k}", "bazarr", {"host": doc[k].get("ip"), "port": doc[k].get("port")})
        for k in ("sonarr", "radarr") if isinstance(doc.get(k), dict) and doc[k].get("ip")
    ]  # fmt: skip
    maps = [m[1] for key in ("path_mappings", "path_mappings_movie")
            for m in (_dig(doc, f"general.{key}") or []) if isinstance(m, (list, tuple)) and len(m) > 1]  # fmt: skip
    return links, [str(m) for m in maps]


def plex_paths(client: ProbeClient | None) -> list[str] | None:
    """Library locations from Plex's sections endpoint; ``None`` without a client or on failure."""
    try:
        data = client.get("/library/sections") if client else None
    except ProbeError:
        return None
    if data is None:
        return None
    dirs = (data.get("MediaContainer") or {}).get("Directory") or []
    return [str(loc["path"]) for d in dirs for loc in d.get("Location") or [] if loc.get("path")]


def classify_link(item: Mapping[str, Any], targets: Mapping[str, str], kind: str = "") -> dict[str, Any]:
    """Provisional class: rarrnomore -> remove; a mapped app target -> takeover; else untouched.

    A Prowlarr indexer proxy is a takeover only as the prowlarr ``cf-solver`` hook takes one over: a FlareSolverr
    proxy, not ``(CS)``-named, whose ``host`` names a solver alias (``_solver_alias``) that maps to a v1 app (WP-139).
    """
    if kind == "indexer_proxies":
        alias = prowlarr_hooks._solver_alias(item.get("host"))
        app = targets.get(alias) if alias else None
        if app and item.get("implementation") == "FlareSolverr" and not is_ours_name(item.get("name")):
            return {"class": "takeover", "target": app, "rename": prowlarr_hooks.PROXY_NAME}
        return {"class": "untouched", "target": None, "rename": None}
    host = str(item.get("host") or "").lower()
    if "rarrnomore" in f"{item.get('name')} {host}".lower():
        return {"class": "remove", "target": None, "rename": None}
    app = targets.get(host)
    if app:
        return {"class": "takeover", "target": app, "rename": with_suffix(app.title())}
    return {"class": "untouched", "target": None, "rename": None}


def name_proxy_takeovers(links: list[dict[str, Any]]) -> None:
    """Keep the ``FlareSolverr (CS)`` rename on the one proxy the hook renames; the other takeovers keep their name.

    The ``cf-solver`` hook renames an existing ``FlareSolverr (CS)`` proxy, else the first (lowest id) v1 one, and
    retargets the other v1 solver proxies under their own name and tags (WP-140).
    """
    px = [x for x in links if x.get("app") == "prowlarr" and x.get("kind") == "indexer_proxies"]
    base = strip_suffix(prowlarr_hooks.PROXY_NAME)
    # only a FlareSolverr proxy under either display suffix is the one the hook adopts; another suffixed proxy is not
    renamed = any(is_ours_name(x.get("name")) and strip_suffix(str(x.get("name"))) == base for x in px)
    for x in px:
        if x["class"] == "takeover":
            if renamed:
                x["rename"] = None
            renamed = True


# ---------------------------------------------------------------- stored paths, adguard


def qbit_paths(dirs: Sequence[Path]) -> list[str] | None:
    """Return the default and temp save paths of qBittorrent plus the category paths; ``None`` if unreadable."""
    text = read_text(dirs, QBIT_CONF)
    if text is None:
        return None
    out = []
    for key in ("DefaultSavePath", "TempPath"):
        m = re.search("(?m)^" + re.escape("Session\\" + key) + r"=(.+)$", text)
        if m:
            out.append(m.group(1).strip().strip('"'))
    cats = read_text(dirs, ("qBittorrent/categories.json", "categories.json"))
    try:
        doc = json.loads(cats) if cats else {}
        out += [str(v["save_path"]) for v in doc.values() if isinstance(v, dict) and v.get("save_path")]
    except (ValueError, AttributeError):
        pass
    return out


def crossseed_paths(parsed: Mapping[str, Any] | None) -> list[str] | None:
    """``dataDirs``, ``linkDirs``, ``torrentDir`` and ``outputDir`` from a parsed ``config.js``."""
    if parsed is None:
        return None
    out: list[str] = []
    for key in ("dataDirs", "linkDirs", "torrentDir", "outputDir"):
        v = parsed["values"].get(key)
        out += [v] if isinstance(v, str) else list(v or [])
    return out


def adguard_web_port(dirs: Sequence[Path]) -> int | None:
    """Return the port of ``http.address`` in ``AdGuardHome.yaml`` (that one value); ``None`` if unreadable."""
    text = read_text(dirs, ("AdGuardHome.yaml", "conf/AdGuardHome.yaml"))
    try:
        addr = _dig(yaml.safe_load(text), "http.address") if text else None
    except yaml.YAMLError:
        return None
    port = str(addr or "").rpartition(":")[2]
    return int(port) if port.isdigit() else None


def resolve_path(path: str, dests: Sequence[str], targets: set[str] | None) -> str:
    """``ok | warn | deferred | fail`` for an in-container path against the new mount table."""
    p = path.rstrip("/") or "/"
    if p == DATA_PREFIX or p.startswith(DATA_PREFIX + "/"):
        return "ok"
    cover = [d for d in dests if p == d or p.startswith(d.rstrip("/") + "/")]
    if not cover:
        return "warn"
    if targets is None:
        return "deferred"
    return "ok" if max(cover, key=len) in targets else "fail"


def sftpgo_paths(dirs: Sequence[Path], tmp: Path) -> list[str] | None:
    """Every stored user home and virtual-folder path in v1's ``sftpgo.db``; ``None`` when it cannot be read."""
    users = query(dirs, "sftpgo.db", tmp, "SELECT username, home_dir FROM users")
    folders = query(dirs, "sftpgo.db", tmp, "SELECT name, path FROM folders")
    if users is None or folders is None:
        return None
    return [str(p) for _, p in (*users, *folders) if p]


def sftpgo_result(path: str, v1_data: str | None, new_data: str | None) -> str:
    """OQ-4: ``ok`` only under ``/homeserver/data`` and when the adopted ``data_root`` is v1's ``<storage>/data``."""
    if v1_data and new_data and Path(v1_data) != Path(new_data):
        return "fail"
    parts = path.split("/")
    p = "/" + "/".join(x for x in parts if x not in ("", ".")) if path.startswith("/") and ".." not in parts else ""
    return "ok" if p == DATA_PREFIX or p.startswith(DATA_PREFIX + "/") else "fail"


# ---------------------------------------------------------------- the offline qbit check


def _qbit_hash(conf: str | None) -> tuple[bytes, bytes] | None:
    m = re.search(r"(?m)^WebUI\\Password_PBKDF2=\"?@ByteArray\(([^:)]+):([^)]+)\)", conf or "")
    try:
        got = (base64.b64decode(m.group(1)), base64.b64decode(m.group(2))) if m else None
        return got if got and all(got) else None
    except ValueError:
        return None


def _verify(stored: tuple[bytes, bytes], candidate: str) -> bool:
    salt, want = stored
    got = hashlib.pbkdf2_hmac("sha512", candidate.encode(), salt, 100_000, dklen=len(want))
    return hmac.compare_digest(got, want)


def qbit_candidates(dirs: Mapping[str, Sequence[Path]], tmp: Path) -> dict[str, list[Secret]]:
    """Plaintext candidates from crossseed and the sonarr/radarr DB copies (LINKS 3.1)."""
    raw: dict[str, list[Any]] = {}
    js = read_text(dirs.get("crossseed", ()), ("config.js",))
    parsed = parse_config_js(js) if js else None
    for entry in (parsed or {"values": {}})["values"].get("torrentClients", []):
        try:
            pw = urlsplit(entry.partition(":")[2]).password
            raw.setdefault("crossseed", []).append(unquote(pw) if pw else pw)
        except ValueError:
            continue
    for app in ("sonarr", "radarr"):
        for _, impl, settings in query(dirs.get(app, ()), f"{app}.db", tmp, _SQL["DownloadClients"]) or []:
            if str(impl).lower() == "qbittorrent":
                try:
                    raw.setdefault(app, []).append(json.loads(settings or "{}").get("password"))
                except (ValueError, AttributeError):
                    continue
    return {src: [Secret(f"{src}.qbit", v) for v in vals if isinstance(v, str) and v and not v.startswith("env:")]
            for src, vals in raw.items()}  # fmt: skip


def check_qbit_candidates(conf: str | None, candidates: Mapping[str, Sequence[Secret]]) -> dict[str, Any]:
    r"""Verify candidates offline against ``WebUI\Password_PBKDF2``: no login, no ``POST``.

    ``verified`` names the matching source, ``no_match`` found none, and ``unverified`` means there
    was no usable hash. The one live login is WP-40's.
    """
    stored = _qbit_hash(conf)
    if stored is None:
        return {"result": "unverified", "deferred_to": "apply"}
    for src, secrets in candidates.items():
        if any(_verify(stored, s.reveal()) for s in secrets):
            return {"result": "verified", "source": src, "deferred_to": "apply"}
    return {"result": "no_match", "candidates": sum(len(v) for v in candidates.values()), "deferred_to": "apply"}


# ---------------------------------------------------------------- the Vaultwarden admin token (WP-69)

MATCH, MISMATCH, ABSENT, PLAINTEXT = "match", "mismatch", "absent", "plaintext"


def state_secret(state_path: str | Path, v1_key: str) -> Secret | None:
    """Return the plaintext at dotted ``v1_key`` in v1's ``state.json`` or ``None``, swallowing every error."""
    try:
        value = _dig(json.loads(read_file(state_path)), v1_key)
    except Exception:  # a probe never raises, and never carries a value out
        return None
    return Secret(v1_key, value) if isinstance(value, str) and value else None


def _env_value(env_text: str, name: str) -> str:
    value = ""
    for line in env_text.splitlines():
        key, sep, rest = line.strip().partition("=")
        if sep and key.strip().removeprefix("export ").strip() == name:
            value = rest.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value.replace("$$", "$")


def vaultwarden_admin_token(env_text: str | None, plaintext: Secret | None) -> str:
    """Check the live ``ADMIN_TOKEN`` against the plaintext the migration would import.

    ``match`` or ``mismatch`` for an Argon2 PHC hash, ``absent`` for no token, and ``plaintext``
    for a token that is not a hash (it is never compared or shown). Only the outcome leaves here.
    """
    stored = _env_value(env_text or "", "ADMIN_TOKEN")
    if not stored:
        return ABSENT
    if not stored.startswith("$argon2"):
        return PLAINTEXT
    try:
        return MATCH if plaintext is not None and argon2id_verify(stored, plaintext.reveal()) else MISMATCH
    except Exception:  # a malformed hash is a mismatch, never an exception text
        return MISMATCH
