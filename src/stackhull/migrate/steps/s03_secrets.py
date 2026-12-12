"""Step 3, import secrets, keys and registry auths.

Values go from v1 straight into the secret store; the ledger and the log get names and counts
only. Existing secrets are never overwritten, so a re-run is safe. Each app's own config
wins over the v1 state. qBittorrent is confirmed with ONE live login using the offline-verified
password; a failed login stops the step. There is no undo: nothing here changes v1, and the
secrets are what the cutover adopts. Secrets come from ``state.json`` only; v1's live ``.env`` files
are not imported here. A live host can differ from what v1 would render, so the
snapshot copies the live compose and ``.env`` files byte-for-byte and rollback restores those
copies; nothing re-renders a v1 file.
"""

from __future__ import annotations

import base64
import binascii
import http.client
import ipaddress
import json
import re
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote

from stackhull.core.secrets import SecretNotFound
from stackhull.docker.registry_client import RegistryError, write_docker_config
from stackhull.links.harvest import Candidate, ConfEditor, qbit_pick, qbit_verify
from stackhull.migrate import v1_probes
from stackhull.migrate.apply import Env, Step, StepError
from stackhull.migrate.readonly import read_file
from stackhull.migrate.v1_reader import docker_registry_hosts

ACTOR = "system"
HASH_KEY, USER_KEY, PORT_KEY = r"WebUI\Password_PBKDF2", r"WebUI\Username", r"WebUI\Port"
QBIT_PORT = 8080
RELOGIN = "re-enter the registry credentials in Settings → Registries"
NO_KEY = frozenset({"qbittorrent"})  # its config holds a PBKDF2 hash, not a key
KEY_NAME = {"plex": "plex.token"}  # every other app's key is ``<app>.api_key``


def lookup(data: Any, dotted: str) -> Any:
    """Walk a dotted v1 key; a key segment may itself contain dots."""
    parts, i = dotted.split("."), 0
    while i < len(parts):
        for j in range(len(parts), i, -1):
            key = ".".join(parts[i:j])
            if isinstance(data, dict) and key in data:
                data, i = data[key], j
                break
        else:
            return None
    return data


def _kind(name: str) -> str:
    if name.endswith("api_key"):
        return "api_key"
    return "token" if name.endswith((".token", ".dns_token")) else "password"


def _put(env: Env, name: str, value: Any, kind: str | None = None, *, verified: bool = True) -> bool:
    """Store ``value`` under ``name`` unless it exists or is empty; True when written.

    the value comes from the v1 install (``adopted``). ``verified=False`` (a v1 state row nobody
    checked against the app) leaves a password's in-use state unknown rather than claiming it works.
    """
    sec = env.rt.secrets
    if not isinstance(value, str) or not value or sec.exists(name):
        return False
    kind = kind or _kind(name)
    in_use = True if verified or kind != "password" else None
    sec.set(name, value, kind=kind, source="adopted", in_use=in_use)
    return True


def _dirs(app: dict[str, Any]) -> list[Path]:
    return [Path(p) for p in app.get("config_mounts", {}).values()]


def import_state(env: Env) -> int:
    """Import the SECRET_MAP rows that are present in the v1 state."""
    try:
        state = json.loads(read_file(env.plan["v1_state_path"]))
    except (OSError, ValueError, KeyError):
        raise StepError("state_unreadable") from None
    return sum(
        _put(env, r["new_name"], lookup(state, r["v1_key"]), verified=False)
        for r in env.plan.get("secrets", []) if r.get("present")
    )  # fmt: skip


def adopt_keys(env: Env) -> list[str]:
    """Adopt each app's own API key, never regenerating one."""
    got: list[str] = []
    with tempfile.TemporaryDirectory(prefix="cs-adopt-") as tmp:
        for app in env.plan.get("apps", []):
            aid = app["app_id"]
            if aid not in v1_probes.KEY_APPS or aid in NO_KEY:
                continue
            status, key = v1_probes.read_key(aid, _dirs(app), Path(tmp))
            if status == v1_probes.PRESENT and key is not None and _put(env, KEY_NAME.get(aid, f"{aid}.api_key"), key.reveal()):
                got.append(aid)
    return got


def _unspecified(ip: str) -> bool:
    """Return True for a wildcard bind address (``*``, ``::``, the IPv4 any-address)."""
    try:
        return ipaddress.ip_address(ip.strip("[]")).is_unspecified
    except ValueError:
        return True


def webui_port(conf: ConfEditor) -> int:
    r"""Return v1's ``WebUI\Port`` when it is a valid port number, else the qBittorrent default."""
    raw = (conf.get(PORT_KEY) or "").strip()
    return int(raw) if raw.isdigit() and 0 < int(raw) < 65536 else QBIT_PORT


def _published(ports: list[str], webui: int) -> tuple[str, int] | None:
    """Return the host address and port publishing the WebUI's container port over TCP, if any.

    A plan port reads ``<host ip or *>:<host port>-><container port>/<proto>`` (dry-run ``_entry``).
    v1 hosts usually publish only the torrent port, so a mapping counts only when its container port
    is the WebUI's; an IPv4 or wildcard bind wins over a specific IPv6 one, and a wildcard is reached
    on loopback.
    """
    found: list[tuple[int, str, int]] = []
    for text in ports:
        left, sep, right = text.partition("->")
        ip, _, num = left.rpartition(":")
        cport, _, proto = right.partition("/")
        if not sep or not num.isdigit() or not cport.isdigit() or proto.lower() not in ("", "tcp"):
            continue
        if int(cport) != webui:
            continue
        if not ip or _unspecified(ip):
            found.append((0, "127.0.0.1", int(num)))
        else:
            host = ip.strip("[]")
            found.append((1 if ":" in host else 0, host, int(num)))
    return min(found)[1:] if found else None


def _target(env: Env, app: dict[str, Any], webui: int) -> tuple[str, int]:
    """Where the one login goes: a published WebUI mapping, else the container's own network address."""
    hit = _published([p for p in app.get("ports", []) if "->" in p], webui)
    if hit:
        return hit
    info = env.rt.docker.inspect_container(app["v1_container"]) or {}
    nets = (info.get("NetworkSettings") or {}).get("Networks") or {}
    return next((n["IPAddress"] for n in nets.values() if n.get("IPAddress")), ""), webui


def _login(env: Env, user: str, password: str, webui: int = QBIT_PORT) -> bool:
    """One qBittorrent WebUI login (204, or the pre-5.0 200 ``Ok.``); the only live call in this step."""
    app = next(a for a in env.plan["apps"] if a["app_id"] == "qbittorrent")
    host, port = _target(env, app, webui)
    if not host:
        raise StepError("qbit_unreachable")
    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    body = f"username={quote(user, safe='')}&password={quote(password, safe='')}"
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request("POST", "/api/v2/auth/login", body, {
            "Content-Type": "application/x-www-form-urlencoded", "Referer": f"http://{netloc}"})  # fmt: skip
        res = conn.getresponse()
        return res.status == 204 or (res.status == 200 and res.read().decode().strip() == "Ok.")
    except OSError:
        raise StepError("qbit_unreachable") from None
    finally:
        conn.close()


QBIT_CHECKLIST = ("qbittorrent: no v1 password candidate matched; record the WebUI password v1 uses with "
                  "`cs credentials set qbittorrent webui_password --current` (or Credentials, current), "
                  "then resume the apply")


def adopt_qbit(env: Env) -> str:
    """Offline-verify the candidates, then confirm the first match with one login.

    A ``qbittorrent.webui_password`` the operator already stored with ``--current`` that
    verifies against the stored hash is kept (``stored``); no candidate and no such value is a
    checklist item naming that command (``no_match``). A qbittorrent that v1 had stopped is not migrated, so
    nothing is checked (``stopped``).
    """
    apps = env.plan.get("apps", [])
    app = next((a for a in apps if a["app_id"] == "qbittorrent"), None)
    if app is None:
        return "absent"
    if not app.get("was_running"):  # step 5 skips it too, so nothing would answer the login
        env.ctx.log("qbittorrent: stopped in v1, not migrated; credentials not checked")
        return "stopped"
    dirs = {a["app_id"]: _dirs(a) for a in apps if a["app_id"] in ("crossseed", "sonarr", "radarr")}
    conf = ConfEditor(v1_probes.read_text(_dirs(app), v1_probes.QBIT_CONF) or "")
    stored = conf.get(HASH_KEY)
    sec = env.rt.secrets
    if stored and sec.exists("qbittorrent.webui_password") and qbit_verify(sec.get("qbittorrent.webui_password").reveal(), stored):
        _put(env, "qbittorrent.webui_username", conf.get(USER_KEY) or "admin", "password")
        sec.mark("qbittorrent.webui_password", True)  # it verifies against v1's own hash
        return "stored"
    with tempfile.TemporaryDirectory(prefix="cs-qbit-") as tmp:
        found = v1_probes.qbit_candidates(dirs, Path(tmp))
    cands = [Candidate(src, "", s.reveal()) for src, secs in found.items() for s in secs]
    pick = qbit_pick(cands, stored) if stored else None
    if pick is None:
        env.ledger.add_checklist(QBIT_CHECKLIST)
        return "no_match"
    user = conf.get(USER_KEY) or "admin"
    login = env.seams.qbit_login or (lambda u, p: _login(env, u, p, webui_port(conf)))
    if not login(user, pick.password):  # one try, never a loop over the candidates
        raise StepError("qbit_login")
    _put(env, "qbittorrent.webui_username", user, "password")
    _put(env, "qbittorrent.webui_password", pick.password, "password")
    return "verified"


def _refuse_shared_names(env: Env, entries: list[dict[str, Any]], logins: list[tuple[str, str, str, str]]) -> None:
    """Stop before any registry write when two hosts map to one secret name.

    Otherwise one host would log in with the other's password. A saved entry's name counts too. The
    error and the log name the hosts only, never a value.
    """
    owner = {e["secret"]: e["host"] for e in entries}
    for host, _, _, name in logins:
        if (other := owner.setdefault(name, host)) != host:
            msg = (f"registries {other} and {host} both map to the secret name {name}; remove one from v1's "
                   f"Docker config (docker logout), run this again, then {RELOGIN} for it")  # fmt: skip
            env.ctx.log(f"secrets: {msg}")
            raise StepError("registry_name_collision", msg)


def import_registries(env: Env) -> int:
    """Import docker-config ``auths`` entries; credential helpers become one checklist item."""
    hosts, helper = docker_registry_hosts(env.host)
    if helper:
        env.ledger.add_checklist(RELOGIN)
    try:
        auths = json.loads(read_file(env.host.docker_config)).get("auths") or {} if hosts else {}
    except (OSError, ValueError, AttributeError):
        return 0
    entries = [e.model_dump() for e in env.rt.settings.registries.entries]
    logins = []
    for host in sorted(auths):
        try:
            raw = base64.b64decode(str((auths[host] or {}).get("auth") or "")).decode()
        except (binascii.Error, ValueError):
            continue
        user, _, password = raw.partition(":")
        if user and password and not any(e["host"] == host for e in entries):
            logins.append((host, user, password, "registry." + re.sub(r"[^a-z0-9.-]", "_", host.lower())))
    _refuse_shared_names(env, entries, logins)
    for host, user, password, name in logins:
        _put(env, name, password, "registry")  # a no-op when an earlier, interrupted run stored it
        entries.append({"host": host, "username": user, "secret": name})
    count = len(logins)
    if count:
        env.rt.store.update("registries", {"entries": entries}, actor=ACTOR)
        try:
            write_docker_config(env.rt.settings, env.rt.secrets, env.rt.paths)
        except (OSError, RegistryError, SecretNotFound):
            env.ledger.add_checklist(RELOGIN)
    return count


def do(env: Env) -> None:
    """Adopt app keys, import state secrets, confirm qBittorrent, import registry auths."""
    keys, n = adopt_keys(env), import_state(env)
    qbit, regs = adopt_qbit(env), import_registries(env)
    env.ledger.note("secrets", {"state_imported": n, "keys_adopted": keys, "qbittorrent": qbit, "registries": regs})
    env.ctx.log(f"secrets: {n} from state, {len(keys)} app keys, qbittorrent {qbit}, {regs} registry logins")


STEP = Step("s3", "import secrets, keys and registry auths", do)
