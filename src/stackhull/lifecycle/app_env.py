"""Operator-editable environment of an app: manifest ``settings`` and opt-in free-form ``extra_env``.

``options.settings`` is ``{key: value}`` (a key with no entry uses the manifest default, or no variable at all).
``options.extra_env`` is a list of ``{name, secret, value?}``; a secret entry keeps its value in the SecretStore as
``<app>.extra_env_<name lowercased>`` and the options row never holds it.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from stackhull.apps.manifest import GENERATED_ENV, AppManifest, SettingSpec
from stackhull.core import naming
from stackhull.render.compose import extra_secret_name as secret_name

MAX_ENTRIES = 50
MAX_VALUE = 4096
_NAME_RE = re.compile(r"[A-Z_][A-Z0-9_]{0,127}")
_OWNED = frozenset({
    "PATH", "HOME", "TZ", *GENERATED_ENV,  # StackHull sets these
    "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "BASH_ENV", "ENV", "PERL5OPT", "RUBYOPT",  # code injection
    "GCONV_PATH", "HOSTALIASES", "NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"})  # fmt: skip
_OWNED_PREFIX = ("LD_", "DOCKER_", "COMPOSE_", naming.ENV_PREFIX, "PYTHON", "SSL_CERT_")
_OWNED_SUFFIX = ("_PROXY",)
SECRET_NAME_MAX = 128  # the SecretStore's cap on a name
Bad = Callable[[str, str], None]


def by_key(m: AppManifest) -> dict[str, SettingSpec]:
    """Return the manifest's settings by key."""
    return {x.key: x for x in m.settings}


def check_settings(m: AppManifest, value: Any, bad: Bad) -> None:
    """Validate a ``settings`` body ``{key: value | null}`` against the manifest."""
    if not isinstance(value, dict):
        bad("settings", "must be an object")
        return
    known = by_key(m)
    if not known:
        bad("settings", f"{m.id} declares no settings")
        return
    for key, v in value.items():
        if key not in known:
            bad(f"settings.{key}", "unknown setting")
        elif v is not None and (why := known[key].problem(v)):
            bad(f"settings.{key}", why)


def name_problem(m: AppManifest, name: str) -> str | None:
    """Return why ``name`` may not be an extra variable, or ``None``."""
    if not _NAME_RE.fullmatch(name):
        return "must be an environment variable name (capital letters, digits, underscore)"
    if name in _OWNED or name.startswith(_OWNED_PREFIX) or name.endswith(_OWNED_SUFFIX):
        return f"{name} is managed by StackHull"
    c = m.all_containers[m.settings_extra_env.container]
    taken = {*c.env, *(s.env for s in m.secrets if s.env and m.settings_extra_env.container in s.containers),
             *(x.env for x in m.settings if x.container == m.settings_extra_env.container),
             *(m.vpn_shared.env if m.vpn_shared else {})}  # fmt: skip
    return f"{name} is already set by the manifest" if name in taken else None


def check_extra(rt: Any, m: AppManifest, value: Any, bad: Bad) -> None:
    """Validate an ``extra_env`` body: a full list of ``{name, secret, value?}``."""
    if not m.settings_extra_env.enabled:
        bad("extra_env", f"{m.id} does not take extra environment variables")
        return
    if not isinstance(value, list) or not all(isinstance(e, dict) for e in value):
        bad("extra_env", "must be a list of objects")
        return
    if len(value) > MAX_ENTRIES:
        bad("extra_env", f"at most {MAX_ENTRIES} variables")
        return
    seen: set[str] = set()
    for i, e in enumerate(value):
        at = f"extra_env.{i}"
        for k in sorted(set(e) - {"name", "value", "secret"}):
            bad(f"{at}.{k}", "unknown field")
        name, val, secret = e.get("name"), e.get("value"), e.get("secret", False)
        if not isinstance(secret, bool):
            bad(f"{at}.secret", "must be true or false")
            continue
        if not isinstance(name, str) or (why := name_problem(m, name)):
            bad(f"{at}.name", why if isinstance(name, str) else "must be text")
            continue
        if len(secret_name(m.id, name)) > SECRET_NAME_MAX:
            bad(f"{at}.name", f"must be at most {SECRET_NAME_MAX - len(secret_name(m.id, ''))} characters for {m.id}")
            continue
        if name in seen:
            bad(f"{at}.name", f"{name} is listed twice")
        seen.add(name)
        if val is None:
            if not secret or not rt.secrets.exists(secret_name(m.id, name)):
                bad(f"{at}.value", "a value is required")  # only a stored secret may be left out (kept)
        elif not isinstance(val, str) or not val:
            bad(f"{at}.value", "must be non-empty text")
        elif len(val) > MAX_VALUE:
            bad(f"{at}.value", f"must be at most {MAX_VALUE} characters")
        elif any(not c.isprintable() for c in val):
            bad(f"{at}.value", "must be printable text without a newline or NUL")
        elif secret and "'" in val:
            bad(f"{at}.value", "a secret value may not contain a single quote")


def sets_secret(incoming: Any) -> bool:
    """Say whether an ``extra_env`` body carries a new secret value (a credential change: needs a re-auth)."""
    return isinstance(incoming, list) and any(
        isinstance(e, dict) and e.get("secret") is True and isinstance(e.get("value"), str) for e in incoming)


def changed(old: Any, incoming: Any) -> bool:
    """Say whether an ``extra_env`` body differs from the stored list (a kept secret is ``{name, secret}``)."""
    if not isinstance(incoming, list):
        return False
    def norm(e: Any) -> Any:
        if not isinstance(e, dict):
            return e
        if e.get("secret") is True:
            return ("s", e.get("name"), e.get("value") if isinstance(e.get("value"), str) else None)
        return ("p", e.get("name"), e.get("value"))
    return [norm(e) for e in incoming] != [norm(e) for e in (old if isinstance(old, list) else [])]


def view(rt: Any, app_id: str, entries: Any) -> list[dict[str, Any]]:
    """Return ``extra_env`` for the panel: a secret's value is ``{"set": bool}``, never the value."""
    out = []
    for e in entries if isinstance(entries, list) else []:
        if e.get("secret"):
            out.append({"name": e["name"], "secret": True, "value": {"set": rt.secrets.exists(secret_name(app_id, e["name"]))}})
        else:
            out.append({"name": e["name"], "secret": False, "value": e.get("value", "")})
    return out


def apply_extra(rt: Any, m: AppManifest, old: Any, incoming: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Store the secret values, delete the dropped secrets; return the options list and ``extra_env.<NAME>`` names."""
    new: list[dict[str, Any]] = []
    touched: list[str] = []
    for e in incoming:
        name = e["name"]
        if e.get("secret", False):
            if isinstance(e.get("value"), str):
                rt.secrets.set(secret_name(m.id, name), e["value"], kind="token", owner_app=m.id)
                touched.append(f"extra_env.{name}")
            new.append({"name": name, "secret": True})
        else:
            new.append({"name": name, "secret": False, "value": e["value"]})
            if rt.secrets.exists(secret_name(m.id, name)) and rt.secrets.delete(secret_name(m.id, name)):
                touched.append(f"extra_env.{name}")  # it was a secret: the old value goes
    kept = {e["name"] for e in new if e["secret"]}
    for e in old if isinstance(old, list) else []:
        if isinstance(e, dict) and e.get("secret") and e["name"] not in kept and rt.secrets.delete(secret_name(m.id, e["name"])):
            touched.append(f"extra_env.{e['name']}")
    return new, touched
