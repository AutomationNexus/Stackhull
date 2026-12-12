"""Config-file formats for hooks: YAML, INI line edits, form bodies and the stop-edit-start rule, the bounded wait for a first-boot file.

Notes
-----
Hooks may not import ``urllib`` or ``yaml``, so they use these
helpers. ``edit_config`` is the file-consumer rule: compute the change on the
current text first and write (and cycle the app) only when it changes the file.
"""

from __future__ import annotations

import copy
import re
import time
import tomllib
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote, urlencode

import yaml

from stackhull.core import naming
from stackhull.lifecycle.hooks import LinkFailed


def yaml_load(text: str) -> dict:
    """Parse a YAML mapping; empty text gives ``{}`` and any other root raises ``ValueError``."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"not valid YAML: {exc.__class__.__name__}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError("the YAML root is not a mapping")
    return data


def yaml_dump(data: dict) -> str:
    """Serialise a mapping, keeping key order."""
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)


def yaml_edit(text: str, mutate: Callable[[dict], None]) -> str:
    """Apply ``mutate`` to the parsed mapping; return ``text`` itself when nothing changed."""
    data = yaml_load(text)
    new = copy.deepcopy(data)
    mutate(new)
    return text if new == data else yaml_dump(new)


def _section_span(lines: list[str], section: str) -> tuple[int, int] | None:
    head = f"[{section}]".lower()
    start = next((i for i, ln in enumerate(lines) if ln.strip().lower() == head), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
    return start + 1, end


def _key_at(line: str) -> tuple[str, str] | None:
    k, sep, v = line.partition("=")
    return (k.strip().lower(), v.strip()) if sep and not line.lstrip().startswith(("#", ";")) else None


def ini_get(text: str, section: str, key: str) -> str | None:
    """Return the value of ``key`` in ``[section]`` (case-insensitive), else ``None``."""
    lines = text.splitlines()
    span = _section_span(lines, section)
    for i in range(*span) if span else ():
        kv = _key_at(lines[i])
        if kv and kv[0] == key.lower():
            return kv[1]
    return None


def ini_set(text: str, section: str, key: str, value: str) -> str:
    """Set ``key = value`` with a targeted line edit; the same text comes back when nothing changes.

    A value with a line break is refused: a line edit would end the value's line early and the
    rest would be read as another key, so an app-supplied or secret value could write settings of its own.
    """
    if "\r" in value or "\n" in value:
        raise ValueError(f"the value of [{section}] {key} holds a line break: an INI value is one line")
    eol = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines()
    new = f"{key} = {value}"
    span = _section_span(lines, section)
    if span is None:
        lines += ([""] if lines else []) + [f"[{section}]", new]
    else:
        first, end = span
        hit = next((i for i in range(first, end) if (kv := _key_at(lines[i])) and kv[0] == key.lower()), None)
        if hit is not None:
            if _key_at(lines[hit])[1] == value:  # type: ignore[index]
                return text
            lines[hit] = new
        else:
            while end > first and not lines[end - 1].strip():
                end -= 1
            lines.insert(end, new)
    return eol.join(lines) + eol


_TOML_KEY = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")
_TOML_LINE = re.compile(r"^(\s*)([A-Za-z0-9_.\- ]+?)\s*=")
_TOML_HEADER = re.compile(r"^\s*\[(?!\[)\s*([^\[\]]+?)\s*\]\s*(#.*)?$")
_TOML_ARRAY_HEADER = re.compile(r"^\s*\[\[.*\]\]\s*(#.*)?$")
_TOML_ESC = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _toml_parse(text: str) -> dict:
    """Parse TOML; an array-of-tables ``[[x]]`` header is refused (the editor is line-based)."""
    for ln in text.splitlines():
        if _TOML_ARRAY_HEADER.match(ln):
            raise ValueError("the TOML has an [[array of tables]] header; it is not edited")
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"not valid TOML: {exc}") from None


def _toml_check_key(key: str) -> None:
    if not _TOML_KEY.match(key):
        raise ValueError(f"not a bare dotted TOML key: {key!r}")


def _toml_char(c: str) -> str:
    if c in _TOML_ESC:
        return _TOML_ESC[c]
    return f"\\u{ord(c):04x}" if ord(c) < 0x20 or ord(c) == 0x7F else c


def _toml_value(value: bool | str | list[str]) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return '"' + "".join(_toml_char(c) for c in value) + '"'
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise ValueError("a TOML value is a string, a boolean or a list of strings")


def _numbered(node: Any) -> Any:
    """Read a table whose keys are all digits (``key.0000``, ``key.0001``: Stalwart's array form) as a list."""
    if isinstance(node, dict) and node and all(k.isdigit() for k in node):
        return [node[k] for k in sorted(node, key=int)]
    return node


def toml_get(text: str, key: str) -> Any:
    """Return the value of the dotted ``key`` (``None`` when absent); ``ValueError`` on bad TOML or ``[[x]]``.

    A table numbered ``key.0000``, ``key.0001``, ... reads as a list.
    """
    _toml_check_key(key)
    node: Any = _toml_parse(text)
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return _numbered(node)


def _toml_layout(lines: list[str]) -> tuple[list[tuple[int, tuple[str, ...]]], list[tuple[int, tuple[str, ...], str, int]]]:
    """Return the ``[table]`` headers ``(line, path)`` and the key lines ``(line, full path, indent, parts on the line)``."""
    headers: list[tuple[int, tuple[str, ...]]] = []
    keys: list[tuple[int, tuple[str, ...], str, int]] = []
    section: tuple[str, ...] = ()
    for i, ln in enumerate(lines):
        if h := _TOML_HEADER.match(ln):
            section = tuple(p.strip().strip("\"'") for p in h.group(1).split("."))
            headers.append((i, section))
        elif m := _TOML_LINE.match(ln):
            rel = tuple(re.sub(r"\s+", "", m.group(2)).split("."))
            keys.append((i, section + rel, m.group(1), len(rel)))
    return headers, keys


def _insert_at(lines: list[str], floor: int, stop: int) -> int:
    """Where a new key goes in ``lines[floor:stop]``: after the last content line, ahead of the blanks and comments that lead into the next header."""
    pos = stop
    while pos > floor and lines[pos - 1].lstrip().startswith("#"):
        pos -= 1
    while pos > floor and not lines[pos - 1].strip():
        pos -= 1
    return pos


def toml_set(text: str, key: str, value: bool | str | list[str]) -> str:
    """Set the dotted ``key`` with a line edit, inside its ``[table]`` when it has one; the same text comes back when nothing changes."""
    _toml_check_key(key)
    cur = toml_get(text, key)
    if type(cur) is type(value) and cur == value:
        return text
    eol = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines()
    parts = tuple(key.split("."))
    headers, keys = _toml_layout(lines)
    _toml_no_table(headers, parts, key)
    doc = _toml_parse(text)
    hits = [k for k in keys if _toml_overlaps(doc, k[1], parts)]  # the key, its sub-keys and any scalar ancestor
    if hits:
        i, full, indent, n = min(hits)
        rel = parts[len(full) - n:]  # the key relative to the line's [table]
        subs = [k[1] for k in hits if len(k[1]) == len(parts) + 1 and k[1][-1].isdigit()]
        if subs and len(subs) == len(hits) and isinstance(value, list) and value:  # keep the numbered form
            w = len(subs[0][-1])
            new = [f"{indent}{'.'.join(rel)}.{j:0{w}d} = {_toml_value(v)}" for j, v in enumerate(value)]
        else:
            new = [f"{indent}{'.'.join(rel)} = {_toml_value(value)}"]
        for j in sorted((k[0] for k in hits), reverse=True):
            del lines[j]
        lines[i:i] = new
    else:
        owners = [h for h in headers if len(h[1]) < len(parts) and parts[: len(h[1])] == h[1]]
        if owners:  # the longest table that is a prefix of the key
            idx, path = max(owners, key=lambda h: len(h[1]))
            stop = next((j for j, _ in headers if j > idx), len(lines))
            lines.insert(_insert_at(lines, idx + 1, stop), f"{'.'.join(parts[len(path):])} = {_toml_value(value)}")
        elif headers:  # a root key placed after a header would belong to that table
            lines.insert(_insert_at(lines, 0, headers[0][0]), f"{key} = {_toml_value(value)}")
        else:
            lines.append(f"{key} = {_toml_value(value)}")
    out = eol.join(lines) + eol
    if toml_get(out, key) != value:  # a multi-line value or an inline table is not a flat line
        raise ValueError(f"{key} is not a single flat line; it cannot be set with a line edit")
    return out


def _toml_overlaps(doc: dict, path: tuple[str, ...], parts: tuple[str, ...]) -> bool:
    """Return whether a key line at ``path`` is ``parts``, one of its sub-keys, or a scalar (not a table) ancestor of it."""
    if len(path) >= len(parts):
        return path[: len(parts)] == parts
    if path != parts[: len(path)]:
        return False
    node: Any = doc
    for part in path:
        node = node.get(part) if isinstance(node, dict) else None
    return not isinstance(node, dict)  # an inline table keeps its other keys: the edit then fails closed


def _toml_no_table(headers: list[tuple[int, tuple[str, ...]]], parts: tuple[str, ...], key: str) -> None:
    """Refuse a key that is (or holds) a ``[table]`` header: a line edit cannot replace a whole table."""
    if any(h[: len(parts)] == parts for _, h in headers):
        raise ValueError(f"{key} is a [table]; it cannot be replaced with a line edit")


def toml_del(text: str, key: str) -> str:
    """Remove the dotted ``key`` and its sub-keys wherever they sit (root or ``[table]``); the same text comes back when it is absent."""
    _toml_check_key(key)
    if toml_get(text, key) is None:
        return text
    eol = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines()
    parts = tuple(key.split("."))
    headers, keys = _toml_layout(lines)
    _toml_no_table(headers, parts, key)
    drop = {k[0] for k in keys if k[1][: len(parts)] == parts}
    out = eol.join(ln for i, ln in enumerate(lines) if i not in drop) + eol
    if toml_get(out, key) is not None:
        raise ValueError(f"{key} is not a single flat line; it cannot be removed with a line edit")
    return out


def trusted_networks(cidrs: Any) -> list[str]:
    """Return the CIDRs allowed to send a PROXY header: IPv4 subnets first, then IPv6 ones.

    A hook module may define only hook functions, so this pure helper lives here, not in ``hooks.py``.
    """
    cidrs = list(cidrs)
    return [c for c in cidrs if ":" not in c] + [c for c in cidrs if ":" in c]


def form_encode(fields: Mapping[str, str]) -> str:
    """Return an ``application/x-www-form-urlencoded`` body."""
    return urlencode(dict(fields))


def quote_userinfo(value: str) -> str:
    """Percent-encode a user name or password for the userinfo part of a URL (``:``, ``@`` and ``/`` included)."""
    return quote(value, safe="")


WAIT_S = 60.0  # how long a hook waits for an app's first-boot config file
POLL_S = 2.0
_clock = time.monotonic  # the seams a test replaces, so no unit test really sleeps
_sleep = time.sleep


def poll_until(fetch: Callable[[], Any], *, timeout: float = WAIT_S, poll: float = POLL_S) -> Any:
    """Return the first result of ``fetch()`` that is not ``None``, polling for up to ``timeout`` seconds; ``None`` past it."""
    deadline = _clock() + timeout
    while (got := fetch()) is None:
        if _clock() >= deadline:
            return None
        _sleep(poll)
    return got


def wait_for_config(ctx: Any, rel: str, *, timeout: float = WAIT_S, poll: float = POLL_S) -> bytes:
    """Return the config file ``rel``, polling for up to ``timeout`` seconds while the app has not written it yet.

    Several apps write their config a little after the health probe first passes (seerr, tautulli).
    Past the timeout this fails with the same ``LinkFailed`` message a missing file always had.
    """
    deadline = _clock() + timeout
    while (raw := ctx.files.read("config", rel)) is None:
        if _clock() >= deadline:
            raise LinkFailed(f"{rel} is not there yet")
        _sleep(poll)
    return raw


def edit_config(ctx: Any, rel: str, edit: Callable[[str], str]) -> bool:
    """Apply ``edit`` to the config file ``rel``; stop the app around a real change (LINKS rule 11).

    Returns True when the file changed. A no-op writes nothing and never cycles the app. A stopped
    app is edited in place and left stopped: the operator stopped it.
    """
    raw = wait_for_config(ctx, rel)
    if edit(raw.decode("utf-8", "replace")) == raw.decode("utf-8", "replace"):
        return False
    name = naming.project(ctx.app.id)
    running = bool(((ctx.docker.inspect(name) or {}).get("State") or {}).get("Running"))
    if running:
        ctx.docker.stop(name)
    try:
        cur = (ctx.files.read("config", rel) or b"").decode("utf-8", "replace")
        ctx.files.write("config", rel, edit(cur).encode("utf-8"))
    finally:
        if running:
            ctx.docker.start(name)
    return True
