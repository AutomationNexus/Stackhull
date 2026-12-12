"""Log and text redaction: registered values, URL userinfo, credentials."""

from __future__ import annotations

import logging
import re
import threading

MASK = "****"
MIN_VALUE_LEN = 6  # shorter values would mangle ordinary text

# _USERINFO and _KEYVAL run on client-controlled text (an access-log path) on the event loop, so each is anchored at
# the start of a maximal run and scans the run once (possessive quantifiers); a start at every inner character was
# quadratic. The output is the same as the unanchored patterns: the run's prefix moves into group 1.
_USERINFO = re.compile(r"(?<![a-zA-Z0-9+.-])([0-9+.-]*+[a-zA-Z][a-zA-Z0-9+.-]*+://)[^/\s@:]+:[^/\s@]*@")
_AUTH = re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?)([a-z][\w-]*)\s+[^\s\"',]+")
_KEYVAL = re.compile(
    r"(?i)(?<![\w.-])(?=[\w.-]*?(?:api[_-]?key|token|password|secret|passwd))([\w.-]*+[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s\"',&;]+)"
)

# gluetun's settings summary (a tree printed at start) shows credential previews such as ``Private key: ab...c=``.
# Even truncated, key material stays out of job logs. The server public key, endpoint and addresses are
# not secret and are kept: they are what an operator needs to debug a failed tunnel.
_SUMMARY = re.compile(
    r"^(?P<lead>[\s|│├└─`+-]*)"  # the tree's indent and branch glyphs, nothing else
    r"(?P<label>Private key|Pre-shared key|Password|User|Username|Client crt|Client key|Encrypted key"
    r"|Proton API password)(?P<sep>\s*:\s*)\S.*$"
)
_SUMMARY_TOKEN = re.compile(r"(\(token )[^)]*\)")
# The fallback for a label the list above does not name (a new gluetun release, another provider's field): inside
# the tree (a real branch glyph leads the line), any label with a credential-looking word has its value masked.
# A public-key label (``Public key``, ``Server public key``, ``PublicKey``) is not secret and stays readable.


def _words(*words: str) -> str:
    """Match one of ``words`` as a word: ``key``/``Key`` alone, a camel-case hump (``PrivateKey``), or all caps."""
    lower, title, upper = ("|".join(f(w) for w in words) for f in (str.lower, str.capitalize, str.upper))
    return (rf"(?:(?<![A-Za-z])(?:{lower}|{title})s?(?![a-z])"
            rf"|(?<=[a-z])(?:{title})s?(?![a-z])"
            rf"|(?<![a-z])(?:{upper})S?(?![A-Za-z]))")  # fmt: skip


_CREDENTIAL = _words("key", "passphrase", "password", "passwd", "secret", "token", "psk")
_PUBLIC_KEY = re.compile(_words("public") + r"[\s_-]?" + _words("key"))
_SUMMARY_ANY = re.compile(
    r"^(?P<lead>[\s|\u2502]*(?:[\u251c\u2514]\u2500\u2500|[|`+]--)\s*)"
    rf"(?P<label>[^:]*?{_CREDENTIAL}[^:]*?)"
    r"(?P<sep>\s*:\s*)\S.*$"
)


def _mask_any(m: re.Match[str]) -> str:
    label = m["label"]
    # kept only when the public key is the label's one credential word ("Public key password" is still masked)
    if _PUBLIC_KEY.search(label) and not re.search(_CREDENTIAL, _PUBLIC_KEY.sub(" ", label)):
        return m[0]
    return f"{m['lead']}{label}{m['sep']}{MASK}"


_lock = threading.Lock()
_values: set[str] = set()
_pattern: re.Pattern[str] | None = None


def register_secret_value(value: str) -> bool:
    """Add a value to the registry; return False if it is too short to scan for."""
    global _pattern
    if len(value) < MIN_VALUE_LEN:
        return False
    with _lock:
        _values.add(value)
        _pattern = None
    return True


def reset() -> None:
    """Forget every registered value (tests)."""
    global _pattern
    with _lock:
        _values.clear()
        _pattern = None


def _value_pattern() -> re.Pattern[str] | None:
    global _pattern
    with _lock:
        if _pattern is None and _values:
            ordered = sorted(_values, key=len, reverse=True)  # longest first
            _pattern = re.compile("|".join(re.escape(v) for v in ordered))
        return _pattern


def redact(text: str) -> str:
    """Mask known secret values and common credential shapes in ``text``."""
    pattern = _value_pattern()
    if pattern is not None:
        text = pattern.sub(MASK, text)
    text = _USERINFO.sub(rf"\1{MASK}@", text)
    text = _AUTH.sub(rf"\1\2 {MASK}", text)
    return _KEYVAL.sub(rf"\1{MASK}", text)


def redact_summary_line(line: str) -> str:
    """Mask the credential previews of one gluetun settings-summary line (``Private key: ...`` and friends)."""
    line = _SUMMARY.sub(rf"\g<lead>\g<label>\g<sep>{MASK}", line)
    line = _SUMMARY_ANY.sub(_mask_any, line)
    return _SUMMARY_TOKEN.sub(rf"\g<1>{MASK})", line)


class RedactingFormatter(logging.Formatter):
    """Redacts the final formatted record (message, traceback and stack)."""

    redacts = True  # the marker ``_redacts`` looks for; a wrapper sets it only when its own output is redacted

    def __init__(self, inner: logging.Formatter | None = None) -> None:
        super().__init__()
        self.inner = inner or logging.Formatter()

    def format(self, record: logging.LogRecord) -> str:
        """Format with the wrapped formatter, then redact."""
        return redact(self.inner.format(record))


def _redacts(formatter: logging.Formatter | None) -> bool:
    """Return whether ``formatter`` says its own output is redacted (an explicit ``redacts is True`` marker)."""
    return getattr(formatter, "redacts", False) is True  # a mock's auto-attribute is not ``True``


def install_log_redaction() -> None:
    """Wrap every handler formatter on the root and uvicorn loggers that does not already redact (idempotent)."""
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
        for handler in logging.getLogger(name).handlers:
            if not _redacts(handler.formatter):
                handler.setFormatter(RedactingFormatter(handler.formatter))
