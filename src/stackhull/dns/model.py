"""The DNS record model: identity, the owner comment and content normalisation."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Literal

from stackhull.core import naming

RecordType = Literal["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "CAA", "TLSA"]
RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "TXT", "MX", "SRV", "CAA", "TLSA")
Owner = Literal["cs", "hull", "manual", "foreign"]  # foreign: a live record without the owner comment

OWNER_TAG = "managed by Stackhull"  # the spelling written today
PRODUCT_WORDS = ("Stackhull", "StackHull")  # both spellings are read as ours
OURS = ("cs", "hull")  # every owner value read as ours; the written one is ``naming.DNS_OWNER``
MAX_COMMENT = 100  # Cloudflare's free-plan comment limit
MAX_SOURCE = MAX_COMMENT - len("managed by ") - max(map(len, PRODUCT_WORDS)) - 3  # " [" + "]"
_COMMENT = re.compile(rf"managed by (?:{'|'.join(map(re.escape, PRODUCT_WORDS))}) \[([^\]\s]{{1,{MAX_SOURCE}}})\]")
# any one-word owner in the same shape; ``previous_owner`` keeps it only when the word is not one of ours
_ANY_OWNER = re.compile(rf"managed by ([A-Za-z][A-Za-z0-9_.-]{{0,39}}) \[([^\]\s]{{1,{MAX_SOURCE}}})\]")
_OUR_WORDS = frozenset(w.lower() for w in PRODUCT_WORDS)


@dataclass(frozen=True)
class Record:
    """One desired or live record. ``name`` is a lowercase FQDN without a trailing dot.

    ``proxied`` is the live Cloudflare orange-cloud state for an A, AAAA or CNAME; StackHull never sets it
    on a desired record (``None``) and only carries it back from a live record so an update keeps it.
    """

    type: RecordType
    name: str
    content: str
    ttl: int = 300
    priority: int | None = None
    data: dict[str, Any] | None = None
    owner: Owner = naming.DNS_OWNER
    source: str = "panel"
    proxied: bool | None = None

    def __hash__(self) -> int:
        """Hash on the identity fields (``data`` is a dict)."""
        return hash((self.type, self.name, self.content, self.ttl, self.priority, self.source))


def is_ours(owner: str | None) -> bool:
    """Whether an owner value (a live record's or a backup row's) marks a record StackHull manages."""
    return owner in OURS


def key(record: Record) -> tuple[str, str, str]:
    """Return the identity used to match a desired record with a live one."""
    return (record.type, record.name, record.source)


def comment_for(record: Record) -> str:
    """Return the owner comment StackHull writes on a record it manages."""
    text = f"{OWNER_TAG} [{record.source}]"
    if len(text) > MAX_COMMENT or parse_comment(text) != record.source:
        raise ValueError("record source does not fit the owner comment")
    return text


def comment_matches(comment: str | None, record: Record) -> bool:
    """Whether a live comment is the owner note for ``record`` in either product spelling (no rewrite needed)."""
    return (comment or "") in {f"managed by {w} [{record.source}]" for w in PRODUCT_WORDS}


def parse_comment(comment: str | None) -> str | None:
    """Return the source from an owner comment, or ``None`` when the record is not ours."""
    m = _COMMENT.fullmatch((comment or "").strip())
    return m[1] if m else None


def previous_owner(comment: str | None) -> tuple[str, str] | None:
    """Return ``(word, source)`` when a comment is another tool's owner note in our shape, else ``None``.

    The shape is ``managed by <one word> [<source>]`` with our source charset. The rule names no tool: any
    word matches except our own product words, compared case-insensitively, so our note never matches.
    """
    m = _ANY_OWNER.fullmatch((comment or "").strip())
    if m is None or m[1].lower() in _OUR_WORDS:
        return None
    return m[1], m[2]


def fqdn(name: str) -> str:
    """Lowercase a name and drop the trailing dot."""
    return name.strip().lower().rstrip(".")


def normalize_content(type_: str, content: str) -> str:
    """Canonical content text so a diff never flaps."""
    text = content.strip()
    if type_ == "AAAA":
        try:
            return str(ipaddress.IPv6Address(text))
        except ValueError:
            return text
    if type_ in ("CNAME", "MX"):
        return text.lower().rstrip(".")
    if type_ == "TXT":
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', text)
        return "".join(parts) if parts else text
    if type_ == "SRV":  # "<weight> <port> <target>": one space, the target like a CNAME's
        return " ".join(text.split()).lower().rstrip(".")
    if type_ == "CAA":  # '<flags> <tag> "<value>"': one space between the fields, the tag lowercase
        bits = text.split(None, 2)
        return " ".join([*bits[:1], *(b.lower() for b in bits[1:2]), *bits[2:]])
    if type_ == "TLSA":  # "<usage> <selector> <matching type> <hex>": one space, the hex lowercase
        return " ".join(text.split()).lower()
    return text
