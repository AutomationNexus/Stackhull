"""The spellings a StackHull ownership marker in another app's state may carry.

The Homepage managed header and the Jellyfin, Audiobookshelf and autobrr API key names are display-cased
product names that also serve as exact-match ownership tests. A host adopted from the predecessor still
carries the predecessor's spelling, and a display rename will write another one, so every read accepts all
the spellings ever written while every write keeps :data:`CURRENT`. The managed-entry display suffix and the
Prowlarr proxy tag follow the same rule (:data:`SUFFIXES`, :data:`PROXY_TAGS`).
"""

from __future__ import annotations

from stackhull.core import naming

CURRENT = "Stackhull"  # what every marker is written with
ADOPTED = "StackHull"  # the display-cased spelling a rename adopts; recognised before it is written
PREDECESSOR = "CognitiveSystems"  # what the predecessor wrote into the same markers

# The exact allowlist every read matches against, current spelling first, then the adopted and predecessor ones.
NAMES: tuple[str, ...] = (CURRENT, ADOPTED, PREDECESSOR)

# The display suffix a managed entry carries in another app's UI. A display rename writes the adopted
# spelling, so every read accepts all of them while every write keeps :data:`CURRENT_SUFFIX`.
CURRENT_SUFFIX = f" ({naming.TAG.upper()})"  # what an entry name is written with today
LEGACY_SUFFIX = " (CS)"  # the spelling hosts carry today; every read must keep accepting it after a flip
ADOPTED_SUFFIX = " (StackHull)"  # the spelling a rename adopts; recognised before it is written
SUFFIXES: tuple[str, ...] = tuple(dict.fromkeys((ADOPTED_SUFFIX, CURRENT_SUFFIX, LEGACY_SUFFIX)))  # every spelling a read accepts

# The Prowlarr tag that marks the managed solver proxy: every read accepts all of them, the current one is written.
CURRENT_PROXY_TAG = f"{naming.PREFIX}cf"
LEGACY_PROXY_TAG = "cs-cf"  # the tag hosts carry today; every read must keep accepting it after a flip
ADOPTED_PROXY_TAG = "hull-cf"
PROXY_TAGS: tuple[str, ...] = tuple(dict.fromkeys((ADOPTED_PROXY_TAG, CURRENT_PROXY_TAG, LEGACY_PROXY_TAG)))


def is_ours_name(name: object) -> bool:
    """Return True when ``name`` ends with one of our display suffixes (a foreign entry carries none)."""
    return isinstance(name, str) and name.endswith(SUFFIXES)


def with_suffix(base: str) -> str:
    """Return the name a managed entry is written with today (the current spelling, a no-op until the rename)."""
    return f"{base}{CURRENT_SUFFIX}"


def strip_suffix(name: str) -> str:
    """Return ``name`` without a trailing display suffix; a name that carries none is returned unchanged."""
    for suffix in SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def is_ours_tag(label: object) -> bool:
    """Return True when ``label`` is one of our Prowlarr tag spellings."""
    return label in PROXY_TAGS
