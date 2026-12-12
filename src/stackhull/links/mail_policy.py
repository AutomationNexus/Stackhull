"""The MTA-STS policy StackHull keeps in Stalwart and publishes the id of: one source for both sides.

Notes
-----
Stalwart v0.15.5 reads the policy from ``session.mta-sts.mode`` / ``.mx`` / ``.max-age``
(``crates/common/src/config/smtp/resolver.rs`` ``Policy::try_parse``; ``max-age`` defaults to ``7d``) and
serves it at ``https://mta-sts.<zone>/.well-known/mta-sts.txt``. The stalwart ``configure`` hook writes
``mta_sts_keys``; ``dns.mail`` hashes ``mta_sts_policy`` (built from the same keys) into the TXT id, so a
policy change always changes the id. Stalwart's own id (a Rust ``DefaultHasher`` value) is not reproducible
outside Stalwart and is not needed: receivers compare the id only with the last one they saw.
"""

from __future__ import annotations

MODES = ("testing", "enforce")  # ``settings.dns.mta_sts_mode``
MODE = "testing"  # the default: enforce only once the operator has seen the mail flow work
MAX_AGE = "7d"  # Stalwart's default
MAX_AGE_SECONDS = 7 * 86400


def mail_host(zone: str) -> str:
    """Return the MX host of ``zone`` (``mail.<zone>``)."""
    return f"mail.{zone}"


def mta_sts_keys(zone: str, mode: str | None = None) -> dict[str, str | list[str]]:
    """Return the ``config.toml`` keys of the policy (``mx`` is a list, as Stalwart reads ``values``).

    ``mode`` is ``settings.dns.mta_sts_mode``; anything else falls back to ``MODE``.
    """
    mode = mode if mode in MODES else MODE
    return {"session.mta-sts.mode": mode, "session.mta-sts.mx": [mail_host(zone)],
            "session.mta-sts.max-age": MAX_AGE}  # fmt: skip


def mta_sts_policy(zone: str, mode: str | None = None) -> str:
    """Return the policy text (RFC 8461 section 3.2) the keys of ``mta_sts_keys`` make Stalwart serve."""
    keys = mta_sts_keys(zone, mode)
    mx = "".join(f"mx: {m}\n" for m in keys["session.mta-sts.mx"])
    return f"version: STSv1\nmode: {keys['session.mta-sts.mode']}\n{mx}max_age: {MAX_AGE_SECONDS}\n"


def mta_sts_jmap(zone: str, mode: str | None = None) -> dict[str, str | list[str] | int]:
    """Return the same policy as the generation-1 ``MtaSts`` singleton fields.

    ``mode`` is validated like ``mta_sts_keys``; ``mxHosts`` is the one MX host; ``maxAge`` is milliseconds.
    Both mappings carry the same mode, host and
    age, so ``mta_sts_policy`` (and the id StackHull publishes) stays valid for either generation.
    """
    keys = mta_sts_keys(zone, mode)
    return {"mode": keys["session.mta-sts.mode"], "mxHosts": list(keys["session.mta-sts.mx"]),
            "maxAge": MAX_AGE_SECONDS * 1000}  # fmt: skip
