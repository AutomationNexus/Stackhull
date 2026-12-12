"""Helper-image pin table (SECURITY S15): every entry is digest-pinned, never a tag."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

_PINNED = re.compile(
    r"(?:[a-z0-9]+(?:[._-][a-z0-9]+)*(?::\d+)?/)?"  # optional registry host[:port]/
    r"[a-z0-9]+(?:[._/-][a-z0-9]+)*"  # repository path
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"  # optional human tag
    r"@sha256:[0-9a-f]{64}"
)
_OWNER = re.compile(r"WP-\d{2,3}[a-z]?")  # WP-06, WP-215e


def validate_pinned_ref(ref: str) -> bool:
    """Return True if ``ref`` is ``[host/]path[:tag]@sha256:<64 lowercase hex>`` (tag not ``latest``)."""
    if _PINNED.fullmatch(ref) is None:
        return False
    return ref.split("@", 1)[0].rpartition(":")[2] != "latest"


@dataclass(frozen=True)
class HelperImage:
    """One pinned helper image and the work package that owns the pin."""

    name: str
    ref: str
    purpose: str
    owner_wp: str


def validate_table(entries: Iterable[HelperImage]) -> list[str]:
    """Return a list of problems with ``entries`` (empty when the table is sound)."""
    problems: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        if entry.name in seen:
            problems.append(f"duplicate helper image name {entry.name!r}")
        seen.add(entry.name)
        if not validate_pinned_ref(entry.ref):
            problems.append(f"{entry.name}: ref is not digest-pinned")
        if not _OWNER.fullmatch(entry.owner_wp):
            problems.append(f"{entry.name}: owner_wp {entry.owner_wp!r} is not WP-NN[N][x]")
    return problems


# Each entry is added by the change that needs it; ``owner_wp`` keeps that change's tag.
# Probe pins: index digests of python:3.12.15-{alpine,slim}, re-resolved 2026-12-11 from the
# Docker Hub registry API (HEAD /v2/library/python/manifests/<tag>, Docker-Content-Digest). Both tags were
# last pushed 2026-10-22 (a rebuild of the same Python release), which the first resolution (2026-10-14) predates.
# Both are used: ``net/probe_v6.py`` runs the doctor IPv6 probe in each, naming the image ``probe-<libc>``.
HELPER_IMAGES: Mapping[str, HelperImage] = MappingProxyType(
    {
        "probe-musl": HelperImage(
            "probe-musl",
            "docker.io/library/python:3.12.15-alpine"
            "@sha256:b658b05ce9c4eb97ec6fc19424818a1f31993659c2b505a532f470e83807815d",
            "doctor IPv6 and bridge-to-host probe (musl)",
            "WP-06",
        ),
        "probe-glibc": HelperImage(
            "probe-glibc",
            "docker.io/library/python:3.12.15-slim"
            "@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704",
            "doctor IPv6 probe (glibc, debian-slim)",
            "WP-06",
        ),
        # Traefik pin: v3.7.19, the latest non-prerelease v3 (registry
        # listing 2026-11-20). The digest is the multi-arch OCI image index (linux/amd64 and linux/arm64)
        # from the Docker Hub registry API (HEAD /v2/library/traefik/manifests/v3.7.19,
        # Docker-Content-Digest), resolved 2026-11-20. The tag 3.7.19 resolves to the same digest.
        "traefik": HelperImage(
            "traefik",
            "docker.io/library/traefik:v3.7.19"
            "@sha256:a6c0194dda77bcb804824580f36fa7edc56e315b1acfe933366c8b52844a78a4",
            "built-in edge proxy (Traefik)",
            "WP-14",
        ),
        # lego pin: release v5.5.2 (2026-09-23), the multi-arch OCI index (linux/amd64, arm64,
        # armv6, armv7) from the Docker Hub registry API (HEAD /v2/goacme/lego/manifests/v5.5.2,
        # Docker-Content-Digest), resolved 2026-10-15. The entrypoint is /lego; argv starts with `run`.
        "lego": HelperImage(
            "lego",
            "docker.io/goacme/lego:v5.5.2"
            "@sha256:1944e8c36055beec47c7de6f15202b41128be75eea0ffa257f0c14d93c5155fd",
            "ACME client (lego), one-shot certificate issue",
            "WP-15",
        ),
        # gluetun pin: release v3.41.3, the multi-arch OCI index, resolved 2026-10-18 from the
        # Docker Hub registry API (HEAD /v2/qmcgaw/gluetun/manifests/v3.41.3, Docker-Content-Digest).
        "gluetun": HelperImage(
            "gluetun",
            "docker.io/qmcgaw/gluetun:v3.41.3"
            "@sha256:fa19cc76b2af13d57a8d3dc3066f2ada061b1c761b8aecf989b3877c0486e027",
            "VPN client sidecar (gluetun) with a firewall kill-switch",
            "WP-31",
        ),
        # Stalwart upgrade helpers. Multi-arch OCI image indexes (linux/amd64 and linux/arm64;
        # the 0.16 image adds linux/arm) from the Docker Hub registry API (HEAD /v2/<repo>/manifests/<tag>,
        # Docker-Content-Digest), resolved 2026-11-21. 0.16.27 is the one release stalwart-migrate reads;
        # stalwart-migrate 1.0.8 (2026-11-11) writes stores for Stalwart 1.0.3 and later; cli 1.0.14
        # (2026-10-25) is the last 1.x CLI, the line that speaks to a 0.16 server (2.0.0 targets Stalwart 1.x).
        "stalwart-016": HelperImage(
            "stalwart-016",
            "docker.io/stalwartlabs/stalwart:v0.16.27"
            "@sha256:c429b311c93db5606598abc1c68225a85a6953183848ae01bee9c6a98885836c",
            "Stalwart 0.16.27 in recovery mode on a copy of the 0.15 store (stalwart.upgrade P2)",
            "WP-215e",
        ),
        "stalwart-migrate": HelperImage(
            "stalwart-migrate",
            "docker.io/stalwartlabs/stalwart-migrate:1.0.8"
            "@sha256:fa4ed9864bd9c1ee2da858c3db556d713d2c964b92a743f952f7a71da54d80e7",
            "copies a stopped 0.16.27 store into a new 1.x store (stalwart.upgrade P3)",
            "WP-215e",
        ),
        "stalwart-cli": HelperImage(
            "stalwart-cli",
            "docker.io/stalwartlabs/cli:1.0.14"
            "@sha256:5b70732cb69cdab3ff0894c501544cf0bfa180fa75bcd0eeba4eebe04c1064e1",
            "stalwart-cli apply of the converted 0.15 settings onto the 0.16 copy (stalwart.upgrade P2)",
            "WP-215e",
        ),
        # docker-api-proxy pin: wollomatic/socket-proxy 1.14.0, a scratch image (no shell,
        # no healthcheck) that filters the Docker API by method and path regex. The digest is the multi-arch
        # OCI image index from the Docker Hub registry API (HEAD /v2/wollomatic/socket-proxy/manifests/1.14.0,
        # Docker-Content-Digest), resolved 2026-11-28. The entrypoint is /socket-proxy; argv is its flags.
        "docker-api-proxy": HelperImage(
            "docker-api-proxy",
            "docker.io/wollomatic/socket-proxy:1.14.0"
            "@sha256:fead157c4de4092461267092be49c993c2e6dd296a54c89ed04b8c870016b045",
            "GET-only Docker API socket proxy beside an allowlisted app (docker_api: read)",
            "WP-256",
        ),
    }
)


def helper_image(name: str) -> str:
    """Return the pinned ref for ``name``; there is no tag fallback."""
    try:
        return HELPER_IMAGES[name].ref
    except KeyError:
        known = ", ".join(sorted(HELPER_IMAGES)) or "none"
        raise KeyError(f"unknown helper image {name!r} (known: {known})") from None


def pin_parts(name: str) -> tuple[str, str, str]:
    """Return ``(repository, tag, digest)`` of the pin for ``name`` (the tag is ``""`` if absent)."""
    named, _, digest = helper_image(name).partition("@")
    repo, sep, tag = named.rpartition(":")
    if not sep or "/" in tag:
        repo, tag = named, ""
    return repo, tag, digest
