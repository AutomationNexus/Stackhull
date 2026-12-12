"""The bundled catalog pins every container to an exact version and declares how to find newer ones (WP-210)."""

import re
from importlib import resources

import pytest

from stackhull.apps.registry import Registry
from stackhull.updates import versions

def _every_manifest():
    """Yield ``(label, manifest)`` for generation 0 and every later generation (``stalwart@1``, ...)."""
    reg = Registry.load()
    for m in reg.all():
        yield m.id, m
        for generation in reg.generations_of(m.id):
            if generation:
                yield f"{m.id}@{generation}", reg.get_generation(m.id, generation)


CONTAINERS = [
    (f"{label}/{key}", spec)
    for label, m in _every_manifest()
    for key, spec in m.all_containers.items()
]

# containers allowed to have no update block, each with its reason
NO_UPDATE_BLOCK = {
    "whisparr/main": "hotio's `v2-2.3.0-release.455` carries a `v2-` prefix the version parser cannot read; digest-only",
    "immich/database": "the immich vectorchord/pgvectors Postgres tag (14-vectorchord0.4.3-pgvectors0.2.0) is not a "
                       "version of one series; pinned by tag with auto_update off, digest-only",
}

# a container with no update block gets no R5 floating-tag guard, so only its own manifest flag keeps the
# schedule off its digest; an exception must say why the tag is safe to move
NO_UPDATE_BLOCK_AUTO = {
    "whisparr/main": "the hotio release tag is a fixed build re-pushed, not an untested rolling build",
}

# containers allowed an exact-version-less tag, each with its reason
FLOATING_TAG: dict[str, str] = {}

# the pin must read as a dotted version of at least three numbers somewhere in the tag
EXACT = re.compile(r"\d+\.\d+\.\d+")


def test_catalog_has_containers():
    assert len(CONTAINERS) >= 40


@pytest.mark.parametrize(("name", "spec"), CONTAINERS, ids=[n for n, _ in CONTAINERS])
def test_no_floating_tag(name, spec):
    if name in FLOATING_TAG:
        return
    assert spec.tag != "latest", f"{name} uses latest"
    assert EXACT.search(spec.tag), f"{name} tag {spec.tag!r} is not an exact version"


@pytest.mark.parametrize(("name", "spec"), CONTAINERS, ids=[n for n, _ in CONTAINERS])
def test_update_block_present(name, spec):
    if name in NO_UPDATE_BLOCK:
        assert spec.update is None, f"{name} is allowlisted but has an update block: drop it from the allowlist"
        return
    assert spec.update is not None, f"{name} has no update block"


@pytest.mark.parametrize(("name", "spec"), CONTAINERS, ids=[n for n, _ in CONTAINERS])
def test_a_container_with_no_update_block_pins_itself_manual(name, spec):
    """No update block means no floating-tag guard, so auto_update: false is the only thing holding the schedule."""
    if name not in NO_UPDATE_BLOCK or name in NO_UPDATE_BLOCK_AUTO:
        return
    assert spec.auto_update is False, f"{name} has no update block and auto_update on: the schedule could move it"


@pytest.mark.parametrize(("name", "spec"), CONTAINERS, ids=[n for n, _ in CONTAINERS])
def test_pin_reads_as_a_release_of_its_series(name, spec):
    if spec.update is None or name in FLOATING_TAG:
        return
    assert versions.parse(spec.tag, spec.update.scheme, spec.update.series) is not None, (
        f"{name}: {spec.tag!r} is not a {spec.update.scheme} release of {spec.update.series}"
    )


def test_allowlists_name_real_containers():
    names = {n for n, _ in CONTAINERS}
    assert set(NO_UPDATE_BLOCK) <= names
    assert set(FLOATING_TAG) <= names
    assert set(NO_UPDATE_BLOCK_AUTO) <= set(NO_UPDATE_BLOCK)
    assert all(NO_UPDATE_BLOCK.values()) and all(FLOATING_TAG.values()) and all(NO_UPDATE_BLOCK_AUTO.values())


def test_betterdesk_images_share_one_pin():
    by = dict(CONTAINERS)
    assert by["betterdesk/main"].tag == by["betterdesk/server"].tag
    assert by["betterdesk/main"].update == by["betterdesk/server"].update


# WP-349: every container with an update block names the newest upstream line Stackhull has tested (its ceiling), or says why
# none applies. The exempt set is the whole list; adding to it is a reviewed, deliberate act (D8).
CEILING_EXEMPT = {
    "chrome/main": "rolling browser build",
    "firefox/main": "rolling browser build",
    "traefik/main": "helper image that moves with the manager release",
}
UPDATE_CONTAINERS = [(n, s) for n, s in CONTAINERS if s.update is not None]


@pytest.mark.parametrize(("name", "spec"), UPDATE_CONTAINERS, ids=[n for n, _ in UPDATE_CONTAINERS])
def test_every_update_block_has_exactly_one_of_ceiling_and_ceiling_exempt(name, spec):
    u = spec.update
    assert (u.ceiling is None) != (u.ceiling_exempt is None), (
        f"{name}: set exactly one of update.ceiling (the tested line) or update.ceiling_exempt (the reason)")
    if u.ceiling is not None:
        assert versions.parse_ceiling(u.ceiling, u.scheme) is not None, f"{name}: bad ceiling {u.ceiling!r}"


def test_the_exempt_set_is_exactly_the_reviewed_list():
    exempt = {n for n, s in UPDATE_CONTAINERS if s.update.ceiling_exempt is not None}
    assert exempt == set(CEILING_EXEMPT)


@pytest.mark.parametrize(("name", "spec"), UPDATE_CONTAINERS, ids=[n for n, _ in UPDATE_CONTAINERS])
def test_the_pin_is_within_its_ceiling(name, spec):
    u = spec.update
    if u.ceiling is None:
        return
    ver = versions.parse(spec.tag, u.scheme, u.series)
    if ver is not None:
        parts = ver.parts
    else:  # a floating one-part pin such as wg-easy's `14`
        parts = tuple(int(x) for x in re.match(r"v?(\d+(?:\.\d+)*)", spec.tag)[1].split("."))
    assert versions.within_ceiling(versions.Version(parts, 0, spec.tag), versions.parse_ceiling(u.ceiling, u.scheme)), (
        f"{name}: pin {spec.tag!r} is above ceiling {u.ceiling!r}")


def test_the_digest_only_containers_carry_no_ceiling():
    assert all(s.update is None for n, s in CONTAINERS if n in NO_UPDATE_BLOCK)


def test_sftpgo_is_pinned_to_a_stable_release_of_its_alpine_slim_line():
    """SFTPGo used to follow a rolling edge build with the schedule held off; it is a pinned 2.8 release now."""
    spec = dict(CONTAINERS)["sftpgo/main"]
    assert spec.tag == "v2.8.0-alpine-slim" and spec.auto_update is not False
    u = spec.update
    assert u is not None and u.scheme == "semver" and u.ceiling == "2.8"
    ceiling = versions.parse_ceiling(u.ceiling, u.scheme)
    reads = lambda tag: versions.parse(tag, u.scheme, u.series)  # noqa: E731
    assert reads(spec.tag) is not None and versions.within_ceiling(reads(spec.tag), ceiling)
    assert reads("v2.8.1-alpine-slim") is not None and versions.within_ceiling(reads("v2.8.1-alpine-slim"), ceiling)
    assert not versions.within_ceiling(reads("v2.9.0-alpine-slim"), ceiling)  # a new minor waits for a tested pin
    for other in ("edge-alpine-slim", "v2.8.0", "v2.8.0-alpine", "v2.8.0-slim", "v2.8-alpine-slim", "v2.8.0-plugins"):
        assert reads(other) is None, f"{other} is another variant of the image and must not read as a release"
    text = (resources.files("stackhull.apps") / "sftpgo" / "app.yml").read_text(encoding="utf-8")
    assert "auto_update: false" not in text and "edge" not in spec.tag


def test_a_follower_shares_its_mains_ceiling_in_the_catalog():
    by = dict(CONTAINERS)
    assert by["immich/ml"].update.ceiling == by["immich/main"].update.ceiling == "3.4"


def test_wizarr_is_calver_and_wg_easy_carries_its_tested_line():
    by = dict(CONTAINERS)
    assert by["wizarr/main"].update.ceiling == "2026.12" and by["wg-easy/main"].update.ceiling == "15.5"
