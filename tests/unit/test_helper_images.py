import pytest

from stackhull.docker import images
from stackhull.docker.images import (
    HELPER_IMAGES,
    HelperImage,
    helper_image,
    validate_pinned_ref,
    validate_table,
)

HEX = "a" * 64


def test_every_helper_image_is_digest_pinned():
    assert validate_table(HELPER_IMAGES.values()) == []
    for name, entry in HELPER_IMAGES.items():
        assert entry.name == name
        assert validate_pinned_ref(entry.ref)


def test_pin_validator_rejects_tags():
    for bad in (
        "busybox:1.36",
        "busybox:latest",
        f"busybox:latest@sha256:{HEX}",
        f"busybox@sha256:{'A' * 64}",
        f"busybox@sha256:{'a' * 63}",
        f"busybox@sha512:{HEX}",
        f"busybox @sha256:{HEX}",
        f"busybox@sha256:{HEX}\n",
        "",
    ):
        assert not validate_pinned_ref(bad), bad
    assert validate_pinned_ref(f"host:5000/a/b:1.2@sha256:{HEX}")
    assert validate_pinned_ref(f"busybox@sha256:{HEX}")
    assert validate_pinned_ref(f"ghcr.io/org/img:v1@sha256:{HEX}")


def test_validate_table_reports_problems():
    ok = HelperImage("a", f"busybox@sha256:{HEX}", "probe", "WP-06")
    bad_ref = HelperImage("b", "busybox:1", "probe", "WP-06")
    bad_owner = HelperImage("c", f"busybox@sha256:{HEX}", "probe", "WP6")
    assert validate_table([ok]) == []
    assert len(validate_table([ok, ok])) == 1
    assert len(validate_table([bad_ref])) == 1
    assert len(validate_table([bad_owner])) == 1


def test_helper_image_lookup(monkeypatch):
    entry = HelperImage("probe", f"busybox@sha256:{HEX}", "ipv6 probe", "WP-06")
    monkeypatch.setattr(images, "HELPER_IMAGES", {"probe": entry})
    assert helper_image("probe") == entry.ref
    with pytest.raises(KeyError, match="probe"):
        helper_image("missing")


def test_table_is_read_only():
    with pytest.raises(TypeError):
        HELPER_IMAGES["x"] = None


def test_traefik_pin_is_a_multi_arch_index_digest_with_a_v3_tag():
    repo, tag, digest = images.pin_parts("traefik")
    assert (repo, tag) == ("docker.io/library/traefik", "v3.7.19")
    assert digest == "sha256:a6c0194dda77bcb804824580f36fa7edc56e315b1acfe933366c8b52844a78a4"
    assert HELPER_IMAGES["traefik"].owner_wp == "WP-14"


def test_lego_pin_is_a_v5_digest_pin():
    repo, tag, digest = images.pin_parts("lego")
    assert (repo, tag) == ("docker.io/goacme/lego", "v5.5.2")
    assert digest.startswith("sha256:") and len(digest) == 71
    assert HELPER_IMAGES["lego"].owner_wp == "WP-15"


def test_pin_parts_without_a_tag(monkeypatch):
    entry = HelperImage("t", f"host:5000/a/b@sha256:{HEX}", "x", "WP-06")
    monkeypatch.setattr(images, "HELPER_IMAGES", {"t": entry})
    assert images.pin_parts("t") == ("host:5000/a/b", "", f"sha256:{HEX}")


def test_stalwart_upgrade_pins_are_multi_arch_index_digests():
    want = {
        "stalwart-016": ("docker.io/stalwartlabs/stalwart", "v0.16.27",
                         "sha256:c429b311c93db5606598abc1c68225a85a6953183848ae01bee9c6a98885836c"),
        "stalwart-migrate": ("docker.io/stalwartlabs/stalwart-migrate", "1.0.8",
                             "sha256:fa4ed9864bd9c1ee2da858c3db556d713d2c964b92a743f952f7a71da54d80e7"),
        "stalwart-cli": ("docker.io/stalwartlabs/cli", "1.0.14",
                         "sha256:5b70732cb69cdab3ff0894c501544cf0bfa180fa75bcd0eeba4eebe04c1064e1"),
    }
    for name, parts in want.items():
        assert images.pin_parts(name) == parts
        assert HELPER_IMAGES[name].owner_wp == "WP-215e"


def test_owner_accepts_a_three_digit_wp_with_a_suffix():
    assert validate_table([HelperImage("a", f"busybox@sha256:{HEX}", "x", "WP-215e")]) == []
    assert len(validate_table([HelperImage("a", f"busybox@sha256:{HEX}", "x", "WP-2150")])) == 1


def test_docker_api_proxy_pin_is_a_multi_arch_index_digest():
    """wollomatic/socket-proxy 1.14.0 (ADR-091): resolved from the Docker Hub registry API, never invented."""
    assert images.pin_parts("docker-api-proxy") == (
        "docker.io/wollomatic/socket-proxy", "1.14.0",
        "sha256:fead157c4de4092461267092be49c993c2e6dd296a54c89ed04b8c870016b045",
    )  # fmt: skip
    entry = HELPER_IMAGES["docker-api-proxy"]
    assert entry.owner_wp == "WP-256" and "docker_api" in entry.purpose
    assert validate_pinned_ref(entry.ref)


def test_every_helper_image_has_a_call_site():
    """An entry nothing reads is a pin that looks maintained and is not (the probe pins went stale that way)."""
    from pathlib import Path

    from stackhull.net import probe_v6

    root = Path(images.__file__).resolve().parent.parent
    texts = [p.read_text(encoding="utf-8") for p in root.rglob("*.py") if p.name != "images.py"]
    # the doctor IPv6 probe builds ``probe-<libc>`` at run time, once per libc
    assert 'helper_image(f"probe-{libc}")' in (root / "net" / "probe_v6.py").read_text(encoding="utf-8")
    dynamic = {f"probe-{libc}" for libc in probe_v6.LIBCS}
    assert dynamic == {"probe-musl", "probe-glibc"}
    for name in HELPER_IMAGES:
        assert name in dynamic or any(f'"{name}"' in text for text in texts), f"{name} has no call site"
