"""The managed-entry display suffix and Prowlarr proxy tag: every spelling is read, today's is written."""

from __future__ import annotations

from stackhull.links.markers import (
    ADOPTED_PROXY_TAG, ADOPTED_SUFFIX, CURRENT_PROXY_TAG, CURRENT_SUFFIX, LEGACY_PROXY_TAG, LEGACY_SUFFIX,
    PROXY_TAGS, SUFFIXES, is_ours_name, is_ours_tag, strip_suffix, with_suffix,
)


def test_with_suffix_writes_todays_spelling():
    assert CURRENT_SUFFIX == " (CS)"
    assert LEGACY_SUFFIX == " (CS)"  # the pre-flip spelling reads keep accepting
    assert with_suffix("Sonarr") == "Sonarr (CS)"
    assert with_suffix("Mirror") == "Mirror (CS)"


def test_every_display_suffix_is_recognised():
    assert SUFFIXES == (ADOPTED_SUFFIX, CURRENT_SUFFIX) == (" (StackHull)", " (CS)")
    assert is_ours_name("Sonarr (CS)")
    assert is_ours_name("Sonarr (StackHull)")
    assert not is_ours_name("Sonarr")
    assert not is_ours_name(None)
    assert not is_ours_name("Sonarr (CS) copy")  # the suffix must end the name, not merely appear in it


def test_strip_suffix_removes_either_spelling():
    assert strip_suffix("Sonarr (CS)") == "Sonarr"
    assert strip_suffix("Sonarr (StackHull)") == "Sonarr"
    assert strip_suffix("Sonarr") == "Sonarr"


def test_proxy_tag_reads_both_spellings_and_writes_the_current_one():
    assert CURRENT_PROXY_TAG == "cs-cf"
    assert LEGACY_PROXY_TAG == "cs-cf"  # the pre-flip tag reads keep accepting
    assert PROXY_TAGS == (ADOPTED_PROXY_TAG, CURRENT_PROXY_TAG) == ("hull-cf", "cs-cf")
    assert is_ours_tag("cs-cf")
    assert is_ours_tag("hull-cf")
    assert not is_ours_tag("other")
    assert not is_ours_tag("cs-cf-2") and not is_ours_tag("CS-CF")  # exact labels only
