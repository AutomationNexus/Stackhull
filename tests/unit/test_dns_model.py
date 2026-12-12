"""The DNS record model (identity, owner comment, normalisation)."""

from __future__ import annotations

import pytest

from stackhull.dns.model import (
    OWNER_TAG,
    Record,
    comment_for,
    comment_matches,
    is_ours,
    key,
    normalize_content,
    parse_comment,
    previous_owner,
)


def test_key_is_type_name_source():
    r = Record("A", "app.example.com", "192.0.2.1", source="app:demo")
    assert key(r) == ("A", "app.example.com", "app:demo")


def test_comment_round_trips_and_is_short():
    r = Record("AAAA", "a.example.com", "2001:db8::1", source="route:media")
    c = comment_for(r)
    assert c == f"{OWNER_TAG} [route:media]" and len(c) <= 100
    assert parse_comment(c) == "route:media"


@pytest.mark.parametrize("c", [None, "", "hand made", f"{OWNER_TAG}", f"{OWNER_TAG} []", "x " + OWNER_TAG + " [a]"])
def test_a_foreign_comment_is_not_ours(c):
    assert parse_comment(c) is None


def test_an_oversized_source_is_refused():
    with pytest.raises(ValueError):
        comment_for(Record("TXT", "a.example.com", "x", source="s" * 90))


def test_normalize_ipv6_compresses():
    assert normalize_content("AAAA", "2001:0db8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"


def test_normalize_txt_unquotes_and_joins():
    assert normalize_content("TXT", '"v=spf1 " "-all"') == "v=spf1 -all"
    assert normalize_content("TXT", "plain") == "plain"


def test_normalize_targets_lowercase_without_trailing_dot():
    assert normalize_content("CNAME", "Host.Example.COM.") == "host.example.com"
    assert normalize_content("MX", "Mail.Example.com.") == "mail.example.com"


@pytest.mark.parametrize("word", ["Stackhull", "StackHull"])
def test_both_spellings_of_the_owner_note_parse_to_the_same_source(word):
    assert parse_comment(f"managed by {word} [app:demo]") == "app:demo"


@pytest.mark.parametrize("c", ["managed by stackhull [a]", "managed by STACKHULL [a]", "managed by Other [a]",
                               "managed by StackHull [a] extra", "managed by StackHull[a]"])
def test_a_note_with_another_word_or_shape_stays_foreign(c):
    assert parse_comment(c) is None


def test_the_written_note_and_owner_stay_on_the_current_spelling():
    r = Record("A", "a.example.com", "192.0.2.1", source="panel")
    assert comment_for(r) == "managed by Stackhull [panel]" and r.owner == "cs"


def test_both_owner_values_are_ours_and_other_values_are_not():
    assert is_ours("cs") and is_ours("hull")
    assert not any(is_ours(o) for o in ("foreign", "manual", "", None, "Hull"))


@pytest.mark.parametrize("comment,ok", [
    (None, False), ("", False), ("managed by stackhull [panel]", False), ("managed by Stackhull [other]", False),
    (" managed by Stackhull [panel] ", False), ("managed by Stackhull [panel]", True),
    ("managed by StackHull [panel]", True),
])
def test_comment_matches_needs_the_exact_note_in_either_spelling(comment, ok):
    assert comment_matches(comment, Record("A", "a.example.com", "192.0.2.1", source="panel")) is ok


@pytest.mark.parametrize("word", ["Formerapp", "Old-tool", "x"])
def test_a_one_word_owner_note_of_another_tool_reads_as_a_previous_owner(word):
    assert previous_owner(f"managed by {word} [app:demo]") == (word, "app:demo")


@pytest.mark.parametrize("word", ["StackHull", "StackHull", "stackhull", "STACKHULL"])
def test_our_own_note_in_any_casing_is_never_a_previous_owner(word):
    assert previous_owner(f"managed by {word} [panel]") is None


@pytest.mark.parametrize("c", [None, "", "managed by two words [a]", "managed by Other[a]", "managed by Other [a b]",
                               "managed by Other [a] extra", "hand-made", "managed by Other []"])
def test_a_note_outside_the_owner_shape_is_no_previous_owner(c):
    assert previous_owner(c) is None
