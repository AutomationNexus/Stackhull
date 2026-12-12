"""The bounded mount-table reader and the mount declaration/observation model."""

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from stackhull.core import mountinfo as mnt

EDGES = Path(__file__).resolve().parent.parent / "fixtures" / "proc" / "mountinfo_edges.txt"


def edges() -> str:
    return EDGES.read_text(encoding="utf-8")


def points(records) -> list[str]:
    return [r.mount_point for r in records]


# -- the parser -------------------------------------------------------------------------------


def test_every_field_is_normalized():
    table = mnt.parse_mountinfo(edges())
    root = table[0]
    assert (root.mount_id, root.parent_id, root.major_minor) == (22, 1, "8:1")
    assert (root.root, root.mount_point) == ("/", "/")
    assert (root.fstype, root.source) == ("ext4", "synthetic-root")
    assert root.mount_options == ("rw", "relatime")
    assert root.super_options == ("rw", "errors=remount-ro")


def test_octal_escapes_are_unescaped_in_points_and_roots():
    table = mnt.parse_mountinfo(edges())
    assert "/mnt/my library" in points(table)
    assert "\\040" not in "".join(points(table))


def test_bind_records_keep_a_root_distinct_from_the_point():
    record = mnt.find_mount(mnt.parse_mountinfo(edges()), "/mnt/bind")
    assert record is not None and record.mount_point == "/mnt/bind" and record.root == "/srv/media"


def test_malformed_and_truncated_lines_are_skipped_never_fatal():
    table = mnt.parse_mountinfo(edges())
    assert len(table) == 10  # the ten well-formed rows in the fixture
    for bad in ("/mnt/bad", "/mnt/toolong", "/mnt/emptysep",
                "/mnt/shorttail", "/mnt/badparent", "/mnt/trunc"):  # fmt: skip
        assert bad not in points(table)


def test_input_cut_mid_line_parses_the_complete_rows_only():
    table = mnt.parse_mountinfo("22 1 8:1 / / rw - ext4 synthetic-root rw\n45 22 0:53 / /mnt/cut")
    assert points(table) == ["/"]


def test_nested_mounts_resolve_to_the_longest_boundary_match():
    table = mnt.parse_mountinfo(edges())
    assert mnt.find_mount(table, "/mnt/nas/backups/nightly").mount_point == "/mnt/nas/backups"
    assert mnt.find_mount(table, "/mnt/nas/media").mount_point == "/mnt/nas"


def test_a_prefix_that_is_not_a_path_boundary_does_not_match():
    table = mnt.parse_mountinfo(edges())
    assert mnt.find_mount(table, "/mnt/disk/tv").mount_point == "/mnt/disk"
    assert mnt.find_mount(table, "/mnt/disks/tv").mount_point == "/mnt/disks"
    assert mnt.find_mount(table, "/mnt/disks2/tv").mount_point == "/"


def test_the_root_mount_is_the_fallback():
    table = mnt.parse_mountinfo(edges())
    fallback = mnt.find_mount(table, "/srv/stackhull/data")
    assert fallback is not None and fallback.mount_point == "/"


def test_a_later_row_wins_an_overmount_tie():
    table = mnt.parse_mountinfo(
        "1 1 8:1 / /mnt/x rw - ext4 first rw\n2 1 8:2 / /mnt/x rw - xfs second rw\n"
    )
    assert mnt.find_mount(table, "/mnt/x").fstype == "xfs"


def test_the_byte_bound_drops_the_partial_line_it_cut():
    line = "1 1 8:1 / /mnt/x rw - ext4 synthetic" + "a" * 300 + " rw\n"
    table = mnt.read_table(lambda _p: line * 5000)  # about 1.6 MiB
    assert table.available and table.truncated
    assert 0 < len(table.records) < mnt.MAX_RECORDS
    assert table.records[-1].super_options == ("rw",)  # every parsed row is a whole line


def test_the_record_cap_bounds_a_long_table():
    text = "".join(f"{i} 1 8:1 / /mnt/x{i} rw - ext4 synthetic rw\n" for i in range(mnt.MAX_RECORDS + 100))
    table = mnt.read_table(lambda _p: text)
    assert len(table.records) == mnt.MAX_RECORDS and table.truncated


def test_an_absent_file_is_an_unavailable_table_not_an_empty_one():
    table = mnt.read_table(lambda _p: None)
    assert (table.records, table.available, table.truncated) == ((), False, False)


def test_read_table_reads_the_injected_path_only():
    seen = []

    def read(path):
        seen.append(path)
        return edges()

    mnt.read_table(read)
    assert seen == [mnt.MOUNTINFO]


def test_parse_mounts_reads_the_simpler_format():
    text = "synthetic-root / ext4 rw 0 0\nnas.example.com:/export /mnt/nas nfs4 rw 0 0\nbroken\n"
    table = mnt.parse_mounts(text)
    assert [(r.mount_point, r.fstype, r.source) for r in table] == [
        ("/", "ext4", "synthetic-root"), ("/mnt/nas", "nfs4", "nas.example.com:/export")]
    assert table[0].mount_id is None and table[0].major_minor is None
    assert mnt.parse_mounts("x /mnt/my\\040library xfs rw 0 0")[0].mount_point == "/mnt/my library"


def test_parse_mounts_keeps_the_path_boundary_rule():
    text = "root / ext4 rw 0 0\nmedia /mnt/disk xfs rw 0 0\n"
    assert mnt.find_mount(mnt.parse_mounts(text), "/mnt/disks/tv").fstype == "ext4"


# -- resolving the path -----------------------------------------------------------------------


def test_the_realpath_is_used_when_the_target_exists(tmp_path):
    target = tmp_path / "present"
    target.mkdir()
    probe, exists = mnt.resolve_target(str(target))
    assert exists and probe == Path(os.path.realpath(str(target))).as_posix()


def test_the_nearest_existing_ancestor_is_used_and_the_target_marked_absent():
    assert mnt.resolve_target("/srv/data/media", exists=lambda p: p == "/srv",
                              realpath=str) == ("/srv", False)  # fmt: skip


def test_resolution_stops_at_an_existing_root():
    assert mnt.resolve_target("/nowhere/at/all", exists=lambda p: p == "/", realpath=str) == ("/", False)


# -- the declaration --------------------------------------------------------------------------


def test_a_missing_policy_deserializes_to_managed():
    requirement = mnt.MountRequirement()
    assert requirement.policy == "managed" and requirement.identity is None
    assert mnt.MountRequirement.model_validate({}).policy == "managed"
    assert mnt.MountRequirement(policy="managed").identity is None


def test_identity_normalizes_and_validates():
    identity = mnt.MountIdentity(fstype=" nfs4 ", source="nas.example.com:/export ",
                                 root="/srv/media/", major_minor="0:40")  # fmt: skip
    assert (identity.fstype, identity.source, identity.root) == (
        "nfs4", "nas.example.com:/export", "/srv/media")
    for bad in ({"fstype": "  "}, {"root": "relative"}, {"major_minor": "0-40"}, {"nope": "x"},
                {}):  # fmt: skip
        with pytest.raises(ValidationError):
            mnt.MountIdentity(**bad)


def test_a_managed_path_cannot_carry_an_identity():
    with pytest.raises(ValidationError, match="managed path has no declared identity"):
        mnt.MountRequirement(policy="managed", identity={"fstype": "ext4"})


def test_required_external_needs_an_identity():
    with pytest.raises(ValidationError, match="required_external needs an identity"):
        mnt.MountRequirement(policy="required_external")
    assert mnt.MountRequirement(policy="required_external", identity={"fstype": "nfs4"}).identity


def test_optional_external_may_be_anonymous():
    requirement = mnt.MountRequirement(policy="optional_external")
    assert requirement.identity is None


def test_identity_mismatches_names_every_wrong_field():
    record = mnt.MountRecord(mount_point="/mnt/nas", fstype="nfs4",
                             source="nas.example.com:/export", root="/", major_minor="0:40")  # fmt: skip
    identity = mnt.MountIdentity(fstype="ext4", source="nas.example.com:/export",
                                 root="/other", major_minor="0:99")  # fmt: skip
    assert mnt.identity_mismatches(record, identity) == ("fstype", "root", "major_minor")
    assert mnt.identity_mismatches(record, None) == ()


# -- the observation --------------------------------------------------------------------------

NAS = (
    "22 1 8:1 / / rw shared:1 - ext4 synthetic-root rw\n"
    "30 22 0:40 / /mnt/nas rw shared:5 - nfs4 nas.example.com:/export rw,vers=4.2\n"
)


def table() -> mnt.MountTable:
    return mnt.read_table(lambda _p: NAS)


def test_mounted_and_matching_is_the_only_ok_state():
    requirement = mnt.MountRequirement(policy="required_external", identity={
        "fstype": "nfs4", "source": "nas.example.com:/export", "root": "/", "major_minor": "0:40"})
    seen = mnt.observe("/mnt/nas/backups", requirement, table(), resolve=False)
    assert seen.state is mnt.MountState.MATCHED and seen.ok
    assert seen.mount is not None and seen.mount.mount_point == "/mnt/nas"


def test_mounted_but_the_wrong_fstype_or_source_or_root_is_a_mismatch():
    for identity, field in (({"fstype": "ext4"}, "fstype"),
                            ({"source": "nas.example.com:/other"}, "source"),
                            ({"root": "/srv/media"}, "root")):  # fmt: skip
        requirement = mnt.MountRequirement(policy="required_external", identity=identity)
        seen = mnt.observe("/mnt/nas/media", requirement, table(), resolve=False)
        assert seen.state is mnt.MountState.MISMATCH, field
        assert seen.mismatches == (field,) and field in seen.detail
        assert not seen.ok


def test_a_path_on_the_root_filesystem_is_absent_not_a_mismatch():
    requirement = mnt.MountRequirement(policy="required_external", identity={"fstype": "ext4"})
    seen = mnt.observe("/srv/stackhull/data", requirement, table(), resolve=False)
    assert seen.state is mnt.MountState.ABSENT and not seen.ok
    assert "no declared mount" in seen.detail


def test_an_empty_table_makes_an_external_path_absent():
    requirement = mnt.MountRequirement(policy="optional_external", identity={"fstype": "nfs4"})
    seen = mnt.observe("/srv/backup", requirement, mnt.MountTable(records=()), resolve=False)
    assert seen.state is mnt.MountState.ABSENT


def test_an_unavailable_table_is_its_own_state():
    requirement = mnt.MountRequirement(policy="required_external", identity={"fstype": "nfs4"})
    seen = mnt.observe("/mnt/nas", requirement, mnt.read_table(lambda _p: None), resolve=False)
    assert seen.state is mnt.MountState.UNAVAILABLE and not seen.ok
    assert seen.detail == "the mount table is unavailable"


def test_a_managed_path_has_nothing_to_enforce():
    seen = mnt.observe("/srv/stackhull/config", mnt.MountRequirement(), table(), resolve=False)
    assert seen.state is mnt.MountState.MATCHED


def test_the_observation_records_a_missing_target():
    requirement = mnt.MountRequirement(policy="optional_external", identity={"fstype": "nfs4"})
    seen = mnt.observe("/srv/data/media", requirement, table(),
                       exists=lambda p: p == "/srv", realpath=str)  # fmt: skip
    assert (seen.target, seen.exists) == ("/srv", False)
    assert seen.state is mnt.MountState.ABSENT
