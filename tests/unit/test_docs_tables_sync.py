"""The login, network, stack and VPN tables in the operator docs stay in step with the code.

The docs are read as text. A failure names the doc row and what the manifest or the catalog gives, so the fix is
always the doc (never the code).

Which tables are checked how:
- security.md login table: every cell is checked against the manifests.
- networking.md apps-by-stack and VPN tables: cells and lists are checked against apps/stacks.py and the
  manifests.
- networking.md networks-at-a-glance: row presence is checked, plus the stack rows' IPv6 cell must state the
  no-IPv6-in-routed rule and the `cs-observe` row its upgraded-host caveat (the other cells are not checked).
- networking.md add/remove table: row presence is checked, plus each row's effect cells must be non-empty
  (their wording is not checked).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACK_IDS, STACKS


DOCS = Path(__file__).resolve().parents[2] / "docs"
SECURITY_MD = "docs/security.md"
NETWORKING_MD = "docs/networking.md"

LOGIN_COLUMNS = ["App", "Stack", "Own login", "Default on install", "After install", "Bypass paths", "How to change"]
STACK_COLUMNS = ["Stack", "Apps", "Network"]
NETWORK_COLUMNS = ["Network", "Who is on it", "How it gets there", "Addressing", "IPv6"]
OPERATION_COLUMNS = ["Operation", "Effect on networks", "Effect on reach", "Redeploy?"]
# One row per operation the operator can do; removing one must fail the test, so the list lives here.
OPERATIONS = [
    "Install an app",
    "Remove an app",
    "Add a link (same stack)",
    "Add a link (other stack)",
    "Turn off or remove a link",
    "Timed grant (add, expire, revoke)",
    "Turn an app's VPN on",
    "Turn an app's VPN off",
    "Set or clear a static address",
    "Add an `extra_hosts` target",
    "Add a custom app",
    "A StackHull update changes an app's stack",
    "Roll back the stack-network migration",
]


def read(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def section(text: str, start: str, end: str | None = None) -> str:
    """The text from the heading starting with ``start`` up to the next one starting with ``end``."""
    try:
        i = text.index(start)
    except ValueError:
        raise AssertionError(f"no section heading starts with {start!r}") from None
    if end is None:
        return text[i:]
    try:
        j = text.index(end, i + len(start))
    except ValueError:
        raise AssertionError(f"no heading starting with {end!r} after {start!r}") from None
    return text[i:j]


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _is_separator(line: str) -> bool:
    cells = _cells(line)
    return bool(cells) and all(set(c) <= set("-: ") and c for c in cells)


def _tables(text: str) -> list[list[str]]:
    out: list[list[str]] = []
    cur: list[str] = []
    for line in text.splitlines():
        if line.strip().startswith("|") and line.strip().endswith("|"):
            cur.append(line)
        elif cur:
            out.append(cur)
            cur = []
    if cur:
        out.append(cur)
    return out


def find_table(text: str, first_header: str) -> tuple[list[str], list[list[str]]]:
    """Return ``(header, body)`` of the table whose first column is ``first_header``."""
    for table in _tables(text):
        header = _cells(table[0])
        if header and header[0] == first_header:
            body = [_cells(line) for line in table[1:] if not _is_separator(line)]
            return header, body
    raise AssertionError(f"no table whose first column is {first_header!r}")


def signin_first(m) -> bool:
    """An own-login app a new install puts behind the sign-in and keeps there (no later switch to its own login)."""
    return m.own_login and not m.staged_signin and m.install_auth_mode != "app"


def login_class(m) -> str:
    """The class the security.md table states, from the manifest the way the code decides it."""
    if m.staged_signin or signin_first(m):
        return "StackHull sign-in, then own login"
    if m.own_login:
        return "Own login"
    if list(m.exposure.allowed) == ["internal"]:
        return "No web login"
    return "StackHull sign-in only"


def after_install(m) -> str:
    if m.login_policy:
        return "Own login, once verified"
    if m.install_auth is not None:
        return "Own login, once setup is finished"
    return login_class(m)


def how_to_change(m) -> str:
    if m.has_login_toggle:
        return "Login switch"
    if m.own_login:
        return "Locked to its own login"
    if list(m.exposure.allowed) == ["internal"]:
        return "Locked (internal only)"
    return "Locked to StackHull sign-in"


@pytest.fixture(scope="module")
def bundled():
    return {m.id: m for m in Registry.load().all()}


@pytest.fixture(scope="module")
def installable(bundled):
    return {i: m for i, m in bundled.items() if m.group != "builtin"}


# -- docs/security.md: which apps use which login -------------------------------------------------


def test_security_login_table_has_the_expected_columns():
    body = section(read("security.md"), "## Which apps use which login", "\n## ")
    header, _ = find_table(body, "App")
    assert header == LOGIN_COLUMNS, f"{SECURITY_MD} login table columns are {header}, expected {LOGIN_COLUMNS}"


def test_security_login_table_has_one_row_per_installable_app(installable):
    body = section(read("security.md"), "## Which apps use which login", "\n## ")
    _, rows = find_table(body, "App")
    names = [r[0] for r in rows]
    by_name = {m.name: i for i, m in installable.items()}
    unknown = sorted(n for n in names if n not in by_name)
    assert not unknown, f"{SECURITY_MD} login table names {unknown}, which are not installable app names"
    listed = [by_name[n] for n in names]
    dupes = sorted({a for a in listed if listed.count(a) > 1})
    assert not dupes, f"{SECURITY_MD} login table lists {dupes} more than once"
    missing = sorted(set(installable) - set(listed))
    extra = sorted(set(listed) - set(installable))
    assert not missing and not extra, (
        f"{SECURITY_MD} login table has {len(listed)} rows; the catalog has {len(installable)} installable apps "
        f"(missing {missing}, extra {extra})")


def test_security_login_table_matches_the_manifests(installable):
    body = section(read("security.md"), "## Which apps use which login", "\n## ")
    _, rows = find_table(body, "App")
    by_name = {m.name: m for m in installable.values()}
    for row in rows:
        m = by_name[row[0]]
        want = [
            m.name,
            STACKS[m.group].title,
            "Yes" if m.own_login else "No",
            login_class(m),
            after_install(m),
            ", ".join(m.auth.bypass_paths) or "—",
            how_to_change(m),
        ]
        assert row == want, f"{SECURITY_MD} login row {m.name!r} is {row}, the manifest gives {want}"


# -- docs/networking.md: apps by stack ------------------------------------------------------------


def test_networking_apps_by_stack_matches_the_catalog(installable):
    body = section(read("networking.md"), "## Apps by stack", "\n## ")
    header, rows = find_table(body, "Stack")
    assert header == STACK_COLUMNS, f"{NETWORKING_MD} apps-by-stack columns are {header}, expected {STACK_COLUMNS}"
    want = [STACKS[s].title for s in STACK_IDS]
    got = [r[0] for r in rows]
    assert got == want, f"{NETWORKING_MD} apps-by-stack rows are {got}, apps/stacks.py order is {want}"
    for row, stack_id in zip(rows, STACK_IDS, strict=True):
        members = sorted(i for i, m in installable.items() if m.group == stack_id)
        want_row = [STACKS[stack_id].title, ", ".join(members), f"`cs-{stack_id}`"]
        assert row == want_row, (
            f"{NETWORKING_MD} apps-by-stack row {STACKS[stack_id].title!r} is {row}, the catalog gives {want_row}")


# -- docs/networking.md: networks at a glance -----------------------------------------------------


def test_networking_networks_table_names_every_network_kind():
    body = section(read("networking.md"), "## Networks at a glance", "\n## ")
    header, rows = find_table(body, "Network")
    assert header == NETWORK_COLUMNS, f"{NETWORKING_MD} networks columns are {header}, expected {NETWORK_COLUMNS}"
    names = [r[0] for r in rows]
    dupes = sorted({n for n in names if names.count(n) > 1})
    assert not dupes, f"{NETWORKING_MD} networks table lists {dupes} more than once"
    want = ["`stackhull`", *(f"`cs-{s}`" for s in STACK_IDS), "`cs-custom`", "`cs-<app>-vpn`",
            "`cs-vpn-gluetun`"]  # fmt: skip
    missing = [w for w in want if not any(n.startswith(w) for n in names)]
    assert not missing, f"{NETWORKING_MD} networks table has no row for {missing}; the code can create {want}"


def test_networking_stack_rows_state_the_no_ipv6_in_routed_rule():
    """A stack net gets no IPv6 in `routed`, and `cs-observe` may stay a legacy net on an upgraded host."""
    body = section(read("networking.md"), "## Networks at a glance", "\n## ")
    header, rows = find_table(body, "Network")
    ipv6_col = header.index("IPv6")
    by_name = {r[0]: r for r in rows}
    stack_names = [f"`cs-{s}`" for s in STACK_IDS] + ["`cs-custom`"]
    for name in stack_names:
        row = by_name.get(name)
        assert row is not None, f"{NETWORKING_MD} networks table has no {name} row"
        ipv6 = row[ipv6_col]
        assert "routed" in ipv6, (
            f"{NETWORKING_MD} networks row {name!r} IPv6 cell {ipv6!r} omits the no-IPv6-in-routed rule")
    observe = by_name["`cs-observe`"][ipv6_col]
    assert "1.6.1" in observe or "legacy" in observe, (
        f"{NETWORKING_MD} cs-observe IPv6 cell {observe!r} omits the upgraded-from-1.6.1 legacy-net caveat")


# -- docs/networking.md: adding and removing ------------------------------------------------------


def test_networking_add_remove_table_is_complete():
    body = section(read("networking.md"), "## Adding and removing", "\n## ")
    header, rows = find_table(body, "Operation")
    assert header == OPERATION_COLUMNS, (
        f"{NETWORKING_MD} add/remove columns are {header}, expected {OPERATION_COLUMNS}")
    got = [r[0] for r in rows]
    assert got == OPERATIONS, f"{NETWORKING_MD} add/remove rows are {got}, expected {OPERATIONS}"
    for row in rows:
        assert len(row) == len(header), (
            f"{NETWORKING_MD} add/remove row {row[0]!r} has {len(row)} cells, header has {len(header)}")
        for col in ("Effect on networks", "Effect on reach"):
            cell = row[header.index(col)]
            assert cell and cell != "—", (
                f"{NETWORKING_MD} add/remove row {row[0]!r} has an empty {col!r} cell")


# -- docs/networking.md: the VPN join table -------------------------------------------------------


def test_networking_vpn_apps_match_the_manifest_capability(installable):
    body = section(read("networking.md"), "### What the tunnel joins, and who can join", "\n### ")
    header, rows = find_table(body, "VPN-capable (`vpn` capability)")
    assert header == ["VPN-capable (`vpn` capability)", "Not VPN-capable"], (
        f"{NETWORKING_MD} VPN table columns are {header}")
    assert len(rows) == 1, f"{NETWORKING_MD} VPN table should have one row of two lists, it has {len(rows)}"

    def ids(cell: str) -> set[str]:
        return {x.strip().strip("`") for x in cell.split(",") if x.strip()}

    capable, not_capable = ids(rows[0][0]), ids(rows[0][1])
    real = {i for i, m in installable.items() if "vpn" in m.capabilities}
    assert capable == real, (
        f"{NETWORKING_MD} VPN-capable list is {sorted(capable)}, the manifests mark {sorted(real)}")
    assert not_capable == set(installable) - real, (
        f"{NETWORKING_MD} not-VPN-capable list is {sorted(not_capable)}, the manifests give "
        f"{sorted(set(installable) - real)}")
