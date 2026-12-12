"""The app tables and counts in docs/capabilities.md and docs/apps.md stay in step with the code.

The docs are read as text. A failure names the doc, what it says and what the catalog has, so the fix is the doc
(never the code).
"""

from __future__ import annotations

from pathlib import Path
import re

import pytest
from test_exposure_default import NO_DOMAIN

from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACK_IDS, STACKS
from stackhull.lifecycle import exposure_default as ed
from stackhull.links.capabilities import Capability


DOCS = Path(__file__).resolve().parents[2] / "docs"
CAPABILITIES_MD = "docs/capabilities.md"
APPS_MD = "docs/apps.md"

_UNITS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
          "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"]  # fmt: skip
_TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80,
         "ninety": 90}  # fmt: skip
WORDS = {w: i for i, w in enumerate(_UNITS)}
WORDS.update(_TENS)
WORDS.update({f"{t}-{_UNITS[u]}": n + u for t, n in _TENS.items() for u in range(1, 10)})


def words_to_int(text: str) -> int:
    """Parse ``one`` to ``ninety-nine`` (any case)."""
    key = text.strip().lower()
    assert key in WORDS, f"cannot read {text!r} as a number from one to ninety-nine"
    return WORDS[key]


def int_to_words(n: int) -> str:
    return next((w for w, v in WORDS.items() if v == n), str(n))


def read(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def section(text: str, start: str, end: str | None = None) -> str:
    """The text from the heading line starting with ``start`` up to the next heading starting with ``end``."""
    i = text.index(start)
    j = text.index(end, i + len(start)) if end else len(text)
    return text[i:j]


def stack_table(text: str) -> list[tuple[str, list[str]]]:
    """Rows of the ``| App stack | Apps |`` table as ``(first cell, [apps])``, in document order."""
    rows = []
    for line in text.splitlines():
        m = re.fullmatch(r"\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|", line)
        if not m or m.group(1) in ("App stack", "---") or set(m.group(1)) <= set("-"):
            continue
        rows.append((m.group(1), [a.strip() for a in m.group(2).split(",")]))
    return rows


@pytest.fixture(scope="module")
def bundled():
    return {m.id: m for m in Registry.load().all()}


@pytest.fixture(scope="module")
def installable(bundled):
    return {i: m for i, m in bundled.items() if m.group != "builtin"}


@pytest.fixture(scope="module")
def capabilities_s2() -> str:
    return section(read("capabilities.md"), "## 2. The apps", "## 3.")


# -- docs/capabilities.md section 2 ---------------------------------------------------------------


def test_capabilities_manifest_count_in_words(bundled, installable, capabilities_s2):
    m = re.search(r"([A-Za-z]+(?:-[A-Za-z]+)?) app manifests ship inside the package — "
                  r"([A-Za-z]+(?:-[A-Za-z]+)?) installable apps plus Traefik", capabilities_s2)  # fmt: skip
    assert m, f"{CAPABILITIES_MD} section 2 no longer says 'N app manifests ship ... M installable apps plus Traefik'"
    total, apps = words_to_int(m.group(1)), words_to_int(m.group(2))
    assert total == len(bundled), (
        f"{CAPABILITIES_MD} section 2 says {m.group(1).lower()} manifests ship, the catalog has {len(bundled)} "
        f"({int_to_words(len(bundled))})")  # fmt: skip
    assert apps == len(installable), (
        f"{CAPABILITIES_MD} section 2 says {m.group(2).lower()} installable apps, the catalog has "
        f"{len(installable)} ({int_to_words(len(installable))})")  # fmt: skip


def test_capabilities_stack_table_has_one_row_per_stack_in_order(capabilities_s2):
    rows = [title for title, _ in stack_table(capabilities_s2)]
    want = [STACKS[s].title for s in STACK_IDS]
    assert rows[: len(want)] == want, (
        f"{CAPABILITIES_MD} section 2 stack rows are {rows[: len(want)]}, apps/stacks.py STACKS order and titles "
        f"are {want}")  # fmt: skip
    assert len(rows) == len(want) + 1, f"{CAPABILITIES_MD} section 2 should have the {len(want)} stacks plus one edge row"


def test_capabilities_each_row_lists_exactly_its_member_apps(installable, capabilities_s2):
    table = dict(stack_table(capabilities_s2))
    for stack_id in STACK_IDS:
        title = STACKS[stack_id].title
        assert title in table, f"{CAPABILITIES_MD} section 2 has no row for the stack {title!r}"
        listed = table[title]
        members = sorted(i for i, m in installable.items() if m.group == stack_id)
        assert sorted(listed) == members and len(listed) == len(set(listed)), (
            f"{CAPABILITIES_MD} section 2, row {title!r}: lists {sorted(listed)}, the catalog's {stack_id!r} stack "
            f"has {members} (missing {sorted(set(members) - set(listed))}, extra {sorted(set(listed) - set(members))})")  # fmt: skip


def test_capabilities_traefik_is_the_built_in_edge(bundled, capabilities_s2):
    assert bundled["traefik"].group == "builtin"
    assert re.search(r"Traefik\s+is the built-in edge", capabilities_s2), (
        f"{CAPABILITIES_MD} section 2 must say that Traefik is the built-in edge")  # fmt: skip
    edge = [apps for title, apps in stack_table(capabilities_s2) if title not in {s.title for s in STACKS.values()}]
    assert edge == [["traefik"]], f"{CAPABILITIES_MD} section 2 edge row should list only traefik, it lists {edge}"


# -- docs/apps.md ---------------------------------------------------------------------------------


def test_apps_md_has_an_entry_for_every_bundled_app(bundled):
    """An entry is the app's id in the bundled-apps table; the builtin edge is named in the paragraph under it."""
    text = read("apps.md")
    listed = {a for _, apps in stack_table(section(text, "## The bundled apps", "## App generations")) for a in apps}
    missing = sorted(i for i, m in bundled.items() if m.group != "builtin" and i not in listed)
    assert not missing, f"{APPS_MD} 'The bundled apps' table has no entry for {missing}"
    extra = sorted(listed - set(bundled))
    assert not extra, f"{APPS_MD} 'The bundled apps' table lists {extra}, which the catalog does not ship"
    for m in bundled.values():
        if m.group == "builtin":
            assert re.search(rf"\b{re.escape(m.name)}\b", text), f"{APPS_MD} never mentions the built-in {m.name}"


# -- the no-domain section of docs/apps.md ------------------------------------------------


def _no_domain_bullets() -> list[str]:
    body = section(read("apps.md"), "## No domain yet?", "\n## ")
    return [b.strip().replace("\n", " ") for b in re.split(r"\n- ", body)[1:]]


def _names_to_ids(names: list[str], bundled) -> set[str]:
    def key(name: str) -> str:
        return name.lower().replace(" ", "")  # the docs say "Uptime Kuma", the manifest "UptimeKuma"

    by_name = {key(m.name): i for i, m in bundled.items()}
    unknown = [n for n in names if key(n) not in by_name]
    assert not unknown, f"{APPS_MD} 'No domain yet?' names {unknown}, which are not bundled app names"
    return {by_name[key(n)] for n in names}


def test_no_domain_needs_a_domain_apps_match_the_code(bundled):
    bullet = next((b for b in _no_domain_bullets() if "needs a domain**" in b), None)
    assert bullet, f"{APPS_MD} 'No domain yet?' lost its 'An app that **needs a domain** is refused' bullet"
    said = _names_to_ids([n for n in re.findall(r"\*\*([^*]+)\*\*", bullet) if n.lower() != "needs a domain"], bundled)
    real = {i for i, m in bundled.items() if ed.needs_domain(m, NO_DOMAIN)}
    assert said == real, (
        f"{APPS_MD} 'No domain yet?' lists {sorted(said)} as needing a domain, exposure_default.needs_domain "
        f"gives {sorted(real)}")  # fmt: skip


def test_no_domain_lan_without_login_apps_match_the_code(bundled):
    bullet = next((b for b in _no_domain_bullets() if "skips the StackHull login" in b), None)
    assert bullet, f"{APPS_MD} 'No domain yet?' lost its 'A LAN port skips the StackHull login' bullet"
    real = {i for i, a in bundled.items()
            if a.group != "builtin" and ed.lan_without_login(a, ed.install_exposure(a, NO_DOMAIN))}  # fmt: skip
    if not real:
        # no bundled app without its own login may take a LAN port, so the bullet names none.
        assert not re.search(r"\btoday [A-Z]", bullet), (
            f"{APPS_MD} 'No domain yet?' names apps as 'no login on your LAN', but exposure_default."
            f"lan_without_login gives none")  # fmt: skip
        return
    m = re.search(r"\btoday (.+?)\.", bullet)
    assert m, f"{APPS_MD} 'No domain yet?' LAN bullet no longer says 'today <App>, <App> and <App>.'"
    said = _names_to_ids(re.split(r",\s*|\s+and\s+", m.group(1)), bundled)
    assert said == real, (
        f"{APPS_MD} 'No domain yet?' lists {sorted(said)} as 'no login on your LAN', exposure_default."
        f"lan_without_login gives {sorted(real)}")  # fmt: skip


def _today_apps(bullet: str, bundled) -> set[str]:
    m = re.search(r"\btoday (.+?)\.", bullet)
    assert m, f"{APPS_MD} 'No domain yet?' bullet no longer says 'today <App>, <App> and <App>.': {bullet[:60]}"
    return _names_to_ids(re.split(r",\s*|\s+and\s+", m.group(1)), bundled)


def test_no_domain_first_visitor_admin_apps_match_the_manifests(bundled):
    """The apps whose first visitor becomes the administrator are the ones the manifests flag."""
    bullet = next((b for b in _no_domain_bullets() if b.startswith("A **LAN port can hand the administrator")), None)
    assert bullet, f"{APPS_MD} 'No domain yet?' lost its 'hand the administrator to the first visitor' bullet"
    real = {i for i, a in bundled.items() if a.first_visitor_admin}
    assert _today_apps(bullet, bundled) == real, (
        f"{APPS_MD} 'No domain yet?' lists the wrong first-visitor-admin apps, the manifests flag {sorted(real)}")  # fmt: skip


def test_no_domain_needs_https_apps_match_the_manifests(bundled):
    """The apps a LAN port can reach only over plain http and that want https."""
    bullet = next((b for b in _no_domain_bullets() if b.startswith("A **LAN port is plain http**")), None)
    assert bullet, f"{APPS_MD} 'No domain yet?' lost its 'A LAN port is plain http' bullet"
    real = {i for i, a in bundled.items() if a.exposure.needs_https and "lan" in a.exposure.allowed}
    assert _today_apps(bullet, bundled) == real, (
        f"{APPS_MD} 'No domain yet?' lists the wrong needs-https apps, the manifests give {sorted(real)}")  # fmt: skip


def test_no_domain_says_what_the_acknowledgement_is_and_names_the_three_risks():
    body = section(read("apps.md"), "## No domain yet?", "\n## ")
    assert "### Acknowledging a risky install" in body and "--yes-risk" in body and "--yes-lan-risk" in body
    for code in ed.RISK_CODES:
        assert f"`{code}`" in body, f"{APPS_MD} 'No domain yet?' does not name the {code} risk"
    for route in ("/api/apps/{id}/install", "/api/stacks/{id}/install", "/api/system/setup/install/start"):
        assert route in body, f"{APPS_MD} 'No domain yet?' does not name {route} as a route that wants `acknowledge`"


# -- capabilities ----------------------------------------------------------------------------------


def test_every_capability_is_in_capabilities_md():
    text = read("capabilities.md")
    missing = [c.value for c in Capability if f"`{c.value}`" not in text]
    assert not missing, f"{CAPABILITIES_MD} never mentions the capabilities {missing} (links/capabilities.py has them)"


def test_capabilities_metrics_row_lists_every_provider():
    """The row is the reader's map of who Prometheus scrapes, so a new provider (or a dropped one) must show."""
    row = next(line for line in read("capabilities.md").splitlines() if line.startswith("| `metrics` |"))
    providers = {p.strip() for p in row.split("|")[3].split("→")[0].split(",")}
    real = set(Registry.load().providers_of(Capability.METRICS))
    assert providers == real, (
        f"{CAPABILITIES_MD} `metrics` row names {sorted(providers)}, the catalog provides it from {sorted(real)}")
