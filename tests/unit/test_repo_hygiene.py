"""Repo hygiene (WP-42): org rules and RC-1 stay enforced in CI after release.

Sample addresses are built at runtime from parts, so no public literal appears in this file,
and the file excludes itself from every scan. The retired product names in the old-name examples
are built from parts as well, so a mechanical rename of the tree leaves those examples intact.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
from collections import Counter

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SELF = pathlib.Path(__file__).resolve().relative_to(ROOT).as_posix()


def _load_old_names():
    spec = importlib.util.spec_from_file_location("repo_hygiene_old_names", ROOT / "tools" / "old_names.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve the class's module through sys.modules
    spec.loader.exec_module(module)
    return module


old_names = _load_old_names()

V4 = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?!\.?\d)")
V4_OK = re.compile(
    r"^(10\.|127\.|0\.0\.0\.0$|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)"
)
V4_SHARED = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598, never routed publicly
# the strict form needs a second colon (a Compose port mapping has one); the lookbehind keeps
# a ULA such as fd12:3456:... and an EUI-64 suffix from matching mid-address
V6 = re.compile(r"(?<![0-9a-f:])([23][0-9a-f]{3}):([0-9a-f]{0,4}):", re.I)
RC1 = re.compile(r"(anthropic|openai|openrouter|litellm|ollama)[a-z_]*(api_?key|base_?url|model)", re.I)
RC1_SCOPE = ("src/", "tests/", "frontend/", ".github/")
CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


def _v4(*octets: int) -> str:
    return ".".join(map(str, octets))


def _v6(*hextets: int) -> str:
    return ":".join(f"{h:x}" for h in hextets) + ":"


# SECURITY §8 "Public probe targets and sample addresses": every public literal, per path.
_ANYCAST = _v4(1, 1, 1, 1)
ALLOW_V4 = {
    "src/stackhull/net/preflight.py": {_ANYCAST},  # TUNNEL_PROBE_HOSTS (WP-91)
    # the live DNSSEC/TLSA probe's default validating resolvers: Cloudflare and Quad9 (STACKHULL_DNS_PROBES)
    "src/stackhull/dns/live.py": {_ANYCAST, _v4(9, 9, 9, 9)},
    "tests/gate/m4_gate.sh": {_ANYCAST},
    "tests/integration/test_vpn_killswitch.py": {_ANYCAST},
    "tests/unit/test_gate_m5.py": {_v4(8, 8, 8, 8)},
    "tests/unit/test_dns_preflight.py": {_v4(93, 184, 216, 34), _v4(93, 184, 216, 35)},  # example.com
    "tests/unit/test_registry_client.py": {_v4(93, 184, 216, 34)},
    "tests/unit/test_registry_head.py": {_v4(93, 184, 216, 34), _v4(93, 184, 216, 35)},  # example.com (WP-280)
    "tests/unit/test_vpn_options.py": {_v4(8, 8, 8, 0)},  # refused-subnet negatives
    "tests/unit/test_ipam.py": {_v4(8, 0, 0, 0)},
    "tests/unit/test_manifest.py": {_v4(1, 2, 3, 4)},
    "tests/unit/test_external_routes.py": {_v4(0, 1, 2, 3)},  # refused 0.0.0.0/8 negative (WP-187)
    # PEP 440 version strings, not addresses
    "tests/unit/test_gate_validation.py": {_v4(2, 9, 2, 1), _v4(1, 1, 1, 0), _v4(1, 0, 0, 0), _ANYCAST},
    # the retired SnappyMail v3.0.1.2 pin, named where its retirement is recorded (WP-273a): a four-part
    # version, not an address
    "src/stackhull/apps/snappymail/app.yml": {_v4(3, 0, 1, 2)},
    # the Paperless Tika sidecar pin (3.3.1.0) and the releases its test names: four-part image versions,
    # not addresses (the same four-part shape as the SnappyMail pin above)
    "src/stackhull/apps/paperless/app.yml": {_v4(3, 3, 1, 0)},
    "tests/golden/paperless/compose.yml": {_v4(3, 3, 1, 0)},
    "tests/golden/paperless-vpn-shared/compose.yml": {_v4(3, 3, 1, 0)},
    "tests/unit/test_paperless_tika_pin.py": {_v4(3, 3, 0, 0), _v4(3, 3, 1, 0), _v4(3, 3, 3, 0), _v4(3, 3, 3, 1)},
}
_CF6 = _v6(0x2606, 0x4700)
ALLOW_V6 = {
    "src/stackhull/net/preflight.py": {_CF6},
    "tests/integration/test_vpn_killswitch.py": {_CF6},
    "tests/unit/test_gate_m5.py": {_CF6},
    "tests/unit/test_registry_head.py": {_CF6},  # a routable v6 address, since 2001:db8 is refused (WP-280)
    # 6to4 wrappers of 127.0.0.1 (refused) and 192.0.2.1 (allowed) in backend validation (WP-187)
    "tests/unit/test_external_routes.py": {_v6(0x2002, 0x7F00), _v6(0x2002, 0xC000)},
}
SKIP_SUFFIXES = (".svg",)  # path data is runs of dotted decimals


def _tracked() -> list[str]:
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout (an sdist): no tracked file list")
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        pytest.skip(f"git ls-files unavailable: {exc}")
    return [p for p in out.decode("utf-8").split("\0") if p]


def _text(path: pathlib.Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:  # tracked but deleted in this checkout
        return None
    if b"\0" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _v4_bad(addr: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:  # an octet over 255: not an address
        return False
    return not (V4_OK.match(addr) or ip.is_multicast or ip.is_reserved or ip in V4_SHARED)


def _v6_bad(first: str, second: str) -> bool:
    first, second = first.lower(), second.lower()
    if first == "2001" and second in ("db8", "0db8"):
        return False
    if first == "3fff" and (not second or int(second, 16) < 0x1000):  # RFC 9637, 3fff::/20
        return False
    return not (first == "2000" and not second)  # the range literal 2000::/3


def _scan(root: pathlib.Path, files: list[str], kind: str) -> list[str]:
    hits = []
    for rel in files:
        if rel == SELF or rel.endswith(SKIP_SUFFIXES):
            continue
        text = _text(root / rel)
        if text is None:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if kind == "v4":
                found = [m.group(1) for m in V4.finditer(line) if _v4_bad(m.group(1))]
                allowed = ALLOW_V4.get(rel, set())
            else:
                found = [f"{m.group(1)}:{m.group(2)}:".lower() for m in V6.finditer(line) if _v6_bad(*m.groups())]
                allowed = ALLOW_V6.get(rel, set())
            hits += [f"{rel}:{n}" for a in found if a not in allowed]  # location only, never the value
    return hits


def _planted(tmp_path: pathlib.Path, public: str, doc: str) -> list[str]:
    (tmp_path / "planted.txt").write_text(f"ok {doc}\nbad {public}\n", encoding="utf-8")
    return ["planted.txt"]


def test_no_public_ipv4_literals():
    assert _scan(ROOT, _tracked(), "v4") == []


def test_ipv4_scanner_catches_a_planted_sample(tmp_path):
    files = _planted(tmp_path, _v4(8, 8, 4, 4), _v4(192, 0, 2, 10))
    assert _scan(tmp_path, files, "v4") == ["planted.txt:2"]


def test_no_real_ipv6_prefixes():
    assert _scan(ROOT, _tracked(), "v6") == []


def test_ipv6_scanner_catches_a_planted_sample(tmp_path):
    files = _planted(tmp_path, _v6(0x2a00, 0x1450) + ":1", _v6(0x2001, 0xDB8) + ":1 " + _v6(0x3FFF, 0) + ":1")
    assert _scan(tmp_path, files, "v6") == ["planted.txt:2"]


def test_no_provider_config():
    hits = []
    for rel in _tracked():
        if rel == SELF or not (rel.startswith(RC1_SCOPE) or rel == "pyproject.toml"):
            continue
        text = _text(ROOT / rel) or ""
        hits += [f"{rel}:{n}" for n, line in enumerate(text.splitlines(), 1) if RC1.search(line)]
    assert hits == []


def test_claude_settings_has_no_model_key():
    path = ROOT / ".claude" / "settings.json"
    if not path.is_file():
        pytest.skip(".claude/settings.json absent (stripped on main)")
    assert "model" not in json.loads(path.read_text(encoding="utf-8"))


def test_no_forbidden_tracked_paths():
    def forbidden(rel: str) -> bool:
        name = rel.rsplit("/", 1)[-1]
        return (
            name in (".env", "state.json")
            or name.endswith(".db")
            or rel.startswith("render-out/")
            or "/render-out/" in rel
            or rel.startswith("src/stackhull/web/static/assets/")
        )

    assert [rel for rel in _tracked() if forbidden(rel)] == []


def test_no_dangerously_set_inner_html_in_the_spa():
    needle = "dangerously" + "SetInnerHTML"
    hits = [rel for rel in _tracked() if rel.startswith("frontend/src/") and needle in (_text(ROOT / rel) or "")]
    assert hits == []


def test_the_csp_header_is_unchanged():
    from stackhull.api.errors import SECURITY_HEADERS

    assert SECURITY_HEADERS["Content-Security-Policy"] == CSP  # SECURITY S22; change both together


def test_no_private_app_name_in_the_public_tree():
    """The private app's name must not appear in the public build, its docs, or its tests."""
    needle = "up" + "load" + "arr"
    hits = [f"{rel}:{n}" for rel in _tracked() if rel != SELF
            for n, line in enumerate((_text(ROOT / rel) or "").splitlines(), 1) if needle in line.lower()]
    assert hits == []


_TAG = "c" + "s"
_LONG = "cognitive" + "systems"


@pytest.fixture(scope="module")
def old_name_scan():
    return old_names.scan(ROOT, _tracked())


def test_old_name_hits_never_grow(old_name_scan):
    """No tracked file carries more retired-name hits than the committed baseline allows."""
    grown = old_names.content_regressions(old_name_scan, old_names.load_baseline())
    assert not grown, "\n".join(grown)


def test_no_new_tracked_path_carries_an_old_name(old_name_scan):
    """A tracked path naming the retired product is allowed only when the baseline already lists it."""
    new = old_names.path_regressions(old_name_scan, old_names.load_baseline())
    assert not new, "\n".join(new)


def test_the_old_name_baseline_is_stored_in_its_stable_form():
    """The baseline is sorted, one-space indented JSON with a trailing newline, so rewrites diff cleanly."""
    text = old_names.BASELINE.read_text(encoding="utf-8")
    assert text == old_names.dump(json.loads(text))


def test_the_ratchet_names_the_file_both_counts_and_the_fix():
    result = old_names.Scan(
        files={"a.py": Counter(short=3), "b.md": Counter(long=1), "c.sh": Counter(short=1)},
        paths=["kept/path", "new/path"],
    )
    baseline = {"files": {"a.py": 2, "c.sh": 5}, "paths": ["kept/path"]}
    grown = old_names.content_regressions(result, baseline)
    assert [g.split(":", 1)[0] for g in grown] == ["a.py", "b.md"]  # c.sh dropped below baseline: passes
    assert "3 retired-name hits, baseline allows 2" in grown[0]
    assert "1 retired-name hits, baseline allows 0" in grown[1]
    assert all(old_names.REGENERATE in g for g in grown)
    new = old_names.path_regressions(result, baseline)
    assert len(new) == 1 and new[0].startswith("new/path:") and old_names.REGENERATE in new[0]
    assert old_names.content_regressions(result, {"files": {"a.py": 3, "b.md": 1, "c.sh": 1}}) == []


@pytest.mark.parametrize("text", [
    _TAG, f"{_TAG}-sso", f"{_TAG}_foo", f"foo_{_TAG}_bar", f"{_TAG}.db", f"{_TAG}.toml",
    f"{_TAG.upper()}_CONFIG", f"bin/{_TAG}", f'"{_TAG}"', f"{_TAG}-net", f"({_TAG.upper()})",
    f"run {_TAG} doctor", "line\\n" + f"{_TAG} pack", "..%2f" + f"{_TAG}.db",
])
def test_the_short_name_counts_as_a_whole_token(text):
    assert old_names.count(text) == Counter(short=1)


@pytest.mark.parametrize("text", [
    "docs", "css", "csrf", "CSRF", "CSP", "CSV", "CSR", "CSI", "PKCS", "VCS", "LIBCS", "GF_ANALYTICS_X",
    "ICS_", "metrics", "topics", "abcs", "csum", "cstr", "cset", "cstats", "cs2", "CSD[crossseed]",
])
def test_words_that_only_contain_the_two_letters_do_not_count(text):
    assert old_names.count(text) == Counter()


@pytest.mark.parametrize("text", [
    _TAG.upper() + "BK1", _TAG.upper() + "FP", _TAG.upper() + "Gate", _TAG + "gate-vpnleak",
    _TAG + "rd-venv", _TAG.upper() + "RD_PYTHON", _TAG + "x()", _TAG.upper() + "PY", _TAG + "dep==1.0.0",
    "/srv/" + _TAG + "data", _TAG + "net", "/tmp/" + _TAG + "automations.X", "1.1.0+" + _TAG + "1", "no" + _TAG,
])
def test_derived_names_glued_to_the_tag_count(text):
    assert old_names.count(text) == Counter(derived=1)


@pytest.mark.parametrize("text", [
    "Cognitive" + "Systems", "cognitive" + "-systems", "Cognitive" + " Systems", "cognitive" + "_systems",
    "/var/lib/" + _LONG,
])
def test_the_long_name_counts_in_every_spelling(text):
    assert old_names.count(text) == Counter(long=1)


def test_the_old_name_scan_counts_occurrences_skips_binaries_and_reports_paths(tmp_path):
    files = {
        "a.md": f"{_TAG} {_TAG}-x {_TAG.upper()}_Y\n{_LONG}\n",
        "b/package-lock.json": f'"{_TAG}"',
        "c.png": f"{_TAG} {_TAG}",
        "d.bin": "\0" + _TAG,
        f"{_TAG}.help.txt": "clean\n",
    }
    for rel, body in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body, encoding="utf-8")
    result = old_names.scan(tmp_path, [*files, "gone.txt"])
    assert result.totals() == {"a.md": 4}
    assert result.by_category() == Counter(short=3, long=1)
    assert result.paths == [f"{_TAG}.help.txt"]
