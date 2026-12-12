"""WP-44 validation tooling: ``tests/gate/v1_inventory.sh`` and ``tests/gate/parity_report.py``.

Nothing here contacts a host. The script is checked statically, and the ``linux``-marked tests run it end
to end against a stub transport that serves the synthetic captures in ``tests/gate/fixtures/v1_inventory``.
The only network use is one TLS server on 127.0.0.1 that a test starts itself.
WP-75 adds ``tests/gate/cli_smoke.sh``'s cert section: its parsers read the real ``cs cert`` output.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _cert_helpers import add_app
from _cli_helpers import configure
from packaging.version import Version

from stackhull.apps.registry import Registry

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests" / "gate" / "v1_inventory.sh"
PARITY = ROOT / "tests" / "gate" / "parity_report.py"
FIXTURES = ROOT / "tests" / "gate" / "fixtures" / "v1_inventory"
HOST = FIXTURES / "host"
V2 = FIXTURES / "v2"
TEXT = SCRIPT.read_text(encoding="utf-8")
DOMAIN, HOSTNAME = "ops.test", "invhost01"  # the synthetic "unmasked" stand-ins in host/
CANARY = "CANARY-DROP-ME"  # the value of every label the filter must drop

_spec = importlib.util.spec_from_file_location("wp44_parity_report", PARITY)
assert _spec and _spec.loader
pr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pr)


def _allowlist() -> list[tuple[str, str, bool]]:
    """``(slug, command, optional)`` for each ALLOWLIST entry, exactly as the script holds it."""
    block = re.search(r"^ALLOWLIST=\(\n(.*?)^\)$", TEXT, re.M | re.S)
    assert block, "ALLOWLIST=( ... ) not found"
    out = []
    for line in block.group(1).splitlines():
        m = re.fullmatch(r"\s*'([^']*)'\s*", line)
        assert m, "every ALLOWLIST line is one single-quoted entry"
        slug, _, cmd = m.group(1).partition(":")
        out.append((slug.lstrip("?"), cmd, slug.startswith("?")))
    return out


ALLOW = _allowlist()
COMMANDS = {cmd for _, cmd, _ in ALLOW}


def _segments(cmd: str) -> list[str]:
    """Split a command on the pipes outside double quotes (the ``--format`` templates contain ``|``). A ``\\"``
    inside the quotes is the shell's escaped quote, part of the template."""
    out, cur, quoted, escaped = [], "", False, False
    for ch in cmd:
        if escaped:
            cur, escaped = cur + ch, False
            continue
        if ch == "\\" and quoted:
            cur, escaped = cur + ch, True
            continue
        if ch == '"':
            quoted = not quoted
        if ch == "|" and not quoted:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    assert not quoted, "unbalanced quotes"
    return [*out, cur]


def _code_lines() -> list[str]:
    return [ln for ln in TEXT.splitlines() if not ln.lstrip().startswith("#")]


def _run(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = pr.main(argv)
    return rc, buf.getvalue()


def _filtered_inspect(text: str) -> str:
    rows = [pr.filter_row(ln)[0] for ln in text.splitlines() if ln.strip()]
    return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)


def _raw_capture(dst: Path) -> Path:
    """What the script leaves in raw/: the host captures, the inspect rows label-filtered."""
    dst.mkdir()
    for f in sorted(HOST.iterdir()):
        if f.name == "inspect.out":
            (dst / f.name).write_text(_filtered_inspect(f.read_text(encoding="utf-8")), encoding="utf-8")
        else:
            shutil.copyfile(f, dst / f.name)
    return dst


@pytest.fixture(scope="module")
def captured(tmp_path_factory: pytest.TempPathFactory) -> SimpleNamespace:
    base = tmp_path_factory.mktemp("wp44cap")
    raw = _raw_capture(base / "raw")
    rc, mask_out = _run(["--mask", str(raw), str(base / "masked"), "--domain", DOMAIN])
    assert rc == 0, mask_out
    inventory = base / "inventory.json"
    rc, parse_out = _run(["--parse", str(base / "masked"), "--out", str(inventory)])
    assert rc == 0, parse_out
    return SimpleNamespace(raw=raw, masked=base / "masked", inventory=inventory, mask_out=mask_out,
                           parse_out=parse_out)  # fmt: skip


# --- golden: the allowlist and the script --------------------------------------------------------


def test_allowlist_has_the_expected_slugs() -> None:
    assert [s for s, _, _ in ALLOW] == ["ps", "docker-version", "compose-version", "inspect", "images",
                                        "network-ls", "networks", "nproc", "free", "df", "os-release", "uname",
                                        "gpu"]  # fmt: skip
    assert [s for s, _, opt in ALLOW if opt] == ["gpu"]


@pytest.mark.parametrize(("slug", "cmd"), [(s, c) for s, c, _ in ALLOW])
def test_no_allowlisted_command_reads_secrets_or_runs_anything(slug: str, cmd: str) -> None:
    low = cmd.lower()
    for word in ("exec", "env", "state.json", "acme.json", "sudo", "curl", "wget", "ssh", "scp", "tee", "logs"):
        assert word not in low, f"{slug}: {word}"
    assert not re.search(r"(?<![\w-])(cp|rm|mv|run|start|stop|restart|kill|pull|up|down)(?![\w-])", low), slug
    for token in (">", ";", "&&", "`", "$(", "<("):
        assert token not in cmd, f"{slug}: {token}"
    verbs = re.findall(r"\bdocker\s+([a-z]+(?:\s+[a-z]+)?)", cmd)
    assert set(verbs) <= {"ps", "version", "compose version", "container inspect", "image inspect", "network ls",
                          "network inspect"}, slug  # fmt: skip
    segments = _segments(cmd)
    assert re.match(r"(docker|nproc|free|df|cat|uname|nvidia-smi) ", segments[0] + " "), slug
    for seg in segments[1:]:
        assert re.match(r"\s*(xargs -r docker (container|image|network) inspect --format |sort -u\s*$)", seg), slug
    if "cat " in cmd:
        assert cmd == "cat /etc/os-release"


def test_every_docker_inspect_names_its_fields() -> None:
    segments = [seg for cmd in COMMANDS for seg in _segments(cmd) if "inspect" in seg]
    kinds = {re.search(r"docker (\w+) inspect", seg).group(1) for seg in segments}
    assert kinds == {"container", "image", "network"}
    for seg in segments:
        assert re.search(r'inspect --format "(?:[^"\\]|\\.)+"\s*$', seg), seg
        assert "{{json .}}" not in seg and "{{.}}" not in seg
        assert not re.search(r"\{\{json \.(Config|State|HostConfig|NetworkSettings|Mounts|Containers|IPAM)\}\}", seg)
        assert ".Env" not in seg and ".Source" not in seg  # no environment, no host-side mount paths


def _templates() -> dict[str, str]:
    """``slug/kind`` -> each inspect ``--format`` template as the host's shell hands it to docker."""
    out = {}
    for slug, cmd, _ in ALLOW:
        for seg in _segments(cmd):
            m = re.search(r'docker (\w+) inspect --format "((?:[^"\\]|\\.)+)"\s*$', seg)
            if m:
                out[f"{slug}/{m.group(1)}"] = re.sub(r"\\([\\\"$`])", r"\1", m.group(2))
    return out


HEALTH = '{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}'


def test_inspect_templates_never_test_a_bare_optional_field() -> None:
    # Engine 29 runs the template on the raw JSON map with missingkey=error, so `{{if .State.Health}}` fails for
    # every container without a healthcheck (WP-71). An optional key is read with `index`, which yields nil.
    templates = _templates()
    assert sorted(templates) == ["images/container", "images/image", "inspect/container", "networks/network"]
    for name, tpl in templates.items():
        assert not re.search(r"\{\{-?\s*(if|with|and|or|not)\s+\$?\w*\.\w+\.\w", tpl), name
        assert ".Health" not in tpl, name  # .State.Health and $x.Health alike
    tpl = templates["inspect/container"]
    assert tpl.count('index .State "Health"') == 1 and tpl.count(HEALTH) == 1
    # the health value is still the sixth element of the row, between .State.Status and the network mode
    assert f"{{{{json .State.Status}}}},{HEALTH},{{{{json .HostConfig.NetworkMode}}}}," in tpl
    assert tpl.startswith("[{{json .Id}},") and tpl.endswith(",{{json .Config.Labels}}]")


def test_ps_never_asks_for_the_command_column() -> None:
    ps = dict((s, c) for s, c, _ in ALLOW)["ps"]
    assert "{{.Command}}" not in ps and "--no-trunc" in ps


def test_the_script_runs_only_allowlisted_commands() -> None:
    code = "\n".join(_code_lines())
    calls = re.findall(r"(?<![\w-])remote\s+(\S+)", code)
    assert calls and set(calls) <= {'"$PS_CMD"', '"$cmd"'}
    assert re.findall(r"(?<![\w$])cmd=", code) == ["cmd="]
    assert "slug=${e%%:*} cmd=${e#*:}" in code and 'for e in "${ALLOWLIST[@]}"; do' in code
    assert re.findall(r"PS_CMD=.*", code) == ["PS_CMD=$(entry ps)"]
    body = re.search(r"^remote\(\) \{\n(.*?)^\}$", code, re.M | re.S).group(1)
    outside = code.replace(body, "")
    assert '"$TRANSPORT" "$1" </dev/null' in body
    assert 'ssh -T -o BatchMode=yes -- "$ALIAS" "$1" </dev/null' in body
    run_at = r"(^\s*|(\||;|&&|\$\(|\bthen|\bdo|\belse)\s*)(command\s+|exec\s+)?"  # a word in command position
    assert not re.search(run_at + r"ssh\b", outside, re.M)
    assert not re.search(run_at + r'"?\$\{?TRANSPORT\b', outside, re.M)
    assert len(re.findall(run_at + r'"\$TRANSPORT"', body, re.M)) == 1
    for word in ("scp", "rsync", "sftp", "set -x", "xtrace", "bash -x", "eval "):
        assert word not in code
    assert re.search(r"^set -uo pipefail$", TEXT, re.M) and re.search(r"^umask 077$", TEXT, re.M)
    assert re.findall(r'"\$PYTHON"(?! -I )', code.replace('command -v "$PYTHON"', "")) == []


def test_labels_are_filtered_before_the_capture_reaches_disk() -> None:
    assert re.search(
        r'remote "\$cmd" 2>>"\$RAW/inspect\.err" \|\n\s*"\$PYTHON" -I "\$HELPER" --filter-labels --counts '
        r'"\$RAW/labels\.counts" >"\$RAW/inspect\.out"',
        TEXT,
    )


def test_parity_help_documents_the_cs_json_inputs() -> None:
    for text in ("cs list --json", "cs status <app> --json", "cs links list --json", "cs cert status --json",
                 "n/a (input missing)", "--mask-domain", "--wheel-order", "--ps-compare"):  # fmt: skip
        assert text in pr.__doc__
    assert "--transport <exe>" in TEXT and "--mask-file <file>" in TEXT


# --- label filter --------------------------------------------------------------------------------


def _row(labels: Any) -> str:
    return json.dumps(["id", "/x", "img", "sha256:0", "running", None, "default", "no", [None], [None], {}, labels])


def test_label_filter_keeps_the_allowlist_and_drops_the_rest() -> None:
    labels = {
        "com.docker.compose.project": "cognitivesystems",
        "com.docker.compose.service": "sonarr",
        "com.docker.compose.project.working_dir": "/opt/cognitivesystems",
        "traefik.enable": "true",
        "traefik.http.routers.sonarr.rule": "Host(`sonarr.example.com`)",
        "traefik.http.routers.sonarr.entrypoints": CANARY,
        "traefik.http.routers.sonarr.tls.certresolver": CANARY,
        "traefik.http.middlewares.a.basicauth.users": CANARY,
        "traefik.http.services.sonarr.loadbalancer.server.port": CANARY,
        "traefik.enable.extra": CANARY,
        "xcom.docker.compose.project": CANARY,
        "maintainer": CANARY,
        "org.opencontainers.image.version": CANARY,
        "com.docker.compose.weird": 5,  # not a string: dropped
    }
    row, kept, dropped = pr.filter_row(_row(labels))
    assert sorted(row[-1]) == ["com.docker.compose.project", "com.docker.compose.project.working_dir",
                               "com.docker.compose.service", "traefik.enable", "traefik.http.routers.sonarr.rule"]  # fmt: skip
    assert (kept, dropped) == (5, 9)
    assert CANARY not in json.dumps(row)
    assert pr.filter_row(_row(None)) == (json.loads(_row({})), 0, 0)


@pytest.mark.parametrize("line", ["not json", "[1, 2, 3]", '{"a": 1}', _row(["a"]), _row("a")])
def test_label_filter_drops_malformed_rows_whole(line: str) -> None:
    assert pr.filter_row(line) == (None, 0, 0)


def test_filter_labels_mode_on_the_host_capture(tmp_path: Path) -> None:
    raw = (HOST / "inspect.out").read_text(encoding="utf-8")
    assert raw.count(CANARY) >= 10
    counts = tmp_path / "labels.counts"
    res = subprocess.run([sys.executable, "-I", str(PARITY), "--filter-labels", "--counts", str(counts)],
                         input=raw + "garbage\n\n", capture_output=True, text=True, timeout=60, check=True)  # fmt: skip
    rows = [json.loads(ln) for ln in res.stdout.splitlines()]
    assert len(rows) == 13 and CANARY not in res.stdout
    assert all(pr.LABEL_KEEP.fullmatch(k) for r in rows for k in r[-1])
    assert re.fullmatch(r"kept=\d+ dropped=\d+ bad=1\n", counts.read_text(encoding="utf-8"))


# --- masking -------------------------------------------------------------------------------------

DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
KEEP_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "0.0.0.0/8",
                                              "127.0.0.0/8")]  # fmt: skip
DOC_V6, STANDIN_V6 = ipaddress.ip_network("2001:db8::/32"), ipaddress.ip_network("3fff::/20")


def _v4s(text: str) -> list[ipaddress.IPv4Address]:
    return [ipaddress.IPv4Address(m) for m in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", text)]


def _v6s(text: str) -> list[ipaddress.IPv6Address]:
    out = []
    for tok in re.findall(r"[0-9A-Fa-f:]+", text):
        if tok.count(":") >= 2:
            try:
                out.append(ipaddress.IPv6Address(tok))
            except ValueError:
                continue
    return out


def _texts(d: Path) -> dict[str, str]:
    return {f.name: f.read_text(encoding="utf-8") for f in sorted(d.iterdir()) if f.is_file()}


def test_host_fixtures_carry_the_unmasked_stand_ins() -> None:
    blob = "\n".join(_texts(HOST).values())
    for needle in (DOMAIN, HOSTNAME, "203.0.113.", "3fff:", "GPU-12345678-", CANARY):
        assert needle in blob, needle


def test_masked_capture_has_only_placeholders(captured: SimpleNamespace) -> None:
    texts = _texts(captured.masked)
    assert len(texts) == 16 and all(n.endswith((".out", ".json")) for n in texts)
    blob = "\n".join(texts.values())
    for ip in _v4s(blob):
        assert any(ip in n for n in KEEP_V4), "a non-RFC 1918 IPv4 address survived"
    for ip in _v6s(blob):
        assert ip not in ipaddress.ip_network("2000::/3") or ip in DOC_V6, "a global IPv6 address survived"
    low = blob.lower()
    for needle in (DOMAIN, HOSTNAME, "203.0.113.", "3fff:", "gpu-12345678-", CANARY.lower()):
        assert needle not in low, needle
    for needle in ("example.com", "<hostname>", "GPU-<uuid>", "10.255.0.", "2001:db8:ffff:"):
        assert needle in blob, needle
    assert texts["uname.out"].startswith("Linux <hostname> ")
    assert "/dev/mapper/<hostname>--vg-root" in texts["df.out"] and "nas.example.com:/volume1" in texts["df.out"]
    assert "PASS mask.clean (16 files)" in captured.mask_out and "PASS mask.hostname" in captured.mask_out


def test_masker_is_stable_and_never_collides() -> None:
    m = pr.Masker([DOMAIN], [HOSTNAME])
    m.reserve("an existing placeholder 10.255.0.9 and 2001:db8:ffff::9")
    text = ("a 203.0.113.7 b 203.0.113.8 c 198.51.100.7 d 3fff:a:b:c::1 e 3fff:a:b:c::2 "
            "f 3fff:a:b:d:21a:2bff:fe3c:4d5e g sonarr.OPS.test h invhost01--vg-root i invhost01.lan "
            "j myinvhost01 k 192.168.1.5 l 172.20.0.1 m GPU-12345678-1234-1234-1234-123456789abc n [::]:443")  # fmt: skip
    out = m.mask(text)
    assert out == ("a 10.255.1.7 b 10.255.1.8 c 10.255.2.7 d 2001:db8:ffff:1::1 e 2001:db8:ffff:1::2 "
                   "f 2001:db8:ffff:2::1 g sonarr.example.com h <hostname>--vg-root i <hostname>.lan "
                   "j myinvhost01 k 192.168.1.5 l 172.20.0.1 m GPU-<uuid> n [::]:443")  # fmt: skip
    assert m.mask("203.0.113.99") == "10.255.1.99"  # same /24, same placeholder, within one run
    assert m.residual(out) == []
    assert m.residual(text) == ["GPU UUID", "global IPv6 address", "operator domain", "operator host name",
                                "public IPv4 address"]  # fmt: skip


def test_four_part_versions_over_mask_harmlessly() -> None:
    out = pr.Masker([], []).mask("apache/tika:2.9.2.1")
    assert out == "apache/tika:10.255.0.1"  # a dotted quad is an address to the masker
    assert pr.image_family(out) == pr.image_family("apache/tika:2.9.2.1") == "apache/tika"


def test_mask_names_are_validated_without_echoing_them(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as e:
        pr.read_names(["not a domain!"], [], None)
    assert "not a domain!" not in str(e.value)
    f = tmp_path / "names"
    f.write_text("# names\ndomain ops.test\nhost invhost01\n", encoding="utf-8")
    assert pr.read_names([], ["h2"], str(f)) == (["ops.test"], ["h2", "invhost01"])
    f.write_text("secret-thing value\n", encoding="utf-8")
    with pytest.raises(SystemExit) as e:
        pr.read_names([], [], str(f))
    assert "secret-thing" not in str(e.value)


def test_mask_writes_nothing_when_the_scan_finds_a_value(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _raw_capture(tmp_path / "raw")
    monkeypatch.setattr(pr.Masker, "mask", lambda self, text: text)
    rc, out = _run(["--mask", str(raw), str(tmp_path / "masked"), "--domain", DOMAIN])
    assert rc == 1 and out.startswith("FAIL mask.clean: ") and "nothing was written" in out
    assert not (tmp_path / "masked").exists() and not (tmp_path / "masked.tmp").exists()
    for needle in (DOMAIN, HOSTNAME, "203.0.113.", "3fff:"):
        assert needle not in out


def test_mask_refuses_an_existing_output(tmp_path: Path) -> None:
    raw = _raw_capture(tmp_path / "raw")
    (tmp_path / "masked").mkdir()
    rc, out = _run(["--mask", str(raw), str(tmp_path / "masked")])
    assert rc == 1 and "already exists" in out


# --- untouched proof -----------------------------------------------------------------------------

BEFORE = (HOST / "ps.before.out").read_text(encoding="utf-8")
AFTER = (HOST / "ps.after.out").read_text(encoding="utf-8")


def _ps_compare(tmp_path: Path, before: str, after: str) -> tuple[int, str]:
    (tmp_path / "b").write_text(before, encoding="utf-8")
    (tmp_path / "a").write_text(after, encoding="utf-8")
    return _run(["--ps-compare", str(tmp_path / "b"), str(tmp_path / "a")])


def test_untouched_passes_modulo_uptime(tmp_path: Path) -> None:
    assert BEFORE != AFTER and "Up 59 minutes" in BEFORE and "Up About an hour" in AFTER
    rc, out = _ps_compare(tmp_path, BEFORE, AFTER)
    assert (rc, out) == (0, "PASS untouched (13 containers, equal modulo uptime)\n")
    assert pr.ps_changes(BEFORE, AFTER.replace("Up 3 days (healthy)", "Up 4 days (healthy)")) == []


SONARR = next(ln for ln in AFTER.splitlines() if "|Sonarr|" in ln)


@pytest.mark.parametrize(
    ("after", "field"),
    [
        (AFTER.replace(SONARR, SONARR.replace("|running|", "|exited|")), "state"),
        (AFTER.replace(SONARR, SONARR.replace("sonarr:4.0.9", "sonarr:4.0.10")), "image"),
        (AFTER.replace(SONARR, SONARR.replace("|2026-09-0", "|2026-10-0")), "created"),
        (AFTER.replace(SONARR, SONARR.replace("8989->8989/tcp", "8990->8989/tcp")), "ports"),
        (AFTER.replace(SONARR, SONARR.replace("(healthy)", "(unhealthy)")), "status"),
        (AFTER.replace(SONARR, SONARR.replace("Up 3 days", "Up 2 hours")), "status"),  # restarted
        (AFTER.replace(SONARR + "\n", ""), "removed"),
        (AFTER + "f" * 64 + "|New|alpine:3.20|2026-10-24 10:00:00 +0000 UTC|running|Up 1 second|\n", "added"),
    ],
)
def test_untouched_fails_on_any_other_change(tmp_path: Path, after: str, field: str) -> None:
    rc, out = _ps_compare(tmp_path, BEFORE, after)
    assert rc == 1 and out.startswith("FAIL untouched: 1 change(s): ") and out.rstrip().endswith(" " + field)
    for value in ("sonarr", "alpine", "8990", "unhealthy", "exited"):
        assert value not in out.lower()  # kinds and short ids only, never a value


def test_untouched_fails_on_an_empty_before(tmp_path: Path) -> None:
    assert _ps_compare(tmp_path, "", AFTER) == (1, "FAIL untouched: the before capture has no rows\n")


# --- parse and classify --------------------------------------------------------------------------


def test_parse_reads_every_capture(captured: SimpleNamespace) -> None:
    inv = json.loads(captured.inventory.read_text(encoding="utf-8"))
    assert "PASS inventory.parse (13 containers, 13 images, 4 networks, 2 TLS probes)" in captured.parse_out
    assert inv["host"] == {"nproc": 8, "mem_total_mb": 31958, "os": "Ubuntu 24.04.1 LTS", "kernel": "6.8.0-45-generic",
                           "gpus": ["NVIDIA GeForce RTX 3060"], "docker": "27.3.1", "compose": "v2.29.7"}  # fmt: skip
    by = {c["name"]: c for c in inv["containers"]}
    assert by["Qbittorrent"]["network_mode"] == "container:" + by["Gluetun"]["id"]
    assert {p["host_ip"] for p in by["Traefik"]["ports"]} == {"", "10.255.0.10", "2001:db8:ffff:1::10"}
    assert all(pr.LABEL_KEEP.fullmatch(k) for c in inv["containers"] for k in c["labels"])
    assert len(inv["ps"]) == 13 and [t["host"] for t in inv["tls"]] == ["sonarr.example.com", "paperless.example.com"]


def test_parse_keeps_containers_without_a_healthcheck(captured: SimpleNamespace) -> None:
    rows = [json.loads(ln) for ln in (HOST / "inspect.out").read_text(encoding="utf-8").splitlines()]
    no_check = sorted(r[1].lstrip("/") for r in rows if r[5] is None)
    assert no_check == ["Oldtool", "Paperless_gotenberg", "Paperless_tika", "Qbittorrent", "Rarrnomore", "Redis",
                        "Traefik", "Traefik_cert_dumper", "scratchpad"]  # fmt: skip
    inv = json.loads(captured.inventory.read_text(encoding="utf-8"))
    health = {c["name"]: c["health"] for c in inv["containers"]}
    assert len(health) == len(rows) == len(inv["ps"])  # every container ps lists, with or without a healthcheck
    assert sorted(n for n, h in health.items() if h is None) == no_check
    assert {h for h in health.values() if h is not None} == {"healthy"}


def test_classify_splits_e_from_the_rest(captured: SimpleNamespace, tmp_path: Path) -> None:
    rc, out = _run(["--classify", str(captured.inventory), "--out", str(tmp_path / "classify.json")])
    cls = json.loads((tmp_path / "classify.json").read_text(encoding="utf-8"))
    assert rc == 0 and "PASS classify (E=5)" in out
    assert "INFO classify E=5 out_of_set=1 leftovers=2 unknown=2 foreign=1" in out
    assert cls["E"] == ["paperless", "qbittorrent", "radarr", "sonarr", "traefik"]
    assert cls["apps"]["paperless"] == ["Paperless_webserver"]
    assert sorted(cls["sidecars"]["paperless"]) == ["Paperless_gotenberg", "Paperless_tika"]
    assert cls["out_of_set"] == ["Rarrnomore"]
    assert sorted(cls["leftovers"]) == ["Redis", "Traefik_cert_dumper"]
    assert sorted(cls["unknown"]) == ["Gluetun", "Oldtool"]
    assert cls["foreign"] == ["scratchpad"]


# --- the report ----------------------------------------------------------------------------------


def _report_args(captured: SimpleNamespace, **override: Any) -> list[str]:
    files = {"--v1": captured.inventory, "--v2": V2 / "inventory.json", "--cs-list": V2 / "cs-list.json",
             "--cs-links": V2 / "cs-links.json", "--cs-cert": V2 / "cs-cert.json",
             "--ownership": V2 / "ownership.json"} | override  # fmt: skip
    args = [x for k, v in files.items() if v is not None for x in (k, str(v))]
    for app in ("sonarr", "qbittorrent", "paperless"):
        args += ["--cs-status", str(V2 / f"cs-status-{app}.json")]
    return args + ["--mask-domain", DOMAIN, "--mask-host", HOSTNAME]


def test_report_on_the_fixtures(captured: SimpleNamespace, tmp_path: Path) -> None:
    md_path, js_path = tmp_path / "parity.md", tmp_path / "parity.json"
    rc, out = _run(_report_args(captured) + ["--out-md", str(md_path), "--out-json", str(js_path)])
    summary = "SUMMARY apps match=0 differs-by-design=3 gap=2; v1-extras gap=1; certs gap=1"
    assert (rc, out) == (0, summary + "\n")
    doc, md = json.loads(js_path.read_text(encoding="utf-8")), md_path.read_text(encoding="utf-8")
    assert md.rstrip().splitlines()[-1] == summary
    apps = {r["app"]: r for r in doc["apps"]}
    assert {a: (r["verdict"], r["adrs"]) for a, r in apps.items()} == {
        "paperless": ("gap", ["one compose project per app", "pinned by digest"]),  # a gap keeps the by-design notes of its other cells
        "qbittorrent": ("differs-by-design", ["links are automatic", "one compose project per app", "pinned by digest"]),
        "radarr": ("gap", []),
        "sonarr": ("differs-by-design", ["911:911 media user", "links are automatic", "one compose project per app", "pinned by digest"]),
        "traefik": ("differs-by-design", ["one compose project per app", "pinned by digest"]),
    }
    assert apps["paperless"]["cells"]["probe"] == pr.cell("gap", "down or unhealthy on v2, up on v1")
    assert apps["paperless"]["cells"]["ownership"] == pr.missing()
    assert apps["radarr"]["cells"]["installed"]["status"] == "gap"
    assert {c["status"] for k, c in apps["radarr"]["cells"].items() if k != "installed"} == {"n/a"}
    assert apps["qbittorrent"]["cells"]["vpn"] == pr.cell("ok", "routed")
    assert apps["qbittorrent"]["cells"]["ports"]["status"] == "ok"
    assert apps["sonarr"]["cells"]["ownership"]["key"] == "puid-pgid"
    extras = {r["name"]: (r["kind"], r["verdict"], r["adrs"]) for r in doc["v1_extras"]}
    assert extras == {
        "Rarrnomore": ("out_of_set", "differs-by-design", ["out-of-set apps removed"]),
        "Redis": ("leftover", "differs-by-design", ["private redis sidecar"]),
        "Traefik_cert_dumper": ("leftover", "differs-by-design", ["manager-owned ACME"]),
        "Gluetun": ("unknown", "differs-by-design", ["per-app VPN sidecar"]),
        "Oldtool": ("unknown", "gap", []),
    }
    assert doc["foreign"] == 1
    assert doc["v2_extras"] == [{"app": "prowlarr", "source": "bundled"}, {"app": "whoami", "source": "custom"}]
    probes = {r["target"]: r["status"] for r in doc["certs"]["probes"]}
    assert probes == {"paperless.example.com:443": "gap", "sonarr.example.com:443": "ok"}
    assert [(r["name"], r["status"]) for r in doc["certs"]["cs"]] == [("default", "ok")]
    assert "| App | Installed | Image | Ports | Vpn | Links | Probe | Project | Ownership | Verdict |" in md
    assert "n/a (input missing)" in md and "by design (911:911 media user): 0:0 -> 911:911" in md
    for text in (md, js_path.read_text(encoding="utf-8")):
        assert DOMAIN not in text and HOSTNAME not in text and CANARY not in text


def test_report_marks_missing_inputs(captured: SimpleNamespace) -> None:
    rc, out = _run(["--v1", str(captured.inventory), "--cs-list", str(V2 / "cs-list.json")])
    assert rc == 0
    cells = re.search(r"^\| sonarr \|(.*)\|$", out, re.M).group(1).split(" | ")
    assert [c.strip() for c in cells] == ["ok", *["n/a (input missing)"] * 4, "ok: running, health ok",
                                          *["n/a (input missing)"] * 2, "match"]  # fmt: skip
    assert "| sonarr.example.com:443 | n/a (no v2 probe) |" in out


@pytest.mark.parametrize(("needle", "kind"), [("ops\\u002etest", "operator domain"),
                                              ("203\\u002e0.113.9", "public IPv4 address")])  # fmt: skip
def test_report_writes_nothing_when_a_value_would_leak(captured: SimpleNamespace, tmp_path: Path, needle: str,
                                                       kind: str) -> None:  # fmt: skip
    cert = json.loads((V2 / "cs-cert.json").read_text(encoding="utf-8"))
    cert[0] |= {"needs_issue": True, "reason": "dns-01 failed for NEEDLE"}
    bad = tmp_path / "cs-cert.json"  # a JSON escape hides the value from the text mask; the output scan finds it
    bad.write_text(json.dumps(cert).replace("NEEDLE", needle), encoding="utf-8")
    md = tmp_path / "parity.md"
    rc, out = _run(_report_args(captured, **{"--cs-cert": bad}) + ["--out-md", str(md)])
    assert (rc, out) == (1, f"FAIL report.clean: {kind} in the report; nothing was written\n")
    assert not md.exists()


def test_report_rejects_bad_input(captured: SimpleNamespace, tmp_path: Path) -> None:
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    assert _run(["--v1", str(tmp_path / "bad.json"), "--cs-list", str(V2 / "cs-list.json")])[0] == 2
    with pytest.raises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
        pr.main(["--v1", str(captured.inventory)])
    assert e.value.code == 2


V1_PROJECT, GLUETUN_ID = "cognitivesystems", "a" * 64


def _c(name: str, image: str, project: str = V1_PROJECT, **kw: Any) -> dict[str, Any]:
    return {"id": kw.get("cid") or hashlib.sha256(name.encode()).hexdigest(), "name": name, "image": image,
            "image_id": "sha256:" + "0" * 64, "state": kw.get("state", "running"), "health": kw.get("health"),
            "network_mode": kw.get("mode", "cognitivesystems_default"), "restart": "unless-stopped", "mounts": [],
            "networks": {}, "ports": [{"container_port": p, "proto": "tcp", "host_ip": "", "host_port": p}
                                      for p in kw.get("ports", [8989])],
            "labels": {"com.docker.compose.project": project}}  # fmt: skip


def _scenario(**kw: Any) -> dict[str, Any]:
    """One E app (sonarr) whose v2 side starts out matching v1 exactly; ``kw`` changes one thing."""
    v1 = [_c("Sonarr", "lscr.io/linuxserver/sonarr:4.0.9", mode=kw.get("v1_mode", "cognitivesystems_default")),
          *kw.get("v1_extra", [])]  # fmt: skip
    v2 = [] if kw.get("absent") else [_c("cs-sonarr", kw.get("image", "linuxserver/sonarr:4.0.9"),
                                         kw.get("project", V1_PROJECT), health=kw.get("health"),
                                         ports=kw.get("ports", [8989]))]  # fmt: skip
    return pr.Report({"containers": v1, "tls": []}, {"containers": v2, "tls": []}, None, {}, kw.get("links", []),
                     None, kw.get("ownership")).build()  # fmt: skip


def _link(status: str) -> dict[str, Any]:
    return {"id": 1, "consumer": "sonarr", "provider": "qbittorrent", "capability": "download-client", "mode": "auto",
            "status": status, "writes": 0, "error": None, "hint": None}  # fmt: skip


@pytest.mark.parametrize(
    ("kw", "column", "key", "adr"),
    [
        ({"image": "lscr.io/linuxserver/sonarr@sha256:" + "b" * 64}, "image", "digest-pin", "pinned by digest"),
        ({"project": "cs-sonarr"}, "project", "compose-project", "one compose project per app"),
        ({"links": [_link("exists-unmanaged")]}, "links", "managed-links", "links are automatic"),
        ({"ownership": {"sonarr": {"v1": "0:0", "v2": "911:911"}}}, "ownership", "puid-pgid", "911:911 media user"),
    ],
)
def test_each_whitelisted_difference_is_by_design(kw: dict[str, Any], column: str, key: str, adr: str) -> None:
    row = _scenario(**kw)["apps"][0]
    assert row["cells"][column]["status"] == "by-design" and row["cells"][column]["key"] == key
    assert (row["verdict"], row["adrs"]) == ("differs-by-design", [adr])


def test_out_of_set_removal_is_by_design() -> None:
    doc = _scenario(v1_extra=[_c("Rarrnomore", "ghcr.io/example/rarrnomore:1.2", state="exited", ports=[])])
    (row,) = doc["v1_extras"]
    assert (row["kind"], row["verdict"], row["adrs"]) == ("out_of_set", "differs-by-design", ["out-of-set apps removed"])
    assert "Webhook - Rarrnomore" in row["story"] and doc["apps"][0]["verdict"] == "match"


def test_an_identical_app_matches() -> None:
    doc = _scenario()
    assert (doc["apps"][0]["verdict"], doc["apps"][0]["adrs"]) == ("match", [])
    assert pr.verdict([pr.cell("ok"), pr.missing()]) == {"verdict": "match", "adrs": []}
    assert doc["summary"] == {"apps": {"match": 1, "differs-by-design": 0, "gap": 0}, "v1_extras_gap": 0,
                              "certs_gap": 0}  # fmt: skip


@pytest.mark.parametrize(
    ("kw", "column", "detail"),
    [
        ({"absent": True}, "installed", "not installed on v2"),
        ({"image": "ghcr.io/example/sonarr-fork:1"}, "image", "repository differs: v1 linuxserver/sonarr, "
                                                              "v2 ghcr.io/example/sonarr-fork"),  # fmt: skip
        ({"ports": []}, "ports", "missing 8989->8989/tcp"),
        ({"ports": [8989, 9000]}, "ports", "extra 9000->9000/tcp"),
        ({"health": "unhealthy"}, "probe", "down or unhealthy on v2, up on v1"),
        ({"links": [_link("error")]}, "links", "sonarr<-qbittorrent (download-client): error"),
        ({"ownership": {"sonarr": {"v1": "1000:1000", "v2": "911:911"}}}, "ownership", "v1 1000:1000, v2 911:911"),
        ({"v1_mode": "container:" + GLUETUN_ID,
          "v1_extra": [_c("Gluetun", "qmcgaw/gluetun:v3", cid=GLUETUN_ID, ports=[])]}, "vpn",
         "v1 routed through a VPN container, v2 not"),  # fmt: skip
    ],
)
def test_a_real_difference_is_a_gap(kw: dict[str, Any], column: str, detail: str) -> None:
    row = _scenario(**kw)["apps"][0]
    assert row["cells"][column] == pr.cell("gap", detail)
    assert (row["verdict"], row["adrs"]) == ("gap", [])


def test_a_gap_outweighs_by_design_cells() -> None:
    row = _scenario(project="cs-sonarr", health="unhealthy")["apps"][0]
    assert (row["verdict"], row["adrs"]) == ("gap", ["one compose project per app"])


# --- wheel order ---------------------------------------------------------------------------------


def _make_wheel(directory: Path, version: str, meta_version: str | None = None) -> Path:
    di = f"stackhull-{version}.dist-info"
    wheel = directory / f"stackhull-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("stackhull/__init__.py", b"x = 1\n")
        zf.writestr(f"{di}/METADATA", f"Metadata-Version: 2.1\nName: stackhull\n"
                                      f"Version: {meta_version or version}\n")  # fmt: skip
        zf.writestr(f"{di}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        zf.writestr(f"{di}/RECORD", "")
    return wheel


@pytest.mark.parametrize(
    ("installed", "wheels", "lines", "rc"),
    [
        ("1.1.1", ["1.1.2"], ["PASS wheel-order.1: 1.1.2 > 1.1.1"], 0),
        ("1.1.1", ["1.1.1"], ["FAIL wheel-order.1: 1.1.1 does not sort above 1.1.1 (PEP 440)"], 1),
        ("1.1.1", ["1.1.0"], ["FAIL wheel-order.1: 1.1.0 does not sort above 1.1.1 (PEP 440)"], 1),
        ("1.1.1", ["1.1.1.0"], ["FAIL wheel-order.1: 1.1.1.0 does not sort above 1.1.1 (PEP 440)"], 1),
        ("1.1.1", ["1.2.0rc1", "1.2.0"], ["PASS wheel-order.1: 1.2.0rc1 > 1.1.1", "PASS wheel-order.2: 1.2.0 > 1.2.0rc1"], 0),
        ("1.2.0", ["1.2.0rc1"], ["FAIL wheel-order.1: 1.2.0rc1 does not sort above 1.2.0 (PEP 440)"], 1),
        ("1.1.1", ["1.1.2", "1.1.2"], ["PASS wheel-order.1: 1.1.2 > 1.1.1",
                                       "FAIL wheel-order.2: 1.1.2 does not sort above 1.1.2 (PEP 440)"], 1),  # fmt: skip
        ("1.1.1", ["1.1.10", "1.1.9"], ["PASS wheel-order.1: 1.1.10 > 1.1.1",
                                        "FAIL wheel-order.2: 1.1.9 does not sort above 1.1.10 (PEP 440)"], 1),  # fmt: skip
        ("1.1.1", ["1.1.1+gate1"], ["PASS wheel-order.1: 1.1.1+gate1 > 1.1.1"], 0),
        ("not-a-version", ["1.1.2"], ["FAIL wheel-order: --installed is not a PEP 440 version"], 1),
    ],
)
def test_wheel_order(tmp_path: Path, installed: str, wheels: list[str], lines: list[str], rc: int) -> None:
    paths = []
    for n, v in enumerate(wheels):
        (tmp_path / str(n)).mkdir()
        paths.append(str(_make_wheel(tmp_path / str(n), v)))
    assert _run(["--wheel-order", "--installed", installed, *paths]) == (rc, "\n".join(lines) + "\n")


def test_wheel_order_rejects_a_mislabelled_wheel(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, "1.1.2", meta_version="1.1.0")
    other = tmp_path / "notes.txt"
    other.write_text("x", encoding="utf-8")
    rc, out = _run(["--wheel-order", "--installed", "1.1.1", str(wheel), str(other)])
    assert rc == 1 and out.splitlines() == [
        "FAIL wheel-order.1: stackhull-1.1.2-py3-none-any.whl: the METADATA version differs from the file name",
        "FAIL wheel-order.2: notes.txt: not a wheel file name",
    ]


VERSIONS = ["0.1", "0.1.0", "0.1.5", "1.0.dev0", "1.0a1.dev1", "1.0a1", "1.0a", "1.0a2", "1.0b1", "1.0c1", "1.0rc1",
            "1.0RC2", "1.0", "1.0.0.0", "1.0+abc", "1.0+local.2", "1.0+local.10", "1.0+2", "1.0.post1.dev0",
            "1.0-1", "1.0.post1", "1.0.post", "1.0-r2", "1.0.1", "1.1", "1.1.1", "1.1.1.1", "1.1.2", "1.10", "v1.11",
            "2.0.0", "1!0.1"]  # fmt: skip


def test_pep440_key_orders_like_packaging() -> None:
    for a in VERSIONS:
        for b in VERSIONS:
            ka, kb, va, vb = pr.pep440_key(a), pr.pep440_key(b), Version(a), Version(b)
            assert (ka < kb, ka == kb) == (va < vb, va == vb), (a, b)
    for bad in ("", "1.0-foo", "latest", "1..0", "1.0+"):
        with pytest.raises(ValueError):
            pr.pep440_key(bad)


def test_pep440_key_agrees_with_selfupdate_on_its_subset() -> None:
    from stackhull.updates import selfupdate

    subset = []
    for v in [*VERSIONS, "1.2+gate1", "1.2+gate1.2", "1.1.1+gate2"]:
        try:
            subset.append((v, selfupdate.version_key(v)))
        except selfupdate.SelfUpdateError:
            continue
    assert len(subset) >= 15
    for a, ka in subset:
        for b, kb in subset:
            assert (pr.pep440_key(a) < pr.pep440_key(b)) == (ka < kb), (a, b)


# --- TLS probe (a loopback server this test starts) ----------------------------------------------


def _self_signed(tmp_path: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "probe.example.com")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(0x5EED).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30, hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("probe.example.com")]), critical=False)
            .sign(key, hashes.SHA256()))  # fmt: skip
    cert_path, key_path = tmp_path / "probe.crt", tmp_path / "probe.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))  # fmt: skip
    return cert_path, key_path


def test_tls_probe_reads_an_unverified_certificate(tmp_path: Path) -> None:
    cert, key = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = socket.create_server(("127.0.0.1", 0))
    srv.settimeout(20)
    port = srv.getsockname()[1]

    def serve() -> None:
        for _ in range(2):  # the verified attempt, then the inspection-only one
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with contextlib.suppress(OSError, ssl.SSLError), ctx.wrap_socket(conn, server_side=True):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        out_file = tmp_path / "tls.1.json"
        rc, out = _run(["--tls-probe", f"127.0.0.1:{port}/probe.example.com", "--check", "tls.1", "--out", str(out_file)])
    finally:
        t.join(20)
        srv.close()
    doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert (rc, out) == (0, "PASS tls.1 (unverified: untrusted issuer)\n")
    assert doc["verified"] is False and doc["error"] is None and doc["sni"] == "probe.example.com"
    assert doc["sans"] == ["probe.example.com"] and doc["issuer"] == "CN=probe.example.com"
    assert doc["serial"] == "5eed" and doc["days_left"] in (29, 30)


def test_tls_probe_reports_a_failed_handshake(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    doc = pr.tls_probe(f"127.0.0.1:{port}", "tls.9", timeout=3)
    assert doc["verified"] is False and doc["error"] and "sans" not in doc
    with pytest.raises(SystemExit):
        pr.tls_probe("no port here", "tls.9")


# --- end to end against a stub transport (Linux: bash and a POSIX shebang) -----------------------

STUB = r"""
import json, sys
from pathlib import Path

here = Path(__file__).resolve().parent
cfg = json.loads((here / "stub.json").read_text(encoding="utf-8"))
with (here / "calls.log").open("a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": sys.argv[1:], "stdin": sys.stdin.read()}) + "\n")
if len(sys.argv) != 2 or sys.argv[1] not in cfg:
    sys.stderr.write("stub: not an allowlisted command\n")
    sys.exit(97)
state = here / "served.json"
served = json.loads(state.read_text(encoding="utf-8")) if state.exists() else {}
n = served.get(sys.argv[1], 0)
served[sys.argv[1]] = n + 1
state.write_text(json.dumps(served), encoding="utf-8")
name = cfg[sys.argv[1]][min(n, len(cfg[sys.argv[1]]) - 1)]
if name is None:
    sys.stderr.write("command not found\n")
    sys.exit(127)
if name.startswith("exit:"):
    sys.exit(int(name[5:]))
sys.stdout.buffer.write((here / "host" / name).read_bytes())
"""


def _stub(tmp_path: Path, **override: Any) -> Path:
    d = tmp_path / "stub"
    shutil.copytree(HOST, d / "host")
    cfg = {cmd: (["ps.before.out", "ps.after.out"] if slug == "ps" else [f"{slug}.out"]) for slug, cmd, _ in ALLOW}
    for slug, files in override.items():
        cfg[dict((s, c) for s, c, _ in ALLOW)[slug.replace("_", "-")]] = files
    (d / "stub.json").write_text(json.dumps(cfg), encoding="utf-8")
    exe = d / "transport"
    exe.write_text("#!" + sys.executable + "\n" + STUB, encoding="utf-8")
    exe.chmod(0o755)
    return exe


def _inventory(out: Path, exe: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(SCRIPT), "--out", str(out), "--transport", str(exe), "--mask-domain", DOMAIN,
                           "--python", sys.executable, *extra],
                          input="operator terminal\n", capture_output=True, text=True, timeout=300, check=False)  # fmt: skip


def _calls(exe: Path) -> list[dict[str, Any]]:
    log = exe.parent / "calls.log"
    return [json.loads(ln) for ln in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []


@pytest.mark.linux
def test_script_syntax() -> None:
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True, timeout=60)
    if shutil.which("shellcheck"):
        subprocess.run(["shellcheck", "-S", "warning", str(SCRIPT)], check=True, timeout=120)


@pytest.mark.linux
def test_the_host_shell_hands_docker_the_template_unescaped(tmp_path: Path) -> None:
    fake = tmp_path / "bin" / "docker"  # prints one container id for `ps -aq`, and the --format it is given
    fake.parent.mkdir()
    fake.write_text('#!/bin/sh\nif [ "$1" = ps ]; then echo c0ffee; else printf "%s\\n" "$4"; fi\n', encoding="utf-8")
    fake.chmod(0o755)
    cmd = dict((s, c) for s, c, _ in ALLOW)["inspect"]
    env = {"PATH": f"{fake.parent}:/usr/bin:/bin", "LC_ALL": "C"}
    res = subprocess.run(["sh", "-c", cmd], env=env, capture_output=True, text=True, timeout=60, check=True)
    assert res.stdout == _templates()["inspect/container"] + "\n"
    assert HEALTH in res.stdout and "range $n, $s := .NetworkSettings.Networks" in res.stdout


@pytest.mark.linux
def test_end_to_end_with_a_stub_transport(tmp_path: Path) -> None:
    exe, out = _stub(tmp_path), tmp_path / "out"
    out.mkdir()
    res = _inventory(out, exe)
    lines = res.stdout.splitlines()
    assert res.returncode == 0, res.stdout + res.stderr
    assert lines[-1] == "SUMMARY v1-inventory: 21/21 passed"
    checks = [ln.split()[1] for ln in lines if ln.startswith(("PASS ", "FAIL "))]
    assert checks == ["out.dir", "cmd.ps.before", "cmd.docker-version", "cmd.compose-version", "cmd.inspect",
                      "labels.filtered", "cmd.images", "cmd.network-ls", "cmd.networks", "cmd.nproc", "cmd.free",
                      "cmd.df", "cmd.os-release", "cmd.uname", "cmd.gpu", "cmd.ps.after", "untouched", "mask.clean",
                      "mask.hostname", "inventory.parse", "classify"]  # fmt: skip
    assert not any(ln.startswith("FAIL ") for ln in lines)
    calls = _calls(exe)
    assert len(calls) == len(ALLOW) + 1 and {c["argv"][0] for c in calls} == COMMANDS
    assert all(len(c["argv"]) == 1 and c["stdin"] == "" for c in calls)  # one argument; stdin closed
    assert calls[0]["argv"] == calls[-1]["argv"] == [ALLOW[0][1]]  # ps before and after everything else
    cls = json.loads((out / "masked" / "classify.json").read_text(encoding="utf-8"))
    assert cls["E"] == ["paperless", "qbittorrent", "radarr", "sonarr", "traefik"]
    assert (out / "masked" / "inventory.json").is_file()
    files = [f for f in out.rglob("*") if f.is_file()]
    assert all(f.stat().st_mode & 0o077 == 0 for f in [out / "raw", out / "masked", *files])
    for f in files:
        assert CANARY not in f.read_text(encoding="utf-8", errors="replace"), f.name  # never reaches disk
    for f in (out / "masked").iterdir():
        body = f.read_text(encoding="utf-8").lower()
        assert DOMAIN not in body and HOSTNAME not in body and "203.0.113." not in body and "3fff:" not in body
    assert CANARY not in res.stdout + res.stderr and DOMAIN not in res.stdout


@pytest.mark.linux
def test_end_to_end_reports_a_touched_host(tmp_path: Path) -> None:
    exe, out = _stub(tmp_path, gpu=[None], df=["exit:1"]), tmp_path / "out"
    after = exe.parent / "host" / "ps.after.out"
    after.write_text(AFTER.replace(SONARR, SONARR.replace("|running|", "|exited|")), encoding="utf-8")
    out.mkdir()
    res = _inventory(out, exe)
    assert res.returncode == 1
    assert "PASS cmd.gpu (optional: not present, exit 127)" in res.stdout
    assert "FAIL cmd.df: exit 1 (stderr in raw/df.err)" in res.stdout
    assert re.search(r"^FAIL untouched: 1 change\(s\): [0-9a-f]{12} state$", res.stdout, re.M)
    assert res.stdout.splitlines()[-1] == "SUMMARY v1-inventory: 19/21 passed"


@pytest.mark.linux
def test_end_to_end_refuses_an_output_inside_the_repo(tmp_path: Path) -> None:
    exe, target = _stub(tmp_path), ROOT / "tests" / "gate"
    res = _inventory(target, exe)
    assert res.returncode == 1 and res.stdout.splitlines() == [
        "FAIL out.dir: --out is inside the repository; the raw capture must never land in a worktree",
        "SUMMARY v1-inventory: 0/1 passed",
    ]
    assert _calls(exe) == [] and not (target / "raw").exists()
    reused = tmp_path / "reused"
    (reused / "masked").mkdir(parents=True)
    res = _inventory(reused, exe)
    assert res.returncode == 1 and "FAIL out.dir: raw/ or masked/ already exists" in res.stdout and _calls(exe) == []


@pytest.mark.linux
@pytest.mark.parametrize(
    "args",
    [["--alias", "a", "--transport", "/bin/true"], [], ["--alias", "a;b"], ["--alias", "-oProxyCommand=x"],
     ["--transport", "/nonexistent/transport"], ["--bogus"]],
)
def test_end_to_end_rejects_bad_arguments(tmp_path: Path, args: list[str]) -> None:
    res = subprocess.run(["bash", str(SCRIPT), "--out", str(tmp_path), *args], capture_output=True, text=True,
                         timeout=60, check=False)  # fmt: skip
    assert res.returncode == 2 and res.stdout == "" and not (tmp_path / "raw").exists()


# --- WP-75: the CLI smoke's cert section reads what `cs cert` really prints ------------------------
#
# The JSON comes from the real chain: the ``cli`` fixture runs ``cs`` (``cli.main``) over the real API,
# in-process. Nothing here is a hand-copied literal of the output shape.

SMOKE = ROOT / "tests" / "gate" / "cli_smoke.sh"
SMOKE_TEXT = SMOKE.read_text(encoding="utf-8")
SMOKE_CERT = "smoke-wp62b"  # section_cert's fixture certificate
SMOKE_APP = "web"  # an installed domain app; section_cert reads it from --app

SMOKE_STUB = """
import os, sys
from pathlib import Path

here = Path(__file__).resolve().parent
a = sys.argv[1:]
present = here / "present"


def replay(name):
    sys.stdout.write((here / name).read_text(encoding="utf-8"))
    sys.exit(0)


if a[:1] == ["status"]:
    replay("app_status.json")
if a[:1] != ["cert"] or len(a) < 2:
    sys.exit(97)
verb = a[1]
if verb == "add":
    present.touch()
    sys.exit(0)
if verb == "status":
    replay("status_with.json" if present.exists() else "status_without.json")
if verb == "assignments":
    replay("assignments.json")
if verb == "assign":
    sys.exit(0)
if verb == "cloudflare-token":
    sys.exit(0 if sys.stdin.read().strip() else 2)
if verb == "rm":
    if "--yes" in a or os.environ.get("STUB_REFUSED_RM_DELETES") == "1":
        present.unlink(missing_ok=True)
    sys.exit(0 if "--yes" in a else 2)
sys.exit(97)
"""


def _smoke_parser(func: str) -> str:
    """The Python a cli_smoke.sh helper pipes ``cs ... --json`` into, exactly as the script holds it."""
    m = re.search(rf"^ *{func}\(\) \{{[^\n]*\n[^\n]*\| \"\$PY3\" -I -c '\n(.*?)\n' \"\$1\"$", SMOKE_TEXT, re.M | re.S)
    assert m, func
    return m.group(1)


def _smoke_parse(func: str, stdout: str, arg: str) -> str:
    res = subprocess.run([sys.executable, "-I", "-c", _smoke_parser(func), arg], input=stdout,
                         capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
    assert res.returncode == 0, res.stderr  # under set -e a crash here stops the whole smoke
    return res.stdout.strip()


@pytest.fixture
def cert_cs(cli: Any, capsys: pytest.CaptureFixture[str]) -> Any:
    """``cert_cs(*argv)`` runs the real ``cs`` over the real API and returns ``(exit code, stdout)``."""
    rt = cli.build(apps={SMOKE_APP: {}})
    configure(rt)
    add_app(rt, SMOKE_APP)

    def run(*argv: str) -> tuple[int, str]:
        capsys.readouterr()
        rc = cli.run(*argv)
        return rc, capsys.readouterr().out

    return run


def _cert_outputs(cert_cs: Any) -> dict[str, str]:
    """What section_cert's ``cs`` calls print, from the real CLI: before and after ``cert rm --yes``."""
    out = {}
    rc, out["app_status.json"] = cert_cs("status", SMOKE_APP, "--json")
    assert rc == 0
    assert cert_cs("cert", "add", SMOKE_CERT, "--domain", "smoke.example.com", "--challenge", "http01")[0] == 0
    rc, out["status_with.json"] = cert_cs("cert", "status", "--json")
    assert rc == 0
    rc, out["assignments.json"] = cert_cs("cert", "assignments", "--json")
    assert rc == 0
    assert cert_cs("cert", "rm", SMOKE_CERT)[0] == 2  # off a terminal without --yes: refused
    assert cert_cs("cert", "status", "--json")[1] == out["status_with.json"]  # and nothing was removed
    assert cert_cs("cert", "rm", SMOKE_CERT, "--yes")[0] == 0
    rc, out["status_without.json"] = cert_cs("cert", "status", "--json")
    assert rc == 0
    return out


def test_cert_parsers_read_what_cs_cert_prints(cert_cs: Any) -> None:
    out = _cert_outputs(cert_cs)
    assert isinstance(json.loads(out["status_with.json"]), list)  # the contract: a bare list of rows
    assert isinstance(json.loads(out["assignments.json"]), list)
    assert _smoke_parse("_cert_status", out["status_with.json"], SMOKE_CERT) == "pending"
    assert _smoke_parse("_cert_status", out["status_with.json"], "ghost") == ""
    assert _smoke_parse("_cert_status", out["status_without.json"], SMOKE_CERT) == ""
    assert _smoke_parse("_cert_lists", out["assignments.json"], SMOKE_APP) == "yes"
    assert _smoke_parse("_cert_lists", out["assignments.json"], "ghost") == ""
    for func in ("_cert_status", "_cert_lists"):  # no output (cs failed) or a non-JSON one reads as nothing
        assert _smoke_parse(func, "", SMOKE_CERT) == "" and _smoke_parse(func, "not json\n", SMOKE_CERT) == ""


@pytest.mark.linux
@pytest.mark.parametrize("refused_rm_deletes", [False, True])
def test_the_cert_section_end_to_end_with_a_stub_cs(tmp_path: Path, cert_cs: Any, refused_rm_deletes: bool) -> None:
    stub = tmp_path / "cs-stub"
    stub.mkdir()
    for name, text in _cert_outputs(cert_cs).items():
        (stub / name).write_text(text, encoding="utf-8")
    exe = stub / "cs"
    exe.write_text("#!" + sys.executable + "\n" + SMOKE_STUB, encoding="utf-8")
    exe.chmod(0o755)
    bindir = tmp_path / "smoke-bin"  # the script insists on root; `id -u` says so without being root
    bindir.mkdir()
    (bindir / "id").write_text("#!/bin/sh\necho 0\n", encoding="utf-8")
    (bindir / "id").chmod(0o755)
    state = tmp_path / "smoke-state"  # the cli fixture already holds tmp_path / "state"
    state.mkdir()
    with contextlib.closing(sqlite3.connect(state / "cs.db")) as con:
        con.execute("CREATE TABLE jobs (id INTEGER PRIMARY KEY, status TEXT)")
        con.commit()
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "LC_ALL": "C", "CS_GATE_PY3": sys.executable,
           **({"STUB_REFUSED_RM_DELETES": "1"} if refused_rm_deletes else {})}  # fmt: skip
    res = subprocess.run(["bash", str(SMOKE), "--app", SMOKE_APP, "--only", "cert", "--cs", str(exe),
                          "--state-dir", str(state)], env=env, stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    rows = {ln.split()[1]: ln.split()[0] for ln in res.stdout.splitlines() if ln.startswith(("PASS ", "FAIL "))}
    assert list(rows) == ["cert.add", "cert.assignments", "cert.assign", "cert.token_empty", "cert.rm_no_yes",
                          "cert.rm"], res.stdout + res.stderr  # fmt: skip
    if refused_rm_deletes:  # a refused rm that still removed the cert must fail its row, and only that row
        assert res.returncode == 1 and res.stdout.splitlines()[-1] == "5/6 rows passed, 1 failed"
        assert [r for r, v in rows.items() if v == "FAIL"] == ["cert.rm_no_yes"]
        assert f"{SMOKE_CERT} is gone after the refused rm" in res.stdout
    else:
        assert res.returncode == 0 and res.stdout.splitlines()[-1] == "6/6 rows passed", res.stdout + res.stderr
    assert not (stub / "present").exists()  # rm --yes ran: no leftover row for the next run


# --- WP-79: m4_gate.sh check 3 knows the installed custom apps --------------------------------------
#
# Check 3 is run on its own: the harness holds the script's own text of check_3, the helpers it calls and
# CUSTOM_PY, with `docker` and `cs` stubbed on PATH. The `cs custom list --json` the stub replays comes from
# the real chain (the ``cli`` fixture runs ``cs`` over the real API), never a hand-copied literal.

M4 = ROOT / "tests" / "gate" / "m4_gate.sh"
M4_TEXT = M4.read_text(encoding="utf-8")
M4_FUNCS = ("ok", "bad", "info", "blocked", "verdict", "pyrun", "csx", "dinspect", "last_code", "cs_api", "check_3")
PINNED = "@sha256:" + "c" * 64
CUSTOM_DEF = "slug: {slug}\nimage: example/{slug}\ntag: '1.0'\nweb_port: 8080\n"

M4_DOCKER = """#!/bin/sh
d="$(dirname "$0")"
case "$1" in
    ps) cat "$d/ps.out" ;;
    inspect)
        case "$3" in
            *Config.Image*) cat "$d/$4.image" ;;
            *io.stackhull.app*) cat "$d/$4.app" ;;
            *) exit 97 ;;
        esac
        ;;
    *) exit 97 ;;
esac
"""
M4_CS = """#!/bin/sh
[ "$*" = "custom list --json" ] || exit 97
cat "$(dirname "$0")/custom.json"
"""
# curl as cs_api calls it: the body goes to -o, the status to stdout; only GET /api/vpn is answered (vpn.json)
M4_CURL = """#!/bin/sh
d="$(dirname "$0")" out="" url=""
while [ $# -gt 0 ]; do
    case "$1" in -o) out="$2"; shift ;; http://*) url="$1" ;; esac
    shift
done
case "$url" in
    */api/vpn) if [ -f "$d/vpn.json" ]; then cp "$d/vpn.json" "$out"; printf 200; else printf 503; fi ;;
    *) printf 404 ;;
esac
"""


def _m4_func(name: str) -> str:
    """The text of one m4_gate.sh function, exactly as the script holds it."""
    m = re.search(rf"^{name}\(\) \{{ [^\n]* \}}(?: #[^\n]*)?$", M4_TEXT, re.M) or re.search(
        rf"^{name}\(\) \{{[^\n]*\n.*?^\}}$", M4_TEXT, re.M | re.S
    )
    assert m, name
    return m.group(0)


def _m4_helper(name: str) -> str:
    m = re.search(rf"^read -r -d '' {name} <<'PYEOF' \|\| true\n.*?\nPYEOF$", M4_TEXT, re.M | re.S)
    assert m, name
    return m.group(0)


@pytest.fixture
def custom_list(cli: Any, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> str:
    """What `cs custom list --json` prints with custom-whoami installed and custom-ghost only defined."""
    rt = cli.build()
    for slug in ("whoami", "ghost"):
        path = tmp_path / f"{slug}.yml"
        path.write_text(CUSTOM_DEF.format(slug=slug), encoding="utf-8")
        assert cli.run("custom", "add", "--file", str(path)) == 0
    add_app(rt, "custom-whoami")
    capsys.readouterr()
    assert cli.run("custom", "list", "--json") == 0
    out = capsys.readouterr().out
    assert {r["id"]: r["installed"] for r in json.loads(out)} == {"custom-ghost": False, "custom-whoami": True}
    return out


def _custom_ids(stdout: str) -> str:
    m = re.search(r"^read -r -d '' CUSTOM_PY <<'PYEOF' \|\| true\n(.*?)\nPYEOF$", M4_TEXT, re.M | re.S)
    assert m
    res = subprocess.run([sys.executable, "-I", "-c", m.group(1)], input=stdout, capture_output=True, text=True,
                         timeout=60, check=False)  # fmt: skip
    return res.stdout.strip() if res.returncode == 0 else f"exit {res.returncode}"


def test_custom_parser_reads_what_cs_custom_list_prints(custom_list: str) -> None:
    assert _custom_ids(custom_list) == "custom-whoami"  # defined but not installed is not an installed app
    assert _custom_ids("[]") == ""
    assert _custom_ids('[{"id": "custom-x y", "installed": true}]') == ""  # never word-split into the list
    assert _custom_ids("not json").startswith("exit ")  # the script turns that into a failing reason


def test_custom_apps_stay_out_of_the_catalog_ids() -> None:
    body = _m4_func("check_3")
    users = [ln for ln in M4_TEXT.splitlines() if "CUSTOM_IDS" in ln and ln not in body.splitlines()]
    assert users == ["CUSTOM_IDS=()  # installed custom apps (cs custom list --json); check 3 only, never in IDS"]
    assert not re.search(r"IDS\+?=\([^)]*CUSTOM", M4_TEXT)
    assert body.count('info "installed custom apps: ') == 1


def _check_3(tmp_path: Path, custom_list: str, containers: dict[str, tuple[str, str]],
             vpn_view: str | None = '{"deployed": []}') -> tuple[str, str]:  # fmt: skip
    """Run check_3 over ``containers`` (name -> (image, app label)); returns (stdout, stderr).

    ``vpn_view`` is what GET /api/vpn answers (None: the API answers 503).
    """
    catalog = sorted(m.id for m in Registry.load().all())[0]
    stub = tmp_path / "m4-bin"
    stub.mkdir()
    for name, body in (("docker", M4_DOCKER), ("cs", M4_CS), ("curl", M4_CURL)):
        (stub / name).write_text(body, encoding="utf-8")
        (stub / name).chmod(0o755)
    (stub / "custom.json").write_text(custom_list, encoding="utf-8")
    if vpn_view is not None:
        (stub / "vpn.json").write_text(vpn_view, encoding="utf-8")
    containers = {f"cs-{catalog}": (f"lscr.io/linuxserver/{catalog}:1{PINNED}", catalog), **containers}
    (stub / "ps.out").write_text("".join(f"{c}\n" for c in containers), encoding="utf-8")
    for c, (img, app) in containers.items():
        (stub / f"{c}.image").write_text(img + "\n", encoding="utf-8")
        (stub / f"{c}.app").write_text(app + "\n", encoding="utf-8")
    work = tmp_path / "m4-tmp"
    work.mkdir()
    harness = "\n".join([
        "set -uo pipefail", "declare -A RES=([2]=ok)", "TOTAL=0 PASSED=0 RC=0", f"IDS=({catalog})", "CUSTOM_IDS=()",
        f"PY3='{sys.executable}'", "CS=cs", f"TMP='{work}'", "PORT=8800", f"TOKH='{work}/token.h'", 'API_CODE=""',
        _m4_helper("CUSTOM_PY"),
        *(_m4_func(f) for f in M4_FUNCS), "check_3", 'printf "IDS=%s\\n" "${IDS[*]}"', "",
    ])  # fmt: skip
    script = tmp_path / "check_3.sh"
    script.write_text(harness, encoding="utf-8")
    res = subprocess.run(["bash", str(script)], env={"PATH": f"{stub}:/usr/bin:/bin", "LC_ALL": "C"},
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    assert res.returncode == 0, res.stderr
    assert res.stdout.splitlines()[-1] == f"IDS={catalog}", res.stdout  # the custom app never joins IDS
    return res.stdout, res.stderr


@pytest.mark.linux
def test_check_3_passes_a_catalog_app_and_an_installed_custom_app(tmp_path: Path, custom_list: str) -> None:
    out, err = _check_3(tmp_path, custom_list, {"cs-custom-whoami": (f"example/whoami:1.0{PINNED}", "custom-whoami")})
    assert out.splitlines()[0] == "PASS 3 apps.digest_labels", out + err
    assert "installed custom apps: custom-whoami" in err


@pytest.mark.linux
def test_check_3_fails_a_custom_label_the_product_does_not_record_installed(tmp_path: Path, custom_list: str) -> None:
    out, err = _check_3(tmp_path, custom_list, {"cs-custom-ghost": (f"example/ghost:1.0{PINNED}", "custom-ghost")})
    assert out.splitlines()[0] == (
        "FAIL 3 apps.digest_labels: cs-custom-ghost label names 'custom-ghost', not an installed app; "
    ), out + err


@pytest.mark.linux
def test_check_3_fails_an_installed_custom_app_that_is_not_digest_pinned(tmp_path: Path, custom_list: str) -> None:
    out, err = _check_3(tmp_path, custom_list, {"cs-custom-whoami": ("example/whoami:1.0", "custom-whoami")})
    assert out.splitlines()[0] == "FAIL 3 apps.digest_labels: cs-custom-whoami image is not digest-pinned; ", out + err


@pytest.mark.linux
def test_check_3_fails_when_the_custom_record_is_unreadable(tmp_path: Path) -> None:
    out, err = _check_3(tmp_path, "not json\n", {})
    assert out.splitlines()[0] == "FAIL 3 apps.digest_labels: cs custom list --json printed no readable list; ", out


# --- WP-82: check 3 knows the shared tunnel only while the product records it deployed -------------------------

TUNNEL_C = {"cs-vpn-gluetun": (f"qmcgaw/gluetun:v3{PINNED}", "vpn")}


def _vpn_view(cli: Any, deployed: list[str]) -> str:
    """What GET /api/vpn answers (the real route) with ``deployed`` as the last cs-vpn render's members."""
    from stackhull.lifecycle import records

    records.upsert_app(cli.rt.db, "vpn", options={"members": deployed}, exposure="internal", auth_mode="none")
    view = cli.client().get("/api/vpn")
    assert view["deployed"] == deployed
    return json.dumps(view)


@pytest.mark.linux
def test_check_3_passes_the_shared_tunnel_the_product_records_deployed(tmp_path: Path, cli: Any,
                                                                       custom_list: str) -> None:  # fmt: skip
    out, err = _check_3(tmp_path, custom_list, TUNNEL_C, _vpn_view(cli, ["custom-whoami"]))
    assert out.splitlines()[0] == "PASS 3 apps.digest_labels", out + err
    assert "shared VPN tunnel deployed: vpn" in err


@pytest.mark.linux
def test_check_3_fails_a_vpn_label_with_no_deployed_tunnel(tmp_path: Path, cli: Any, custom_list: str) -> None:
    out, err = _check_3(tmp_path, custom_list, TUNNEL_C, _vpn_view(cli, []))
    assert out.splitlines()[0] == (
        "FAIL 3 apps.digest_labels: cs-vpn-gluetun label names 'vpn', not an installed app; "
    ), out + err


@pytest.mark.linux
def test_check_3_fails_when_the_shared_tunnel_record_is_unreadable(tmp_path: Path, custom_list: str) -> None:
    out, err = _check_3(tmp_path, custom_list, TUNNEL_C, None)
    assert out.splitlines()[0] == (
        "FAIL 3 apps.digest_labels: GET /api/vpn answered 503; cs-vpn-gluetun label names 'vpn', not an installed app; "
    ), out + err


# --- WP-76a: a shared-VPN member answers in cs-vpn-gluetun's namespace -----------------------------------
#
# brip/probe_host (checks 5/6 and the later bridge probes) run on their own with `docker` stubbed on PATH:
# the stub answers existence, HostConfig.NetworkMode, Name and the bridge IP from files.

M4_NS_DOCKER = """#!/bin/sh
d="$(dirname "$0")"
[ "$1" = inspect ] || exit 97
if [ "$2" != -f ]; then [ -f "$d/$2.ip" ]; exit; fi
[ -f "$d/$4.ip" ] || exit 1
case "$3" in
    *HostConfig.NetworkMode*) cat "$d/$4.nm" 2>/dev/null ;;
    *.Name*) echo "/$(cat "$d/$4.name")" ;;
    *NetworkSettings.Networks*) cat "$d/$4.ip" ;;
    *) exit 97 ;;
esac
"""


def _ns_probe(tmp_path: Path, containers: dict[str, dict[str, str]], calls: list[str]) -> list[str]:
    """Run each ``calls`` line after brip/probe_host over ``containers`` (name -> ip, nm, name, ref)."""
    stub = tmp_path / "ns-bin"
    stub.mkdir()
    (stub / "docker").write_text(M4_NS_DOCKER, encoding="utf-8")
    (stub / "docker").chmod(0o755)
    for c, f in containers.items():
        for ref in (c, f.get("id", c)):
            (stub / f"{ref}.ip").write_text(f["ip"] + "\n", encoding="utf-8")
            (stub / f"{ref}.name").write_text(c + "\n", encoding="utf-8")
            if "nm" in f:
                (stub / f"{ref}.nm").write_text(f["nm"] + "\n", encoding="utf-8")
    harness = "\n".join(["set -uo pipefail", "NET=stackhull",
                         *(_m4_func(f) for f in ("dinspect", "ns_of", "brip", "probe_host")), *calls, ""])
    script = tmp_path / "ns.sh"
    script.write_text(harness, encoding="utf-8")
    res = subprocess.run(["bash", str(script)], env={"PATH": f"{stub}:/usr/bin:/bin", "LC_ALL": "C"},
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
    assert res.returncode == 0, res.stderr
    return res.stdout.splitlines()


def test_the_namespace_lookup_never_hardcodes_an_own_gluetun_elsewhere() -> None:
    users = [ln.strip() for ln in M4_TEXT.splitlines() if '"cs-$1-gluetun"' in ln and not ln.lstrip().startswith("#")]
    assert users == []  # D22 removed the own mode: no per-app gluetun is looked up (WP-175)


@pytest.mark.linux
def test_brip_and_probe_host_follow_own_shared_and_plain_apps(tmp_path: Path) -> None:
    vpn_id = "f" * 64  # the daemon may hold container:<id> rather than the name compose wrote
    out = _ns_probe(tmp_path, {
        "cs-vpn-gluetun": {"ip": "172.30.0.9", "id": vpn_id},
        "cs-qbittorrent": {"ip": "", "nm": "container:cs-vpn-gluetun"},
        "cs-prowlarr": {"ip": "", "nm": f"container:{vpn_id}"},
        "cs-heimdall": {"ip": "172.30.0.5", "nm": "stackhull"},
    }, [f'echo "$(brip {a}) $(probe_host {a} {a})"' for a in ("qbittorrent", "prowlarr", "heimdall", "ghost")])
    assert out == [
        "172.30.0.9 cs-vpn-gluetun",  # a shared member answers at the tunnel's bridge address
        "172.30.0.9 cs-vpn-gluetun",  # also when the daemon reports the tunnel by id
        "172.30.0.5 heimdall",  # a plain app is probed at its alias
        " ghost",  # a missing app has no address and keeps its alias
    ]


# --- WP-80: m4_gate.sh check 25 does not depend on when the gate last ran -----------------------------
#
# check_25 and restart_daemon are the script's own text; every helper that reaches a host is a stub. The fake
# daemon keeps app_login_off's per-app dedup the way notify/dispatch.py does: in memory (a file that only a
# `systemctl restart` removes), so a run within the hour of the last one gets no notification, and the
# attestation poller (the `ask` stub) has nothing to confirm.

M4_25_FUNCS = ("ok", "bad", "info", "blocked", "reason_of", "verdict", "jx", "last_code", "check_25")

M4_SYSTEMCTL = """#!/bin/sh
d="$(dirname "$0")"
echo "systemctl $*" >>"$d/calls"
[ "$*" = "restart stackhull.service" ] || exit 97
[ -f "$d/restart.fails" ] && exit 1
rm -f "$d/dedup.sonarr"  # a new daemon process: nothing is deduplicated
exit 0
"""

M4_25_STUBS = r"""
servarr_key() { return 0; }
servarr() { # <app> <method> <path> [file]
    local f="${4:-}"
    echo "servarr $2 $3 ${f##*/}" >>"$FAKE/calls"
    case "$2 ${4:-}" in
        "GET ") printf '{"id": 7}' >"$TMP/sv.body"; printf '{"id": 7}' ;;
        "PUT $TMP/h.mod") # sonarr's own login goes off; the guard moves it back and emits app_login_off
            if [ -f "$FAKE/dedup.sonarr" ]; then echo "suppressed" >>"$FAKE/calls"
            else : >"$FAKE/dedup.sonarr"; : >"$FAKE/ntfy.sonarr"; fi ;;
    esac
    printf 200 >"$TMP/api.code"
}
sonarr_obs() { :; }
sonarr_obs_cfg_only() { :; }
doc_row() { :; }
doc_row_api() { :; }
csx() { : >"$TMP/out"; }
pyrun() { cat >/dev/null 2>&1; :; }
brip() { echo 10.0.0.2; }
act_n() { local n; n=$(($(cat "$FAKE/act" 2>/dev/null || echo 0) + 1)); echo "$n" >"$FAKE/act"; echo "$n"; }
set_mode() { echo "set_mode $*" >>"$FAKE/calls"; printf 200 >"$TMP/api.code"; }
db_mode() { echo sso; }
wait_idle() { return 0; }
wait_healthy() { return 0; }
wait_health() { [ ! -f "$FAKE/health.down" ]; }
cs_api() {
    case "$1 $2" in
        "GET /api/activity"*) printf 200 >"$TMP/api.code"
            printf '{"items": [{"actor": "system", "detail": {"reason": "login_off"}}]}' ;;
        "PUT /api/apps/sonarr/auth-mode") printf 409 >"$TMP/api.code"; printf '{"code": "app_login_off"}'; return 1 ;;
        *) printf 500 >"$TMP/api.code"; return 1 ;;
    esac
}
ask() { # the attestation poller answers only for a notification that really arrived
    ANS="" WHO=""
    [ "$1" = login.notify ] && [ -f "$FAKE/ntfy.sonarr" ] || return 1
    ANS=y WHO=attested:poller
}
"""


def _m4_func_opt(name: str) -> str:
    """The function's text, or nothing when the script has none (the pre-WP-80 script lacks restart_daemon)."""
    return _m4_func(name) if re.search(rf"^{name}\(\) \{{", M4_TEXT, re.M) else ""


def _check_25(tmp_path: Path, *, recent_run: bool, restart_fails: bool = False,
              health_down: bool = False) -> tuple[str, list[str]]:
    """Run check_25 against the fake daemon; returns (its PASS/FAIL line, the host calls in order)."""
    fake = tmp_path / "m25-bin"
    fake.mkdir()
    (fake / "systemctl").write_text(M4_SYSTEMCTL, encoding="utf-8")
    (fake / "systemctl").chmod(0o755)
    for flag, on in (("dedup.sonarr", recent_run), ("restart.fails", restart_fails), ("health.down", health_down)):
        if on:  # dedup.sonarr: the previous run's app_login_off, still inside the one-hour window
            (fake / flag).write_text("", encoding="utf-8")
    work, home = tmp_path / "m25-tmp", tmp_path / "m25-home"
    work.mkdir()
    home.mkdir()
    harness = "\n".join([
        "set -uo pipefail", "declare -A RES=([2]=ok)", "TOTAL=0 PASSED=0 RC=0 WHO=''", "IDS=(sonarr)",
        "declare -A A_AUTH=([sonarr]=sso) R_TOGGLE=() R_ALLOWED=()", "DOMAIN=example.test LINKS_PY= HOSTCFG_PY=",
        f"PY3='{sys.executable}'", f"TMP='{work}'", f"GATE_HOME='{home}'", f"FAKE='{fake}'",
        _m4_line("UNIT"), _m4_helper("JEXPR_PY"), *(_m4_func(f) for f in M4_25_FUNCS),
        _m4_func_opt("restart_daemon"), M4_25_STUBS, "check_25 || true  # a FAIL line returns 1", "",
    ])  # fmt: skip
    script = tmp_path / "check_25.sh"
    script.write_text(harness, encoding="utf-8")
    res = subprocess.run(["bash", str(script)], env={"PATH": f"{fake}:/usr/bin:/bin", "LC_ALL": "C"},
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    rows = [ln for ln in res.stdout.splitlines() if ln.startswith(("PASS 25 ", "FAIL 25 "))]
    assert res.returncode == 0 and len(rows) == 1, res.stdout + res.stderr
    return rows[0], (fake / "calls").read_text(encoding="utf-8").splitlines()


def _m4_line(var: str) -> str:
    m = re.search(rf'^{var}="[^"\n]*"$', M4_TEXT, re.M)
    assert m, var
    return m.group(0)


@pytest.mark.linux
def test_check_25_passes_on_a_fresh_host(tmp_path: Path) -> None:
    row, _ = _check_25(tmp_path, recent_run=False)
    assert row == "PASS 25 login.modes (attested:poller)"


@pytest.mark.linux
def test_check_25_passes_within_the_hour_of_an_earlier_run(tmp_path: Path) -> None:
    """Run 4: the earlier run's app_login_off is still deduplicated; the gate starts a fresh daemon first."""
    row, calls = _check_25(tmp_path, recent_run=True)
    assert row == "PASS 25 login.modes (attested:poller)", calls
    assert "suppressed" not in calls
    restart = calls.index("systemctl restart stackhull.service")
    toggle = calls.index("servarr PUT /config/host/7 h.mod")  # the guard step turns sonarr's own login off
    assert calls.count("systemctl restart stackhull.service") == 1
    assert restart < calls.index("set_mode sonarr app", restart) < toggle  # restart, then the guard step's switch


@pytest.mark.linux
@pytest.mark.parametrize(("fails", "down", "reason"), [
    (True, False, "cannot restart stackhull.service to clear the one-hour app_login_off dedup; "),
    (False, True, "/api/health does not answer after restarting stackhull.service; "),
])  # fmt: skip
def test_check_25_names_a_failed_restart(tmp_path: Path, fails: bool, down: bool, reason: str) -> None:
    row, _ = _check_25(tmp_path, recent_run=False, restart_fails=fails, health_down=down)
    assert row.startswith(f"FAIL 25 login.modes (attested:poller): {reason}"), row


def test_check_25_keeps_its_doctor_rows_and_the_409() -> None:
    """WP-80 adds the restart only: the doctor-row and 409 halves of the guard step are as they were."""
    body = _m4_func("check_25")
    for line in ('R25="${R25}$(doc_row_api edge.app_login_off fail sonarr)"',
                 "the last PUT auth-mode answered $(last_code), want 409 app_login_off; ",
                 "the refused PUT changed sonarr's mode; "):  # fmt: skip
        assert body.count(line) == 1, line
    assert body.count("restart_daemon") == 1
    assert body.index("$(restart_daemon)") < body.index('servarr sonarr PUT "/config/host/${hid}" "$TMP/h.mod"')


# --- WP-100: check 25's observations tolerate the edge reload after a switch --------------------------------------
#
# sonarr_obs and to_panel are the script's own text; edge_req replays one "code location" answer per call from a
# file (the last answer repeats), and sleep only counts. Run 8: right after the restore the edge still sent
# sonarr's root to sonarr's own login for a moment, so a single-shot [default] observation failed.

PANEL_LOC, APP_LOC = "https://panel.example.test/login?next=/", "https://sonarr.example.test/login"
M4_OBS_STUBS = r"""
edge_req() {
    local n
    n=$(($(cat "$FAKE/edge.n" 2>/dev/null || echo 0) + 1)); echo "$n" >"$FAKE/edge.n"
    read -r E_CODE E_LOC < <(sed -n "${n}p;\$p" "$FAKE/edge.answers" | head -n 1)
}
sleep() { echo x >>"$FAKE/sleeps"; }
probe_once() { return 0; }
servarr() { :; }
pyrun() { cat >/dev/null; echo "forms enabled"; }
info() { :; }
"""


def _sonarr_obs(tmp_path: Path, st: str, answers: list[str]) -> tuple[str, int, int]:
    """Run ``sonarr_obs st`` over the edge ``answers``; returns (R25, edge requests, sleeps)."""
    fake = tmp_path / "obs"
    fake.mkdir()
    (fake / "edge.answers").write_text("".join(f"{a}\n" for a in answers), encoding="utf-8")
    harness = "\n".join([
        "set -uo pipefail", "PANEL_HOST=panel DOMAIN=example.test HOSTCFG_PY= R25=''", f"FAKE='{fake}'",
        _m4_func("to_panel"), _m4_func("sonarr_obs"), M4_OBS_STUBS, f"sonarr_obs {st}", 'printf "%s" "$R25"', "",
    ])  # fmt: skip
    script = tmp_path / "obs.sh"
    script.write_text(harness, encoding="utf-8")
    res = subprocess.run(["bash", str(script)], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
    assert res.returncode == 0, res.stderr

    def lines(name: str) -> int:
        path = fake / name
        return len(path.read_text(encoding="utf-8").splitlines()) if path.exists() else 0

    return res.stdout, int((fake / "edge.n").read_text(encoding="utf-8")), lines("sleeps")


@pytest.mark.linux
@pytest.mark.parametrize(("st", "answers", "reason", "reqs"), [
    ("default", [f"302 {PANEL_LOC}"], "", 1),  # settled: one request, no wait
    ("default", [f"302 {APP_LOC}", f"302 {APP_LOC}", f"302 {PANEL_LOC}"], "", 3),  # run 8: the restore settles
    ("default", [f"302 {APP_LOC}"], "[default] the root redirects, but not to the panel login; ", 7),  # never does
    ("default", ["200 -"], "[default] the root answered 200, want a redirect to the panel; ", 1),  # not retried
    ("app", [f"302 {PANEL_LOC}", f"302 {APP_LOC}"], "", 2),  # run 7: the switch to app settles
    ("app", [f"302 {PANEL_LOC}"], "[app] the root still redirects to the panel; ", 7),
    ("app", ["502 -"], "[app] the root answered 502; ", 1),
])  # fmt: skip
def test_sonarr_obs_waits_out_the_edge_reload(tmp_path: Path, st: str, answers: list[str], reason: str,
                                              reqs: int) -> None:  # fmt: skip
    r25, n, sleeps = _sonarr_obs(tmp_path, st, answers)
    assert (r25, n, sleeps) == (reason, reqs, reqs - 1)


# --- WP-88: checks 5/6 follow a live shared member's vpn_shared.ports move ----------------------------------------
#
# REG_PY runs over the bundled registry (the same package this test imports); load_registry, load_vpn_members,
# vpn_port and probe_app are the script's own text. probe_once records the port it was asked to probe.

M4_88_FUNCS = ("info", "pyrun", "load_registry", "load_vpn_members", "vpn_port", "probe_app")


def _reg_dump(tmp_path: Path) -> str:
    """What REG_PY prints for the bundled registry."""
    import stackhull

    src = str(Path(stackhull.__file__).resolve().parents[1])
    res = subprocess.run([sys.executable, "-c", _m4_helper("REG_PY").split("\n", 1)[1].rsplit("\nPYEOF", 1)[0]],
                         env={**os.environ, "PYTHONPATH": src}, cwd=tmp_path, capture_output=True, text=True,
                         timeout=120, check=False)  # fmt: skip
    assert res.returncode == 0, res.stderr
    return res.stdout


def test_the_registry_dump_lists_every_shared_port_move(tmp_path: Path) -> None:
    want = sorted(f"VPNPORT {m.id} {a} {b}" for m in Registry.load().all() if m.vpn_shared
                  for a, b in m.vpn_shared.ports.items())  # fmt: skip
    got = sorted(ln for ln in _reg_dump(tmp_path).splitlines() if ln.startswith("VPNPORT "))
    assert got == want
    assert "VPNPORT byparr 8191 8196" in got and "VPNPORT firefox 3001 3011" in got


def _vpn_probes(tmp_path: Path, mode: str, deployed: list[str], apps: tuple[str, ...],
                extra: tuple[str, ...] = ()) -> list[str]:  # fmt: skip
    """``<app> <host:port>...`` per app as probe_app asks probe_once, with GET /api/vpn answering ``deployed``."""
    (tmp_path / "reg.out").write_text(_reg_dump(tmp_path), encoding="utf-8")
    (tmp_path / "vpn.json").write_text(json.dumps({"deployed": deployed}), encoding="utf-8")
    decl = re.search(r"^declare -A R_EXPO=\(\)[^\n]*$", M4_TEXT, re.M)
    assert decl
    harness = "\n".join([
        "set -uo pipefail", f"VPN_MODE={mode}", "IDS=() CERTP=() EXPECTED=0 REG_PY=", decl.group(0),
        f"PY3='{sys.executable}'", f"TMP='{tmp_path}'", f"CSPY='{tmp_path}/cspy'", *(_m4_func(f) for f in M4_88_FUNCS),
        'cs_api() { [ "$*" = "GET /api/vpn" ] || return 1; cat "$TMP/vpn.json"; }',
        'probe_host() { echo "$2"; }', 'probe_once() { printf " %s:%s" "$2" "$3" >>"$TMP/asked"; }',
        "load_registry || exit 3", "load_vpn_members",
        *(f'printf {a} >>"$TMP/asked"; probe_app {a}; echo >>"$TMP/asked"' for a in apps), *extra, "",
    ])  # fmt: skip
    (tmp_path / "cspy").write_text('#!/bin/sh\ncat "$(dirname "$0")/reg.out"\n', encoding="utf-8")
    (tmp_path / "cspy").chmod(0o755)
    (tmp_path / "vpn.sh").write_text(harness, encoding="utf-8")
    res = subprocess.run(["bash", str(tmp_path / "vpn.sh")], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    assert res.returncode == 0, res.stdout + res.stderr
    return (tmp_path / "asked").read_text(encoding="utf-8").splitlines()


APPS_88 = ("byparr", "firefox", "paperless", "flaresolverr", "vaultwarden")


@pytest.mark.linux
def test_a_live_shared_member_is_probed_on_its_moved_port(tmp_path: Path) -> None:
    assert _vpn_probes(tmp_path, "shared", ["byparr", "firefox", "paperless", "prowlarr"], APPS_88) == [
        "byparr byparr:8196",
        "firefox firefox:3011",
        "paperless paperless:8010 paperless-gotenberg:3000 paperless-tika:9998 paperless-redis:6379",  # sidecars: as is
        "flaresolverr flaresolverr:8191",  # not deployed on the shared VPN: the manifest port
        "vaultwarden vaultwarden:8080",
    ]


@pytest.mark.linux
def test_an_app_off_the_shared_vpn_never_moves_a_port(tmp_path: Path) -> None:
    assert _vpn_probes(tmp_path, "shared", [], APPS_88[:2]) == ["byparr byparr:8191", "firefox firefox:3001"]


# --- WP-94: check 27 logs in to portainer on its shared-mode port --------------------------------------------------
#
# Gate run 5 (shared mode, portainer a member): portainer listens on 9010, so a literal :9000 login failed check 27.

PT_LOGIN = re.compile(r'"http://\$\{ip\}:[^"]*/api/auth"')


def test_check_27_builds_the_portainer_login_url_with_vpn_port() -> None:
    urls = PT_LOGIN.findall(_m4_func("check_27"))
    assert urls == ['"http://${ip}:$(vpn_port portainer 9000)/api/auth"']
    assert Registry.load().get("portainer").vpn_shared.ports == {9000: 9010}  # the move vpn_port maps


@pytest.mark.linux
@pytest.mark.parametrize(("mode", "deployed", "port"), [("shared", ["portainer"], 9010), ("shared", [], 9000)])  # fmt: skip
def test_check_27_portainer_login_url_follows_the_live_move(tmp_path: Path, mode: str, deployed: list[str],
                                                            port: int) -> None:  # fmt: skip
    (url,) = PT_LOGIN.findall(_m4_func("check_27"))
    got = _vpn_probes(tmp_path, mode, deployed, (), (f'ip=portainer; echo {url} >>"$TMP/asked"',))
    assert got == [f"http://portainer:{port}/api/auth"]
