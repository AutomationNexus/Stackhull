#!/usr/bin/env python3
"""WP-44 parity report and the helper modes of ``v1_inventory.sh``.

Run with ``python -I``. Stdlib only; ``cryptography`` (a project dependency) is imported lazily, only to read
a certificate whose TLS handshake could not be verified. Nothing here contacts a host except ``--tls-probe``
(one TLS handshake from this machine to the target the operator names). No mode prints a raw value from a
capture: labels outside the allowlist are dropped unread, and the masked output is scanned before it is
written.

Report (the default mode): one row per app in E (the v1 apps ``migrate/v1_names.py::classify`` finds), then
the v1 extras, the v2 extras and the certificate parity, as Markdown and JSON.

  parity_report.py --v1 V1_INVENTORY [--v2 V2_INVENTORY] [--cs-list FILE] [--cs-status FILE]...
                   [--cs-links FILE] [--cs-cert FILE] [--ownership FILE]
                   [--mask-domain D]... [--mask-host H]... [--mask-file FILE]
                   [--out-md FILE] [--out-json FILE]

  --v1 FILE         masked/inventory.json from ``v1_inventory.sh`` run against the v1 host (required)
  --v2 FILE         masked/inventory.json from the same script run against the sandbox VM's fresh install
  --cs-list FILE    ``cs list --json`` on the sandbox: ``{"apps": [AppSummary]}``
  --cs-status FILE  ``cs status <app> --json`` (an AppDetail), repeatable; a list of AppDetails and the bare
                    ``cs status --json`` (system info, ignored) are accepted too
  --cs-links FILE   ``cs links list --json``: the list of link rows (id, consumer, provider, capability, mode,
                    status, writes, error, hint)
  --cs-cert FILE    ``cs cert status --json``: the list of certificate rows (CertOut plus needs_issue, reason)
  --ownership FILE  manual, optional: ``{"<app>": {"v1": "uid:gid", "v2": "uid:gid"}}``; no CLI or inspect
                    field carries it, so the ownership column is "n/a (input missing)" without it
  --mask-domain/--mask-host/--mask-file  applied to every input before it is parsed (the cs JSON comes
                    from the sandbox unmasked); the report is scanned for any of them before it is written
  --out-md/--out-json  where to write; without them the Markdown goes to stdout

  Either --cs-list or --v2 is required (the installed column). Exit 0 with the report written (gaps are
  findings, not a tool failure), 1 when the report would contain an unmasked value (nothing is written), 2 on
  bad input. The last line is ``SUMMARY apps match=.. differs-by-design=.. gap=..; v1-extras gap=..; certs gap=..``.

Helper modes (the first argument picks one; ``v1_inventory.sh`` calls them):

  --filter-labels [--counts FILE]      stdin -> stdout: one 12-field JSON row per container (the inspect
                                       template); labels outside the allowlist are dropped, malformed rows
                                       are dropped whole; ``kept=N dropped=M bad=K`` goes to --counts
  --mask RAW MASKED [--domain D]... [--host H]... [--mask-file FILE]
                                       copies RAW/*.out and RAW/*.json masked into MASKED (never *.err)
  --parse DIR --out FILE               the masked captures -> inventory.json
  --classify INVENTORY --out FILE      inventory.json -> E / out_of_set / leftovers / unknown / foreign
  --ps-compare BEFORE AFTER            the untouched proof: equal ``docker ps -a`` rows modulo uptime
  --tls-probe HOST:PORT[/SNI] --check NAME --out FILE
                                       one TLS handshake from this machine; ``[v6]:PORT`` for IPv6
  --wheel-order --installed VERSION WHEEL...
                                       each wheel's METADATA version must sort strictly above the one before it
                                       (PEP 440), starting from the installed version; FAIL otherwise

Masking: public IPv4 (outside RFC 1918, loopback, link-local, multicast/reserved and the non-global Docker
subnets present) maps per /24 to 10.255.k.0/24 (then 10.254...), keeping the last octet; global IPv6 (2000::/3
outside 2001:db8::/32) maps per /64 to 2001:db8:ffff:k::/64, keeping the interface id unless it is EUI-64.
The mapping is stable within one run. Domains (and their subdomains) become example.com, host names
<hostname>, GPU UUIDs GPU-<uuid>.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import importlib.util
import ipaddress
import json
import re
import socket
import ssl
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
V1_NAMES_PY = ROOT / "src" / "stackhull" / "migrate" / "v1_names.py"
INSPECT_FIELDS = 12
LABEL_KEEP = re.compile(
    r"com\.docker\.compose\.[A-Za-z0-9_.-]+|traefik\.enable|traefik\.http\.routers\.[A-Za-z0-9_-]+\.rule"
)

# --- label filter ----------------------------------------------------------------------------------


def filter_row(line: str) -> tuple[list[Any] | None, int, int]:
    """Return ``(row, kept, dropped)``; ``row`` is None for a malformed line (dropped whole)."""
    try:
        row = json.loads(line)
    except ValueError:
        return None, 0, 0
    if not isinstance(row, list) or len(row) != INSPECT_FIELDS:
        return None, 0, 0
    labels = row[-1] if row[-1] is not None else {}
    if not isinstance(labels, dict):
        return None, 0, 0
    kept = {k: v for k, v in labels.items() if isinstance(v, str) and LABEL_KEEP.fullmatch(k)}
    row[-1] = kept
    return row, len(kept), len(labels) - len(kept)


def cmd_filter_labels(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py --filter-labels")
    p.add_argument("--counts")
    a = p.parse_args(argv)
    kept = dropped = bad = 0
    for raw in sys.stdin.buffer:
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        row, k, d = filter_row(line)
        if row is None:
            bad += 1
            continue
        kept, dropped = kept + k, dropped + d
        sys.stdout.write(json.dumps(row, separators=(",", ":")) + "\n")
    if a.counts:
        Path(a.counts).write_text(f"kept={kept} dropped={dropped} bad={bad}\n", encoding="utf-8")
    return 0


# --- masking ---------------------------------------------------------------------------------------

V4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
V6_RE = re.compile(r"(?<![0-9A-Za-z:])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]{2,39}(?![0-9A-Za-z:])")
GPU_RE = re.compile(r"\b(GPU|MIG)-[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b")
KEEP_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4",
))  # fmt: skip
GLOBAL_V6 = ipaddress.ip_network("2000::/3")
DOC_V6 = ipaddress.ip_network("2001:db8::/32")
DOMAIN_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*")


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


class Masker:
    """Stable masking of addresses and names for one run."""

    def __init__(self, domains: list[str], hosts: list[str], keep_nets: list[Any] = ()) -> None:
        self.domains = sorted({d.lower().strip(".") for d in domains if d}, key=len, reverse=True)
        self.hosts = sorted({h.lower().strip(".") for h in hosts if h}, key=len, reverse=True)
        # A hyphen or underscore is a boundary, so `<host>--vg-root` (LVM) and `<host>_x` mask too.
        self._host_res = [
            re.compile(r"(?<![A-Za-z0-9])" + re.escape(h) + r"(?![A-Za-z0-9])", re.I) for h in self.hosts
        ]
        self.keep4 = KEEP_V4 + tuple(
            n for n in keep_nets if n.version == 4 and not n.is_global
        )
        self.map4: dict[int, int] = {}
        self.map6: dict[int, int] = {}
        self.iid: dict[int, int] = {}
        self.used4: set[int] = set()
        self.used6: set[int] = set()

    def public4(self, ip: ipaddress.IPv4Address) -> bool:
        return not any(ip in n for n in self.keep4)

    @staticmethod
    def global6(ip: ipaddress.IPv6Address) -> bool:
        return ip in GLOBAL_V6 and ip not in DOC_V6 and ip.ipv4_mapped is None

    def reserve(self, text: str) -> None:
        """Record the placeholder ranges the input already uses, so a mapped value never collides."""
        for m in V4_RE.finditer(text):
            ip = _ip(m.group())
            if isinstance(ip, ipaddress.IPv4Address):
                self.used4.add(int(ip) >> 8)
        for m in V6_RE.finditer(text):
            ip = _ip(m.group())
            if isinstance(ip, ipaddress.IPv6Address) and ip in DOC_V6:
                self.used6.add(int(ip) >> 64)

    def _next4(self) -> int:
        for second in range(255, 15, -1):
            for third in range(256):
                cand = (10 << 16) | (second << 8) | third
                if cand not in self.used4:
                    self.used4.add(cand)
                    return cand
        raise RuntimeError("no free 10.x.y.0/24 placeholder")

    def _next6(self) -> int:
        base = int(ipaddress.IPv6Address("2001:db8:ffff::")) >> 64
        for k in range(1 << 16):
            if base + k not in self.used6:
                self.used6.add(base + k)
                return base + k
        raise RuntimeError("no free 2001:db8:ffff:k::/64 placeholder")

    def _v4(self, m: re.Match[str]) -> str:
        ip = _ip(m.group())
        if not isinstance(ip, ipaddress.IPv4Address) or not self.public4(ip):
            return m.group()
        net = int(ip) >> 8
        if net not in self.map4:
            self.map4[net] = self._next4()
        return str(ipaddress.IPv4Address((self.map4[net] << 8) | (int(ip) & 0xFF)))

    def _v6(self, m: re.Match[str]) -> str:
        ip = _ip(m.group())
        if not isinstance(ip, ipaddress.IPv6Address) or not self.global6(ip):
            return m.group()
        net, iid = int(ip) >> 64, int(ip) & ((1 << 64) - 1)
        if net not in self.map6:
            self.map6[net] = self._next6()
        if (iid >> 24) & 0xFFFF == 0xFFFE:  # EUI-64 carries the MAC address
            iid = self.iid.setdefault(iid, len(self.iid) + 1)
        return str(ipaddress.IPv6Address((self.map6[net] << 64) | iid))

    def mask(self, text: str) -> str:
        text = V4_RE.sub(self._v4, text)
        text = V6_RE.sub(self._v6, text)
        for d in self.domains:
            text = re.sub(re.escape(d), "example.com", text, flags=re.I)
        for rx in self._host_res:
            text = rx.sub("<hostname>", text)
        return GPU_RE.sub(lambda m: m.group(1) + "-<uuid>", text)

    def residual(self, text: str) -> list[str]:
        """Return why ``text`` is not clean (kinds only, never a value)."""
        why = set()
        for m in V4_RE.finditer(text):
            ip = _ip(m.group())
            if isinstance(ip, ipaddress.IPv4Address) and self.public4(ip):
                why.add("public IPv4 address")
        for m in V6_RE.finditer(text):
            ip = _ip(m.group())
            if isinstance(ip, ipaddress.IPv6Address) and self.global6(ip):
                why.add("global IPv6 address")
        bare = re.sub("example\\.com|<hostname>", " ", text, flags=re.I)
        if any(d in bare.lower() for d in self.domains):
            why.add("operator domain")
        if any(rx.search(bare) for rx in self._host_res):
            why.add("operator host name")
        if GPU_RE.search(text):
            why.add("GPU UUID")
        return sorted(why)


def read_names(domains: list[str], hosts: list[str], mask_file: str | None) -> tuple[list[str], list[str]]:
    """Validate the mask names (from flags and the file); errors never echo a value."""
    domains, hosts = list(domains or []), list(hosts or [])
    if mask_file:
        for n, line in enumerate(Path(mask_file).read_text(encoding="utf-8").splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            kind, _, value = line.partition(" ")
            if kind == "domain":
                domains.append(value.strip())
            elif kind == "host":
                hosts.append(value.strip())
            else:
                raise SystemExit(f"--mask-file line {n}: expected `domain <name>` or `host <name>`")
    for i, d in enumerate(domains, 1):
        if not DOMAIN_RE.fullmatch(d):
            raise SystemExit(f"mask domain #{i} is not a domain name")
    for i, h in enumerate(hosts, 1):
        if not HOST_RE.fullmatch(h):
            raise SystemExit(f"mask host #{i} is not a host name")
    return domains, hosts


def _add_mask_args(p: argparse.ArgumentParser, prefix: str) -> None:
    p.add_argument(f"--{prefix}domain", action="append", default=[], dest="domain")
    p.add_argument(f"--{prefix}host", action="append", default=[], dest="host")
    p.add_argument("--mask-file")


def _docker_subnets(text: str) -> list[Any]:
    nets = []
    for tok in text.split():
        if "/" in tok:
            try:
                nets.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                continue
    return nets


def cmd_mask(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py --mask")
    p.add_argument("raw")
    p.add_argument("masked")
    _add_mask_args(p, "")
    a = p.parse_args(argv)
    domains, hosts = read_names(a.domain, a.host, a.mask_file)
    raw, masked = Path(a.raw), Path(a.masked)
    tmp = masked.with_name(masked.name + ".tmp")
    if masked.exists() or tmp.exists():
        print("FAIL mask.clean: the masked output directory already exists")
        return 1
    texts = {f.name: f.read_text(encoding="utf-8", errors="replace")
             for f in sorted(raw.iterdir()) if f.is_file() and f.suffix in (".out", ".json")}  # fmt: skip
    node = texts.get("uname.out", "").split()
    if len(node) >= 2 and HOST_RE.fullmatch(node[1]):
        hosts += [node[1], node[1].split(".")[0]]
    for name, body in texts.items():
        if name.startswith("tls.") and name.endswith(".json"):
            try:
                doc = json.loads(body)
            except ValueError:
                continue
            for key in ("host", "sni"):
                h = str(doc.get(key) or "").lower()
                if h and _ip(h) is None and HOST_RE.fullmatch(h) and not any(
                    h == d or h.endswith("." + d) for d in (x.lower() for x in domains)
                ):
                    hosts.append(h)
    m = Masker(domains, hosts, _docker_subnets(texts.get("networks.out", "")))
    m.reserve("\n".join(texts.values()))
    out = {name: m.mask(body) for name, body in texts.items()}
    dirty = sorted({why for body in out.values() for why in m.residual(body)})
    if dirty:
        print(f"FAIL mask.clean: {', '.join(dirty)} left after masking; nothing was written")
        return 1
    tmp.mkdir(mode=0o700)
    for name, body in out.items():
        (tmp / name).write_text(body, encoding="utf-8")
    tmp.rename(masked)
    print(f"PASS mask.clean ({len(out)} files)")
    print(f"INFO mask: {len(m.map4)} IPv4 /24 and {len(m.map6)} IPv6 /64 mapped; "
          f"{len(m.domains)} domain(s), {len(m.hosts)} host name(s)")  # fmt: skip
    tok = out.get("uname.out", "").split()
    if len(tok) >= 2 and tok[1].startswith("<hostname>"):
        print("PASS mask.hostname")
        return 0
    print("FAIL mask.hostname: " + ("the uname node name is not masked" if tok else "uname.out is missing"))
    return 1


# --- parse and classify ----------------------------------------------------------------------------


def _ports(bindings: Any) -> list[dict[str, Any]]:
    out = []
    for key, binds in sorted((bindings or {}).items()):
        cport, _, proto = str(key).partition("/")
        for b in binds or []:
            hp = str((b or {}).get("HostPort") or "")
            out.append({"container_port": int(cport), "proto": proto or "tcp",
                        "host_ip": (b or {}).get("HostIp") or "", "host_port": int(hp) if hp.isdigit() else None})  # fmt: skip
    return out


def parse_container(row: list[Any]) -> dict[str, Any]:
    cid, name, image, image_id, state, health, mode, restart, mounts, nets, bindings, labels = row
    return {
        "id": cid, "name": str(name).lstrip("/"), "image": image, "image_id": image_id, "state": state,
        "health": health, "network_mode": mode, "restart": restart,
        "mounts": [x for x in mounts or [] if x is not None],
        "networks": {n[0]: {"ipv4": n[1] or None, "ipv6": n[2] or None} for n in nets or [] if n},
        "ports": _ports(bindings), "labels": labels or {},
    }  # fmt: skip


def _iface(tok: str) -> bool:
    try:
        ipaddress.ip_interface(tok)
    except ValueError:
        return False
    return True


def parse_network(line: str) -> dict[str, Any] | None:
    tok = line.split()
    if len(tok) < 3:
        return None
    net = {"name": tok[0], "driver": tok[1], "ipv6": tok[2] == "true", "subnets": [], "containers": []}
    rest = tok[3:]
    while rest and "/" in rest[0] and _iface(rest[0]) and str(ipaddress.ip_interface(rest[0]).network) == rest[0]:
        net["subnets"].append(rest.pop(0))
    while rest:
        c = {"name": rest.pop(0), "ipv4": None, "ipv6": None}
        while rest and _iface(rest[0]):
            addr = rest.pop(0)
            c["ipv6" if ":" in addr else "ipv4"] = addr
        net["containers"].append(c)
    return net


def parse_ps(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        f = line.split("|", 6)
        if len(f) == 7:
            rows.append(dict(zip(("id", "names", "image", "created", "state", "status", "ports"), f, strict=True)))
    return rows


def _read(d: Path, name: str) -> str:
    f = d / name
    return f.read_text(encoding="utf-8", errors="replace") if f.is_file() else ""


def parse_dir(d: Path) -> dict[str, Any]:
    containers = [parse_container(json.loads(ln)) for ln in _read(d, "inspect.out").splitlines() if ln.strip()]
    images = []
    dec = json.JSONDecoder()
    for line in _read(d, "images.out").splitlines():
        iid, _, rest = line.strip().partition(" ")
        if not iid:
            continue
        tags, end = dec.raw_decode(rest)
        digests, _ = dec.raw_decode(rest[end:].lstrip())
        images.append({"id": iid, "repo_tags": tags or [], "repo_digests": digests or []})
    networks = [n for n in map(parse_network, _read(d, "networks.out").splitlines()) if n]
    mem = [ln.split() for ln in _read(d, "free.out").splitlines() if ln.startswith("Mem:")]
    osr = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', _read(d, "os-release.out"), re.M))
    uname = _read(d, "uname.out").split()
    server = re.search(r"^Server:.*?^\s*Version:\s*(\S+)", _read(d, "docker-version.out"), re.M | re.S)
    nproc = _read(d, "nproc.out").strip()
    host = {
        "nproc": int(nproc) if nproc.isdigit() else None,
        "mem_total_mb": int(mem[0][1]) if mem and len(mem[0]) > 1 and mem[0][1].isdigit() else None,
        "os": osr.get("PRETTY_NAME"), "kernel": uname[2] if len(uname) > 2 else None,
        "gpus": [ln.split(":", 1)[1].split("(UUID")[0].strip()
                 for ln in _read(d, "gpu.out").splitlines() if ln.startswith("GPU ") and ":" in ln],
        "docker": server.group(1) if server else None,
        "compose": (_read(d, "compose-version.out").split() or [None])[-1],
    }  # fmt: skip
    tls = []
    for f in sorted(d.glob("tls.*.json"), key=lambda p: int(p.name.split(".")[1]) if p.name.split(".")[1].isdigit() else 0):
        tls.append(json.loads(f.read_text(encoding="utf-8")))
    return {"schema": 1, "containers": containers, "images": images, "networks": networks, "host": host,
            "ps": parse_ps(_read(d, "ps.before.out")), "tls": tls}  # fmt: skip


def cmd_parse(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py --parse")
    p.add_argument("dir")
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    try:
        inv = parse_dir(Path(a.dir))
    except (ValueError, TypeError, IndexError) as e:
        print(f"FAIL inventory.parse: {type(e).__name__} while parsing the masked captures")
        return 1
    Path(a.out).write_text(json.dumps(inv, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS inventory.parse ({len(inv['containers'])} containers, {len(inv['images'])} images, "
          f"{len(inv['networks'])} networks, {len(inv['tls'])} TLS probes)")  # fmt: skip
    return 0


def load_v1_names() -> Any:
    spec = importlib.util.spec_from_file_location("_wp44_v1_names", V1_NAMES_PY)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {V1_NAMES_PY}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def classify_inventory(inv: dict[str, Any]) -> dict[str, Any]:
    """Split the containers into E (app ids) and the rest, through ``v1_names.classify``."""
    names = load_v1_names()
    out: dict[str, Any] = {"apps": {}, "sidecars": {}, "out_of_set": [], "leftovers": [], "unknown": [], "foreign": []}
    for c in inv.get("containers", []):
        kind, app = names.classify(c["name"], (c.get("labels") or {}).get("com.docker.compose.project"))
        if kind == "app":
            out["apps"].setdefault(app, []).append(c["name"])
        elif kind == "sidecar":
            out["sidecars"].setdefault(app, []).append(c["name"])
        else:
            out[{"out_of_set": "out_of_set", "leftover": "leftovers"}.get(kind, kind)].append(c["name"])
    out["E"] = sorted(out["apps"])
    return out


def cmd_classify(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py --classify")
    p.add_argument("inventory")
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    cls = classify_inventory(json.loads(Path(a.inventory).read_text(encoding="utf-8")))
    Path(a.out).write_text(json.dumps(cls, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS classify (E={len(cls['E'])})")
    print(f"INFO classify E={len(cls['E'])} out_of_set={len(cls['out_of_set'])} leftovers={len(cls['leftovers'])} "
          f"unknown={len(cls['unknown'])} foreign={len(cls['foreign'])}")  # fmt: skip
    print("INFO E: " + (" ".join(cls["E"]) or "(empty)"))
    return 0


# --- untouched proof -------------------------------------------------------------------------------

UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800, "month": 2592000, "year": 31536000}
DURATION = re.compile(r"Less than a second|About a minute|About an hour|(\d+) (second|minute|hour|day|week|month|year)s?")


def _seconds(m: re.Match[str]) -> int:
    text = m.group()
    if text == "Less than a second":
        return 0
    if text == "About a minute":
        return 60
    if text == "About an hour":
        return 3600
    return int(m.group(1)) * UNITS[m.group(2)]


def ps_changes(before: str, after: str) -> list[str]:
    """Return the changes between two ``docker ps -a`` captures, as ``<short id> <field>`` (no values)."""
    b = {r["id"]: r for r in parse_ps(before)}
    a = {r["id"]: r for r in parse_ps(after)}
    changes = [f"{i[:12]} removed" for i in sorted(b.keys() - a.keys())]
    changes += [f"{i[:12]} added" for i in sorted(a.keys() - b.keys())]
    for cid in sorted(b.keys() & a.keys()):
        for field in ("names", "image", "created", "state", "ports"):
            if b[cid][field] != a[cid][field]:
                changes.append(f"{cid[:12]} {field}")
        sb, sa = b[cid]["status"], a[cid]["status"]
        db, da = list(DURATION.finditer(sb)), list(DURATION.finditer(sa))
        if DURATION.sub("<d>", sb) != DURATION.sub("<d>", sa) or any(
            _seconds(y) < _seconds(x) for x, y in zip(db, da, strict=False)
        ):
            changes.append(f"{cid[:12]} status")
    return changes


def cmd_ps_compare(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py --ps-compare")
    p.add_argument("before")
    p.add_argument("after")
    a = p.parse_args(argv)
    before, after = (Path(x).read_text(encoding="utf-8", errors="replace") for x in (a.before, a.after))
    if not parse_ps(before):
        print("FAIL untouched: the before capture has no rows")
        return 1
    changes = ps_changes(before, after)
    if changes:
        print(f"FAIL untouched: {len(changes)} change(s): {'; '.join(changes[:10])}")
        return 1
    print(f"PASS untouched ({len(parse_ps(before))} containers, equal modulo uptime)")
    return 0


# --- TLS probe -------------------------------------------------------------------------------------

TARGET = re.compile(r"(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<host>[A-Za-z0-9.-]+)):(?P<port>\d{1,5})(?:/(?P<sni>[A-Za-z0-9.-]+))?")


def _verify_kind(msg: str) -> str:
    low = msg.lower()
    for key, kind in (("hostname mismatch", "hostname mismatch"), ("ip address mismatch", "hostname mismatch"),
                      ("expired", "expired"), ("self-signed", "untrusted issuer"), ("self signed", "untrusted issuer"),
                      ("local issuer", "untrusted issuer"), ("not yet valid", "not yet valid")):  # fmt: skip
        if key in low:
            return kind
    return "verify failed"


def _cert_facts(der: bytes) -> dict[str, Any]:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    cert = x509.load_der_x509_certificate(der)
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = sorted([*ext.get_values_for_type(x509.DNSName), *map(str, ext.get_values_for_type(x509.IPAddress))])
    except x509.ExtensionNotFound:
        sans = []
    cn = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    not_after = cert.not_valid_after_utc
    return {"sans": sans, "issuer": cert.issuer.rfc4514_string(), "subject_cn": str(cn[0]) if cn else None,
            "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"), "serial": format(cert.serial_number, "x"),
            "days_left": (not_after - _dt.datetime.now(_dt.UTC)).days}  # fmt: skip


def tls_probe(target: str, check: str, timeout: float = 10.0) -> dict[str, Any]:
    m = TARGET.fullmatch(target)
    if not m:
        raise SystemExit(f"{check}: expected HOST:PORT[/SNI] or [IPv6]:PORT[/SNI]")
    host = m["v6"] or m["host"]
    port, sni = int(m["port"]), m["sni"] or host
    doc: dict[str, Any] = {"check": check, "host": host, "port": port, "sni": m["sni"], "verified": False,
                           "verify_error": None, "error": None}  # fmt: skip
    der = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=sni) as tls:
                der = tls.getpeercert(binary_form=True)
                doc["verified"] = True
    except ssl.SSLCertVerificationError as e:
        doc["verify_error"] = _verify_kind(str(e.verify_message or e))
    except (OSError, ssl.SSLError) as e:
        doc["error"] = type(e).__name__
        return doc
    if der is None:  # read the certificate the verified handshake refused, without trusting it
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # nosec B501 - inspection only; `verified` stays False
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                    der = tls.getpeercert(binary_form=True)
        except (OSError, ssl.SSLError) as e:
            doc["error"] = type(e).__name__
            return doc
    if der:
        doc.update(_cert_facts(der))
    return doc


def cmd_tls_probe(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py --tls-probe")
    p.add_argument("target")
    p.add_argument("--check", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    doc = tls_probe(a.target, a.check)
    Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if doc["error"]:
        print(f"FAIL {a.check}: handshake failed ({doc['error']})")
        return 1
    print(f"PASS {a.check} " + ("(verified)" if doc["verified"] else f"(unverified: {doc['verify_error']})"))
    return 0


# --- wheel order (PEP 440) -------------------------------------------------------------------------

PEP440 = re.compile(
    r"v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?)?"
    r"(?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?",
    re.I,
)
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
LOW, HIGH = (0,), (2,)  # -inf and +inf for the optional parts; a present value is (1, n)


def pep440_key(version: str) -> tuple[Any, ...]:
    """Return a sort key with PEP 440 ordering (the ``packaging.version.Version`` comparison)."""
    m = PEP440.fullmatch(version.strip())
    if not m:
        raise ValueError("not a PEP 440 version")
    release = [int(x) for x in m["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    post = m["post_n1"] or (m["post_n2"] or "0" if m["post_l"] else None)
    dev = m["dev_n"] or "0" if m["dev_l"] else None
    if m["pre_l"]:
        pre: tuple[Any, ...] = (1, _PRE[m["pre_l"].lower()], int(m["pre_n"] or 0))
    else:
        pre = LOW if post is None and dev is not None else HIGH
    local = () if not m["local"] else tuple(  # no local segment sorts lowest, as the empty tuple does
        (1, int(s), "") if s.isdigit() else (0, 0, s.lower()) for s in re.split(r"[-_.]", m["local"])
    )
    return (int(m["epoch"] or 0), tuple(release), pre, LOW if post is None else (1, int(post)),
            HIGH if dev is None else (1, int(dev)), local)  # fmt: skip


def wheel_version(path: Path) -> str:
    """Return the wheel's METADATA version; it must name the same version as the file name."""
    parts = path.name[:-4].split("-") if path.name.endswith(".whl") else []
    if len(parts) < 5:
        raise ValueError("not a wheel file name")
    with zipfile.ZipFile(path) as zf:
        meta = [n for n in zf.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
        if len(meta) != 1:
            raise ValueError("no single .dist-info/METADATA")
        found = re.search(r"^Version: *(\S+) *$", zf.read(meta[0]).decode("utf-8", "replace"), re.M)
    if not found:
        raise ValueError("METADATA has no Version")
    if pep440_key(found.group(1)) != pep440_key(parts[1]):
        raise ValueError("the METADATA version differs from the file name")
    return found.group(1)


def cmd_wheel_order(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py --wheel-order")
    p.add_argument("--installed", required=True)
    p.add_argument("wheels", nargs="+")
    a = p.parse_args(argv)
    try:
        prev = a.installed
        prev_key = pep440_key(prev)
    except ValueError:
        print("FAIL wheel-order: --installed is not a PEP 440 version")
        return 1
    failed = False
    for n, w in enumerate(a.wheels, 1):
        try:
            ver = wheel_version(Path(w))
            key = pep440_key(ver)
        except (OSError, ValueError, zipfile.BadZipFile) as e:
            print(f"FAIL wheel-order.{n}: {Path(w).name}: {e}")
            failed = True
            continue
        if key <= prev_key:
            print(f"FAIL wheel-order.{n}: {ver} does not sort above {prev} (PEP 440)")
            failed = True
        else:
            print(f"PASS wheel-order.{n}: {ver} > {prev}")
        prev, prev_key = ver, key
    return 1 if failed else 0


# --- the report ------------------------------------------------------------------------------------

BY_DESIGN = {
    "digest-pin": "pinned by digest",  # updates recreate the container pinned to image@sha256
    "compose-project": "one compose project per app",  # one compose project per app, cs-<id>
    "managed-links": "links are automatic",  # links are automatic; hand-made entries are taken over
    "out-of-set": "out-of-set apps removed",  # out-of-set v1 apps are stopped and removed, data kept
    "puid-pgid": "911:911 media user",  # the 911:911 media user
    "private-redis": "private redis sidecar",  # redis is a private per-app sidecar
    "manager-acme": "manager-owned ACME",  # the manager owns ACME and the certificate files
    "vpn-sidecar": "per-app VPN sidecar",  # a per-app gluetun sidecar replaces the shared VPN container
}
STORIES = {
    "rarrnomore": "dropped; its \"Webhook - Rarrnomore\" notifications are removed at the apply",
}
NO_STORY = "no v2 replacement; stopped and removed at the apply, data dirs kept and listed"
COLUMNS = ("installed", "image", "ports", "vpn", "links", "probe", "project", "ownership")
REGISTRY_ALIASES = (("docker.io/", ""), ("index.docker.io/", ""), ("lscr.io/linuxserver/", "linuxserver/"),
                    ("ghcr.io/linuxserver/", "linuxserver/"))  # fmt: skip


def cell(status: str, detail: str = "", key: str | None = None) -> dict[str, Any]:
    return {"status": status, "detail": detail, "key": key, "adr": BY_DESIGN.get(key or "")}


def missing(detail: str = "input missing") -> dict[str, Any]:
    return cell("n/a", detail)


def image_family(ref: str) -> str:
    """The repository without tag or digest, lowercase; Docker Hub and the LSIO mirrors are normalised."""
    ref = ref.split("@", 1)[0].lower()
    head, _, tail = ref.rpartition("/")
    ref = (head + "/" if head else "") + tail.split(":", 1)[0]
    for prefix, repl in REGISTRY_ALIASES:
        if ref.startswith(prefix):
            ref = repl + ref[len(prefix):]
    return ref.removeprefix("library/")


def _up(state: Any, health: Any) -> bool:
    return state == "running" and health in (None, "healthy")


def _resolve(inv_by: dict[str, dict[str, Any]], containers: list[dict[str, Any]], ref: str) -> dict[str, Any] | None:
    if ref in inv_by:
        return inv_by[ref]
    return next((c for c in containers if str(c.get("id", "")).startswith(ref) and len(ref) >= 12), None)


def _portset(ports: list[dict[str, Any]]) -> set[tuple[int, str, int | None]]:
    return {(int(p["container_port"]), str(p["proto"]), p.get("host_port")) for p in ports}


def _fmt_ports(ports: set[tuple[int, str, int | None]]) -> str:
    return ", ".join(f"{h}->{c}/{p}" for c, p, h in sorted(ports, key=lambda x: (x[0], x[1], x[2] or 0)))


class Report:
    """Score the v2 side against the v1 inventory."""

    def __init__(self, v1: dict[str, Any], v2: dict[str, Any] | None, cs_list: dict[str, Any] | None,
                 status: dict[str, dict[str, Any]], links: list[dict[str, Any]] | None,
                 certs: list[dict[str, Any]] | None, ownership: dict[str, Any] | None) -> None:  # fmt: skip
        self.v1, self.v2, self.links, self.certs, self.ownership = v1, v2, links, certs, ownership
        self.cs_list = {a["id"]: a for a in cs_list["apps"]} if cs_list else None
        self.status = status
        self.cls = classify_inventory(v1)
        self.v1_by = {c["name"]: c for c in v1["containers"]} | {c["id"]: c for c in v1["containers"]}
        self.v2_projects: dict[str, list[dict[str, Any]]] = {}
        for c in (v2 or {}).get("containers", []):
            self.v2_projects.setdefault(c["labels"].get("com.docker.compose.project", ""), []).append(c)
        self.via_users: dict[str, int] = {}
        for app in self.cls["E"]:
            via = self._via(self._v1_main(app))
            if via:
                self.via_users[via["id"]] = self.via_users.get(via["id"], 0) + 1

    def _v1_main(self, app: str) -> dict[str, Any]:
        return self.v1_by[self.cls["apps"][app][0]]

    def _via(self, c: dict[str, Any]) -> dict[str, Any] | None:
        mode = str(c.get("network_mode") or "")
        if not mode.startswith("container:"):
            return None
        return _resolve(self.v1_by, self.v1["containers"], mode.split(":", 1)[1])

    def _v2_containers(self, app: str) -> list[dict[str, Any]] | None:
        """The app's v2 containers: its compose project (ARCH §7), plus the main container if it sits elsewhere."""
        if self.v2 is None:
            return None
        return [c for c in self.v2.get("containers", [])
                if c["labels"].get("com.docker.compose.project") == f"cs-{app}" or c["name"] == f"cs-{app}"]  # fmt: skip

    def _v2_main(self, app: str) -> dict[str, Any] | None:
        return next((c for c in self._v2_containers(app) or [] if c["name"] == f"cs-{app}"), None)

    # each column returns a cell
    def installed(self, app: str) -> dict[str, Any]:
        if self.cs_list is not None:
            ok = bool(self.cs_list.get(app, {}).get("installed"))
        elif self.v2 is not None:
            ok = bool(self._v2_containers(app))
        else:
            return missing()
        return cell("ok") if ok else cell("gap", "not installed on v2")

    def image(self, app: str) -> dict[str, Any]:
        v1 = str(self._v1_main(app).get("image") or "")
        main = self._v2_main(app)
        v2 = str(main["image"]) if main else ""
        dep = (self.status.get(app) or {}).get("deployment") or {}
        ref = (dep.get("images") or {}).get("main") if not v2 else None
        if isinstance(ref, dict) and ref.get("repo"):
            v2 = ref["repo"] + (f"@{ref['digest']}" if ref.get("digest") else f":{ref.get('tag') or 'latest'}")
        if not v2:
            return missing()
        f1, f2 = image_family(v1), image_family(v2)
        if f1 != f2:
            return cell("gap", f"repository differs: v1 {f1}, v2 {f2}")
        pin1, pin2 = ("@sha256:" in v1), ("@sha256:" in v2)
        if pin2 and not pin1:
            return cell("by-design", f"{f2}: v1 by tag, v2 digest-pinned", "digest-pin")
        return cell("ok", f2)

    def ports(self, app: str) -> dict[str, Any]:
        own = [self._v1_main(app)] + [self.v1_by[n] for n in self.cls["sidecars"].get(app, [])]
        if any(c.get("network_mode") == "host" for c in own):
            return cell("gap", "v1 uses host networking; compare the listeners by hand")
        need = set().union(*(_portset(c["ports"]) for c in own))
        allow = set(need)
        via = self._via(own[0])
        if via:
            (need if self.via_users.get(via["id"]) == 1 else allow).update(_portset(via["ports"]))
            allow |= need
        detail = self.status.get(app)
        if detail is not None:
            v2 = {(int(b["container_port"]), str(b["proto"]), int(b["host_port"])) for b in detail.get("binds", [])}
        elif self._v2_containers(app) is not None:
            v2 = set().union(*(_portset(c["ports"]) for c in self._v2_containers(app) or []))
        else:
            return missing()
        if need <= v2 <= allow:
            return cell("ok", _fmt_ports(v2) or "none published")
        parts = []
        if need - v2:
            parts.append("missing " + _fmt_ports(need - v2))
        if v2 - allow:
            parts.append("extra " + _fmt_ports(v2 - allow))
        return cell("gap", "; ".join(parts))

    def vpn(self, app: str) -> dict[str, Any]:
        v1 = self._via(self._v1_main(app)) is not None
        main = self._v2_main(app)
        if main is not None:
            v2 = str(main.get("network_mode") or "").startswith("container:")
        elif app in self.status:
            v2 = any(str(c.get("name", "")).endswith("-gluetun") for c in self.status[app].get("containers", []))
        else:
            return missing()
        if v1 == v2:
            return cell("ok", "routed" if v1 else "not routed")
        return cell("gap", "v1 routed through a VPN container, v2 not" if v1 else "v2 routed, v1 not")

    def links_cell(self, app: str) -> dict[str, Any]:
        if self.links is None:
            return missing()
        rows = [r for r in self.links if app in (r.get("consumer"), r.get("provider")) and r.get("mode") == "auto"]
        bad = [r for r in rows if r.get("status") not in ("ok", "exists-unmanaged")]
        if bad:
            return cell("gap", "; ".join(f"{r['consumer']}<-{r['provider']} ({r['capability']}): {r['status']}" for r in bad))
        unmanaged = [r for r in rows if r.get("status") == "exists-unmanaged"]
        if unmanaged:
            return cell("by-design", "; ".join(f"{r['consumer']}<-{r['provider']} ({r['capability']}): hand-made entry"
                                                for r in unmanaged), "managed-links")  # fmt: skip
        return cell("ok", f"{len(rows)} auto link(s) ok" if rows else "no links")

    def probe(self, app: str) -> dict[str, Any]:
        v1c = self._v1_main(app)
        v1_up = _up(v1c.get("state"), v1c.get("health"))
        detail = self.status.get(app)
        main = next((c for c in (detail or {}).get("containers", []) if c.get("name") == f"cs-{app}"), None)
        if main is not None:
            v2_up = _up(main.get("state"), main.get("health"))
        elif self._v2_main(app) is not None:
            v2_up = _up(self._v2_main(app)["state"], self._v2_main(app)["health"])
        elif self.cs_list is not None and app in self.cs_list:
            v2_up = self.cs_list[app].get("state") == "running"
        else:
            return missing()
        if v2_up:
            return cell("ok", "running, health ok")
        return cell("ok", "down on v1 too") if not v1_up else cell("gap", "down or unhealthy on v2, up on v1")

    def project(self, app: str) -> dict[str, Any]:
        main = self._v2_main(app)
        if main is None:
            return missing()
        v1p = self._v1_main(app)["labels"].get("com.docker.compose.project")
        v2p = main["labels"].get("com.docker.compose.project")
        if v2p == v1p:
            return cell("ok", v2p)
        if v2p == f"cs-{app}":
            return cell("by-design", f"{v1p} -> {v2p}", "compose-project")
        return cell("gap", f"unexpected compose project {v2p}")

    def owner(self, app: str) -> dict[str, Any]:
        row = (self.ownership or {}).get(app)
        if not row:
            return missing()
        v1, v2 = str(row.get("v1")), str(row.get("v2"))
        if v1 == v2:
            return cell("ok", v1)
        if v1 == "0:0" and v2 == "911:911":
            return cell("by-design", "0:0 -> 911:911", "puid-pgid")
        return cell("gap", f"v1 {v1}, v2 {v2}")

    def app_row(self, app: str) -> dict[str, Any]:
        inst = self.installed(app)
        if inst["status"] == "gap":
            cells = {c: missing("not installed") for c in COLUMNS} | {"installed": inst}
        else:
            cells = {"installed": inst, "image": self.image(app), "ports": self.ports(app), "vpn": self.vpn(app),
                     "links": self.links_cell(app), "probe": self.probe(app), "project": self.project(app),
                     "ownership": self.owner(app)}  # fmt: skip
        return {"app": app, "cells": cells, **verdict(cells.values())}

    def v1_extras(self) -> list[dict[str, Any]]:
        rows = []
        for name in self.cls["out_of_set"]:
            story = STORIES.get(name.lower(), NO_STORY)
            rows.append({"name": name, "kind": "out_of_set", **verdict([cell("by-design", story, "out-of-set")]),
                         "story": story})  # fmt: skip
        for name in self.cls["leftovers"]:
            key = "private-redis" if name.lower() == "redis" else "manager-acme"
            story = ("paperless and trawl get private Redis sidecars; removed at the apply"
                     if key == "private-redis" else "the manager owns ACME and the certificate files")  # fmt: skip
            rows.append({"name": name, "kind": "leftover", **verdict([cell("by-design", story, key)]), "story": story})
        targets = {self._via(self._v1_main(a))["id"] for a in self.cls["E"] if self._via(self._v1_main(a))}
        for name in self.cls["unknown"]:
            if self.v1_by[name]["id"] in targets:
                story = "the VPN container E apps route through; a per-app gluetun sidecar replaces it"
                rows.append({"name": name, "kind": "unknown", **verdict([cell("by-design", story, "vpn-sidecar")]),
                             "story": story})  # fmt: skip
            else:
                rows.append({"name": name, "kind": "unknown", **verdict([cell("gap", "not in the v1 name map")]),
                             "story": "none"})  # fmt: skip
        return rows

    def v2_extras(self) -> list[dict[str, Any]]:
        e = set(self.cls["E"])
        if self.cs_list is not None:
            return [{"app": a, "source": s.get("source")} for a, s in sorted(self.cs_list.items())
                    if s.get("installed") and a not in e]  # fmt: skip
        return [{"app": p[3:], "source": None} for p in sorted(self.v2_projects) if p.startswith("cs-") and p[3:] not in e]

    def cert_rows(self) -> dict[str, list[dict[str, Any]]]:
        v1 = {f"{t.get('host')}:{t.get('port')}": t for t in self.v1.get("tls", [])}
        v2 = {f"{t.get('host')}:{t.get('port')}": t for t in (self.v2 or {}).get("tls", [])}
        probes = []
        for target in sorted(v1.keys() | v2.keys()):
            a, b = v1.get(target), v2.get(target)
            if b is None:
                c = missing("no v2 probe") if self.v2 is None else cell("gap", "no v2 probe of this target")
            elif b.get("error"):
                c = cell("gap", f"v2 handshake failed ({b['error']})")
            elif not b.get("verified"):
                c = cell("gap", f"v2 certificate not verified ({b.get('verify_error')})")
            elif a is not None and sorted(a.get("sans") or []) != sorted(b.get("sans") or []):
                c = cell("gap", "SANs differ: v1 " + ", ".join(a.get("sans") or []) + "; v2 " + ", ".join(b.get("sans") or []))
            else:
                c = cell("ok", ", ".join(b.get("sans") or []))
            probes.append({"target": target, **c})
        cs = []
        for r in self.certs or []:
            bad = [why for why, hit in (("status " + str(r.get("status")), r.get("status") != "active"),
                                        ("staging", bool(r.get("staging"))),
                                        ("needs issue: " + str(r.get("reason")), bool(r.get("needs_issue")))) if hit]  # fmt: skip
            cs.append({"name": r.get("name"), **(cell("gap", "; ".join(bad)) if bad else
                                                 cell("ok", f"{r.get('days_left')} days left"))})  # fmt: skip
        return {"probes": probes, "cs": cs}

    def build(self) -> dict[str, Any]:
        apps = [self.app_row(a) for a in self.cls["E"]]
        extras = self.v1_extras()
        certs = self.cert_rows()
        count = {v: sum(r["verdict"] == v for r in apps) for v in ("match", "differs-by-design", "gap")}
        summary = {"apps": count, "v1_extras_gap": sum(r["verdict"] == "gap" for r in extras),
                   "certs_gap": sum(r["status"] == "gap" for r in certs["probes"] + certs["cs"])}  # fmt: skip
        return {"schema": 1, "E": self.cls["E"], "apps": apps, "v1_extras": extras,
                "foreign": len(self.cls["foreign"]), "v2_extras": self.v2_extras(), "certs": certs,
                "summary": summary, "inputs": {"v2": self.v2 is not None, "cs_list": self.cs_list is not None,
                "cs_status": sorted(self.status), "cs_links": self.links is not None,
                "cs_cert": self.certs is not None, "ownership": self.ownership is not None}}  # fmt: skip


def verdict(cells: Any) -> dict[str, Any]:
    cells = list(cells)
    adrs = sorted({c["adr"] for c in cells if c["status"] == "by-design" and c["adr"]})
    if any(c["status"] == "gap" for c in cells):
        return {"verdict": "gap", "adrs": adrs}
    return {"verdict": "differs-by-design", "adrs": adrs} if adrs else {"verdict": "match", "adrs": []}


def _md_cell(c: dict[str, Any]) -> str:
    if c["status"] == "by-design":
        text = f"by design ({c['adr']}): {c['detail']}"
    elif c["status"] == "n/a":
        text = f"n/a ({c['detail']})"
    else:
        text = c["status"] + (f": {c['detail']}" if c["detail"] else "")
    return text.replace("|", "\\|")


def summary_line(doc: dict[str, Any]) -> str:
    s = doc["summary"]
    return (f"SUMMARY apps match={s['apps']['match']} differs-by-design={s['apps']['differs-by-design']} "
            f"gap={s['apps']['gap']}; v1-extras gap={s['v1_extras_gap']}; certs gap={s['certs_gap']}")  # fmt: skip


def render_md(doc: dict[str, Any]) -> str:
    out = ["# Parity report", "", f"E = {len(doc['E'])} apps from the v1 inventory. "
           f"Inputs: " + ", ".join(k for k, v in doc["inputs"].items() if v) + ".", "",
           f"## Apps in E ({len(doc['apps'])})", "",
           "| App | " + " | ".join(c.capitalize() for c in COLUMNS) + " | Verdict |",
           "|---" * (len(COLUMNS) + 2) + "|"]  # fmt: skip
    for r in doc["apps"]:
        v = r["verdict"] + (f" ({', '.join(r['adrs'])})" if r["adrs"] else "")
        out.append(f"| {r['app']} | " + " | ".join(_md_cell(r["cells"][c]) for c in COLUMNS) + f" | {v} |")
    out += ["", f"## v1 extras ({len(doc['v1_extras'])}; plus {doc['foreign']} container(s) outside the v1 project)", ""]
    out += ["| Container | Kind | Verdict | Story |", "|---|---|---|---|"]
    for r in doc["v1_extras"]:
        v = r["verdict"] + (f" ({', '.join(r['adrs'])})" if r["adrs"] else "")
        out.append(f"| {r['name']} | {r['kind']} | {v} | {r['story']} |".replace("\n", " "))
    out += ["", f"## v2 extras ({len(doc['v2_extras'])})", ""]
    out += [f"- {r['app']}" + (f" ({r['source']})" if r["source"] else "") for r in doc["v2_extras"]] or ["- none"]
    out += ["", "## Certificates", "", "| Target or certificate | Result |", "|---|---|"]
    out += [f"| {r['target']} | {_md_cell(r)} |" for r in doc["certs"]["probes"]]
    out += [f"| cs cert {r['name']} | {_md_cell(r)} |" for r in doc["certs"]["cs"]]
    return "\n".join(out + ["", summary_line(doc), ""])


def _load(path: str | None, m: Masker) -> Any:
    return None if path is None else json.loads(m.mask(Path(path).read_text(encoding="utf-8")))


def cmd_report(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="parity_report.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    p.add_argument("--v1", required=True)
    p.add_argument("--v2")
    p.add_argument("--cs-list")
    p.add_argument("--cs-status", action="append", default=[])
    p.add_argument("--cs-links")
    p.add_argument("--cs-cert")
    p.add_argument("--ownership")
    _add_mask_args(p, "mask-")
    p.add_argument("--out-md")
    p.add_argument("--out-json")
    a = p.parse_args(argv)
    if not a.cs_list and not a.v2:
        p.error("one of --cs-list or --v2 is needed for the installed column")
    domains, hosts = read_names(a.domain, a.host, a.mask_file)
    m = Masker(domains, hosts)
    try:
        status: dict[str, dict[str, Any]] = {}
        for f in a.cs_status:
            doc = _load(f, m)
            for d in doc if isinstance(doc, list) else [doc]:
                if isinstance(d, dict) and "id" in d and "binds" in d:
                    status[d["id"]] = d
        certs = _load(a.cs_cert, m)
        if isinstance(certs, dict):
            certs = certs.get("certs", [])
        rep = Report(_load(a.v1, m), _load(a.v2, m), _load(a.cs_list, m), status, _load(a.cs_links, m), certs,
                     _load(a.ownership, m))  # fmt: skip
        doc = rep.build()
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
        print(f"parity_report.py: bad input ({type(e).__name__})", file=sys.stderr)
        return 2
    md, js = render_md(doc), json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    dirty = sorted(set(m.residual(md)) | set(m.residual(js)))
    if dirty:
        print(f"FAIL report.clean: {', '.join(dirty)} in the report; nothing was written")
        return 1
    if a.out_json:
        Path(a.out_json).write_text(js, encoding="utf-8")
    if a.out_md:
        Path(a.out_md).write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    if a.out_md or a.out_json:
        print(summary_line(doc))
    return 0


MODES = {
    "--filter-labels": cmd_filter_labels, "--mask": cmd_mask, "--parse": cmd_parse, "--classify": cmd_classify,
    "--ps-compare": cmd_ps_compare, "--tls-probe": cmd_tls_probe, "--wheel-order": cmd_wheel_order,
}  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in MODES:
        return MODES[argv[0]](argv[1:])
    return cmd_report(argv)


if __name__ == "__main__":
    sys.exit(main())
