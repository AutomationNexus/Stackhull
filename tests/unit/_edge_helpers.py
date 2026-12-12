"""A fake-daemon world for the edge tests: the v1 edge, leftovers and out-of-set containers.

Synthetic names only (example.com, RFC 1918, 2001:db8). Builds on ``_cutover_helpers.build_world``.
"""

from __future__ import annotations

import json

from _cutover_helpers import DIGEST, V1_PROJECT, build_world

from stackhull.docker.controller import ImageSummary

EDGE, DUMPER, REDIS, RARR = "traefik", "Traefik_cert_dumper", "Redis", "Rarrnomore"
REMOVALS = [
    {"container": RARR, "kind": "out_of_set", "kept_dirs": ["/srv/v1/rarr"]},
    {"container": REDIS, "kind": "leftover", "kept_dirs": []},
    {"container": DUMPER, "kind": "leftover", "kept_dirs": ["/srv/v1/acme"]},
]


def edge_world(life, tmp_path, monkeypatch, *, running=True):
    """Return ``build_world`` plus the v1 edge, cert dumper, Redis and Rarrnomore in the snapshot and the plan."""
    x = build_world(life, tmp_path, monkeypatch)
    snap, led = x.led.run_dir / "v1", x.led
    compose = snap / "compose" / "00-compose.yml"
    services = json.loads(compose.read_text("utf-8"))["services"]
    for name in (EDGE, DUMPER, REDIS, RARR):
        svc = name.lower()
        services[svc] = {"image": f"example.com/{svc}@{DIGEST}", "container_name": name}
        x.docker.add_container(name, image=f"example.com/{svc}@{DIGEST}", project=V1_PROJECT, service=svc,
                               status="running" if running else "exited", networks=["cognitivesystems"])  # fmt: skip
        x.docker.add_image(f"example.com/{svc}@{DIGEST}", ImageSummary("sha256:" + "cd" * 32, (), (f"example.com/{svc}@{DIGEST}",), "amd64"))
        doc = {"Config": {"Labels": {"com.docker.compose.service": svc}}}
        (snap / "inspect" / f"container-{name}.json").write_text(json.dumps(doc), encoding="utf-8")
    compose.write_text(json.dumps({"services": services}), encoding="utf-8")
    plan = x.env.report["plan"]
    plan["edge"] = {"container": EDGE, "routers": {"alpha-router": "alpha"}, "certs": []}
    plan["removals"] = {"containers": [dict(r) for r in REMOVALS], "units": []}
    plan["apps"].append({"app_id": EDGE, "v1_container": EDGE, "compose_working_dir": "/srv/v1/stack", "sidecars": []})
    x.env.report["sections"] = [{"n": 9, "data": {"orphan_config_dirs": ["old-app"], "left_behind": ["/srv/v1/storage/tmp"]}}]
    led.set_app("alpha", "configured")
    x.mark = len(x.docker.calls)
    return x


def calls(x, *methods):
    """Return ``(method, name-or-service)`` of the recorded calls since the world was built."""
    return [(c.method, c.args.get("name") or c.args.get("service")) for c in x.docker.calls[x.mark:] if c.method in methods]
