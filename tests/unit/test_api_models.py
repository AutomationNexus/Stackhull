"""Response models never carry a secret, and every route has one."""

from __future__ import annotations

import re
import types
import typing

import pytest
from _api_helpers import make_api
from pydantic import BaseModel

from stackhull.api.app import api_routes
from stackhull.core import activity, jobs
from stackhull.core.secrets import Secret

FORBIDDEN_NAME = re.compile(r"password|passwd|token|api_key|private_key|secret_value", re.I)
# Routes that legitimately have no response model (SSE, 204), named one by one.
NO_MODEL: set[tuple[str, str]] = {
    ("GET", "/api/jobs/{job_id}/events"),
    ("GET", "/api/apps/{app_id}/logs"),  # SSE
    ("GET", "/api/system/logs"),  # SSE
    ("POST", "/api/auth/logout"),
    ("POST", "/api/auth/password"),
    ("PUT", "/api/certs/cloudflare-token"),
    ("DELETE", "/api/certs/{name}"),  # 204, no body
    ("PUT", "/api/certs/assignments/{app}"),  # 204, no body
    ("DELETE", "/api/notifications/channels/{channel_id}"),  # 204, no body
    ("DELETE", "/api/edge/external-routes/{host}"),  # 204, no body
    ("DELETE", "/api/auth/totp"),  # 204, no body
    ("DELETE", "/api/registries/{host}"),  # 204, no body
    ("DELETE", "/api/custom-apps/{app_id}"),  # 204, no body
    ("DELETE", "/api/packs/{pack_id}"),  # 204, no body (Phase 2 app packs)
    ("DELETE", "/api/dns/manual/{row_id}"),  # 204, no body
    ("GET", "/api/auth/verify"),
    ("GET", "/.well-known/acme-challenge/{token}"),  # text/plain
    ("GET", "/api/apps/{app_id}/icon"),  # image bytes
    ("GET", "/api/backups/{set_id}/export"),  # one .tar stream, not JSON
    ("GET", "/api/metrics"),  # Prometheus text exposition, not JSON
}
NEEDS_SESSION = {"/api/auth/session", "/api/auth/verify"}  # no 200 for the local token
# Routes that read a scheduler the app creates only in its lifespan, which make_api() does not run: they
# answer 503 without one. Their body is still scanned for secrets below (no route may ever return one).
NEEDS_SCHEDULER = {"/api/system/schedules", "/api/health/ready"}  # readiness reads the runtime
# a route that reads Cloudflare answers 409 dns_off while DNS is off (the default); its body is still scanned.
DNS_OFF = {"/api/dns/token/verify"}
FLAGS = {"password_set"}  # a bool that says a password exists, never the value
SECRET = "S3cr3t-Value-That-Must-Never-Leak-9f2c"


def models_in(annotation, seen=None):
    """Yield every pydantic model reachable from a type annotation."""
    seen = set() if seen is None else seen
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation in seen:
            return
        seen.add(annotation)
        yield annotation
        for field in annotation.model_fields.values():
            yield from models_in(field.annotation, seen)
    for arg in typing.get_args(annotation):
        yield from models_in(arg, seen)


def annotations_in(annotation):
    yield annotation
    for arg in typing.get_args(annotation):
        yield from annotations_in(arg)


def routes(app):
    return api_routes()


def test_every_route_declares_a_response_model(cli):
    app = make_api(cli).app
    missing = [
        (m, r.path) for r in routes(app) for m in r.methods
        if r.response_model is None and (m, r.path) not in NO_MODEL
    ]  # fmt: skip
    assert missing == []


def test_no_response_model_exposes_secret(cli):
    app = make_api(cli).app
    checked = 0
    for route in routes(app):
        for model in models_in(route.response_model):
            checked += 1
            for name, field in model.model_fields.items():
                if name in FLAGS:
                    assert field.annotation is bool, f"{route.path}: {model.__name__}.{name}"
                    continue
                assert not FORBIDDEN_NAME.search(name), f"{route.path}: {model.__name__}.{name}"
                for ann in annotations_in(field.annotation):
                    assert ann is not Secret, f"{route.path}: {model.__name__}.{name}"
                    assert not (isinstance(ann, types.UnionType) and Secret in ann.__args__)
    assert checked >= 6


@pytest.fixture
def leaky(cli):
    """An API whose job log, activity detail and job error all contain a stored secret."""
    api = make_api(cli)
    rt = api.rt
    rt.secrets.set("sweep-secret", SECRET, kind="password")

    def leak(ctx, params):
        ctx.log(f"connecting with {SECRET}")
        activity.record(rt.db, actor="operator", action="sweep.test", target=None,
                        detail={"password": SECRET, "note": f"x {SECRET} y"})  # fmt: skip
        raise RuntimeError(f"failed using {SECRET}")

    jobs.register_kind("sweep.leak", leak, locks=lambda p, r: [])
    try:
        rt.runner.run_inline("sweep.leak", {}, actor="operator")
        yield api
    finally:
        jobs._KINDS.pop("sweep.leak", None)


def test_the_secret_value_never_appears_in_any_get_route(leaky):
    client = leaky.client()
    assert SECRET in leaky.rt.secrets.get("sweep-secret").reveal()
    for route in routes(leaky.app):
        if "GET" not in route.methods or "{" in route.path or route.path in NEEDS_SESSION:
            continue
        r = client.get(route.path)
        # "latest" is a 404 until a dry-run report has been stored; a scheduler route is a 503
        # on an app built without its lifespan.
        assert r.status_code == (404 if route.path.endswith("/dry-run/latest")
                                 else 503 if route.path in NEEDS_SCHEDULER else 409 if route.path in DNS_OFF else 200), route.path  # fmt: skip
        assert SECRET not in r.text, route.path
    rows = client.get("/api/activity").json()["items"]
    assert any(row["action"] == "sweep.test" for row in rows)  # the sweep saw the leak row


def test_the_secret_value_never_appears_on_post_or_error_routes(leaky):
    client = leaky.client()
    assert SECRET not in client.post("/api/system/doctor").text
    # a 422 caused by input that is (or carries) the secret does not echo it
    r = client.get("/api/activity", params={"limit": SECRET})
    assert r.status_code == 422
    assert SECRET not in r.text
    assert SECRET not in client.get(f"/api/{SECRET}").text
