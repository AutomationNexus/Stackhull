"""One error body for every non-2xx answer."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from fastapi import APIRouter
from pydantic import BaseModel

from stackhull.api.errors import STATUS, ApiError, ErrorBody, ErrorCode
from stackhull.core.jobs import JobConflict
from stackhull.docker.controller import DockerUnavailable


class Out(BaseModel):
    ok: bool


@pytest.fixture
def probe(cli, tmp_path, monkeypatch):
    """An API with a throwaway router whose routes raise each kind of error."""
    from stackhull.api import app as app_mod

    monkeypatch.setattr(app_mod, "STATIC_DIR", tmp_path / "no-spa")  # routes added after the mount are shadowed
    api = make_api(cli)
    router = APIRouter(prefix="/api/_probe")

    def raiser(name, exc):
        def route() -> Out:
            raise exc

        router.add_api_route(f"/{name}", route, response_model=Out)

    raiser("conflict", ApiError(ErrorCode.CONFLICT, "state conflict", {"why": "x"}))
    raiser("job-conflict", JobConflict("a system.setup job is already queued or running"))
    raiser("docker", DockerUnavailable("socket gone"))
    raiser("value", ValueError("subnet overlaps"))

    def foreign() -> Out:
        import ipaddress

        ipaddress.ip_address("/srv/cs/state/not-an-ip")  # raises ValueError inside the stdlib
        return Out(ok=True)

    router.add_api_route("/foreign-value", foreign, response_model=Out)
    ours: dict = {"__name__": "stackhull.fake"}
    exec("def go():\n    raise ValueError('bad port 99999')", ours)  # noqa: S102  # nosec B102

    def own() -> Out:
        ours["go"]()
        return Out(ok=True)

    router.add_api_route("/own-value", own, response_model=Out)
    raiser("boom", RuntimeError("secret-bearing /srv/cs/state/path details"))
    for code in ErrorCode:
        raiser(f"code-{code.value}", ApiError(code, f"as {code.value}"))

    def echo(body: dict[str, int]) -> Out:
        return Out(ok=True)

    router.add_api_route("/echo", echo, methods=["POST"], response_model=Out)
    api.app.include_router(router)
    return api.client()


def test_every_code_has_a_status_and_a_unique_value():
    assert set(STATUS) == set(ErrorCode)
    assert len({c.value for c in ErrorCode}) == len(ErrorCode)


@pytest.mark.parametrize("code", list(ErrorCode))
def test_error_body_shape_for_each_code(probe, code):
    r = probe.get(f"/api/_probe/code-{code.value}")
    assert r.status_code == STATUS[code]
    body = r.json()
    assert set(body) == {"code", "message", "detail"}
    assert body["code"] == code.value
    ErrorBody.model_validate(body)


def test_detail_is_carried(probe):
    r = probe.get("/api/_probe/conflict")
    assert r.status_code == 409
    assert r.json() == {"code": "conflict", "message": "state conflict", "detail": {"why": "x"}}


def test_domain_exceptions_map_to_codes(probe):
    cases = {"job-conflict": (409, "job_conflict"), "docker": (503, "unavailable"),
             "value": (422, "validation_error")}  # fmt: skip
    for name, (status, code) in cases.items():
        r = probe.get(f"/api/_probe/{name}")
        assert (r.status_code, r.json()["code"]) == (status, code), name
    assert probe.get("/api/_probe/docker").json()["message"] == "Docker is not reachable"


def test_foreign_value_error_text_is_not_echoed(probe, caplog):
    with caplog.at_level("WARNING"):
        r = probe.get("/api/_probe/foreign-value")
    assert r.status_code == 422
    body = r.json()
    assert body["code"] == "validation_error" and body["message"] == "invalid value"
    assert len(body["detail"]["error_id"]) == 12
    assert "not-an-ip" not in r.text and "/srv/cs" not in r.text
    assert body["detail"]["error_id"] in " ".join(rec.getMessage() for rec in caplog.records)


def test_own_value_error_keeps_its_text(probe):
    r = probe.get("/api/_probe/own-value")
    assert r.status_code == 422
    assert r.json()["message"] == "bad port 99999" and r.json()["detail"] is None


def test_unknown_route_and_method_use_the_same_body(probe):
    r = probe.get("/api/nothing/here")
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    r = probe.put("/api/health")
    assert r.status_code == 405 and set(r.json()) == {"code", "message", "detail"}


def test_422_has_no_input_or_ctx(probe):
    r = probe.post("/api/_probe/echo", json={"password": "hunter2-not-an-int"})
    assert r.status_code == 422
    body = r.json()
    assert body["code"] == "validation_error"
    assert "hunter2" not in r.text
    for error in body["detail"]["errors"]:
        assert set(error) == {"loc", "msg", "type"}
    r = probe.get("/api/activity", params={"limit": "0"})
    assert r.status_code == 422 and "input" not in r.text and "ctx" not in r.text


def test_unhandled_exception_is_a_500_with_an_error_id_and_no_traceback(probe, caplog):
    with caplog.at_level("ERROR"):
        r = probe.get("/api/_probe/boom")
    assert r.status_code == 500
    body = r.json()
    assert body["code"] == "internal" and body["message"] == "internal error"
    assert len(body["detail"]["error_id"]) == 12
    assert "Traceback" not in r.text and "secret-bearing" not in r.text
    assert r.headers["x-content-type-options"] == "nosniff"  # the 500 path adds the headers itself
    assert r.headers["cache-control"] == "no-store"
    logged = " ".join(rec.getMessage() for rec in caplog.records)
    assert body["detail"]["error_id"] in logged  # the id ties the answer to the log line


def test_messages_pass_through_redact(cli, tmp_path, monkeypatch):
    from stackhull.api import app as app_mod

    monkeypatch.setattr(app_mod, "STATIC_DIR", tmp_path / "no-spa")
    api = make_api(cli)
    api.rt.secrets.set("err-secret", "an-error-secret-value-77", kind="password")
    app = api.app
    router = APIRouter(prefix="/api/_probe")

    def route() -> Out:
        raise ApiError(ErrorCode.CONFLICT, "fails with an-error-secret-value-77 inside")

    router.add_api_route("/leak", route, response_model=Out)
    app.include_router(router)
    r = api.client().get("/api/_probe/leak")
    assert "an-error-secret-value-77" not in r.text
    assert r.json()["code"] == "conflict"
