"""The CLI's client for the local API: bearer token, loopback only."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from stackhull.core.localtoken import LocalTokenMissing, read_local_token
from stackhull.core.paths import StatePaths
from stackhull.core.runtime import load_bootstrap_config

CALL_TIMEOUT = 10.0
STREAM_TIMEOUT = 45.0  # the server's heartbeat is 15 s

# transport(method, path, body, headers, timeout) -> (status, an iterable of byte lines).
# The test seam: tests pass one backed by Starlette's TestClient.
Transport = Callable[[str, str, bytes | None, Mapping[str, str], float], tuple[int, Iterable[bytes]]]


class DaemonDown(Exception):
    """The service is unreachable, or its token file does not exist."""


class CallTimeout(TimeoutError):
    """The service took the call but did not answer within ``timeout`` seconds; it may be busy and may still finish."""

    def __init__(self, timeout: float) -> None:
        super().__init__(f"no answer within {timeout:.0f}s")
        self.timeout = timeout


class ApiFailure(Exception):
    """The API answered with an error body (``code``, ``message``, ``detail``)."""

    def __init__(self, status: int, code: str, message: str, detail: Any = None) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.detail = status, code, message, detail


def urllib_transport(port: int) -> Transport:
    """Talk to ``127.0.0.1:<port>`` directly: an empty ProxyHandler ignores ``http_proxy``."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def send(method, path, body, headers, timeout):
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", data=body, headers=dict(headers), method=method
        )
        try:
            resp = opener.open(request, timeout=timeout)  # noqa: S310 - fixed http://127.0.0.1
        except urllib.error.HTTPError as exc:
            return exc.code, exc
        return resp.status, resp

    return send


class LocalClient:
    """JSON calls and the job event stream against the local API."""

    def __init__(
        self, port: int, token: str, *, transport: Transport | None = None,
        jobs_dir: Path | None = None,
    ) -> None:  # fmt: skip
        self._token = token
        self._transport = transport or urllib_transport(port)
        self._jobs_dir = jobs_dir

    @classmethod
    def from_state(cls) -> LocalClient:
        """Build from ``cs.toml`` and the token file; ``DaemonDown`` when there is no token."""
        cfg = load_bootstrap_config()
        try:
            token = read_local_token(StatePaths(cfg.state_dir))
        except LocalTokenMissing:
            raise DaemonDown from None
        return cls(cfg.port, token, jobs_dir=cfg.state_dir / "jobs")

    def imports_dir(self) -> Path | None:
        """Return ``<state dir>/imports`` (where an install's import tar goes), when the state dir is known."""
        return self._jobs_dir.parent / "imports" if self._jobs_dir else None

    def log_path(self, job_id: int) -> Path | None:
        """Return the job's log file, when the state dir is known."""
        return self._jobs_dir / f"{job_id}.log" if self._jobs_dir else None

    def _send(self, method, path, body=None, extra=None, timeout=CALL_TIMEOUT):
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json",
                   **(extra or {})}  # fmt: skip
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            headers["Content-Type"] = "application/json"
        try:
            return self._transport(method, path, data, headers, timeout)
        except TimeoutError as exc:  # a TimeoutError, so a caller that waits on a long write still catches it
            raise CallTimeout(timeout) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise CallTimeout(timeout) from exc
            raise DaemonDown from exc
        except ConnectionError as exc:
            raise DaemonDown from exc

    @staticmethod
    def _failure(status: int, lines: Iterable[bytes]) -> ApiFailure:
        try:
            doc = json.loads(b"".join(lines))
            return ApiFailure(status, str(doc["code"]), str(doc["message"]), doc.get("detail"))
        except (ValueError, KeyError, TypeError):
            return ApiFailure(status, "internal", f"unexpected answer (HTTP {status})")

    def call(self, method: str, path: str, body: Any = None, *, timeout: float = CALL_TIMEOUT) -> Any:
        """Make one JSON call; ``ApiFailure`` on an error answer. ``timeout`` is the socket timeout in seconds."""
        status, lines = self._send(method, path, body, timeout=timeout)
        try:
            if status >= 400:
                raise self._failure(status, lines)
            raw = b"".join(lines)
        except TimeoutError as exc:  # the answer started but its body did not arrive in time
            raise CallTimeout(timeout) from exc
        return json.loads(raw) if raw else None  # a 204 has no body

    def get(self, path: str, *, timeout: float = CALL_TIMEOUT) -> Any:
        """GET ``path``."""
        return self.call("GET", path, timeout=timeout)

    def post(self, path: str, body: Any = None, *, timeout: float = CALL_TIMEOUT) -> Any:
        """POST ``path``."""
        return self.call("POST", path, body, timeout=timeout)

    def put(self, path: str, body: Any = None) -> Any:
        """PUT ``path``."""
        return self.call("PUT", path, body)

    def delete(self, path: str) -> Any:
        """DELETE ``path``."""
        return self.call("DELETE", path)

    def download(self, path: str, dest: Path) -> int:
        """GET ``path`` and write the body to ``dest`` as it arrives; return the byte count."""
        status, lines = self._send("GET", path, None, timeout=STREAM_TIMEOUT)
        if status >= 400:
            raise self._failure(status, lines)
        n = 0
        try:
            with dest.open("wb") as f:
                for chunk in lines:
                    f.write(chunk)
                    n += len(chunk)
        except TimeoutError as exc:  # the body started arriving but stopped
            raise CallTimeout(STREAM_TIMEOUT) from exc
        return n

    def events(self, job_id: int, last_id: int = 0) -> Iterator[tuple[int | None, dict[str, Any]]]:
        """Yield ``(event id, payload)`` until the stream ends (a quiet 45 s counts as ending)."""
        extra = {"Last-Event-ID": str(last_id)} if last_id else None
        status, lines = self._send("GET", f"/api/jobs/{job_id}/events", None, extra, STREAM_TIMEOUT)
        if status >= 400:
            raise self._failure(status, lines)
        event_id = None
        try:
            for raw in lines:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("id: ") and line[4:].isdigit():
                    event_id = int(line[4:])
                elif line.startswith("data: "):
                    yield event_id, json.loads(line[6:])
                    event_id = None
        except (TimeoutError, ConnectionError, http.client.HTTPException):
            return  # a quiet or dropped stream ends; the caller resumes or reports
        finally:
            close = getattr(lines, "close", None)
            if close:
                close()
