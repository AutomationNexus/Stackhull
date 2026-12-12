"""The registry manifest HEAD used by the update check."""

import base64
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.core.settings import RegistriesSettings, RegistryEntry, Settings
from stackhull.docker.registry_client import (
    MANIFEST_TYPES,
    RegistryClient,
    RegistryError,
    Response,
    is_loopback_host,
    split_ref,
)

DIGEST = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32
PLATFORM = "sha256:" + "ef" * 32  # a platform manifest: never the answer for a multi-arch tag
SENTINEL = "SENTINEL-not-a-real-password-7731"
TOKEN = "tok-FAKE-0123456789abcdef"
OCI_INDEX = MANIFEST_TYPES[0]
PUBLIC = ["93.184.216.34"]
URL = "https://reg.example.com/v2/team/app/manifests/1.0"


class FakeTransport:
    """Scripted responses per (method, url-prefix); a manifest GET fails the test."""

    def __init__(self):
        self.routes, self.calls = [], []

    def add(self, method, prefix, *responses):
        self.routes.append((method, prefix, list(responses)))

    def request(self, method, url, headers, *, address, max_body, timeout):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "timeout": timeout})
        assert not (method == "GET" and "/manifests/" in url), "a manifest GET was sent"
        for m, prefix, queue in self.routes:
            if m == method and url.startswith(prefix):
                item = queue.pop(0) if len(queue) > 1 else queue[0]
                if isinstance(item, Exception):
                    raise item
                return item
        raise AssertionError(f"unexpected {method} {url}")


def ok(digest=DIGEST, ctype=OCI_INDEX):
    headers = {"content-type": ctype}
    if digest:
        headers["docker-content-digest"] = digest
    return Response(200, headers, b"")


def bearer(realm="https://auth.example.com/token"):
    return Response(401, {"www-authenticate": f'Bearer realm="{realm}",service="reg"'}, b"leak-body")


def token(expires_in=300):
    return Response(200, {}, json.dumps({"token": TOKEN, "expires_in": expires_in}).encode())


@pytest.fixture
def store(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield SecretStore(state_dir, db)
    db.close()


def entry(host="reg.example.com"):
    return RegistryEntry(host=host, username="robot", secret="registry.fake-entry")


def client(store, transport, *entries, hosts=None):
    if entries:
        store.set(entries[0].secret, SENTINEL, kind="registry")
    settings = Settings(registries=RegistriesSettings(entries=list(entries)))
    return RegistryClient(settings, store, transport=transport,
                          resolver=lambda host, port: (hosts or {}).get(host, PUBLIC))  # fmt: skip


def test_accept_list_and_head_only(store):
    t = FakeTransport()
    t.add("HEAD", URL, ok())
    got = client(store, t).head_manifest("reg.example.com/team/app:1.0")
    assert got.digest == DIGEST and got.media_type == OCI_INDEX
    assert [c["method"] for c in t.calls] == ["HEAD"]
    accept = t.calls[0]["headers"]["Accept"].split(", ")
    assert accept == list(MANIFEST_TYPES) and len(accept) == 4
    assert {"application/vnd.docker.distribution.manifest.list.v2+json"} <= set(accept)


def test_bearer_with_scope_and_anonymous_token(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), ok())
    t.add("GET", "https://auth.example.com/token", token())
    client(store, t).head_manifest("reg.example.com/team/app:1.0")
    tok = t.calls[1]
    assert "scope=repository%3Ateam%2Fapp%3Apull" in tok["url"] and "service=reg" in tok["url"]
    assert "Authorization" not in tok["headers"]  # anonymous: no entry for this host
    assert t.calls[2]["headers"]["Authorization"] == f"Bearer {TOKEN}"


def test_bearer_adds_basic_only_with_an_entry(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), ok())
    t.add("GET", "https://auth.example.com/token", token())
    client(store, t, entry()).head_manifest("reg.example.com/team/app:1.0")
    assert t.calls[1]["headers"]["Authorization"].startswith("Basic ")


def test_basic_challenge_uses_credentials(store):
    t = FakeTransport()
    t.add("HEAD", URL, Response(401, {"www-authenticate": 'Basic realm="reg"'}), ok())
    client(store, t, entry()).head_manifest("reg.example.com/team/app:1.0")
    want = base64.b64encode(f"robot:{SENTINEL}".encode()).decode()
    assert t.calls[1]["headers"]["Authorization"] == f"Basic {want}"


def test_basic_without_credentials_is_auth(store):
    t = FakeTransport()
    t.add("HEAD", URL, Response(401, {"www-authenticate": 'Basic realm="reg"'}))
    with pytest.raises(RegistryError) as e:
        client(store, t).head_manifest("reg.example.com/team/app:1.0")
    assert e.value.error_class == "auth"


def test_token_cached_within_a_run(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), ok())
    t.add("GET", "https://auth.example.com/token", token())
    c = client(store, t)
    c.head_manifest("reg.example.com/team/app:1.0")
    c.head_manifest("reg.example.com/team/app:1.0")
    assert sum(1 for x in t.calls if x["url"].startswith("https://auth.")) == 1


def test_multi_arch_index_digest_equals_the_resolver(store):
    def build():
        t = FakeTransport()
        t.add("HEAD", URL, ok(DIGEST))  # the index; the platform manifest digest is never used
        return client(store, t)

    assert build().head_manifest("reg.example.com/team/app:1.0").digest == DIGEST
    assert build().resolve("reg.example.com/team/app", "1.0").digest == DIGEST


@pytest.mark.parametrize(
    ("resp", "klass", "status"),
    [
        (Response(404, {}), "not_found", 404),
        (Response(403, {}), "auth", 403),
        (Response(429, {"retry-after": "5"}), "rate_limited", 429),
        (Response(503, {}), "network", 503),
        (ok(digest=None), "bad_response", 200),
        (ok(digest="sha256:short"), "bad_response", None),
        (ok(ctype="text/html"), "bad_response", None),
    ],
)
def test_error_classes(store, resp, klass, status):
    t = FakeTransport()
    t.add("HEAD", URL, resp)
    with pytest.raises(RegistryError) as e:
        client(store, t).head_manifest("reg.example.com/team/app:1.0")
    assert e.value.error_class == klass and e.value.status == status


def test_401_after_auth_and_timeout(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), Response(401, {"www-authenticate": 'Bearer realm="x"'}))
    t.add("GET", "https://auth.example.com/token", token())
    with pytest.raises(RegistryError) as e:
        client(store, t).head_manifest("reg.example.com/team/app:1.0")
    assert (e.value.error_class, e.value.status) == ("auth", 401)

    t = FakeTransport()
    t.add("HEAD", URL, TimeoutError("timed out"))
    with pytest.raises(RegistryError) as e:
        client(store, t).head_manifest("reg.example.com/team/app:1.0")
    assert e.value.error_class == "network"
    assert t.calls[0]["timeout"] == 10.0  # connect timeout; the whole lookup is capped at 30 s


def test_cross_host_redirect_drops_authorization(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), Response(307, {"location": "https://cdn.example.net/m"}))
    t.add("HEAD", "https://cdn.example.net/m", ok())
    t.add("GET", "https://auth.example.com/token", token())
    client(store, t).head_manifest("reg.example.com/team/app:1.0")
    sent = [c for c in t.calls if c["url"] == URL][-1]
    cdn = [c for c in t.calls if c["url"].startswith("https://cdn")][0]
    assert "Authorization" in sent["headers"] and "Authorization" not in cdn["headers"]


def test_http_realm_and_private_realm_refused(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(realm="http://auth.example.com/token"))
    with pytest.raises(RegistryError) as e:
        client(store, t).head_manifest("reg.example.com/team/app:1.0")
    assert e.value.error_class == "network" and len(t.calls) == 1

    t = FakeTransport()
    t.add("HEAD", URL, bearer())
    with pytest.raises(RegistryError) as e:
        client(store, t, hosts={"auth.example.com": ["10.0.0.7"]}).head_manifest(
            "reg.example.com/team/app:1.0"
        )
    assert e.value.error_class == "network" and len(t.calls) == 1


def test_redirect_limit_is_three(store):
    t = FakeTransport()
    t.add("HEAD", "https://reg.example.com/", Response(302, {"location": "/v2/loop"}))
    with pytest.raises(RegistryError):
        client(store, t).head_manifest("reg.example.com/team/app:1.0")
    assert len(t.calls) == 4


@pytest.mark.parametrize(
    ("host", "expected"),
    [("localhost", True), ("127.0.0.1", True), ("127.3.4.5", True), ("::1", True), ("[::1]", True),
     ("10.0.0.5", False), ("example.com", False), ("::ffff:127.0.0.1", False), ("0.0.0.0", False)],
)  # fmt: skip
def test_is_loopback_host(host, expected):
    assert is_loopback_host(host) is expected


def test_split_ref():
    assert split_ref("a/b:1") == ("a/b", "1")
    assert split_ref("127.0.0.1:5000/a") == ("127.0.0.1:5000/a", "latest")
    assert split_ref("127.0.0.1:5000/a:2@sha256:" + "0" * 64) == ("127.0.0.1:5000/a", "2")


def test_non_loopback_with_a_port_is_https_only(store):
    t = FakeTransport()
    with pytest.raises(RegistryError):  # 10.0.0.5 is private: refused, and never tried over http
        client(store, t, hosts={"10.0.0.5": ["10.0.0.5"]}).head_manifest("10.0.0.5:5000/app:1")
    assert t.calls == []
    t.add("HEAD", "https://reg.example.com:5000/v2/app/manifests/1", ok())
    client(store, t).head_manifest("reg.example.com:5000/app:1")
    assert t.calls[0]["url"].startswith("https://")


class _Registry(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        self.send_response(200)
        self.send_header("Docker-Content-Digest", DIGEST)
        self.send_header("Content-Type", OCI_INDEX)
        self.end_headers()

    def do_GET(self):  # pragma: no cover - a manifest GET is a bug
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        self.send_response(500)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def loopback_registry():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Registry)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_loopback_registry_uses_http_and_never_sends_credentials(store, loopback_registry, caplog):
    port = loopback_registry.server_address[1]
    host = f"127.0.0.1:{port}"
    from stackhull.docker.registry_client import parse_image_ref, system_resolver

    def split_image(h):
        return parse_image_ref(f"{h}/app")

    c = client(store, None, entry(host))
    c._transport = __import__("stackhull.docker.registry_client", fromlist=["x"]).HttpsTransport()
    c._resolver = system_resolver
    with caplog.at_level(logging.WARNING):
        assert c.head_manifest(f"{host}/app:1").digest == DIGEST
        assert c.resolve(f"{host}/app", "1").digest == DIGEST  # the resolver uses the same path
        assert c._credentials(split_image(host)) is None  # a challenge would find none either
    assert [s[0] for s in loopback_registry.seen] == ["HEAD", "HEAD"]
    assert all("Authorization" not in s[2] and "authorization" not in s[2]
               for s in loopback_registry.seen)  # fmt: skip
    assert "ignoring registry credentials for loopback" in caplog.text
    assert SENTINEL not in caplog.text


def test_localhost_uses_http(store):
    t = FakeTransport()
    t.add("HEAD", "http://localhost:5000/v2/app/manifests/1", ok())
    client(store, t, hosts={"localhost": ["127.0.0.1"]}).head_manifest("localhost:5000/app:1")
    assert t.calls[0]["url"] == "http://localhost:5000/v2/app/manifests/1"
    # a name that merely resolves to loopback is not a loopback registry
    with pytest.raises(RegistryError):
        client(store, FakeTransport(), hosts={"reg.example.com": ["127.0.0.1"]}).head_manifest(
            "reg.example.com/app:1"
        )


def test_sentinel_credential_never_leaks(store, caplog):
    t = FakeTransport()
    t.add("HEAD", URL, Response(401, {"www-authenticate": 'Basic realm="reg"'}), Response(401, {}))
    with caplog.at_level(logging.DEBUG), pytest.raises(RegistryError) as e:
        client(store, t, entry()).head_manifest("reg.example.com/team/app:1.0")
    b64 = base64.b64encode(f"robot:{SENTINEL}".encode()).decode()
    for text in (str(e.value), repr(e.value), repr(e.value.args), caplog.text):
        assert SENTINEL not in text and b64 not in text
    assert "leak-body" not in str(e.value)


class AddressFake:
    """Answers ``ok()`` unless the address is in ``bad``, which fails like a dead route."""

    def __init__(self, bad=(), *, error=TimeoutError, answer=None, cost=0.0, clock=None):
        self.bad, self.addresses, self.timeouts = set(bad), [], []
        self.error, self.answer, self.cost, self.clock = error, answer, cost, clock

    def request(self, method, url, headers, *, address, max_body, timeout):
        self.addresses.append(address)
        self.timeouts.append(timeout)
        if self.clock is not None:
            self.clock.now += self.cost
        if address in self.bad:
            raise self.error("dead route")
        return self.answer if self.answer is not None else ok()


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def address_client(store, addrs, transport, clock=None):
    settings = Settings(registries=RegistriesSettings(entries=[]))
    extra = {"clock": clock} if clock is not None else {}
    return RegistryClient(settings, store, transport=transport,
                          resolver=lambda host, port: addrs, **extra)  # fmt: skip


def test_a_dead_address_falls_through_to_the_next(store):
    t = AddressFake(bad=["93.184.216.35"])
    got = address_client(store, ["93.184.216.35", "93.184.216.34"], t).head_manifest(
        "reg.example.com/team/app:1.0"
    )
    assert got.digest == DIGEST
    assert t.addresses == ["93.184.216.35", "93.184.216.34"]


def test_ipv4_is_tried_before_ipv6(store):
    t = AddressFake()
    address_client(store, ["2606:4700:4700::1111", "93.184.216.34"], t).head_manifest("reg.example.com/team/app:1.0")
    assert t.addresses == ["93.184.216.34"]  # the v6 address is never needed


def test_ipv6_still_answers_a_v6_only_host(store):
    t = AddressFake()
    address_client(store, ["2606:4700:4700::1111"], t).head_manifest("reg.example.com/team/app:1.0")
    assert t.addresses == ["2606:4700:4700::1111"]


def test_every_address_failing_is_one_network_error(store):
    t = AddressFake(bad=["93.184.216.34", "93.184.216.35"])
    with pytest.raises(RegistryError) as e:
        address_client(store, ["93.184.216.34", "93.184.216.35"], t).head_manifest(
            "reg.example.com/team/app:1.0"
        )
    assert e.value.error_class == "network" and "TimeoutError" in str(e.value)
    assert "2 of 2 addresses" in str(e.value)
    assert t.addresses == ["93.184.216.34", "93.184.216.35"]


V6 = "2606:4700:4700::1111"


def test_dead_ipv4_addresses_do_not_starve_ipv6(store):
    t = AddressFake(bad=["93.184.216.34", "93.184.216.35"])
    address_client(store, ["93.184.216.34", "93.184.216.35", V6], t).head_manifest("reg.example.com/team/app:1.0")
    assert t.addresses == ["93.184.216.34", V6]  # the families alternate, so v6 is second, not last


def test_a_tls_failure_falls_through_too(store):
    import ssl

    t = AddressFake(bad=["93.184.216.35"], error=ssl.SSLError)
    got = address_client(store, ["93.184.216.35", "93.184.216.34"], t).head_manifest("reg.example.com/team/app:1.0")
    assert got.digest == DIGEST and t.addresses == ["93.184.216.35", "93.184.216.34"]


def test_an_http_answer_never_falls_through(store):
    t = AddressFake(answer=Response(500, {}))
    with pytest.raises(RegistryError):
        address_client(store, ["93.184.216.34", "93.184.216.35"], t).head_manifest("reg.example.com/team/app:1.0")
    assert t.addresses == ["93.184.216.34"]


def test_the_lookup_deadline_bounds_every_address(store):
    clock = Clock()
    t = AddressFake(bad=["93.184.216.34", "93.184.216.35", V6], cost=1000.0, clock=clock)
    with pytest.raises(RegistryError) as e:
        address_client(store, ["93.184.216.34", "93.184.216.35", V6], t, clock).head_manifest(
            "reg.example.com/team/app:1.0"
        )
    assert t.addresses == ["93.184.216.34"]  # the first attempt used up the budget: nothing more is tried
    assert e.value.error_class == "network" and "1 of 3 addresses" in str(e.value)
    assert all(timeout > 0 for timeout in t.timeouts)
