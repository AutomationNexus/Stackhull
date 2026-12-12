import hashlib
import json

import pytest

from stackhull.core import redaction
from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.core.settings import RegistriesSettings, RegistryEntry, Settings
from stackhull.docker import registry_client as rc
from stackhull.docker.registry_client import (
    MANIFEST_TYPES,
    RegistryClient,
    RegistryError,
    Response,
    parse_image_ref,
)

DIGEST = "sha256:" + "ab" * 32
PASSWORD = "hunter2-very-secret-pw"
TOKEN = "tok-FAKE-0123456789abcdef"
OCI_INDEX = MANIFEST_TYPES[0]


class FakeTransport:
    """Scripted responses per (method, url-prefix); records every call."""

    def __init__(self):
        self.routes = []  # (method, prefix, [Response, ...])
        self.calls = []

    def add(self, method, prefix, *responses):
        self.routes.append((method, prefix, list(responses)))

    def request(self, method, url, headers, *, address, max_body, timeout):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "address": address})
        for m, prefix, queue in self.routes:
            if m == method and url.startswith(prefix):
                return queue.pop(0) if len(queue) > 1 else queue[0]
        raise AssertionError(f"unexpected {method} {url}")


def ok(digest=DIGEST, ctype=OCI_INDEX, body=b""):
    headers = {"content-type": ctype}
    if digest:
        headers["docker-content-digest"] = digest
    return Response(200, headers, body)


def bearer(realm="https://auth.example.com/token", service="reg.example.com"):
    return Response(
        401, {"www-authenticate": f'Bearer realm="{realm}",service="{service}"'}, b"leak-body"
    )


def token_response(key="token", expires_in=300):
    return Response(200, {}, json.dumps({key: TOKEN, "expires_in": expires_in}).encode())


@pytest.fixture
def store(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield SecretStore(state_dir, db)
    db.close()


def make_settings(*entries):
    return Settings(registries=RegistriesSettings(entries=list(entries)))


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


PUBLIC = ["93.184.216.34"]


def make_client(store, settings=None, transport=None, hosts=None, clock=None):
    table = hosts or {}

    def resolver(host, port):
        return table.get(host, PUBLIC)

    return RegistryClient(
        settings or make_settings(),
        store,
        transport=transport or FakeTransport(),
        resolver=resolver,
        clock=clock or Clock(),
    )


URL = "https://reg.example.com/v2/team/app/manifests/1.0"


def test_head_sends_all_four_accept_types_and_reads_header_digest(store):
    t = FakeTransport()
    t.add("HEAD", URL, ok())
    got = make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert got.digest == DIGEST
    assert got.media_type == OCI_INDEX
    accept = t.calls[0]["headers"]["Accept"]
    assert all(m in accept for m in MANIFEST_TYPES) and len(MANIFEST_TYPES) == 4
    assert t.calls[0]["address"] == PUBLIC[0]


def test_get_fallback_hashes_body(store):
    body = b'{"schemaVersion":2}'
    t = FakeTransport()
    t.add("HEAD", URL, ok(digest=None))
    t.add("GET", URL, ok(digest=None, body=body))
    got = make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert got.digest == "sha256:" + hashlib.sha256(body).hexdigest()


def test_get_fallback_oversize_body_refused(store):
    t = FakeTransport()
    t.add("HEAD", URL, ok(digest=None))
    t.add("GET", URL, ok(digest=None, body=b"x" * (rc.MAX_MANIFEST_BYTES + 1)))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "protocol"


def test_get_fallback_without_content_type_is_protocol_error(store):
    t = FakeTransport()
    t.add("HEAD", URL, ok(digest=None))
    t.add("GET", URL, Response(200, {}, b"{}"))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "protocol"


@pytest.mark.parametrize("digest", ["sha256:" + "AB" * 32, "sha256:abc", "sha512:" + "a" * 64, "x"])
def test_malformed_digest_is_protocol_error(store, digest):
    t = FakeTransport()
    t.add("HEAD", URL, ok(digest=digest))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "protocol"


def test_schema1_content_type_is_protocol_error(store):
    t = FakeTransport()
    t.add("HEAD", URL, ok(ctype="application/vnd.docker.distribution.manifest.v1+prettyjws"))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "protocol"


@pytest.mark.parametrize("key", ["token", "access_token"])
def test_bearer_flow(store, key):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), ok())
    t.add("GET", "https://auth.example.com/token", token_response(key))
    got = make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert got.digest == DIGEST
    token_call = t.calls[1]
    assert "scope=repository%3Ateam%2Fapp%3Apull" in token_call["url"]
    assert "service=reg.example.com" in token_call["url"]
    assert "Authorization" not in token_call["headers"]  # no credentials configured
    assert t.calls[2]["headers"]["Authorization"] == f"Bearer {TOKEN}"


def test_token_cache_and_expiry(store):
    clock = Clock()
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), ok(), bearer(), ok(), bearer(), ok())
    t.add("GET", "https://auth.example.com/token", token_response(expires_in=100))
    c = make_client(store, transport=t, clock=clock)
    c.resolve("reg.example.com/team/app", "1.0")
    clock.now = 50
    c.resolve("reg.example.com/team/app", "1.0")
    assert sum(1 for x in t.calls if x["method"] == "GET") == 1  # cached
    clock.now = 95  # expires_in 100 minus 10 s margin => expired
    c.resolve("reg.example.com/team/app", "1.0")
    assert sum(1 for x in t.calls if x["method"] == "GET") == 2


def test_basic_challenge_with_and_without_credentials(store):
    store.set("reg.pw", PASSWORD, kind="registry")
    entry = RegistryEntry(host="reg.example.com", username="bob", secret="reg.pw")
    challenge = Response(401, {"www-authenticate": 'Basic realm="reg"'})
    t = FakeTransport()
    t.add("HEAD", URL, challenge, ok())
    make_client(store, make_settings(entry), t).resolve("reg.example.com/team/app", "1.0")
    import base64

    expected = "Basic " + base64.b64encode(f"bob:{PASSWORD}".encode()).decode()
    assert t.calls[1]["headers"]["Authorization"] == expected

    t2 = FakeTransport()
    t2.add("HEAD", URL, challenge)
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t2).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "auth"


def test_credentials_go_only_to_configured_host(store):
    store.set("reg.pw", PASSWORD, kind="registry")
    entry = RegistryEntry(host="other.example.com", username="bob", secret="reg.pw")
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), ok())
    t.add("GET", "https://auth.example.com/token", token_response())
    make_client(store, make_settings(entry), t).resolve("reg.example.com/team/app", "1.0")
    assert all("Basic" not in str(c["headers"]) for c in t.calls)

    entry = RegistryEntry(host="reg.example.com", username="bob", secret="reg.pw")
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), ok())
    t.add("GET", "https://auth.example.com/token", token_response())
    make_client(store, make_settings(entry), t).resolve("reg.example.com/team/app", "1.0")
    assert t.calls[1]["headers"]["Authorization"].startswith("Basic ")


def test_cross_origin_redirect_strips_authorization(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), Response(307, {"location": "https://cdn.example.net/m"}))
    t.add("HEAD", "https://cdn.example.net/m", ok())
    t.add("GET", "https://auth.example.com/token", token_response())
    make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    first = [c for c in t.calls if c["url"] == URL][-1]
    cdn = [c for c in t.calls if c["url"].startswith("https://cdn")][0]
    assert "Authorization" in first["headers"]
    assert "Authorization" not in cdn["headers"]


def test_same_origin_redirect_keeps_authorization(store):
    t = FakeTransport()
    t.add("HEAD", URL, bearer(), Response(302, {"location": "/elsewhere"}))
    t.add("HEAD", "https://reg.example.com/elsewhere", ok())
    t.add("GET", "https://auth.example.com/token", token_response())
    make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert "Authorization" in t.calls[-1]["headers"]


def test_http_redirect_and_sixth_redirect_refused(store):
    t = FakeTransport()
    t.add("HEAD", URL, Response(302, {"location": "http://reg.example.com/x"}))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "refused"

    t = FakeTransport()
    t.add("HEAD", "https://reg.example.com/", Response(302, {"location": "/v2/loop"}))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "refused"
    assert len(t.calls) == 4  # the original request plus three redirects


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1", "172.16.0.1", "2001:db8::1",
     "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fd00::1"],
)
def test_refused_addresses_for_registry_realm_and_redirect(store, address):
    # the registry itself
    with pytest.raises(RegistryError) as e:
        make_client(store, hosts={"reg.example.com": [address]}).resolve(
            "reg.example.com/team/app", "1.0"
        )
    assert e.value.kind == "refused"
    # the token realm
    t = FakeTransport()
    t.add("HEAD", URL, bearer())
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t, hosts={"auth.example.com": [address]}).resolve(
            "reg.example.com/team/app", "1.0"
        )
    assert e.value.kind == "refused"
    # a redirect hop
    t = FakeTransport()
    t.add("HEAD", URL, Response(302, {"location": "https://evil.example.net/x"}))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t, hosts={"evil.example.net": [address]}).resolve(
            "reg.example.com/team/app", "1.0"
        )
    assert e.value.kind == "refused"
    assert len(t.calls) == 1  # never connected to the refused hop


def test_one_bad_address_among_several_refuses(store):
    with pytest.raises(RegistryError) as e:
        make_client(store, hosts={"reg.example.com": PUBLIC + ["10.0.0.1"]}).resolve(
            "reg.example.com/team/app", "1.0"
        )
    assert e.value.kind == "refused"


def test_rate_limited_has_retry_after(store):
    t = FakeTransport()
    t.add("HEAD", URL, Response(429, {"retry-after": "30"}, b"slow down"))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "rate_limited" and e.value.retry_after == 30


def test_status_kinds(store):
    for status, kind in ((404, "not_found"), (403, "auth"), (500, "network"), (418, "protocol")):
        t = FakeTransport()
        t.add("HEAD", URL, Response(status, {}))
        with pytest.raises(RegistryError) as e:
            make_client(store, transport=t).resolve("reg.example.com/team/app", "1.0")
        assert e.value.kind == kind


def test_transport_failure_is_network_error(store):
    class Boom(FakeTransport):
        def request(self, *a, **k):
            raise ConnectionResetError(f"reset by {PASSWORD}")

    with pytest.raises(RegistryError) as e:
        make_client(store, transport=Boom()).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "network" and PASSWORD not in str(e.value)


def test_lookup_deadline(store):
    clock = Clock()

    class Slow(FakeTransport):
        def request(self, *a, **k):
            clock.now += 61
            return Response(302, {"location": "/again"})

    with pytest.raises(RegistryError) as e:
        make_client(store, transport=Slow(), clock=clock).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "network"


def test_secrets_token_and_body_never_in_error_text(store):
    store.set("reg.pw", PASSWORD, kind="registry")
    entry = RegistryEntry(host="reg.example.com", username="bob", secret="reg.pw")
    cases = []
    t = FakeTransport()  # token endpoint denies
    t.add("HEAD", URL, bearer())
    t.add("GET", "https://auth.example.com/token", Response(401, {}, f"bad {PASSWORD}".encode()))
    cases.append(t)
    t = FakeTransport()  # still 401 after a token was issued
    t.add("HEAD", URL, bearer(), Response(401, {}, f"bad {TOKEN} {PASSWORD}".encode()))
    t.add("GET", "https://auth.example.com/token", token_response())
    cases.append(t)
    t = FakeTransport()  # junk token body
    t.add("HEAD", URL, bearer())
    t.add("GET", "https://auth.example.com/token", Response(200, {}, f"not json {PASSWORD}".encode()))
    cases.append(t)
    for t in cases:
        with pytest.raises(RegistryError) as e:
            make_client(store, make_settings(entry), t).resolve("reg.example.com/team/app", "1.0")
        text = redaction.redact(str(e.value)) + str(e.value) + repr(e.value)
        for needle in (PASSWORD, TOKEN, "leak-body", "bad "):
            assert needle not in text


def test_missing_secret_is_auth_error_naming_secret(store):
    entry = RegistryEntry(host="reg.example.com", username="bob", secret="nope")
    t = FakeTransport()
    t.add("HEAD", URL, Response(401, {"www-authenticate": 'Basic realm="r"'}))
    with pytest.raises(RegistryError) as e:
        make_client(store, make_settings(entry), t).resolve("reg.example.com/team/app", "1.0")
    assert e.value.kind == "auth" and "registry secret nope is not set" in str(e.value)


@pytest.mark.parametrize(
    ("image", "host", "repo", "port"),
    [
        ("nginx", rc.HUB_API_HOST, "library/nginx", None),
        ("user/app", rc.HUB_API_HOST, "user/app", None),
        ("docker.io/library/nginx", rc.HUB_API_HOST, "library/nginx", None),
        ("docker.io/nginx", rc.HUB_API_HOST, "library/nginx", None),
        ("index.docker.io/user/app", rc.HUB_API_HOST, "user/app", None),
        ("registry.hub.docker.com/user/app", rc.HUB_API_HOST, "user/app", None),
        ("ghcr.io/org/app", "ghcr.io", "org/app", None),
        ("localhost/app", "localhost", "app", None),
        ("reg.example.com:5000/a/b", "reg.example.com", "a/b", 5000),
    ],
)
def test_parse_image_ref(image, host, repo, port):
    ref = parse_image_ref(image)
    assert (ref.host, ref.repository, ref.port) == (host, repo, port)


@pytest.mark.parametrize("image", ["", "a b", "https://x.com/a", "reg.example.com:99999/a", "reg.example.com/"])
def test_parse_image_ref_rejects(image):
    with pytest.raises(RegistryError):
        parse_image_ref(image)


def test_http_registry_refused(store):
    with pytest.raises(RegistryError):
        make_client(store).resolve("http://reg.example.com/a", "1.0")


# -- list_tags ------------------------------------------------------

TAGS_URL = "https://reg.example.com/v2/team/app/tags/list"


def tags_page(tags, link=None):
    headers = {"content-type": "application/json"}
    if link:
        headers["link"] = link
    return Response(200, headers, json.dumps({"name": "team/app", "tags": tags}).encode())


def test_list_tags_single_page(store):
    t = FakeTransport()
    t.add("GET", TAGS_URL, tags_page(["1.0.0", "1.0.1"]))
    got = make_client(store, transport=t).list_tags("reg.example.com/team/app")
    assert got.tags == ["1.0.0", "1.0.1"] and got.truncated is False
    assert t.calls[0]["url"].endswith("/tags/list?n=1000")


def test_list_tags_null_tags_is_empty(store):
    t = FakeTransport()
    t.add("GET", TAGS_URL, Response(200, {}, b'{"name":"x","tags":null}'))
    assert make_client(store, transport=t).list_tags("reg.example.com/team/app").tags == []


def test_list_tags_follows_link_across_two_pages(store):
    t = FakeTransport()
    t.add("GET", TAGS_URL + "?n=1000", tags_page(["1"], '</v2/team/app/tags/list?n=1&last=1>; rel="next"'))
    t.add("GET", TAGS_URL + "?n=1&last=1", tags_page(["2"]))
    got = make_client(store, transport=t).list_tags("reg.example.com/team/app")
    assert got.tags == ["1", "2"] and got.truncated is False
    assert len(t.calls) == 2


def test_list_tags_cross_host_link_refused(store):
    t = FakeTransport()
    t.add("GET", TAGS_URL, tags_page(["1"], '<https://evil.example.org/v2/x/tags/list?last=1>; rel="next"'))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).list_tags("reg.example.com/team/app")
    assert e.value.kind == "refused"
    assert len(t.calls) == 1


def test_list_tags_max_pages_sets_truncated(store):
    t = FakeTransport()
    t.add("GET", TAGS_URL, tags_page(["1"], '</v2/team/app/tags/list?last=1>; rel="next"'))
    got = make_client(store, transport=t).list_tags("reg.example.com/team/app", max_pages=1)
    assert got.tags == ["1"] and got.truncated is True


def test_list_tags_429_is_rate_limited(store):
    t = FakeTransport()
    t.add("GET", TAGS_URL, Response(429, {"retry-after": "30"}, b""))
    with pytest.raises(RegistryError) as e:
        make_client(store, transport=t).list_tags("reg.example.com/team/app")
    assert e.value.kind == "rate_limited" and e.value.retry_after == 30


def test_list_tags_bearer_token_fetched_once_for_all_pages(store):
    t = FakeTransport()
    t.add("GET", TAGS_URL + "?n=1000", bearer(), tags_page(["1"], '</v2/team/app/tags/list?last=1>; rel="next"'))
    t.add("GET", "https://auth.example.com/token", token_response())
    t.add("GET", TAGS_URL + "?last=1", tags_page(["2"]))
    got = make_client(store, transport=t).list_tags("reg.example.com/team/app")
    assert got.tags == ["1", "2"]
    assert sum(1 for c in t.calls if c["url"].startswith("https://auth.example.com")) == 1
    assert t.calls[-1]["headers"]["Authorization"] == f"Bearer {TOKEN}"


def test_list_tags_default_cap_reaches_the_newest_lexical_tags(store):
    """A 30-page lexical listing (older cap was 10 pages) still yields its last, newest page whole."""
    t = FakeTransport()
    pages = 30
    queue = []
    for i in range(pages):
        link = f'</v2/team/app/tags/list?n=1000&last={i + 1}>; rel="next"' if i < pages - 1 else None
        queue.append(tags_page([f"version-{i}.0.0"], link))
    t.add("GET", TAGS_URL, *queue)
    got = make_client(store, transport=t).list_tags("reg.example.com/team/app")
    assert got.truncated is False and got.tags[-1] == f"version-{pages - 1}.0.0"
    assert len(t.calls) == pages
