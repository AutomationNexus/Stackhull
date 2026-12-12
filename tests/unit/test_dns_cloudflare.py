"""The Cloudflare client against a fake opener (no network)."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient, CloudflareError, from_json
from stackhull.dns.model import Record

TOKEN = "synthetic-token-0123456789"


class Resp:
    def __init__(self, payload, status=200):
        self.status = status
        self._body = json.dumps(payload).encode()

    def read(self, n=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Fake:
    """Replies from a queue; an int entry raises an HTTPError with that status."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, req, timeout=None):
        self.calls.append((req.get_method(), req.full_url, json.loads(req.data) if req.data else None, dict(req.header_items())))
        r = self.replies.pop(0)
        if isinstance(r, tuple):
            status, payload = r
            raise urllib.error.HTTPError(req.full_url, status, "err", {}, io.BytesIO(json.dumps(payload).encode()))
        return r


def client(*replies):
    fake = Fake(*replies)
    return CloudflareClient(TOKEN, opener=fake, backoff=0), fake


def item(i, name="a.example.com", type_="A", content="192.0.2.1", comment=None, **extra):
    return {"id": i, "type": type_, "name": name, "content": content, "ttl": 300, "comment": comment, **extra}


def test_token_secret_name_is_reused():
    assert TOKEN_SECRET == "cloudflare.dns_token"


def test_zone_id_and_verify():
    c, fake = client(Resp({"success": True, "result": [{"id": "z1"}]}), Resp({"success": True, "result": {"status": "active"}}))
    assert c.zone_id("Example.com.") == "z1"
    assert c.verify_token() == {"status": "active"}
    assert fake.calls[0][1].endswith("/zones?name=example.com")
    assert fake.calls[1][1].endswith("/user/tokens/verify")


def test_zone_id_missing_is_none():
    c, _ = client(Resp({"success": True, "result": []}))
    assert c.zone_id("example.com") is None


def test_list_records_paginates_and_maps_owner():
    mine = item("1", comment="managed by Stackhull [app:demo]")
    p1 = Resp({"success": True, "result": [mine], "result_info": {"total_pages": 2}})
    p2 = Resp({"success": True, "result": [item("2", name="B.Example.com.")], "result_info": {"total_pages": 2}})
    c, fake = client(p1, p2)
    live = c.list_records("z1")
    assert [x.id for x in live] == ["1", "2"]
    assert live[0].record.owner == "cs" and live[0].record.source == "app:demo"
    assert live[1].record.owner == "foreign" and live[1].record.source.startswith("foreign:") and live[1].record.name == "b.example.com"
    assert "page=1" in fake.calls[0][1] and "page=2" in fake.calls[1][1]


def test_create_sends_proxied_false_and_owner_comment():
    c, fake = client(Resp({"success": True, "result": item("9", comment="managed by Stackhull [panel]")}))
    out = c.create("z1", Record("AAAA", "a.example.com", "2001:db8::1", ttl=120))
    method, url, body, headers = fake.calls[0]
    assert (method, url.endswith("/zones/z1/dns_records")) == ("POST", True)
    assert body == {
        "type": "AAAA", "name": "a.example.com", "ttl": 120, "comment": "managed by Stackhull [panel]",
        "content": "2001:db8::1", "proxied": False,
    }
    assert headers["Authorization"] == f"Bearer {TOKEN}"
    assert out.id == "9"


def test_update_patches_and_structured_types_send_data():
    c, fake = client(Resp({"success": True, "result": item("5", type_="CAA", content="")}))
    data = {"flags": 0, "tag": "issue", "value": "ca.example.net"}
    c.update("z1", "5", Record("CAA", "example.com", "", data=data, source="caa"))
    method, url, body, _ = fake.calls[0]
    assert method == "PATCH" and url.endswith("/zones/z1/dns_records/5")
    assert body["data"] == data and "content" not in body and "proxied" not in body


def test_srv_content_is_rebuilt_from_its_data():
    data = {"priority": 10, "weight": 5, "port": 5060, "target": "SIP.Example.com."}
    lv = from_json({"id": "s1", "type": "SRV", "name": "_sip._tcp.example.com",
                    "content": "10 5 5060 sip.example.com", "ttl": 300, "data": data})
    assert lv.record.content == "10 5 5060 sip.example.com"
    assert lv.record.data == {"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com"}


def test_update_sends_the_live_proxied_value_and_omits_an_unknown_one():
    c, fake = client(Resp({"success": True, "result": item("5", content="192.0.2.2", proxied=True)}))
    c.update("z1", "5", Record("A", "a.example.com", "192.0.2.2"), proxied=True)
    assert fake.calls[0][2]["proxied"] is True
    c, fake = client(Resp({"success": True, "result": item("5", content="192.0.2.2")}))
    c.update("z1", "5", Record("A", "a.example.com", "192.0.2.2"))
    assert "proxied" not in fake.calls[0][2]  # no known value: leave the record's state alone


def test_from_json_reads_proxied_only_for_the_proxiable_types():
    got = from_json(item("1", proxied=True))
    assert got.record.proxied is True
    srv = from_json({"id": "s", "type": "SRV", "name": "_sip._tcp.example.com", "content": "0 1 5060 x.example.com",
                     "ttl": 300, "proxied": True, "data": {"priority": 0, "weight": 1, "port": 5060,
                                                           "target": "x.example.com"}})  # fmt: skip
    assert srv.record.proxied is None


def test_mx_carries_priority_and_no_proxied():
    c, fake = client(Resp({"success": True, "result": item("6", type_="MX", content="mail.example.com")}))
    c.create("z1", Record("MX", "example.com", "mail.example.com", priority=10, source="mail"))
    body = fake.calls[0][2]
    assert body["priority"] == 10 and "proxied" not in body


def test_delete_and_dnssec():
    c, fake = client(Resp({"success": True, "result": {"id": "5"}}), Resp({"success": True, "result": {"status": "active"}}))
    c.delete("z1", "5")
    assert c.dnssec_status("z1") == "active"
    assert fake.calls[0][0] == "DELETE"


def test_error_maps_cf_message_without_secrets():
    body = {"success": False, "errors": [{"code": 9109, "message": "Invalid access token"}]}
    c, _ = client((403, body))
    with pytest.raises(CloudflareError) as ei:
        c.verify_token()
    e = ei.value
    assert (e.status, e.code, e.message) == (403, 9109, "Invalid access token")
    assert TOKEN not in str(e) and TOKEN not in repr(e)


def test_one_retry_on_429_then_success():
    c, fake = client((429, {"success": False, "errors": [{"code": 971, "message": "slow down"}]}), Resp({"success": True, "result": {}}))
    assert c.verify_token() == {}
    assert len(fake.calls) == 2


def test_only_one_retry():
    err = (503, {"success": False, "errors": [{"code": 1, "message": "down"}]})
    c, fake = client(err, err, err)
    with pytest.raises(CloudflareError) as ei:
        c.verify_token()
    assert ei.value.status == 503 and len(fake.calls) == 2



def test_post_not_retried_after_5xx():
    err = (503, {"success": False, "errors": [{"code": 1, "message": "down"}]})
    c, fake = client(err, err)
    with pytest.raises(CloudflareError):
        c.create("z1", Record(type="A", name="a.example.com", content="192.0.2.1"))
    assert len(fake.calls) == 1


def test_post_retried_on_429():
    c, fake = client((429, {"success": False, "errors": [{"code": 971, "message": "slow"}]}),
                     Resp({"success": True, "result": {"id": "r1", "type": "A", "name": "a.example.com",
                                                       "content": "192.0.2.1", "ttl": 300}}))
    c.create("z1", Record(type="A", name="a.example.com", content="192.0.2.1"))
    assert len(fake.calls) == 2


def test_transport_error_hides_token():
    def boom(req, timeout=None):
        raise urllib.error.URLError(f"failed {TOKEN}")

    c = CloudflareClient(TOKEN, opener=boom)
    with pytest.raises(CloudflareError) as ei:
        c.verify_token()
    assert TOKEN not in str(ei.value)


def test_repr_masks_token():
    assert TOKEN not in repr(CloudflareClient(TOKEN))


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_is_an_error_and_never_followed(status):
    # the API never redirects; a hop would carry the bearer token to another host
    c, fake = client((status, {}), {"success": True, "result": {"status": "active"}})
    with pytest.raises(CloudflareError) as exc:
        c.verify_token()
    assert exc.value.status == status and "redirect refused" in str(exc.value) and TOKEN not in str(exc.value)
    assert len(fake.calls) == 1  # not retried either


def test_the_default_opener_follows_no_redirect():
    import urllib.request

    from stackhull.dns import cloudflare

    handlers = cloudflare._OPENER.handlers
    assert any(isinstance(h, cloudflare._NoRedirect) for h in handlers)
    assert not any(type(h) is urllib.request.HTTPRedirectHandler for h in handlers)
    req = urllib.request.Request("https://api.cloudflare.com/client/v4/zones")
    assert cloudflare._NoRedirect().redirect_request(req, None, 302, "Found", {}, "https://example.com/") is None


def test_a_reply_over_the_cap_is_refused(monkeypatch):
    from stackhull.dns import cloudflare

    monkeypatch.setattr(cloudflare, "MAX_BODY", 64)
    c, _ = client(Resp({"success": True, "result": {"pad": "x" * 100}}))
    with pytest.raises(CloudflareError, match="reply too large"):
        c.verify_token()
    c, _ = client((400, {"errors": [{"code": 1, "message": "y" * 100}]}))
    with pytest.raises(CloudflareError, match="reply too large"):
        c.verify_token()
    c, _ = client(Resp({"success": True, "result": {"ok": 1}}))
    assert c.verify_token() == {"ok": 1}  # under the cap


@pytest.mark.parametrize("word", ["Stackhull", "StackHull"])
def test_a_live_record_with_either_note_spelling_is_owned(word):
    lv = from_json({"id": "r1", "type": "A", "name": "a.example.com", "content": "192.0.2.1", "ttl": 300,
                    "comment": f"managed by {word} [app:demo]"})
    assert lv.record.owner == "cs" and lv.record.source == "app:demo"
