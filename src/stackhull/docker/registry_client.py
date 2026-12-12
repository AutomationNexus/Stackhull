"""Registry client: tag -> digest over the registry v2 API, plus Docker's ``config.json``.

Transport safety: HTTPS only, every resolved address validated and
pinned for the connection, private/metadata ranges refused for the registry, the
token realm and every redirect hop, at most 3 redirects, ``Authorization`` dropped
when the origin changes, and response bodies never echoed into error messages.

It has ``head_manifest`` (the update check) and the one exception to HTTPS: a registry
whose host is literally ``localhost``, in ``127.0.0.0/8`` or ``::1`` is contacted over plain
HTTP, never sent credentials, and may use a loopback or private token realm.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from itertools import zip_longest
from typing import Protocol
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from stackhull.core import redaction
from stackhull.core.atomic import atomic_write
from stackhull.core.paths import StatePaths
from stackhull.core.secrets import Secret, SecretNotFound, SecretStore
from stackhull.core.settings import RegistryEntry, Settings

HUB_API_HOST = "registry-1.docker.io"
HUB_CONFIG_KEY = "https://index.docker.io/v1/"
HUB_ALIASES = frozenset(
    {"docker.io", "index.docker.io", "registry.hub.docker.com", "registry-1.docker.io"}
)

MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
MAX_REDIRECTS = 3
# Registries list tags lexically, so a cut listing drops the NEWEST names (``version-2.x`` sorts after ``version-1.x``):
# 100 pages of 1000 covers the largest linuxserver repos (thousands of build tags) with room to spare.
MAX_TAG_PAGES = 100
REQUEST_TIMEOUT = 15.0
LOOKUP_TIMEOUT = 60.0
LIST_TIMEOUT = 180.0  # a paged tag listing is many requests; each is still capped by REQUEST_TIMEOUT
HEAD_CONNECT_TIMEOUT = 10.0
HEAD_TOTAL_TIMEOUT = 30.0
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_LINK_NEXT_RE = re.compile(r'<([^>]*)>\s*;[^,]*rel="?next"?')
_CHALLENGE_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')
_ERROR_KINDS = ("auth", "not_found", "network", "protocol", "rate_limited", "refused")
# the update check's classes: the SSRF and TLS refusals count as network problems
_ERROR_CLASS = {"protocol": "bad_response", "refused": "network"}
log = logging.getLogger(__name__)


class RegistryError(Exception):
    """A registry lookup or credential problem; the text never carries secrets or bodies."""

    def __init__(
        self, kind: str, message: str, retry_after: int | None = None, status: int | None = None
    ) -> None:
        assert kind in _ERROR_KINDS, kind
        super().__init__(message)
        self.kind = kind
        self.retry_after = retry_after
        self.status = status

    @property
    def error_class(self) -> str:
        """``auth``, ``not_found``, ``rate_limited``, ``network`` or ``bad_response``."""
        return _ERROR_CLASS.get(self.kind, self.kind)


@dataclass(frozen=True)
class ImageRef:
    """A parsed image name: registry host, optional port and repository path."""

    host: str
    repository: str
    port: int | None = None

    @property
    def authority(self) -> str:
        """``host`` or ``host:port`` (the key used to match credentials)."""
        return f"{self.host}:{self.port}" if self.port else self.host


@dataclass(frozen=True)
class HeadResult:
    """What a manifest ``HEAD`` returned: ``Docker-Content-Digest`` and the content type."""

    digest: str
    media_type: str | None


@dataclass(frozen=True)
class TagList:
    """The tags of a repository; ``truncated`` is true when ``max_pages`` cut the listing short."""

    tags: list[str]
    truncated: bool


@dataclass(frozen=True)
class ResolvedDigest:
    """The outcome of a lookup: the digest of the tag's manifest or index."""

    image: str
    tag: str
    digest: str
    media_type: str | None


def _normalise_host(authority: str) -> str:
    """Map the Docker Hub aliases to one host; leave anything else alone."""
    return HUB_API_HOST if authority.lower() in HUB_ALIASES else authority


def is_loopback_host(host: str) -> bool:
    """Return True for exactly ``localhost``, an address in ``127.0.0.0/8`` or ``::1``."""
    bare = host.strip("[]").lower()
    if bare == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(bare)
    except ValueError:
        return False
    return addr == ipaddress.IPv6Address("::1") if addr.version == 6 else addr.is_loopback


def split_ref(ref: str) -> tuple[str, str]:
    """Split ``[host[:port]/]repo[:tag][@digest]`` into ``(image, tag)``; the tag defaults to latest."""
    name = ref.partition("@")[0]
    head, sep, tag = name.rpartition(":")
    return (name, "latest") if not sep or "/" in tag else (head, tag)


def parse_image_ref(image: str) -> ImageRef:
    """Split ``[host[:port]/]path`` (tag/digest excluded) into an ``ImageRef``."""
    name = image.strip()
    if not name or any(c.isspace() for c in name) or "://" in name:
        raise RegistryError("protocol", f"invalid image reference {image!r}")
    first, sep, rest = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        authority, repository = first, rest
    else:
        authority, repository = HUB_API_HOST, name
    host, _, port_text = authority.rpartition(":") if ":" in authority else (authority, "", "")
    if port_text and not (port_text.isdigit() and 0 < int(port_text) < 65536):
        raise RegistryError("protocol", f"invalid registry port in {image!r}")
    host = _normalise_host(host)
    if host == HUB_API_HOST and "/" not in repository:
        repository = f"library/{repository}"
    if not repository:
        raise RegistryError("protocol", f"invalid image reference {image!r}")
    return ImageRef(host, repository, int(port_text) if port_text else None)


@dataclass(frozen=True)
class Response:
    """One HTTP response; header names are lower-cased. Redirects are not followed."""

    status: int
    headers: Mapping[str, str]
    body: bytes = b""


class Transport(Protocol):
    """Sends one request to an already validated address and never follows redirects."""

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        *,
        address: str,
        max_body: int,
        timeout: float,
    ) -> Response:
        """Connect to ``address`` (SNI/Host from ``url``) and read at most ``max_body`` bytes."""
        ...


Resolver = Callable[[str, int], list[str]]


def system_resolver(host: str, port: int) -> list[str]:
    """Resolve ``host`` once through the system resolver."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a fixed IP while keeping SNI, certificate checks and Host on the name."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._address = address

    def connect(self) -> None:
        """Open the socket to the pinned address, then TLS against the hostname."""
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)  # type: ignore[attr-defined]


class HttpsTransport:
    """The real transport (``http.client`` over a pinned, verified TLS connection)."""

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        *,
        address: str,
        max_body: int,
        timeout: float,
    ) -> Response:
        """Send one request and read at most ``max_body`` bytes (plus a truncation guard)."""
        parts = urlsplit(url)
        conn: http.client.HTTPConnection
        if parts.scheme == "http":  # only reached for a loopback registry (validated by the client)
            conn = http.client.HTTPConnection(address, parts.port or 80, timeout=timeout)
            headers = {**headers, "Host": parts.netloc}
        else:
            conn = _PinnedHTTPS(parts.hostname or "", parts.port or 443, address, timeout)
        try:
            target = urlunsplit(("", "", parts.path or "/", parts.query, ""))
            conn.request(method, target, headers=dict(headers))
            resp = conn.getresponse()
            body = resp.read(max_body + 1) if method != "HEAD" else b""
            return Response(resp.status, {k.lower(): v for k, v in resp.getheaders()}, body)
        finally:
            conn.close()


def _address_refused(text: str, allow_local: bool = False) -> bool:
    try:
        addr = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if allow_local and (addr.is_loopback or addr.is_private) and not addr.is_link_local:
        return False
    return (
        not addr.is_global
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
    )


def _basic(username: str, secret: Secret) -> str:
    raw = f"{username}:{secret.reveal()}".encode()
    return base64.b64encode(raw).decode("ascii")


def _entry_key(entry: RegistryEntry) -> str:
    return _normalise_host(entry.host.strip())


def credentials_for(
    settings: Settings, store: SecretStore, authority: str
) -> tuple[str, Secret] | None:
    """Return ``(username, secret)`` for an exactly matching registry entry, else ``None``."""
    wanted = _normalise_host(authority)
    for entry in settings.registries.entries:
        if _entry_key(entry) == wanted:
            try:
                return entry.username, store.get(entry.secret)
            except SecretNotFound:
                raise RegistryError(
                    "auth", f"registry secret {entry.secret} is not set"
                ) from None
    return None


def _parse_challenge(header: str) -> tuple[str, dict[str, str]]:
    scheme, _, rest = header.strip().partition(" ")
    return scheme.lower(), dict(_CHALLENGE_PARAM_RE.findall(rest))


class RegistryClient:
    """Resolves ``image:tag`` to a manifest digest with a registry v2 ``HEAD``."""

    def __init__(
        self,
        settings: Settings | Callable[[], Settings],
        store: SecretStore,
        *,
        transport: Transport | None = None,
        resolver: Resolver = system_resolver,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings_source = settings
        self._store = store
        self._transport = transport or HttpsTransport()
        self._resolver = resolver
        self._clock = clock
        self._tokens: dict[tuple[str, str, str], tuple[str, float]] = {}
        self._deadline = 0.0
        self._timeout = REQUEST_TIMEOUT
        self._loopback = False
        self._auth: dict[str, str] = {}

    @property
    def _settings(self) -> Settings:
        """The settings now: a callable source is read at use time, so a later save is seen."""
        src = self._settings_source
        return src() if callable(src) else src

    def _start(self, image: str, tag: str, total: float, per_request: float):
        """Parse the ref, reset the per-lookup state and return ``(ref, url, accept)``."""
        ref = parse_image_ref(image)
        if not tag or "/" in tag or any(c.isspace() for c in tag):
            raise RegistryError("protocol", "invalid tag")
        self._deadline = self._clock() + total
        self._timeout = per_request
        self._loopback = is_loopback_host(ref.host)
        self._auth = {}
        scheme = "http" if self._loopback else "https"
        url = f"{scheme}://{ref.authority}/v2/{ref.repository}/manifests/{tag}"
        return ref, url, {"Accept": ", ".join(MANIFEST_TYPES)}

    @staticmethod
    def _checked(digest: str, media: str | None) -> str:
        if media is not None and media not in MANIFEST_TYPES:
            raise RegistryError("protocol", f"unsupported manifest type {media}")
        if not _DIGEST_RE.match(digest):
            raise RegistryError("protocol", "registry returned a malformed digest")
        return digest

    def head_manifest(self, ref: str) -> HeadResult:
        """``HEAD`` the manifest of ``repo[:tag]`` once (never a ``GET``) and return its digest.

        Raises ``RegistryError`` (``error_class`` auth, not_found, rate_limited, network or
        bad_response); a reply without a valid ``Docker-Content-Digest`` is ``bad_response``.
        """
        image, tag = split_ref(ref)
        parsed, url, accept = self._start(image, tag, HEAD_TOTAL_TIMEOUT, HEAD_CONNECT_TIMEOUT)
        resp = self._head_with_auth(parsed, url, accept)
        digest = resp.headers.get("docker-content-digest")
        if digest is None:
            raise RegistryError("protocol", "registry returned no digest", status=resp.status)
        media = resp.headers.get("content-type", "").split(";")[0].strip() or None
        return HeadResult(self._checked(digest, media), media)

    def resolve(self, image: str, tag: str) -> ResolvedDigest:
        """Return the digest (the index digest for multi-arch images) of ``image:tag``."""
        ref, url, accept = self._start(image, tag, LOOKUP_TIMEOUT, REQUEST_TIMEOUT)
        resp = self._head_with_auth(ref, url, accept)
        digest = resp.headers.get("docker-content-digest")
        media = resp.headers.get("content-type", "").split(";")[0].strip() or None
        if digest is None:
            resp = self._send(
                "GET", url, {**accept, **self._auth_header(ref, resp)}, MAX_MANIFEST_BYTES
            )
            self._raise_for_status(resp)
            if len(resp.body) > MAX_MANIFEST_BYTES:
                raise RegistryError("protocol", "manifest is larger than 4 MiB")
            digest = "sha256:" + hashlib.sha256(resp.body).hexdigest()
            media = resp.headers.get("content-type", "").split(";")[0].strip() or None
            if media is None:
                raise RegistryError("protocol", "manifest response has no content type")
        return ResolvedDigest(image, tag, self._checked(digest, media), media)

    def list_tags(self, repo: str, *, max_pages: int = MAX_TAG_PAGES, page_size: int = 1000) -> TagList:
        """List the tags of ``repo`` (``[host/]path``) with ``GET /v2/<repo>/tags/list``.

        Follows the ``Link: <...>; rel="next"`` header for at most ``max_pages`` pages; a next
        link to another origin is refused. Raises ``RegistryError`` like ``head_manifest``.
        """
        ref = parse_image_ref(repo)
        self._deadline = self._clock() + LIST_TIMEOUT
        self._timeout = REQUEST_TIMEOUT
        self._loopback = is_loopback_host(ref.host)
        self._auth = {}
        scheme = "http" if self._loopback else "https"
        first = f"{scheme}://{ref.authority}/v2/{ref.repository}/tags/list?n={int(page_size)}"
        url: str | None = first
        tags: list[str] = []
        for _ in range(max(max_pages, 1)):
            resp = self._send("GET", url, {"Accept": "application/json", **self._auth}, MAX_MANIFEST_BYTES)
            if resp.status == 401:
                header = self._auth_header(ref, resp)
                resp = self._send("GET", url, {"Accept": "application/json", **header}, MAX_MANIFEST_BYTES)
            self._raise_for_status(resp)
            if len(resp.body) > MAX_MANIFEST_BYTES:
                raise RegistryError("protocol", "tag list is larger than 4 MiB")
            try:
                found = json.loads(resp.body).get("tags") or []
            except (ValueError, AttributeError):
                raise RegistryError("protocol", "registry returned an invalid tag list") from None
            if not isinstance(found, list):
                raise RegistryError("protocol", "registry returned an invalid tag list")
            tags.extend(t for t in found if isinstance(t, str))
            url = self._next_page(url, resp)
            if url is None:
                return TagList(tags, False)
        return TagList(tags, True)

    def _next_page(self, current: str, resp: Response) -> str | None:
        """Return the ``rel="next"`` URL of ``resp`` resolved against ``current``; refuse another origin."""
        match = _LINK_NEXT_RE.search(resp.headers.get("link", ""))
        if not match:
            return None
        nxt = urljoin(current, match.group(1))
        if self._origin(nxt) != self._origin(current):
            raise RegistryError("refused", "tag list continues on another host")
        return nxt

    # -- auth ---------------------------------------------------------------

    def _head_with_auth(self, ref: ImageRef, url: str, accept: dict[str, str]) -> Response:
        resp = self._send("HEAD", url, accept, MAX_ERROR_BYTES)
        if resp.status == 401:
            header = self._auth_header(ref, resp)
            resp = self._send("HEAD", url, {**accept, **header}, MAX_ERROR_BYTES)
        self._raise_for_status(resp)
        return resp

    def _auth_header(self, ref: ImageRef, resp: Response) -> dict[str, str]:
        """Return the Authorization header answering ``resp``'s challenge (cached for the GET fallback)."""
        if resp.status != 401:
            return self._auth
        scheme, params = _parse_challenge(resp.headers.get("www-authenticate", ""))
        creds = self._credentials(ref)
        if scheme == "basic":
            if creds is None:
                raise RegistryError("auth", f"registry {ref.authority} requires credentials")
            self._auth = {"Authorization": "Basic " + _basic(*creds)}
        elif scheme == "bearer" and params.get("realm"):
            token = self._bearer_token(ref, params, creds)
            self._auth = {"Authorization": f"Bearer {token}"}
        else:
            raise RegistryError("protocol", "unsupported authentication challenge")
        return self._auth

    def _credentials(self, ref: ImageRef) -> tuple[str, Secret] | None:
        """Credentials for ``ref``; never for a loopback registry (plain HTTP), which logs a warning."""
        if not self._loopback:
            return credentials_for(self._settings, self._store, ref.authority)
        wanted = _normalise_host(ref.authority)
        if any(_entry_key(e) == wanted for e in self._settings.registries.entries):
            log.warning("ignoring registry credentials for loopback host %s (plain HTTP)", ref.host)
        return None

    def _bearer_token(
        self, ref: ImageRef, params: Mapping[str, str], creds: tuple[str, Secret] | None
    ) -> str:
        realm = params["realm"]
        service = params.get("service", "")
        scope = f"repository:{ref.repository}:pull"
        key = (realm, service, scope)
        cached = self._tokens.get(key)
        if cached and cached[1] > self._clock():
            return cached[0]
        query = {"scope": scope}
        if service:
            query["service"] = service
        parts = urlsplit(realm)
        pairs = parse_qsl(parts.query) + list(query.items())
        token_url = urlunsplit(parts._replace(query=urlencode(pairs)))
        headers = {"Authorization": "Basic " + _basic(*creds)} if creds else {}
        resp = self._send("GET", token_url, headers, MAX_MANIFEST_BYTES)
        self._raise_for_status(resp, token=True)
        try:
            data = json.loads(resp.body)
            token = data.get("token") or data.get("access_token")
            ttl = int(data.get("expires_in") or 60)
        except (ValueError, AttributeError, TypeError):
            raise RegistryError("protocol", "token endpoint returned an invalid response") from None
        if not isinstance(token, str) or not token:
            raise RegistryError("auth", "token endpoint did not return a token")
        redaction.register_secret_value(token)
        self._tokens[key] = (token, self._clock() + max(ttl - 10, 0))
        return token

    # -- transport ----------------------------------------------------------

    def _raise_for_status(self, resp: Response, *, token: bool = False) -> None:
        status = resp.status
        if 200 <= status < 300:
            return
        if status == 429:
            try:
                retry = int(resp.headers.get("retry-after", ""))
            except ValueError:
                retry = None
            raise RegistryError("rate_limited", "registry rate limit reached", retry, status)
        if status in (401, 403):
            raise RegistryError("auth", "registry denied access", status=status)
        if status == 404:
            raise RegistryError("not_found", "image or tag not found", status=status)
        kind = "network" if status >= 500 else "protocol"
        raise RegistryError(kind, f"registry answered HTTP {status}", status=status)

    def _send(self, method: str, url: str, headers: Mapping[str, str], max_body: int) -> Response:
        """One request, following at most ``MAX_REDIRECTS`` redirects and validating every hop.

        A host can answer with several addresses and one of them can be unreachable (a guest with an IPv6
        address but no working egress is common), so the request goes to the first one and falls through to
        the next on a connection failure. A TLS failure falls through too: every attempt still
        verifies the certificate for the host name, and nothing is sent before the handshake. An HTTP answer,
        any status, never falls through.
        """
        headers = dict(headers)
        origin = self._origin(url)
        for hop in range(MAX_REDIRECTS + 1):
            addresses = self._validated_addresses(url)
            resp: Response | None = None
            failures: list[str] = []  # exception names only: a kept exception would pin its socket
            for address in addresses:
                remaining = self._deadline - self._clock()
                if remaining <= 0:
                    if failures:
                        break
                    raise RegistryError("network", "registry lookup timed out")
                try:
                    resp = self._transport.request(
                        method,
                        url,
                        headers,
                        address=address,
                        max_body=max_body,
                        timeout=min(self._timeout, remaining),
                    )
                except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                    failures.append(type(exc).__name__)
                    continue
                break
            if resp is None:
                tried = f"{len(failures)} of {len(addresses)} addresses"
                raise RegistryError("network", f"registry unreachable ({failures[0]}; {tried} tried)") from None
            location = resp.headers.get("location")
            if resp.status not in (301, 302, 303, 307, 308) or not location:
                return resp
            if hop == MAX_REDIRECTS:
                raise RegistryError("refused", "too many redirects")
            url = urljoin(url, location)
            if self._origin(url) != origin:
                headers.pop("Authorization", None)
                origin = self._origin(url)
        raise RegistryError("refused", "too many redirects")  # pragma: no cover

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        parts = urlsplit(url)
        default = 80 if parts.scheme == "http" else 443
        return parts.scheme, (parts.hostname or "").lower(), parts.port or default

    def _validated_addresses(self, url: str) -> list[str]:
        """Return the resolver's addresses for ``url`` (families alternating from IPv4), refusing any bad one.

        IPv4 goes first because a host with a working IPv4 route and a broken IPv6 one is common; the families
        then alternate, so dead IPv4 addresses cannot use up the lookup's time before IPv6 is tried. A
        single-family host loses nothing.
        """
        parts = urlsplit(url)
        local = self._loopback and parts.scheme == "http" and is_loopback_host(parts.hostname or "")
        if (parts.scheme != "https" and not local) or not parts.hostname:
            raise RegistryError("refused", "only https registry URLs are allowed")
        port = parts.port or (80 if parts.scheme == "http" else 443)
        try:
            addresses = self._resolver(parts.hostname, port)
        except OSError:
            raise RegistryError("network", f"cannot resolve {parts.hostname}") from None
        if not addresses:
            raise RegistryError("network", f"cannot resolve {parts.hostname}")
        if any(_address_refused(a, self._loopback) for a in addresses):
            raise RegistryError("refused", f"{parts.hostname} resolves to a refused address")
        v4, v6 = [a for a in addresses if ":" not in a], [a for a in addresses if ":" in a]
        return [a for pair in zip_longest(v4, v6) for a in pair if a is not None]


def _config_bytes(settings: Settings, store: SecretStore) -> bytes:
    auths: dict[str, dict[str, str]] = {}
    for entry in settings.registries.entries:
        host = _entry_key(entry)
        creds = credentials_for(settings, store, host)
        assert creds is not None
        auth = _basic(*creds)
        redaction.register_secret_value(auth)
        auths[HUB_CONFIG_KEY if host == HUB_API_HOST else host] = {"auth": auth}
    return (json.dumps({"auths": auths}, indent=2, sort_keys=True) + "\n").encode()


def write_docker_config(settings: Settings, store: SecretStore, paths: StatePaths) -> bool:
    """Write ``docker-config/config.json`` (0600); return ``False`` if nothing changed."""
    data = _config_bytes(settings, store)
    directory = paths.docker_config
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / "config.json"
    try:
        if target.read_bytes() == data:
            return False
    except FileNotFoundError:
        pass
    atomic_write(target, data, 0o600)
    return True
