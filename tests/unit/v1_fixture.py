"""A synthetic v0.1.5 install, built at test time. No real host, path, key or app data.

Every secret-bearing place holds a distinct ``CANARY-<n>-<uuid4>`` so a test can prove it never leaks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from argon2 import PasswordHasher

from stackhull.apps.registry import Registry
from stackhull.docker.controller import ImageSummary
from stackhull.docker.fake import FakeDocker, throwaway_bundle
from stackhull.migrate.v1_reader import HostEnv

PROJECT = {"com.docker.compose.project": "cognitivesystems"}
V4, V6 = "172.30.0.0/24", "2001:db8:30::/80"
UPDATE_UNIT = "[Service]\nExecStart={py} -m cognitivesystems update --state {state} --trigger scheduled\n"


class Canaries:
    """Hands out distinct canary strings and remembers them."""

    def __init__(self) -> None:
        self.all: list[str] = []

    def __call__(self, label: str = "") -> str:
        value = f"CANARY-{len(self.all) + 1}-{uuid.uuid4()}"
        self.all.append(value)
        return value


def registry_without(app_id: str) -> Registry:
    """The bundled registry minus one app: a recognised v1 container whose manifest is missing (every v1 name is mapped now)."""
    reg = Registry.load()
    reg._apps.pop(app_id)
    return reg


@dataclass
class V1Fixture:
    root: Path
    home: Path
    state_path: Path
    config_root: Path
    data_root: Path
    docker: FakeDocker
    env: HostEnv
    canaries: Canaries
    outputs: dict[str, tuple[int, str]] = field(default_factory=dict)
    state: dict[str, Any] = field(default_factory=dict)
    ran: list[list[str]] = field(default_factory=list)
    drift: dict[str, Any] = field(default_factory=dict)  # add_drift's handles (no values but the canaries)

    def rewrite_state(self) -> None:
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")

    def fake_run(self) -> Callable[..., tuple[int, str] | None]:
        def run(argv: list[str], **_: Any) -> tuple[int, str] | None:
            self.ran.append(list(argv))
            return self.outputs.get(" ".join(argv))

        return run


def _mounts(*pairs: tuple[Path, str]) -> list[dict[str, str]]:
    return [
        {"Type": "bind", "Source": str(s), "Destination": d, "RW": True}
        for s, d in pairs
    ]


def add_app(fx: V1Fixture, name: str, *, ip: str | None = None, port: int | None = None,
            mounts: tuple[tuple[Path, str], ...] = (), project: bool = True,
            digest: bool = True, status: str = "running", labels: dict[str, str] | None = None,
            env: tuple[str, ...] = (), dotenv: str = "", service: dict[str, Any] | None = None,
            workdir: Path | None = None) -> None:  # fmt: skip
    """Add one v1-shaped container (and its image) to the fixture's fake daemon.

    In the v1 project it also writes the ``.env`` and the compose file its labels point at:
    ``dotenv`` appends lines to the ``.env``, ``service`` merges keys into the compose service, ``env``
    is the container's inspect env and ``workdir`` replaces ``<root>/install/<name>``.
    """
    image = f"example.com/{name.lower()}:1"
    labels = dict(labels or {})
    if project:
        wd = workdir or fx.root / "install" / name
        wd.mkdir(parents=True, exist_ok=True)
        (wd / ".env").write_text(
            f"PUID=1000\nTOKEN_{name.upper()}={fx.canaries()}\n{dotenv}", encoding="utf-8"
        )
        spec = {"container_name": name, "image": image, "env_file": [".env"], **(service or {})}
        (wd / "docker-compose.yml").write_text(yaml.safe_dump({"services": {name: spec}}, sort_keys=False), encoding="utf-8")
        labels |= {
            "com.docker.compose.project.working_dir": str(wd),
            "com.docker.compose.project.config_files": str(wd / "docker-compose.yml"),
        }
    extra: dict[str, Any] = {"Mounts": _mounts(*mounts),
                             "HostConfig": {"PortBindings": {}, "NetworkMode": "cognitivesystems"}}  # fmt: skip
    if port:
        extra["HostConfig"]["PortBindings"] = {
            f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
        }
    fx.docker.add_container(
        name,
        image=image,
        labels=labels,
        project="cognitivesystems" if project else None,
        status=status,
        env=env,
        networks=["cognitivesystems"] if project else (),
        inspect_extra=extra,
    )
    if ip and project:
        fx.docker.containers[name].networks["cognitivesystems"]["IPAMConfig"] = {
            "IPv4Address": ip
        }
    sha = "sha256:" + (name.lower().encode().hex() * 8)[:64]
    fx.docker.add_image(image, ImageSummary(
        "sha256:" + "ab" * 32, (image,), (f"example.com/{name.lower()}@{sha}",) if digest else (),
        "amd64",
    ))  # fmt: skip


def acme_file(
    path: Path, canaries: Canaries, *, staging: bool = False, days: int = 90
) -> None:
    """Write an ``acme.json`` with a throwaway cert; ``key`` and ``Account`` hold canaries."""
    crt, _ = throwaway_bundle(
        ["example.com", "*.example.com"], staging=staging, days=days
    )
    doc = {"le": {
        "Account": {"Email": "ops@example.com", "PrivateKey": canaries(), "Registration": {"body": canaries()}},
        "Certificates": [{
            "domain": {"main": "example.com", "sans": ["*.example.com"]},
            "certificate": base64.b64encode(crt).decode(), "key": canaries(),
        }],
    }}  # fmt: skip
    path.write_text(json.dumps(doc), encoding="utf-8")


def build_v1(tmp_path: Path, *, schema: int = 7, containers: bool = True, extras: bool = False,
             drift: bool = False) -> V1Fixture:  # fmt: skip
    """Build the whole synthetic install under ``tmp_path`` and return handles to it (``drift``: see ``add_drift``)."""
    root = tmp_path / "v1"
    home = root / "home"
    state_dir = home / "cognitivesystems" / "state"
    config_root, storage = root / "config", root / "storage"
    data_root = storage / "data"
    for d in (state_dir, config_root, data_root / "torrents", data_root / "media"):
        d.mkdir(parents=True, exist_ok=True)
    can = Canaries()
    state: dict[str, Any] = {
        "schema_version": schema, "mode": "homeserver", "domain": "example.com", "wildcard": True,
        "host_network_ipv4": "192.168.1.10", "host_network_ipv6": "2001:db8::10",
        "puid": 1000, "pgid": 1000, "installed": {"Sonarr": {"image": can()}, "Traefik": {}},
        "site": {
            "paths": {"state_root": str(state_dir), "install_root": str(root / "install"),
                      "config_root": str(config_root), "storage_root": str(storage),
                      "docker_config": str(root / "dockercfg.json")},
            "network": {"subnet_v4": V4, "subnet_v6": V6, "enable_ipv6": True,
                        "trusted_proxy_cidrs": [V4, V6]},
            "dashboard": {"bind": "127.0.0.1", "port": 8800},
            "profile": "homeserver", "timezone": "UTC",
        },
        "registries": {"registry.example.com": {"user": can()}},
        "update_scheduler": {"cadence": "daily", "token": can()},
        "cf_dns_token": can(), "passwords": {"container_service": can(), "svc": {"private/sonarr": can()}},
        "api_keys": {"crossseed": can()},
        "service_config": {"sonarr": {"apikey": can()}},
        "image_registry_credentials": {"registry.example.com": {"password": can()}},
        "dashboard": {"password_hash": can()}, "admin_user": {"password": can()},
    }  # fmt: skip
    (root / "dockercfg.json").write_text(
        json.dumps({"auths": {"registry.example.com": {"auth": can()}}}),
        encoding="utf-8",
    )
    docker = FakeDocker()
    docker.add_network("cognitivesystems", subnets=[V4, V6], enable_ipv6=True)
    fx = V1Fixture(
        root,
        home,
        state_dir / "state.json",
        config_root,
        data_root,
        docker,
        HostEnv(),
        can,
        state=state,
    )
    fx.rewrite_state()
    (config_root / "Traefik").mkdir()
    acme_file(config_root / "Traefik" / "lets_encrypt_ssl.json", can)
    if containers:
        _populate(fx)
        if extras:
            add_extras(fx)
        if drift:
            add_drift(fx)
    fx.outputs.update({
        "systemctl cat cognitivesystems-update.service": (0, UPDATE_UNIT.format(py="/nonexistent/py", state=fx.state_path)),
    })  # fmt: skip
    fx.env = HostEnv(run=fx.fake_run(), proc=root / "proc", home=home, docker_config=root / "dockercfg.json",
                     which=lambda _: None, bin_dirs=(root / "bin",), manager_dirs=((root / "mgr").as_posix(),))  # fmt: skip
    return fx


def _populate(fx: V1Fixture) -> None:
    c = fx.config_root
    for n in ("Sonarr", "Qbittorrent", "Paperless", "Heimdall"):
        (c / n).mkdir(exist_ok=True)
    add_app(
        fx,
        "Traefik",
        port=443,
        mounts=((c / "Traefik" / "lets_encrypt_ssl.json", "/lets_encrypt_ssl.json"),),
    )
    add_app(
        fx,
        "Sonarr",
        ip="172.30.0.20",
        mounts=((c / "Sonarr", "/config"), (fx.data_root, "/data")),
    )
    add_app(
        fx,
        "Qbittorrent",
        mounts=((c / "Qbittorrent", "/config"), (fx.data_root, "/data")),
    )
    add_app(
        fx,
        "Paperless_webserver",
        mounts=((c / "Paperless", "/usr/src/paperless/data"),),
    )
    add_app(fx, "Paperless_tika", digest=False)
    add_app(fx, "Heimdall", status="exited", mounts=((c / "Heimdall", "/config"),))
    add_app(fx, "Rarrnomore")
    add_app(fx, "Redis")
    add_app(fx, "Traefik_cert_dumper")
    add_app(fx, "SomethingElse")
    add_app(fx, "ForeignApp", project=False)


def qbit_conf(password: str, save: str = "/data/torrents") -> str:
    """A ``qBittorrent.conf`` whose WebUI password hash matches ``password`` (PBKDF2-SHA512, 100000)."""
    salt = hashlib.sha256(password.encode()).digest()[:16]
    h = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 100_000)
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return (
        f'[Preferences]\nWebUI\\Password_PBKDF2="@ByteArray({b64(salt)}:{b64(h)})"\n'
        f"[BitTorrent]\nSession\\DefaultSavePath={save}\nSession\\TempPath=/data/torrents/tmp\n"
    )


def make_db(path: Path, statements: list[tuple[str, tuple]]) -> None:
    """Create a SQLite file from the given statements (one commit)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    for sql, args in statements:
        conn.execute(sql, args)
    conn.commit()
    conn.close()


def _arr_db(path: Path, qbit_pw: str) -> None:
    client = json.dumps({"host": "qbittorrent", "port": 8080, "password": qbit_pw})
    hook = json.dumps({"url": "http://rarrnomore:8080/hook"})
    plex = json.dumps({"host": "plex", "port": 32400})
    make_db(path, [
        ("CREATE TABLE DownloadClients (Name TEXT, Implementation TEXT, Settings TEXT)", ()),
        ("CREATE TABLE Notifications (Name TEXT, Implementation TEXT, Settings TEXT)", ()),
        ("CREATE TABLE RootFolders (Path TEXT)", ()),
        ("INSERT INTO DownloadClients VALUES ('qBittorrent', 'QBittorrent', ?)", (client,)),
        ("INSERT INTO Notifications VALUES ('Webhook - Rarrnomore', 'Webhook', ?)", (hook,)),
        ("INSERT INTO Notifications VALUES ('Plex', 'PlexServer', ?)", (plex,)),
        ("INSERT INTO RootFolders VALUES ('/data/media/tv')", ()),
        ("INSERT INTO RootFolders VALUES ('/homeserver/data/media/tv')", ()),
    ])  # fmt: skip


def add_extras(fx: V1Fixture) -> None:
    """Add the apps whose config files hold a key, each key a canary."""
    c, can = fx.config_root, fx.canaries
    fx.pw = can()  # the qbit password: also the plaintext candidate in crossseed and sonarr
    names = ("sonarr", "radarr", "prowlarr", "bazarr", "jackett", "tautulli", "crossseed",
             "plex", "autobrr", "seerr")  # fmt: skip
    fx.keys = k = {n: can() for n in names}
    (c / "Sonarr" / "config.xml").write_text(f"<Config><ApiKey>{k['sonarr']}</ApiKey></Config>", encoding="utf-8")
    _arr_db(c / "Sonarr" / "sonarr.db", fx.pw)
    (c / "Qbittorrent" / "qBittorrent").mkdir(parents=True, exist_ok=True)
    (c / "Qbittorrent" / "qBittorrent" / "qBittorrent.conf").write_text(qbit_conf(fx.pw), encoding="utf-8")
    for n in ("Radarr", "Prowlarr", "Bazarr", "Jackett", "Tautulli", "CrossSeed", "Plex", "Autobrr",
              "Seerr", "AdGuard"):  # fmt: skip
        (c / n).mkdir(exist_ok=True)
        add_app(fx, n, mounts=((c / n, "/config"), (fx.data_root, "/data")))
    for n in ("Radarr", "Prowlarr"):
        (c / n / "config.xml").write_text(f"<Config><ApiKey>{k[n.lower()]}</ApiKey></Config>", encoding="utf-8")
    (c / "Bazarr" / "config").mkdir()
    (c / "Bazarr" / "config" / "config.yaml").write_text(
        f"auth:\n  apikey: {k['bazarr']}\nsonarr:\n  ip: sonarr\n  port: 8989\n"
        "general:\n  path_mappings:\n  - [/tv, /data/media/tv]\n  path_mappings_movie: []\n",
        encoding="utf-8",
    )
    (c / "Jackett" / "ServerConfig.json").write_text(json.dumps({"APIKey": k["jackett"]}), encoding="utf-8")
    (c / "Tautulli" / "config.ini").write_text(f"[General]\napi_key = {k['tautulli']}\n", encoding="utf-8")
    (c / "CrossSeed" / "config.js").write_text(
        "// comment\nmodule.exports = {\n"
        f'  apiKey: "{k["crossseed"]}",\n  torrentClients: ["qbittorrent:http://user:{fx.pw}@qbittorrent:8080"],\n'
        '  dataDirs: ["/data/torrents"],\n  linkDirs: ["/data/torrents/cross"],\n  outputDir: "/data/torrents/out",\n};\n',
        encoding="utf-8",
    )
    (c / "Plex" / "Preferences.xml").write_text(f'<Preferences PlexOnlineToken="{k["plex"]}"/>', encoding="utf-8")
    make_db(c / "Autobrr" / "autobrr.db", [
        ("CREATE TABLE api_key (name TEXT, key TEXT)", ()),
        ("INSERT INTO api_key VALUES ('Stackhull', ?)", (k["autobrr"],)),
    ])  # fmt: skip
    (c / "Seerr" / "settings.json").write_text(json.dumps({"main": {"apiKey": k["seerr"]}}), encoding="utf-8")
    (c / "AdGuard" / "AdGuardHome.yaml").write_text("http:\n  address: 127.0.0.1:3000\n", encoding="utf-8")


WATCHTOWER = {"com.centurylinklabs.watchtower.enable": "true"}
_FAST_ARGON2 = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # a test hash, not a policy


def add_drift(fx: V1Fixture) -> None:
    """Make the live install differ from what v1 would render; every value is a canary.

    Watchtower labels and ``AUTO_UPDATE_MODE`` on several apps, a certdumper with ``labels: []``,
    a Traefik htpasswd with another salt, a Vaultwarden whose live ``.env`` and inspect env carry an
    ``ADMIN_TOKEN`` hash that state does not hold (only the shared default), an unused
    ``docker-compose.master.yml`` in a managed dir and a byparr-style legacy dir no container uses.
    """
    install = fx.root / "install"
    for name in ("Sonarr", "Qbittorrent", "Heimdall"):
        c = fx.docker.containers[name]
        c.labels |= WATCHTOWER
        c.env.append("AUTO_UPDATE_MODE=watchtower")
        with (install / name / ".env").open("a", encoding="utf-8") as fh:
            fh.write("AUTO_UPDATE_MODE=watchtower\n")
    dumper = install / "Traefik_cert_dumper" / "docker-compose.yml"
    doc = yaml.safe_load(dumper.read_text(encoding="utf-8"))
    doc["services"]["Traefik_cert_dumper"]["labels"] = []
    dumper.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    (fx.config_root / "Traefik" / "htpasswd").write_text(
        f"admin:$apr1${fx.canaries()[:8]}${fx.canaries()}\n", encoding="utf-8"
    )
    vw = fx.config_root / "VaultWarden" / "data"  # v1 casing; the new dir is <config_root>/Vaultwarden
    vw.mkdir(parents=True)
    token = _FAST_ARGON2.hash(fx.state["passwords"]["container_service"])
    fx.canaries.all.append(token)
    add_app(fx, "Vaultwarden", mounts=((vw, "/data"),), env=(f"ADMIN_TOKEN={token}",),
            dotenv=f"ADMIN_TOKEN='{token.replace('$', '$$')}'\n")  # fmt: skip
    (install / "Sonarr" / "docker-compose.master.yml").write_text(
        "services:\n  Sonarr:\n    image: example.com/sonarr:0\n", encoding="utf-8"
    )
    legacy = install / "byparr"
    legacy.mkdir()
    (legacy / "docker-compose.yml").write_text(
        "services:\n  byparr:\n    image: example.com/byparr:0\n", encoding="utf-8"
    )
    fx.drift = {"admin_token_hash": token, "vaultwarden_env": install / "Vaultwarden" / ".env",
                "legacy": legacy, "unused": install / "Sonarr" / "docker-compose.master.yml"}  # fmt: skip


def set_units(fx: V1Fixture, units: dict[str, tuple[str, str]]) -> None:
    """Fake the ``cognitivesystems*`` systemd units: name -> (ActiveState, UnitFileState)."""
    lines = "".join(f"{n} loaded {a} dead x\n" for n, (a, _) in units.items())
    fx.outputs["systemctl list-units --all --plain --no-legend cognitivesystems*"] = (0, lines)
    fx.outputs["systemctl list-timers --all --plain --no-legend cognitivesystems*"] = (0, "")
    for name, (active, enabled) in units.items():
        fx.outputs[f"systemctl show {name} --property=ActiveState,UnitFileState"] = (
            0, f"ActiveState={active}\nUnitFileState={enabled}\n",
        )


MOUNTINFO_ROOT = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"


def add_mountinfo(fx: V1Fixture, *mounts: tuple[str, str, str]) -> str:
    """Write a synthetic ``proc/self/mountinfo``: ``/`` on ext4 plus ``(mount_point, fstype, source)`` rows."""
    rows = "".join(f"{40 + i} 22 0:{50 + i} / {mp} rw shared:{3 + i} - {fs} {src} rw\n"
                   for i, (mp, fs, src) in enumerate(mounts))  # fmt: skip
    path = fx.root / "proc" / "self" / "mountinfo"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(MOUNTINFO_ROOT + rows, encoding="utf-8")
    return MOUNTINFO_ROOT + rows


def set_guards(fx: V1Fixture, guards: dict[str, str]) -> None:
    """Fake foreign guard units' ``ActiveState``: name -> state."""
    for name, state in guards.items():
        fx.outputs[f"systemctl show {name} --property=ActiveState"] = (0, f"ActiveState={state}\n")
