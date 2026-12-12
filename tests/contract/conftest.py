"""Fixtures for the contract tests: the bundled pilot apps in a real runtime, talking to in-process fakes."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

HERE = Path(__file__).parent
for extra in (HERE, HERE.parent / "unit"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from _lifecycle_helpers import make_runtime  # noqa: E402
from _links_helpers import healthy, install  # noqa: E402
from fakes.adguard import FakeAdGuard  # noqa: E402
from fakes.audiobookshelf import FakeAudiobookshelf  # noqa: E402
from fakes.autobrr import FakeAutobrr, build_db  # noqa: E402
from fakes.jellyfin import FakeJellyfin  # noqa: E402
from fakes.kuma import FakeKuma  # noqa: E402
from fakes.qbittorrent import FakeQbit  # noqa: E402
from fakes.maintainerr import FakeMaintainerr  # noqa: E402
from fakes.plex import FakePlex  # noqa: E402
from fakes.profilarr import FakeProfilarr  # noqa: E402
from fakes.seerr import FakeSeerr  # noqa: E402
from fakes.stash import FakeStash  # noqa: E402
from fakes.sabnzbd import FakeSab  # noqa: E402
from fakes.servarr import (  # noqa: E402
    QBIT_MOVIES_SCHEMA, QBIT_MUSIC_SCHEMA, QBIT_SCHEMA, SAB_MOVIES_SCHEMA, SAB_MUSIC_SCHEMA, SAB_SCHEMA, FakeProwlarr, FakeServarr, Net,
)

from stackhull.docker.controller import MANAGED_LABEL  # noqa: E402
from stackhull.lifecycle import hookctx  # noqa: E402
from stackhull.links import reconcile  # noqa: E402
from stackhull.render.compose import config_dir as real_config_dir  # noqa: E402

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def config_dirs(rt, cfg):
    """``dir_of(app)``: the real config dir of ``app`` under ``cfg`` (an app with no config mount gets ``cfg/<id>``)."""
    return lambda app: Path(real_config_dir(rt.registry.get(app), str(cfg)) or cfg / app)


def patch_config_dir(monkeypatch, cfg):
    """Hooks see the real ``ctx.paths.config_dir``: ``<cfg>/<Name>[/<subpath>]``, the first config mount's source.

    A path given to ``ctx.files``/``wait_for_config`` is relative to that mount's target; a fake
    that ignored the subpath let seerr, stash and tautulli pass with paths that do not exist on a real host.
    """
    monkeypatch.setattr(hookctx, "render_config_dir", lambda m, root, opts: real_config_dir(m, str(cfg), opts))


@pytest.fixture
def pilot(state_dir, tmp_path, monkeypatch):
    """``pilot(*apps)`` -> a runtime with the bundled apps installed and the fakes plugged in."""
    boxes = []

    def build(*apps):
        rt = make_runtime(state_dir, BUNDLED)
        cfg = tmp_path / "cfg"
        patch_config_dir(monkeypatch, cfg)
        dir_of = config_dirs(rt, cfg)
        if "crossseed" in apps or "sabnzbd" in apps:  # a real data root: cross-seeds/, the host path of usenet/
            (tmp_path / "data" / "cross-seeds").mkdir(parents=True, exist_ok=True)
            paths = rt.settings.paths.model_copy(update={"data_root": str(tmp_path / "data")})
            rt.settings = rt.settings.model_copy(update={"paths": paths})
        for app in apps:
            install(rt, app)
            dir_of(app).mkdir(parents=True, exist_ok=True)
            rt.docker.add_container(f"cs-{app}", project=f"cs-{app}", service="main", labels={MANAGED_LABEL: "true"})
        key = lambda a, n: rt.secrets.get(f"{a}.{n}").reveal()  # noqa: E731
        sab = FakeSab(key("sabnzbd", "api_key"), ("admin", key("sabnzbd", "ui_password"))) if "sabnzbd" in apps else None
        qb = FakeQbit((key("qbittorrent", "webui_username"), key("qbittorrent", "webui_password"))) \
            if "qbittorrent" in apps else None
        sonarr = FakeServarr("/api/v3", key("sonarr", "api_key"), "downloadclient", QBIT_SCHEMA + SAB_SCHEMA,
                             validate=lambda e: validate_client(e, qb, sab, rt)) if "sonarr" in apps else None
        prowlarr = FakeProwlarr(key("prowlarr", "api_key")) if "prowlarr" in apps else None
        movies = {a: FakeServarr("/api/v3", key(a, "api_key"), "downloadclient", QBIT_MOVIES_SCHEMA + SAB_MOVIES_SCHEMA,
                                 validate=lambda e: validate_client(e, qb, sab, rt)) for a in ("radarr", "whisparr") if a in apps}
        lidarr = FakeServarr("/api/v1", key("lidarr", "api_key"), "downloadclient", QBIT_MUSIC_SCHEMA + SAB_MUSIC_SCHEMA,
                             validate=lambda e: validate_client(e, qb, sab, rt)) if "lidarr" in apps else None
        if lidarr:
            lidarr.roots, lidarr.root_required = [], ("name", "defaultQualityProfileId", "defaultMetadataProfileId")
        profilarr = FakeProfilarr(key("profilarr", "api_key")) if "profilarr" in apps else None
        plex = FakePlex(key("plex", "token")) if "plex" in apps else None
        jellyfin = FakeJellyfin() if "jellyfin" in apps else None
        seerr = FakeSeerr(key("seerr", "api_key")) if "seerr" in apps else None
        stash = FakeStash(dir_of("stash") / "config.yml", configured=True) if "stash" in apps else None
        maintainerr = FakeMaintainerr() if "maintainerr" in apps else None
        ab = FakeAutobrr(build_db(dir_of("autobrr") / "autobrr.db")) if "autobrr" in apps else None
        kuma = FakeKuma() if "uptime-kuma" in apps else None
        abs_ = FakeAudiobookshelf() if "audiobookshelf" in apps else None
        hosts = {k: v for k, v in dict(autobrr=ab, qbittorrent=qb, sabnzbd=sab, sonarr=sonarr, prowlarr=prowlarr, profilarr=profilarr,
                                       plex=plex, jellyfin=jellyfin, seerr=seerr, stash=stash, maintainerr=maintainerr,
                                       lidarr=lidarr, **{"uptime-kuma": kuma, "audiobookshelf": abs_}, **movies).items() if v}  # fmt: skip
        net = Net(**hosts)
        monkeypatch.setattr(hookctx, "_transport", net.transport)
        monkeypatch.setattr(hookctx, "_bridge", lambda _rt, app_id, port: (lambda: f"http://{app_id}"))
        healthy(monkeypatch, reconcile)
        boxes.append(rt)
        return SimpleNamespace(rt=rt, qb=qb, sab=sab, sonarr=sonarr, prowlarr=prowlarr, profilarr=profilarr, cfg=cfg, dir=dir_of,
                               key=key, plex=plex, jellyfin=jellyfin, seerr=seerr, stash=stash, maintainerr=maintainerr, ab=ab,
                               kuma=kuma, audiobookshelf=abs_, radarr=movies.get("radarr"), whisparr=movies.get("whisparr"), lidarr=lidarr)  # fmt: skip

    yield build
    for rt in boxes:
        rt.db.close()


@pytest.fixture
def infra(state_dir, tmp_path, monkeypatch):
    """``infra(*apps)`` -> a runtime with the bundled apps installed and a FakeAdGuard behind ``adguard``."""
    boxes = []

    def build(*apps, domain="example.com"):
        rt = make_runtime(state_dir, BUNDLED)
        edge = rt.settings.edge.model_copy(update={"domain": domain or None})
        rt.settings = rt.settings.model_copy(update={"edge": edge})
        cfg = tmp_path / "cfg"
        patch_config_dir(monkeypatch, cfg)
        dir_of = config_dirs(rt, cfg)
        for app in apps:
            install(rt, app)
            dir_of(app).mkdir(parents=True, exist_ok=True)
        agh = FakeAdGuard()
        net = Net(adguard=agh)
        monkeypatch.setattr(hookctx, "_transport", net.transport)
        monkeypatch.setattr(hookctx, "_bridge", lambda _rt, app_id, port: (lambda: f"http://{app_id}"))
        boxes.append(rt)
        return SimpleNamespace(rt=rt, cfg=cfg, dir=dir_of, adguard=agh, key=lambda a, n: rt.secrets.get(f"{a}.{n}").reveal())

    yield build
    for rt in boxes:
        rt.db.close()


def validate_qbit(entry, qb, rt):
    """Sonarr's own connection test: the credentials must log in and the category must exist."""
    f = {x["name"]: x["value"] for x in entry["fields"]}
    if qb and (f["username"], f["password"]) != tuple(qb.creds):
        return "Authentication failed"
    cat = next(v for k, v in f.items() if k.endswith("Category") and "Imported" not in k)
    if qb and cat not in qb.categories:
        return "Category does not exist"
    return None


def validate_sab(entry, sab):
    """Sonarr's own test of a SABnzbd client (modelled): the API key must be SABnzbd's and the category must exist there."""
    f = {x["name"]: x["value"] for x in entry["fields"]}
    if sab and f["apiKey"] != sab.key:
        return "API Key Incorrect"
    cat = next(v for k, v in f.items() if k.endswith("Category") and "Imported" not in k)
    if sab and cat not in sab.categories:
        return "Category does not exist"
    return None


def validate_client(entry, qb, sab, rt):
    """The connection test of whichever client the entry is."""
    return validate_sab(entry, sab) if entry.get("implementation") == "Sabnzbd" else validate_qbit(entry, qb, rt)
