<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AutomationNexus/StackHull/main/docs/assets/lockup-dark.png">
    <img alt="StackHull" src="https://raw.githubusercontent.com/AutomationNexus/StackHull/main/docs/assets/lockup-light.png" height="48">
  </picture>
</p>

# StackHull

[![CI](https://github.com/AutomationNexus/StackHull/actions/workflows/ci.yml/badge.svg)](https://github.com/AutomationNexus/StackHull/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/stackhull)](https://pypi.org/project/stackhull/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776ab)](https://github.com/AutomationNexus/StackHull/blob/main/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-0e7490.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-automationnexus.github.io-157a8e)](https://automationnexus.github.io/StackHull/)

> **v1 operators: migrate, do not upgrade in place.** v1 is the `cognitivesystems` package
> (0.1.x); StackHull is a different PyPI package (`stackhull`), installed into its own venv by
> `install.sh`, so the two never replace each other. Follow the migration guide
> (`docs/migration-from-v1.md`) to adopt a running v1 host in place and move its apps with
> `cs migrate`.
>
> The old `cognitivesystems` PyPI project (the v1 0.1.x line) is superseded by StackHull and has
> been retired; its releases are no longer available from PyPI. If you run v1, keep the wheel you
> already have if you may need to reinstall it; StackHull's `cs`, run from a v1
> venv, refuses every verb except `--version`, `doctor` and `migrate --dry-run` and prints the
> recovery.
>
> **CognitiveSystems 1.x operators: adopt, do not reinstall.** A host running CognitiveSystems
> 1.9.1 or newer moves over in place with `cs adopt` after `install.sh --no-start` — same data,
> same containers, same port, with a snapshot and a byte-for-byte rollback. See
> `docs/adopting-from-cognitivesystems.md`.

StackHull installs and runs self-hosted apps on one Linux host with Docker, in the spirit of
swizzin: pick an app, it is deployed, wired to the apps it works with, published behind one login,
kept up to date and backed up. Everything is managed from a web panel or the `cs` command line.

- **An app store** of bundled apps in ten app stacks (Arr automation, media servers, downloads,
  mail, files, network, remote access, security, management and Observe: metrics, logs, dashboards
  and push notifications), plus custom apps of your own.
- **Links:** installed apps are configured to talk to each other (API keys, download clients,
  indexers) and kept that way.
- **A built-in Traefik edge** with Let's Encrypt certificates (HTTP-01 or Cloudflare DNS-01,
  wildcards) and one panel login (SSO) in front of the apps you publish.
- **App updates with rollback**, by image digest, inside an update window; the manager updates
  itself the same way.
- **Backups** of the manager and every app's config, encrypted at rest by default.
- **Networking:** a Docker network per stack plus a core bridge, static addresses, host ports,
  extra networks, temporary app-to-app grants, a VPN tunnel per app or shared, and GPU access
  per app.
- **Notifications** to ntfy, Discord, Telegram or SMTP.

## Supported hosts

- Linux with **systemd**, on **amd64 or arm64**, run as **root**.
- **Docker Engine 28.0 or newer** (rootful) with the **Compose plugin 2.33 or newer**. Rootless
  Docker, Docker Desktop and Podman are not supported.
- cgroup v2 recommended. For IPv6 NAT (the default), Docker's `ip6tables` must be on.
- No Python on the host is needed: the installer brings its own.

`install.sh` checks all of this before it changes anything, and `cs doctor` keeps checking it.

## Install

Fetch `install.sh` at a **release tag**, read it, then run it. Never fetch it from a branch head.

```
curl -fsSL "https://raw.githubusercontent.com/AutomationNexus/StackHull/v<X.Y.Z>/install.sh" -o install.sh
less install.sh
sudo bash install.sh
```

The installer checks the host, installs a pinned `uv` and Python into `/opt/stackhull`,
installs this package from PyPI hash-pinned into its own venv, writes the systemd unit
`stackhull.service`, starts it and prints a **setup token**. Running it again repairs the
install. Useful flags: `--version X.Y.Z`, `--port N` (default 8800), `--wheel FILE` and
`--offline` for a host without internet access.

## First login

1. The panel listens on `127.0.0.1:8800`. From another machine, tunnel to it:
   `ssh -L 8800:127.0.0.1:8800 root@<host>`, then open `http://127.0.0.1:8800/`.
2. Enter the setup token (valid 24 hours, single use; `cs setup --issue-token` prints a new one)
   and create the admin account.
3. The setup wizard walks through the paths, the network, the domain and certificates (staging
   first), and the first apps.
4. Enrol the second factor (Settings, Auth) before you publish the panel on a domain.

## How the apps are wired together

Installing an app never means copying API keys between web UIs. Each app's manifest declares what
it **provides** and what it **consumes** in a small capability vocabulary — torrent client, Arr
(TV / movies / adult), indexer manager, media server, Cloudflare solver, webhook sink, mail server
— and a reconciler creates the real objects inside the apps: Prowlarr application entries and
indexer proxies, Arr download clients and Plex notifications, Bazarr's and Crossseed's config
blocks, Seerr's Arr settings with a quality profile and root folder, qBittorrent's webhook sink,
and more.

```mermaid
graph LR
  SON[sonarr] -->|download client| QBT[qbittorrent]
  RAD[radarr] -->|download client| QBT
  WHI[whisparr] -->|download client| QBT
  PRW[prowlarr] -->|application, full sync| SON
  PRW -->|application, full sync| RAD
  PRW -->|indexer proxy| SOL[flaresolverr / byparr]
  CSD[crossseed] -->|config.js block| QBT
  CSD -->|config.js block| SON
  QBT -->|webhook sink| CSD
  UPL -->|connection settings| QBT
  SON -->|notification| PLEX[plex]
  RAD -->|notification| PLEX
  BAZ[bazarr] -->|arr blocks| SON
  BAZ -->|arr blocks| RAD
  SEE[seerr] -->|arr settings| SON
  SEE -->|arr settings| RAD
  TAU[tautulli] -->|PMS block| PLEX
  PRO[profilarr] -->|arr instance| SON
  AUT[autobrr] -->|clients, connections| QBT
  SNA[snappymail] -->|domain file| STW[stalwart]
```

That is the spine. The **full map** — every link including Maintainerr, Jackett, Whisparr and the
checklist-gated ones, the object each writes, when each re-syncs, and what happens when something
is missing — is in [docs/capabilities.md](docs/capabilities.md#3-app-to-app-wiring).

The rules that keep this safe to live with:

- Entries StackHull creates are named `<Provider> (CS)` and tracked by id, so a rename is repaired and a
  deleted entry is re-created (with an activity row).
- **Operator entries are never touched.** An equivalent hand-made entry is reported as "exists
  unmanaged" with a **Take over** action, never duplicated; a single-slot conflict is reported, not
  overwritten.
- A sync is idempotent: a run with nothing to change writes nothing, and an app configured through
  a file restarts only after a sync that changed it.
- Links re-sync on install, remove, update or rollback, restore, key rotation, a health pass, a
  checklist tick, a domain change, nightly at 03:20, and on demand with `cs links sync [<app>]`.
- If a provider is not installed there is simply no link and nothing to repair; installing it
  later creates and applies the link automatically.
- Each link has a mode you set (`auto`, `manual`, `off`) and a status the reconciler sets (`ok`,
  `pending`, `checklist`, `error`, `conflict`, `exists unmanaged`, `inactive`), visible in the
  panel's Connections tab and in `cs links list`.

## Getting help

- `cs doctor` (or the panel's Doctor page) runs every host, network, storage and app check and
  prints a fix for each problem.
- `cs --help` and `cs <verb> --help` describe every command.
- The repository's `docs/` directory has the guides: install, capabilities (what is automated on a
  fresh deployment), apps, app packs, networking, storage, certificates, updates and backups,
  security, troubleshooting, the CLI reference, the migration from v1, the adoption from
  CognitiveSystems 1.x and the release notes.

## Uninstall

`sudo cs uninstall` removes the program and keeps your state, app config, app data and running apps.
`--purge-state` and `--purge-apps` remove more, each after a typed confirmation phrase. Your
`config_root` and `data_root` are never deleted.
