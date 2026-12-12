# Why StackHull

There are many ways to run self-hosted apps on a Linux host. StackHull is opinionated about one
job: **be the manager of every app on one host** — install it, wire it to the apps it works with,
publish it behind one login, back it up, and update it with a way back.

This page places it next to the other families of tools. The short version: if you want a
dashboard that runs containers, a generic Docker UI, or a deploy platform for code you write
yourself, those tools exist and are good. StackHull's difference is the wiring and the lifecycle
that a generic container UI leaves to you.

## How the families differ

| | StackHull | App-store dashboards (CasaOS, Cosmos, Runtipi) | Container UIs (Portainer, Dockge) | YunoHost | swizzin |
|---|---|---|---|---|---|
| What it is | A manager for all apps on one host | A dashboard with an app store over Docker | A UI for Docker and Compose | A Debian-based distribution for self-hosted web apps | A set of install scripts for media apps, with a light panel |
| Host | Your existing Linux host, unchanged | Your host, with its own layers on top | Your host, unchanged | Its own Debian install | Debian or Ubuntu, media-server focused |
| App catalog | 49 bundled apps in ten stacks, plus packs for private apps | Community app stores | None: you bring Compose or an image | Large catalogue of packaged web apps | The classic media stack (Arr, torrents, media servers) |
| Wires apps to each other | Yes, from a capability vocabulary: torrent client, Arr, indexer, media server, mail, webhook sink | Mostly left to you | No | Partly (reverse proxy and SSO yes; app-to-app no) | Partly, by script |
| Edge, certificates, one login | Built in: Traefik, Let's Encrypt HTTP-01 or Cloudflare DNS-01 wildcards, panel SSO in front of apps | Usually a bundled reverse proxy; SSO by app or by add-on | No | Built in: nginx, Let's Encrypt, LDAP SSO | nginx + per-app auth, no unified SSO |
| Updates | Digest-pinned, inside a window you choose, gated on the app's own health check, with rollback | App-store updates, mostly without health gating | Whatever the image tag gives you | Package updates | Scripts and manual steps |
| Backups of app data | Built in, encrypted at rest by default, restore without the app working | Varies by app store | Volumes only | App data covers config; broader backup is yours | You script it |
| Per-app VPN, GPU, static addressing | Built in, per app | Rarely | Through Compose | No | VPN through a script |
| Panel and CLI | Same reach: every panel action has a `cs` verb | Panel only | Panel plus `docker` | Panel and CLI | Panel and shell |
| Multi-host / clustering | No, by design | No | Swarm and Kubernetes in the paid tiers | No | No |
| Rootless Docker | No | Varies | Yes | Not applicable | Not applicable |
| Builds your own code | No: it runs published images | No | No | No | No |
| Licence | MIT | Mostly open source | Open core | AGPL | GPL |

*Feature claims about other projects are as of December 2026 and deliberately coarse; each project
moves, so check its current documentation before deciding.*

## Where StackHull is different, in practice

- **The wiring is the product.** A generic container UI can show you a stack that runs; it cannot
  know that Sonarr needs an indexer, that the download client needs an account in the Arr apps,
  and that the media server needs a library path shared with both. StackHull's app manifests
  declare those relationships, and the manager applies them on install, on update, on switch and
  after a restore.
- **Updates are a lifecycle, not a button.** An update offer carries the current and target tag,
  the bump class, whether it stays inside the app's tested ceiling, and the upstream release notes.
  Applying it runs inside the window you set, pulls by digest, waits for the app's own health
  check, and rolls back if the check fails. App generations — a storage format that only moves
  forward — are their own manual, one-way upgrade with a seven-day rollback window.
- **One host is the unit of design.** No cluster, no control plane, no agent on other machines.
  That is why the installer can check the host before it changes a thing, why the database is a
  single SQLite file, and why every operation is reversible with a snapshot.
- **The operator keeps the command line.** `cs` is not a wrapper over the panel RPC with half the
  verbs: the panel and the CLI call the same API, and the host-direct verbs (`setup`, `serve`,
  `doctor`, `migrate`, `adopt`, `uninstall`, `self-update`) work with the service stopped.
- **Nothing leaves the host.** No telemetry, no account, no hosted control plane. The apps are
  pulled from their own registries by digest; the manager updates itself from PyPI, signed and
  verified.

## What it looks like

The installed apps, by stack, with their health and any pending update:

![The installed-apps page: apps grouped by stack, each with its state, and an update available on one](assets/screenshots/apps-light.png)

An update offer shows the current and target tag, the bump class, the tested ceiling and a link to the
upstream release notes:

![The Updates page: pinned apps with current to target tag, bump class and release notes](assets/screenshots/update-diff-dark.png)

Doctor runs the same checks as `cs doctor` and prints the command that resolves a warning next to it:

![The Doctor page: host and install checks, with one warning and the command that resolves it](assets/screenshots/doctor-light.png)

## What StackHull deliberately does not do

- **It is not a distribution.** It installs onto the Linux host you already run and does not take
  over the OS or its package manager.
- **It is not multi-host.** It manages one host well rather than many hosts thinly.
- **It is not rootless.** Docker runs rootful; the manager runs as root, because deploying,
  binding ports and writing app config need it. That is stated plainly in
  [Security](security.md), with the trust model that follows from it.
- **It does not build your code.** It runs published images. If you need to build and deploy your
  own applications, a deploy platform is the better tool.
- **It has no paid tier, account or hosted service.** MIT, and everything runs on your host.

## When another tool is the better answer

- You want a generic Docker control panel and manage your own Compose files: Portainer or Dockge.
- You want to build and deploy your own apps: a self-hosted PaaS.
- You want a distribution that packages hundreds of web apps with its own SSO: YunoHost.
- You want the classic media-server script experience on Debian without a manager: swizzin — which
  is also, honestly, where this project started.
- You need many hosts or Kubernetes: neither of these; use an orchestrator.
