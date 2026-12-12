# What StackHull manages

StackHull is not a bundle of pre-wired containers. It is a **manager** for all the
apps on one host: you install an app, and it is rendered, started, health-checked,
wired to the other installed apps, published on a domain, given a certificate, sampled, backed up
and kept up to date. This page is the end-to-end view of what is automatic and what is not. The
focused references are [apps.md](apps.md), [networking.md](networking.md),
[certificates.md](certificates.md), [storage.md](storage.md),
[updates-and-backups.md](updates-and-backups.md) and the operator guides in `operator/`.

The design rule underneath everything on this page: **the manager does the wiring**. The operator
never copies an API key from one app into another.

## 1. What a fresh deployment does

`install.sh` creates a dedicated venv, installs the package and starts `cs serve` as a systemd
service. The setup wizard then records the paths (config and data roots), the network, the domain,
certificates (staging first) and the first apps. From the first `cs install <app>` onward, every
install and every redeploy runs the same pipeline:

1. **Preflight** — host, kernel-module and network checks for what this app needs.
2. **Plan** — the install plan, and a check for apps that conflict with a switch group.
3. **One-shot inputs** — the Plex claim token is used for the first start and then deleted.
4. **Record** — the app is recorded with its options; its update policy default is applied.
5. **Secrets** — generated now, into the secret store (§4).
6. **Mounts and addresses** — required mounts are prepared; a static address and ports are
   allocated.
7. **Render** — image references are resolved to digests, the compose project `cs-<app>` is
   rendered, config directories and binds are created.
8. **VPN** — if the app joins the shared tunnel, it is reconciled onto it before it starts.
9. **Pre-install hook** — anything the app needs before its first start (config preseeds).
10. **Pull and up** — images by digest, then the containers.
11. **Placement** — network namespace and sidecar placement are fixed after start.
12. **Health gate** — StackHull waits for the app's own health probe. Nothing else proceeds until it is
    green: no link is applied, no certificate is attached, to an unhealthy app.
13. **Harvest** — keys the app generated itself are read back and stored (§4).
14. **Post-install and configure** — first-run setup, the admin login seed, the arr root folder,
    the download categories.
15. **Edge** — a route on the domain with a login gate is queued and applied.
16. **Links** — every link to and from this app is reconciled (§3). A link failure never fails the
    install; it is recorded on the link and retried.
17. **Certificate** — the site certificate is attached where the app serves TLS itself.

The same sequence re-runs on a redeploy, an update, a settings change that needs it, or a restore.
Every step is idempotent: a second run with nothing changed writes nothing and restarts nothing.
A step that fails fails the job with a reason, and the app does not become healthy.

## 2. The apps

Fifty app manifests ship inside the package — forty-nine installable apps plus Traefik,
which is the built-in edge and is never installed or removed by hand. A new app or a changed
manifest arrives with a StackHull release; an operator-defined app is added through the
`custom` overlay (`cs custom`).

Every installable app belongs to one of ten **app stacks**: a set of apps that StackHull links to each
other (see [apps.md](apps.md)). They are listed here in the order the panel shows them. Traefik
is the built-in edge and sits outside every stack.

| App stack | Apps |
|---|---|
| Arr automation | bazarr, jackett, lidarr, maintainerr, profilarr, prowlarr, radarr, seerr, sonarr, whisparr |
| Media servers | audiobookshelf, jellyfin, plex, stash, tautulli, threadfin, wizarr |
| Downloads | autobrr, byparr, cleanuparr, crossseed, flaresolverr, qbittorrent, sabnzbd, trawl |
| Mail | snappymail, stalwart |
| Files and documents | immich, paperless, sftpgo |
| Network | adguard, better-ccflare, wg-easy |
| Remote access | betterdesk, chrome, cortendesk, firefox, rustdesk |
| Security | vaultwarden |
| Management | code-server, heimdall, homepage, portainer |
| Observe | alloy, grafana, loki, ntfy, prometheus, uptime-kuma |
| (none: the built-in edge) | traefik |

An app manifest (`app.yml`) declares its containers and sidecars, its typed settings (each
rendered to environment variables), the secrets it needs, the capabilities it provides and
consumes, its routes, its certificate needs and its manual checklist items. Everything below is
driven by that declaration, not by per-app code paths.

**Switch groups.** Some apps occupy one slot at a time. `betterdesk`, `cortendesk` and `rustdesk`
share the exclusive `remote-desktop` group; `flaresolverr` and `byparr` share the non-exclusive
`cf-solver` group. `cs switch` moves an install from one member to another, carrying what must
survive (for the desktop servers, the server key pair) and dropping what must not (the device
list, console accounts). A switch is reversible until its expiry window closes, after which
`cs switch finalize` retires the old configuration.

## 3. App-to-app wiring

This is the largest single feature. Each manifest declares what it **provides** and what it
**consumes**, in a small capability vocabulary; a reconciler computes the desired links from the
installed set, and each consumer's `link_<capability>` hook writes the corresponding object inside
the real app.

| Capability | Provider data handed to consumers | Providers → consumers |
|---|---|---|
| `torrent-client` | qBittorrent URL, username, password | qbittorrent → sonarr, radarr, whisparr, lidarr, autobrr, cleanuparr, crossseed, homepage |
| `usenet-client` | SABnzbd URL and API key (no path: the consumers' `Sabnzbd` schema adds `/api`) | sabnzbd → sonarr, radarr, whisparr, lidarr, cleanuparr, homepage |
| `arr:tv` / `arr:movies` / `arr:adult` / `arr:music` | Servarr URL, API key, API version | sonarr / radarr / whisparr / lidarr → autobrr, bazarr, cleanuparr, crossseed, maintainerr, profilarr, prowlarr, seerr, homepage (`arr:adult` has no Homepage widget) |
| `indexer-manager` | Prowlarr URL, API key, indexer list | prowlarr → crossseed, homepage |
| `media-server` | Plex URL and token; Jellyfin URL and API key, sent as `Authorization: MediaBrowser Token="<key>"` | plex → lidarr, maintainerr, radarr, seerr, sonarr, tautulli, wizarr, homepage; jellyfin → homepage. The consumers that take one media server (Tautulli, Maintainerr, Seerr and Wizarr) `prefer: [plex]` and are Plex-only in code, so with Jellyfin they are pointed at it by hand; the Arrs (sonarr, radarr, lidarr) take `media-server` as `many` with no `prefer` and their hook skips the Plex notification when the provider is not Plex; Homepage takes both (one widget per stored key) |
| `media-stats` | Tautulli URL and API key (no path: the key is the `apikey` query parameter) | tautulli → maintainerr |
| `cf-solver` | A FlareSolverr-compatible endpoint URL | flaresolverr, byparr → jackett, prowlarr |
| `webhook-sink` | A URL and path for "torrent finished" events, with its key | crossseed → qbittorrent |
| `mail-server` | Stalwart IMAP/SMTP on the bridge | stalwart → snappymail |
| `metrics` | A Prometheus metrics endpoint: URL and path, with a credential (a basic login, a bearer token or a header of its own) only if the provider has one | alloy, lidarr, loki, ntfy, prowlarr, qbittorrent, radarr, sabnzbd, sonarr, traefik, uptime-kuma → prometheus |
| `metrics-store` | A Prometheus-compatible query API URL | prometheus → grafana, homepage |
| `log-store` | A Loki push and query API URL and path (Loki, the Observe app stack's log store) | loki → alloy, grafana |
| `alert-sink` | An HTTP endpoint that takes alert notifications (ntfy): URL and path, and the Bearer token if the provider has one | ntfy → grafana |

**Homepage is a consumer of almost all of these**: it reads each linked provider's URL and, where the
provider has one, its key, and renders one widget per provider inside its start page. It writes nothing into the
provider, so installing Homepage and a provider is enough; a plain tile appears while the provider's key is not
stored yet. The keys sit server-side in Homepage's config file and never reach the browser (see
[apps.md](apps.md) and [security](security.md) §8).

Traefik, the built-in edge, provides `metrics` itself: its own Prometheus endpoint at
`http://traefik:8082/metrics`, with no key. It sits on an internal port that is never published on the
host, and Traefik answers it only to loopback, the core network's gateways (the host's own health probe) and the `cs-observe` subnets (Prometheus), so an app on a stack net cannot read it. Uptime Kuma provides `metrics` with a key: Prometheus sends it as the
password of a basic login, from a credential file, never from the scrape file. Sonarr, Radarr, Lidarr, Prowlarr,
SABnzbd and qBittorrent provide `metrics` through a small `exporter` sidecar (`<app>-exporter`): it sits on the StackHull
network, where it reaches the app by `<app>:<web port>` (through the VPN's alias when the app is routed), and on
`cs-observe`, where Prometheus reaches it, but never in the app's VPN namespace. It publishes no port and gets no
route (see [apps.md](apps.md#observe-metrics-logs-and-dashboards)).

### The map

Arrows point from the **consumer** to the **provider**, and the label is what StackHull writes inside the
consumer. A solid arrow is an `auto` link; a dashed arrow waits on a checklist step (§11).

```mermaid
graph LR
  SON[sonarr] -->|download client, tv-sonarr| QBT[qbittorrent]
  RAD[radarr] -->|download client, radarr| QBT
  WHI[whisparr] -->|download client, whisparr| QBT
  LID[lidarr] -->|download client, lidarr| QBT
  SON -->|download client, tv-sonarr| SAB[sabnzbd]
  RAD -->|download client, radarr| SAB
  WHI -->|download client, whisparr| SAB
  LID -->|download client, lidarr| SAB
  SON -->|notification, update library| PLEX[plex]
  RAD -->|notification, update library| PLEX
  LID -->|notification, update library| PLEX
  PRW[prowlarr] -->|application, full sync| SON
  PRW -->|application, full sync| RAD
  PRW -->|application, full sync| WHI
  PRW -->|application, full sync| LID
  PRW -->|indexer proxy, tag cs-cf| SOL[flaresolverr / byparr]
  JAC[jackett] -->|solver URL| SOL
  CSD[crossseed] -->|managed config.js: torrentClients| QBT
  CSD -->|managed config.js: sonarr, torznab| SON
  CSD -->|managed config.js: radarr, torznab| RAD
  CSD -->|managed config.js: torznab list| PRW
  QBT -->|webhook sink files, AutoRun| CSD
  BAZ[bazarr] -->|sonarr / radarr blocks, then restart| SON
  BAZ -->|sonarr / radarr blocks| RAD
  SEE[seerr] -.->|checklist, then arr settings: quality profile, root| SON
  SEE -.->|arr settings: quality profile, root folder| RAD
  SEE -.->|checklist: first sign-in, choose the server| PLEX
  WIZ[wizarr] -.->|checklist: Plex setup| PLEX
  TAU[tautulli] -->|PMS block in config.ini| PLEX
  MAI[maintainerr] -->|settings API| PLEX
  MAI -->|settings API| SON
  MAI -->|settings API| RAD
  PRO[profilarr] -->|arr instance| SON
  PRO -->|arr instance| RAD
  AUT[autobrr] -->|download clients, connections| QBT
  AUT -->|download clients, connections| SON
  AUT -->|download clients, connections| RAD
  AUT -->|download clients, connections| WHI
  SNA[snappymail] -->|domain file: IMAP 143, SMTP 587| STW[stalwart]
  PMT[prometheus] -->|scrape file, one per provider| TRA[traefik]
  PMT -->|scrape file| LOK[loki]
  PMT -->|scrape file| ALY[alloy]
  PMT -->|scrape file| NTF[ntfy]
  PMT -.->|scrape file and credential file, checklist: save the API key| KUM[uptime-kuma]
  PMT -->|scrape file, one per exporter sidecar| EXP[sonarr, radarr, lidarr, prowlarr, sabnzbd, qbittorrent]
  GRF[grafana] -->|datasource, default| PMT
  GRF -->|datasource| LOK
  GRF -->|contact point ntfy| NTF
  ALY -->|config.alloy: push URL| LOK
```

Threadfin has no link: adding it as a Plex DVR tuner is a checklist item. Apps outside this graph
(AdGuard, the desktop servers, paperless, portainer and the rest) neither provide nor consume a
capability.

What each link actually creates:

| Consumer ← provider | Object created |
|---|---|
| Sonarr / Radarr / Whisparr / Lidarr ← qBittorrent | Download client, with the app's category (`tv-sonarr`, `radarr`, `whisparr`, `lidarr`) |
| Sonarr / Radarr / Whisparr / Lidarr ← SABnzbd | Download client (implementation `Sabnzbd`), with the app's category |
| Sonarr / Radarr / Lidarr ← Plex | Notification that triggers a library update |
| Prowlarr ← Sonarr / Radarr / Whisparr / Lidarr | Application entry, full sync |
| Prowlarr ← FlareSolverr / Byparr | Indexer proxy, tagged `cs-cf` |
| Crossseed ← qBittorrent / arrs / Prowlarr | The managed block of `config.js`; its Torznab list is rebuilt from Prowlarr's enabled torrent indexers |
| qBittorrent ← Crossseed | Webhook script and environment file, and AutoRun enabled |
| Bazarr ← Sonarr / Radarr | `config.yaml` blocks, then a restart |
| Seerr ← Sonarr / Radarr | Settings entry with the arr's first quality profile and root folder |
| Profilarr ← Sonarr / Radarr | An Arr instance created as `admin` |
| Autobrr ← qBittorrent / arrs | Download clients and connections |
| Cleanuparr ← qBittorrent / SABnzbd / arrs | The qBittorrent and SABnzbd download clients and the Arr instances, with every cleaning rule off and dry run on |
| Tautulli ← Plex | `config.ini` server block |
| Maintainerr ← Plex / Sonarr / Radarr | Its settings API |
| Jackett ← FlareSolverr / Byparr | Solver URL (single slot) |
| Snappymail ← Stalwart | A domain file with IMAP/SMTP on the bridge |
| Prometheus ← any `metrics` provider | One scrape file per provider (Traefik, Loki, Alloy, ntfy, Uptime Kuma, and the six exporter sidecars of the Arrs, SABnzbd and qBittorrent); a provider with a credential also gets `scrape/<app>.cred`, and until you save the credential its link is a checklist step; a restart reads them |
| Grafana ← Prometheus / Loki | A provisioned datasource, read-only in the UI |
| Grafana ← ntfy | A provisioned contact point `ntfy` (webhook to the topic `cs-grafana`, Bearer token); never a notification policy, so choosing it as the default contact point stays a checklist step |
| Alloy ← Loki | `config.alloy` with the log pipeline pushing to Loki's push URL; unlinked, a comment only |

**Webhook sinks.** A `webhook-sink` provide declares a `webhook:` block: `fields` maps each form field to a
qBittorrent token (`$1`-`$9`) or a literal word, and `require` lists the tokens that must be non-empty before the
call is made. A sink without fields is a link error. A row in `sinks.json` that has no fields (written by an older
release) is kept but left out of the script until the sink's own link syncs and rewrites it. A webhook-sink link
being `ok` means the script and its files are written; it does not mean a call reached the sink. Delivery is
reported by the doctor check `apps.webhook_delivery`: the script records the time and curl's exit code of a failed
call in `webhook-delivery/<sink>.failed` under qBittorrent's config dir (never a key or URL) and removes it on the
next success; the check warns for a failure in the past seven days and for a row without fields.

**The safety rules that make this usable day to day:**

- **Managed entries are named `<Provider> (CS)`** and tracked by id. The operator can rename one;
  the next sync restores the name.
- **A managed entry is recognised by either of its display suffixes**, so an entry an earlier
  install of the product created is reused in place, never duplicated.
- **Operator entries are never touched.** If an entry the operator made already points at the
  provider, the link reports "exists unmanaged" and offers **Take over** instead of creating a
  duplicate.
- **Single-slot consumers** (Bazarr's Sonarr slot, Tautulli's Plex server, Jackett's solver) that
  point somewhere else are reported as a conflict, not overwritten.
- **A managed entry deleted inside the app is re-created** on the next sync and the activity log
  says so. Set the link to `manual` or `off` to stop that.
- Each link has a **mode** the operator sets (`auto`, `manual`, `off`) and a **status** the
  reconciler sets (`ok`, `pending`, `checklist`, `error`, `conflict`, `exists unmanaged`,
  `inactive`).
- **Health first.** A provider must pass its health gate before a link to it is applied. A failed
  link records the HTTP status and a hint, is retried on the next sync, and after three
  consecutive failures raises a notification.
- **A no-op sync writes nothing.** File-configured consumers (`crossseed`, `bazarr`, `jackett`,
  `tautulli`, `snappymail`) are restarted only after a sync that actually changed their file;
  API-configured consumers are never restarted by a link.

### When a link sync runs

A link is not a one-time install step; it is reconciled whenever its world changes:

| Trigger | What it does |
|---|---|
| An app is installed or removed | Links to and from it are created or removed |
| An app is updated, or an update is rolled back | Its links re-sync against the new version |
| An app is restored from backup | Its links re-sync |
| An app passes a health gate (start, restart, redeploy, VPN cascade) | Its links whose last error was "unhealthy" re-sync at once |
| An app is started, restarted or redeployed (a job that succeeds) | Its `auto` links, in both directions, re-sync once |
| Docker restarts an app after a crash (restart policy) | Its `auto` links re-sync once it is running and healthy, at most every 30 minutes |
| A key is rotated or re-harvested on either side | Every link using that secret re-syncs |
| A checklist item is ticked or cleared | That app's links re-sync at once |
| `edge.domain` changes and its edge apply succeeds | Every link re-syncs (a hook may read the domain) |
| Nightly, 03:20 | Every `auto` link re-syncs as drift repair |
| `cs links sync [<app>]`, or Re-sync / Sync all in the panel | Immediately |

Stopping an app does not re-sync its links: a sync of a stopped app would wait out the health probe and could
restart the consumer, undoing the stop. Its links are re-checked when it starts again.

### When something is missing

| Situation | What StackHull does |
|---|---|
| The provider is not installed | No link exists. The consumer runs unconfigured; nothing to undo. Installing the provider later creates and applies the link automatically. If the provider is removed (or switched away) while the consumer's unlink fails, the row is kept as "error" saying which entries stay in the consumer. A sync never clears it, and it joins the consumer to no provider network and never wins the provider slot: set the link to off (this retries the unlink and clears the error) or to manual |
| The provider is installed after the consumer | The link is created on that install and applied straight away |
| A managed entry was deleted inside the app | Re-created on the next sync, with an activity row saying it was deleted outside StackHull |
| The operator already made an equivalent entry by hand | Status "exists unmanaged"; StackHull offers **Take over**, never a duplicate |
| A single-slot consumer points at something else | Status "conflict"; nothing is overwritten until the operator chooses |
| Several providers of a single-slot capability are installed | The stored choice is kept, else the manifest's `prefer:` order, else the lowest id; the operator can change it in the Connections tab |
| The provider (or the consumer) is unhealthy | Status "error" naming the app and the HTTP status; retried on the next sync, and a notification after three consecutive failures |
| A link needs a manual step first | Status "checklist", with the step shown on the app's page; not a failure |
| A `need: required` provider is not installed | No link row exists and the consumer installs unlinked; `required` only affects start ordering — when the provider is installed, it starts before the consumer |
| The link is set to `manual` or `off` | Nothing is synced (manual keeps what exists); `off` deletes exactly the entries StackHull created |

The panel's Connections tab and `cs links list` show every row with its mode, status and last
error; `cs links sync [<app>]` reconciles now. `cs links sync` exits non-zero only when a link
needs attention (`error`, `conflict` or `exists unmanaged`) or when the sync job did not succeed
(failed or cancelled, whatever the link statuses are): a link that is ok or intended (`checklist`,
a `pending` deferral or one not attempted yet, `inactive`) does not fail it.

## 4. Credentials and keys

Every secret the apps need is generated or harvested, stored once and handed to the apps that
need it.

- **Preseed** — StackHull writes the value before the app's first start where the app supports it (the
  Servarr API keys, qBittorrent's WebUI credentials, crossseed's key, Profilarr's key, SABnzbd's
  API key and web login). SABnzbd owns its API key: a key the operator makes in its own Config
  page is adopted by the store at the next configure, and the next sync pushes it to the linked
  arrs: the arrs show a key masked, and the recorded rotation makes that sync force the secret
  fields.
- **Read back** — where the app generates its own (Bazarr, Jackett, Tautulli, Plex, Seerr,
  autobrr), StackHull starts it once and reads the value back read-only.
- **Adopt** — on migration, existing v1 keys are read from the app's own config and kept, so
  integrations the operator already had keep working.
- **Configure** — logins the app has no usable env var for are set through its own API or config
  file, and only while the app has no password yet, so an operator's own login is never replaced.

Stored secrets live one file per secret, mode 0600, with a value-free index. Hooks see only their
own secrets plus those of the providers they are linked to. `cs credentials list|verify|reveal|
rotate|reharvest|set` and the panel's Credentials page cover the lifecycle: **Rotate** generates a
new value, applies it, and re-syncs every link using it — a failed health gate restores the old
value. An app-generated key is rotated inside the app, then re-harvested. A daily check verifies
stored app logins and reports which ones no longer work.

## 5. Storage and the data tree

Everything the media apps need to hardlink lives under one bind mount, because Linux `link()`
fails across mount points: separate `torrents/` and `media/` mounts would silently turn every
hardlink import into a full copy.

```
<data_root>/                  mounted as one bind at /homeserver/data
  torrents/<category>/        qBittorrent save paths (tv-sonarr, radarr, …)
  media/<library>/            tvshows, movies, music, …
  usenet/complete/            SABnzbd's finished downloads (one folder per category)
  usenet/incomplete/          SABnzbd's in-progress downloads
  cross-seeds/                crossseed link directory
```

- **Ownership** — one media uid/gid for the whole tree, directories `0775`, files `0664`, so the
  arrs and the torrent client can share hardlinks. Images that cannot run as that user are listed
  in [apps.md](apps.md).
- **Categories and libraries** — adding a category in the panel creates the directory with the
  right owner and pushes it to qBittorrent; the arr download clients pick it up through their
  link. Existing categories are never renamed or edited.
- **Root folders** — a new Sonarr or Radarr with no root folder gets `/homeserver/data/media/…`
  from its configure hook. An arr that already has one is never touched.
- **Ownership repair** — a scheduled job checks and fixes the tree's ownership and reports on
  `cs doctor`.

## 6. Network, certificates and exposure

- **Stable names.** Each app gets the network alias `<id>` on the bridge, and links always write
  those aliases, never IPs. On a migrated host each v1 container name is kept as an extra alias,
  so URLs the operator typed by hand keep resolving.
- **The Observe network.** Loki, Prometheus and Alloy, which have no login, share a private
  `cs-observe` network with Grafana, ntfy, Uptime Kuma, Traefik and Homepage instead of sitting on the
  bridge every app shares. Each defaults to the domain behind the StackHull sign-in, or internal on request.
  A manifest says so with `link_networks: [observe]` and
  `on_default_network: false` on its main container, for a fixed list of bundled apps only; a
  `domain` exposure always keeps an app on the bridge, so Traefik reaches it. The six
  download-pipeline `exporter` sidecars (Sonarr, Radarr, Lidarr, Prowlarr, SABnzbd, qBittorrent) are
  members too: each sits on `cs-observe` (where Prometheus scrapes it) and on the StackHull network (where
  it reaches its app), and only that listed pair of app and sidecar may do so. StackHull creates and
  removes the network, and `cs doctor` checks it (see [networking.md](networking.md#the-observe-network)).
- **DNS.** StackHull reconciles a Cloudflare zone every six hours: the desired records are derived from
  the apps actually installed and the port forwards actually proven. Changes go through a plan the
  operator can review, and drift is reported by `cs doctor` and `cs dns status`. Manual records the
  operator owns are kept and recorded.
- **Certificates.** ACME through lego, HTTP-01 or DNS-01 (DNS-01 is required for a wildcard), with
  a staging mode for the wizard. A daily check renews anything inside 30 days; consumers are handed
  the new certificate and restarted only when it changed. Named certificates and per-app
  assignments are supported.
- **Edge.** Traefik is built in. An installed app gets a route on the domain with a login gate by
  default; the login mode (StackHull single sign-on, the app's own login, or open) is per app. External
  routes publish a non-StackHull service under the domain without a container, and can be imported and
  undone. With no domain yet, a new install of an app that allows a LAN port gets one instead,
  and an app that needs a domain is refused (see [apps.md](apps.md#no-domain-yet)).
- **Port forwards.** StackHull checks that the ports an app needs actually arrive from outside, through a
  probe, and decides DNS `AAAA`/`A` publication on the proof. The check re-runs every six hours and
  after installs and redeploys; a hand-ticked "done" is never trusted without a probe.
- **VPN.** Apps can join a shared tunnel instead of running their own. StackHull reconciles the members
  onto it, checks for leaks and stale namespaces, watches for an IPv6 drop, and `cs vpn verify`
  tests the path from inside.

## 7. Backups and restore

A backup run produces one set: the manager (`cs.db`, secrets, rendered compose projects, Traefik and
certificate state) and one archive per app. Sets are kept 7 daily / 4 weekly / 6 monthly by
default, and the schedule runs nightly at 03:30 host-local.

With encryption on — the default for a fresh install — every archive is AES-256-GCM. The key lives
in the manager's secret store and is deliberately never included in a set; the operator saves the
grouped-base32 recovery key once, and a host that lost its key can be restored on another with it.
`cs backup` covers run, list, encryption, recovery-key, and restore of one app or the manager.
Update pre-flight snapshots are separate and unencrypted; a restore is refused rather than
half-applied when a set is incomplete.

## 8. Updates

- **App images** — checked every six hours by digest. The default for a new install is
  **notify only**; enabling auto-apply applies updates inside a host-local window, with a health
  gate and rollback. Individual updates can be held or skipped.
- **Generations** — an app that needs a change no ordinary update can make (a storage format that
  only moves forward) ships a second generation. Upgrading is one-way, explicit, and recorded per
  host.
- **StackHull itself** — `cs self-update` installs a release into a new venv and swaps it
  in, rolling back if the new version fails its self-test. `--check`, `--notes`, `--rollback` and
  an optional automatic patch/minor mode are available. The panel updates itself the same way.
- Database migrations are forward-only and additive; a rollback of the program never needs a
  schema rollback.

## 9. Health, scheduling and observability

- **Doctor** — one catalogue of checks covering the OS, Docker, IPv6, the VPN, storage, DNS, the
  edge, certificates, apps and authentication; a run on a typical host reports around fifty
  results, each with a fix. `cs doctor --preflight` checks without changing anything, and
  `--json` is machine-readable. The panel's Doctor page shows the same results.
- **Statistics** — host and per-container CPU, memory, load, disk and network are sampled every
  minute into a bounded history (7 days host, 24 hours per container) and charted in the panel.
- **Observe app stack** — for what runs inside the apps, it adds Prometheus (metrics),
  Grafana (dashboards and alerts), Loki and Alloy (container logs) and ntfy (push notifications);
  Uptime Kuma (uptime checks) is an optional extra. They are ordinary apps, and StackHull links them to
  each other (§3): a new app that exposes metrics shows up in Prometheus, and Grafana is
  provisioned with the datasources and a starter dashboard. See [apps.md](apps.md).
- **Audit log** — every install, link, DNS plan, certificate issue, backup, update and login is an
  activity row, which is what the panel and `cs` report from. The Audit log page hides the rows the
  scheduler makes on its own; turn on Show scheduler entries to see them.
- **Notifications** — ntfy, Discord, Telegram or SMTP, for events such as a failed update, a
  certificate problem, a backup failure, a health failure, a link error, a lockout, a VPN or
  forward drop, a switch expiry and a self-update.
  With the bundled ntfy installed on a domain, StackHull adds a channel `ntfy-local` for it by itself (see
  [apps](apps.md)).

Built-in schedules (the update-check interval and the backup time are editable in settings; `cs schedule list` shows the rest):

| Job | Cadence | What it does |
|---|---|---|
| `links.sync` | 03:20 daily | Re-sync auto links (drift repair) |
| `backups.run` | 03:30 daily | Backup set |
| `edge.reconcile` | 03:40 daily | Traefik routes vs installed apps |
| `app.pcd_check` | 04:10 daily | Profilarr PCD mirror check |
| `jobs.prune` | 04:15 daily | Prune old job rows |
| `system.drift_check` | 04:45 daily | Container drift (labels, digests) and stack-file drift (`compose.yml`, `.env`, `files/`) |
| `certs.check` | 05:10 daily | Renew certificates inside 30 days |
| `credentials.verify` | 05:20 daily | Verify stored app logins |
| `switch.expiry` | 05:25 daily | Mark expired switch rollbacks |
| `certs.safety_net` | 05:40 daily | Certificate swap safety net |
| `updates.check` | every 6 h | Image digest check |
| `updates.auto_apply` | inside the update window | Apply updates when enabled |
| `updates.self_auto_apply` | every 15 min | Self-update tick |
| `dns.reconcile` | every 6 h | Cloudflare reconcile |
| `net.forward_check` | every 6 h | Port-forward proof |
| `vpn.ipv6_watch` | every 6 h | Tunnel IPv6 loss |
| `links.restart_watch` | every 5 min | Apps with `auto` links that Docker restarted after a crash: queues one links sync once healthy |
| `vpn.self_heal` | every 2 min | Shared-VPN members on a dead namespace: submits the boot check |
| `health.sweep` | hourly | Failure sweep into notifications |
| `auth.login_guard` | every 15 min | Login-limiter maintenance |
| `adguard.dot_reconcile` | every 15 min | AdGuard DNS-over-TLS certificate |
| `mounts.reconcile` | every 3 min | Mount sweep |
| `system.stats_sample` | every 60 s | Host and container statistics |

`cs schedule list` shows the resolved times; `cs schedule run <job>` runs one now.

## 10. Migration from v1

`cs migrate --dry-run` is read-only and shows exactly what would change; `--apply` needs a typed
confirmation and takes a snapshot first. It carries the apps and their config, Plex preferences,
the ACME and certificate settings, the edge routes and the Stalwart configuration; it adopts the
existing API keys rather than regenerating them, and takes over entries that already point at the
new aliases. Existing qBittorrent credentials are recovered from the app that already uses them
and verified against the stored hash before anything is written. `--rollback` reverts, and
`--finalize` closes the window.

## 11. What stays manual

Steps that need a human or a third-party login are shown as **checklist items** on the app's page,
with a deep link and a Done tick; ticking one re-syncs that app's links.

- The Plex claim token (at install).
- Seerr's first setup, straight after install: open Seerr and choose the media server you use (Plex, Jellyfin or
  Emby) on its first page; StackHull sets no media server in Seerr. Also Wizarr's Plex setup. With Jellyfin as the
  media server, Wizarr, Tautulli, Maintainerr and the Arr apps' Plex connections are pointed at it by hand.
- Adding Threadfin as a Plex DVR tuner.
- Prowlarr indexer accounts and cookies; tagging the indexers that should use the Cloudflare
  solver.
- Creating an autobrr API key on a host adopted with none.
- Jackett's Torznab feeds, when used alongside Prowlarr.
- Bazarr's media-server settings, and Maintainerr's Seerr settings (its Tautulli settings are the `media-stats` link).
- Paperless mail accounts.
- Uptime Kuma: its admin account, its metrics API key (saved in StackHull so Prometheus can scrape it) and its
  monitors.
- Grafana: the default contact point, set to ntfy once, so alerts reach it.
- The second factor, and the recovery key for encrypted backups.

## 12. What it deliberately does not do

- **One host per install.** It is not a multi-node orchestrator; it manages the host it runs on.
- **No arbitrary containers or shell.** Apps come from the bundled manifests or the explicit
  `custom` overlay. The gated container shell is for a human operator, ticket-based and short-lived,
  and nothing automates through it.
- **Never inside an app's database.** Harvest and hooks read app files read-only and write only
  the managed entries described above.
- **No silent programme updates.** App updates are notify-only by default, and the design system's
  release cadence is explicit.
- **Cloudflare for DNS.** The reconciler speaks Cloudflare only; other providers can be managed
  through manual records.
- **One admin account**, with TOTP, server-side sessions and re-authentication for sensitive
  actions.
