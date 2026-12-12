# Apps

## The bundled apps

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

An **app stack** is a set of apps that Stackhull links to each other. Every bundled app belongs to exactly one stack, fixed
by Stackhull (the manifest `group`); you cannot move an app between stacks, and nothing about a stack is
stored on your host. A stack also names its **core** apps, the ones its own install takes first (Remote access has
none: you pick one desk server). A stack is not a switchable group (see "Remote desktop" below) and not a compose project.

Traefik is built in: it is the edge and is never installed or removed by hand. The app definitions
ship inside the package, so a new or changed app arrives with a Stackhull release.

## App generations and the one-way upgrade

An app can ship more than one **generation**: a different manifest (`app.yml`, `app.g1.yml`) for a change that an
ordinary update cannot make, for example a storage format that only moves forward. Today Stalwart is the one app
with a second generation. The generation an installed app runs is recorded per host.

- **Fresh install = newest.** A fresh install always takes the newest generation an app ships; no setting gates it.
- **Older generations stay supported.** A host that runs an older generation keeps it, fully supported. Updates never
  cross a generation, and nothing ever moves a host automatically (not the scheduler, not a self-update).
- **The upgrade is manual and one-way.** `cs app upgrade <app>` (or the panel) offers it per app, one generation at a
  time. Without a flag the command prints the cheap state: the generation, the offered hop with what it keeps, what
  it loses and the operator notes, the newest run and its rollback window. `--dry-run` runs the full preflight
  (every refusal with its fix, nothing changes). `--confirm "upgrade <app>"` runs it; it needs a recent re-auth, a
  clean preflight and the typed phrase (`--yes` is refused), and takes a pinned snapshot before anything is
  stopped.
- **The 7-day window and the finalize.** After a successful upgrade you can roll back for 7 days
  (`cs app upgrade <app> --rollback --confirm "roll back <app>"`). Rollback stays possible after that until you
  finalize, but `cs doctor` (`apps.generation_upgrade`) then warns: finalize or roll back. `cs app upgrade <app>
  --finalize` releases the pre-upgrade snapshot (the retention may prune it later); there is no rollback after it.
  Nothing is deleted automatically.
- **Rollback** before the cutover is exact; after it the only way back is the restore of the pre-upgrade snapshot,
  so whatever the new generation received since the cutover is lost (each app's warning is shown first).
- **No path yet.** An app on an older generation with no shipped upgrade says "no upgrade path shipped yet" in
  `cs doctor`; it stays on its generation.

## Stalwart: two generations and the upgrade

Stalwart (the mail server) has two generations. Generation 0 is Stalwart 0.15.5 (a `config.toml`, a REST `/api`).
Generation 1 is Stalwart 1.2.x (pinned to 1.2.4; no `config.toml`; settings are objects managed over JMAP, with the `cs-admin@<mail
domain>` account that Stackhull keeps for itself). The generation is recorded per host. Updates never cross it: an
update of generation 0 stops at 0.15.5, and `cs app upgrade stalwart` is the only way to 1.2.x (`cs stalwart upgrade` is the same command).

Inside generation 1, an ordinary update (1.1.1 to 1.2.x) runs a `post_update` step once after the health check:
one extra brief restart of Stalwart migrates the default roles' permissions (a marker file `cs-role-permissions`
in Stalwart's config directory records the release it ran for, so a later 1.2.x release that adds permissions,
1.2.4 for one, runs it once more). A failure is a warning, never a rollback, and does not fail the
update; `cs redeploy stalwart` retries it. `cs app upgrade stalwart` runs it once after its verify (one more
restart); on a host with SnappyMail linked, the link sync that verify triggers may apply the step first, and the
job's own retry afterwards is idempotent. A fresh install enables Exchange; an upgraded host keeps it off.
Generation 1 also publishes the SRV `_autodiscover._tcp` (`0 1 443 mail.<domain>`).

- **Which generation you get.** A fresh install always takes the newest generation an app ships (Stalwart
  1.2.4); no setting gates it. A host that already runs generation 0 (0.15.5) stays on it, fully supported, and is
  never moved automatically. The upgrade is one-way and manual, offered per app; `cs app upgrade stalwart` is always
  available to a generation-0 Stalwart host. `cs doctor` (`apps.generation_upgrade`) says when one is available.
- **Run it:** `cs app upgrade stalwart --dry-run` shows the preflight (every refusal with its fix, nothing
  changes). `cs app upgrade stalwart --confirm "upgrade stalwart"` runs it; it is manual, needs a recent re-auth, and
  takes a pinned snapshot of Stalwart first.
- **What it does:** snapshot, stop 0.15.5, convert a copy of the data to 0.16.27, migrate that to 1.x, start 1.2.x
  on the Stackhull certificate, then verify (accounts, DKIM selectors, the six listeners, the served certificate, the
  SnappyMail link). The original 0.15 directory is never written.
- **What it keeps:** the accounts and their mail with their IMAP UIDVALIDITY and UIDs, the domains, the DKIM keys
  (same selectors), the aliases and the listeners Stackhull manages.
- **What it loses:** anything received on 1.x after the cutover if you roll back (below). Settings that are not
  among the ones Stackhull manages are converted by the stock migration and are not individually checked: look through
  the panel of Stalwart once afterwards.
- **Rollback.** Before the cutover (a failure or a cancel in P1-P3) the rollback is exact: 0.15.5 starts again on
  its untouched directory. After the cutover the only way back is to restore the pre-upgrade snapshot:
  `cs app upgrade stalwart --rollback --confirm "roll back stalwart"`. Mail that arrived on 1.x since the cutover
  is lost by that restore. A failure after the cutover rolls back by itself the same way.

## Stalwart: Exchange (ActiveSync)

`cs stalwart exchange status|enable|disable` turns Stalwart 1.2's Exchange service on or off (a fresh install has it on, an
updated host keeps it off). `enable` runs the role-permission step first; a failed step is retried by
`cs redeploy stalwart`, not by every reconcile (it backs off for an hour, doubling to a day), and `cs doctor` reports it
as `apps.stalwart_exchange`. See `docs/operator/mail-exchange.md`.

## better-ccflare: a load-balancing proxy for Claude and Codex accounts

[better-ccflare](https://github.com/tombii/better-ccflare) (MIT) spreads requests over several Claude/Codex accounts
and has a web dashboard. Stackhull runs the upstream image `ghcr.io/tombii/better-ccflare` (pinned, semver `3.x`)
with the image's own default command (`--serve --port 8080`). The host is `ccflare.<domain>`.

- **Login split.** A fresh install starts on `sso+strict`: the Stackhull sign-in covers every path, `/v1` included,
  until the app's own login is verified. The login policy then moves it to `app`, where `/v1` (the proxy API) and
  `/health` are reachable by clients that authenticate with better-ccflare's own `btr-` API keys, while the dashboard
  and `/api` keep the app's login. Create a key in the dashboard before you point a client at it. The `sso+bypass`
  mode does the reverse: the dashboard and `/api` keep the Stackhull sign-in while `/v1` and `/health` bypass it,
  because API clients cannot sign in through a browser flow. The bypass matches exactly `/v1` and paths under `/v1/`,
  so `/v1x` stays behind SSO. A fresh install never chooses it and the panel's switch does not offer it (on sets
  `sso+strict`); it is what a host that installed better-ccflare before `sso+strict` existed keeps, and a plain `sso`
  stored by such a release also still renders the bypass. The bypass is not temporary: the login policy only moves a
  row it is still checking (`pending` or `unconfirmed`), so a host whose policy row is already settled stays on
  `sso+bypass` until the operator changes it through `PUT /api/apps/better-ccflare/auth-mode`. `cs doctor` fails
  (`apps.ccflare_api_keys`) when the app is on the domain, has no active key and its mode leaves `/v1` open
  (`sso+bypass` or `app`) — reachable without the StackHull sign-in; under `sso+strict` it reports ok, because
  nothing is reachable. The check reads `api_keys.is_active` from the database read-only and never prints a key.
- **Clients.** Set `ANTHROPIC_BASE_URL=https://ccflare.<domain>` and `ANTHROPIC_AUTH_TOKEN=btr-...`.
- **Settings** (`cs app settings better-ccflare`, or the app's Settings tab): `lb_strategy` (default
  `session-affinity`, which is not upstream's default `session`: a client that sends no `metadata.user_id` is routed
  per request to the least-used account), `session_duration_ms` (18000000), `disable_combo_session_fallback` (on;
  legacy, the app reads it on the first start only and the config file wins once set), `retry_attempts` (3),
  `retry_delay_ms` (1000), and unset by default
  `retry_backoff`, `store_payloads`, `data_retention_days`, `request_retention_days`, `log_level`, `log_format`,
  `night_window`, `night_tz`, `health_detail`. Any other upstream variable (`ALERT_*`, ...) goes in as extra
  environment; `PAYLOAD_ENCRYPTION_KEY` belongs there as a secret.
- **Data.** Everything is under the config dir `<config_root>/Better-ccflare` (mounted at `/data`):
  `better-ccflare.db` (accounts, API keys, request log; SQLite, backed up with the online backup API) and
  `better-ccflare/better-ccflare.json` (its config file).
- **Moving from a standalone install.** Stop the old instance first: the OAuth refresh tokens rotate, so two
  instances on one database log each other out. The takeover and import of the old data is
  `cs install better-ccflare --take-over-route <host> --import <tar>`.

## AdGuard: the StackHull sign-in goes first

AdGuard's own sign-in limiter sees every visitor as the proxy address, so failed sign-ins from anyone pause everyone's
sign-in, the admin's included. A new AdGuard install therefore starts on `sso+bypass`, the **Require Stackhull login**
switch on: the StackHull sign-in is in front of the panel, and AdGuard's own login stays on behind it. The DNS client
paths bypass the StackHull sign-in because DNS clients cannot sign in to it: DoH at `/dns-query` (also
`/dns-query/<clientid>`) and the Apple profile downloads under `/apple/`. They keep answering with no session.

- **Two sign-ins.** The admin signs in to StackHull, then to AdGuard (`cs credentials reveal adguard admin_password`).
- **Basic-auth clients.** An AdGuard mobile app or script that signs in to the panel host directly (Basic auth) is
  answered by the StackHull sign-in first and loses that path.
- **Switching back.** Turn **Require Stackhull login** off in the app's Settings (this is `app` mode, AdGuard's own login
  only; it asks for re-auth). That restores the direct path and brings the exposure above back. Choosing `app` mode in the
  install dialog's advanced settings does the same for a new install.
- **Installed hosts.** Nothing changes on upgrade: an AdGuard stored on `app` stays on `app`, and one stored on `sso+bypass`
  stays there. Only a new install takes the new default, unless a stored login setting survived from a previous install
  (a removed and reinstalled AdGuard keeps the login it had stored).

See [security.md](security.md#adguard-signs-in-twice) for the login table.

## App logs in the dashboard

An app's **Logs** tab and every job's log use the same pane. It follows new lines as they arrive; scrolling up
pauses that and shows **Jump to latest**. **Search** counts matches in the lines loaded on screen (Enter or Next
moves forward, Shift+Enter or Previous back) and highlights them, and **Wrap lines** switches between wrapping and
horizontal scrolling. A container that prints ANSI colours shows them; every escape Stackhull does not map is removed and
the text kept. **Download** saves only the lines loaded here, not the whole log, and the saved text is what the
server already redacted. A long stream keeps the newest 2,000 lines in an app tab and 5,000 in a job and says how
many earlier lines it dropped.

## Observe: metrics, logs and dashboards

The Observe stack shows how your apps run. It takes Prometheus (a metrics store), Grafana (dashboards), Loki (a log
store), Alloy (the log shipper) and ntfy (push notifications); Uptime Kuma (an uptime checker) is an optional extra.
Nothing is configured by hand: Stackhull links the apps, so a new app that exposes metrics shows up in Prometheus,
Prometheus and Loki show up in Grafana, Alloy ships every Stackhull container's log to Loki, and ntfy shows up in Grafana as
a contact point, with no operator step. The one exception is a credential only you can make: Uptime Kuma's API key
(see its entry).

| App | What it does | Default exposure | Who signs in |
|---|---|---|---|
| Prometheus | Stores the metrics of every app that provides them | `domain` (or `internal` on request) | Stackhull's sign-in on a domain; no login of its own |
| Grafana | Dashboards and alerts over Prometheus and Loki | `domain` (`lan` with no domain yet) | Its own login (`admin`); the Stackhull sign-in can be added |
| Loki | Stores the container logs | `domain` (or `internal` on request) | Stackhull's sign-in on a domain; no login of its own |
| Alloy | Ships every Stackhull container's log to Loki | `domain` (or `internal` on request) | Stackhull's sign-in on a domain; no login of its own |
| ntfy | Push notifications for Stackhull, Grafana and Kuma | `domain` (`lan` with no domain yet) | Its own logins (`admin`, and the publish-only `cs-bot`) |
| Uptime Kuma | Checks that your apps answer (optional) | `domain` (a first install is behind Stackhull's sign-in; `lan` with no domain yet) | Its own admin, created by Stackhull (the Stackhull sign-in can be turned back on) |

The built-in Traefik dashboard is not one of these apps: it is off by default, and when you turn it on it is
already served on its own host name behind the Stackhull sign-in.

- **Prometheus** ([Apache-2.0](https://github.com/prometheus/prometheus)) runs the upstream image
  `docker.io/prom/prometheus` (pinned, semver `v3.x`) on port 9090. It has no login of its own, so it is never opened
  on the LAN: it defaults to `domain` behind the Stackhull login, and `internal` is available on request. Every app that provides `metrics` becomes a
  scrape target (Alloy, Loki, ntfy, Uptime Kuma, the built-in Traefik and the download-pipeline exporters below): Stackhull
  writes one file per target into
  `stacks/prometheus/files/scrape/` and restarts Prometheus to read it. Scraping is every 30 seconds and the data
  is kept for 15 days; the TSDB lives under the config dir (`<config_root>/Prometheus/data`) and is not part of a
  snapshot. The lifecycle and admin APIs are off, so nothing can change it over HTTP. A provider whose metrics
  need a credential is scraped with it: the credential is written to its own file, `scrape/<app>.cred` (mode 0640,
  readable by Prometheus's group only), and the scrape file names that file by path, so the scrape file never
  holds the value. The file ends in `.cred`, so Prometheus never reads it as a config. A basic login, a bearer
  token and a header of its own are the three ways a provider can ask for it. Until the provider's credential
  is saved in Stackhull under Credentials, its link shows as a checklist step and nothing is written; saving it queues the
  link's sync. A header Prometheus reserves (`User-Agent`, `Content-Type` and the like) is refused with
  a message, because Prometheus would then reject its whole config and scrape nothing.
- **Download-pipeline exporters.** Sonarr, Radarr, Lidarr, Prowlarr, SABnzbd and qBittorrent each run a small
  `exporter` container beside the app: `ghcr.io/onedr0p/exportarr:v2.3.0` for the four Arrs and SABnzbd, and
  `ghcr.io/martabal/qbittorrent-exporter:v2.0.4` for qBittorrent. It is never in the app's VPN namespace. It sits on
  the Stackhull network, where it reaches the app by `<app>:<port>` (through the shared VPN's alias when the app is routed),
  and on `cs-observe`, where Prometheus reaches it. It publishes no port, gets no Traefik route and has no web UI of
  its own; its API key or WebUI login comes from the app's existing credentials. Idle RAM is 2.9-8.8 MiB per exporter,
  and each job is scraped every 60 seconds instead of the global 30. Stackhull generates an Arr's API key as 32 letters or
  digits, and only the four Arrs mark it `format: api_key_alnum` — the shape exportarr v2.3.0 accepts in its arr
  commands (D46); if a stored key is in another form, that app's metrics link waits on a checklist step asking for a
  rotation, and Stackhull never rewrites the stored key of an installed app itself (a reinstall of a removed app replaces
  it). SABnzbd's exporter accepts any key, so its manifest asks for no particular shape. An exporter is a
  non-essential container (D47): if it stops or restarts in a loop, the app, its updates and its other links stay
  healthy, and only its metrics link and Prometheus target show the problem. The exporters are always
  rendered, so installing Prometheus later finds every target at once; without it they cost only that RAM. Removing
  an app removes its exporter. Whisparr and Cleanuparr have none: exportarr has no command for either, so there is
  nothing to run (see [Music, Usenet and download cleanup](#music-usenet-and-download-cleanup-lidarr-sabnzbd-and-cleanuparr)).
- **Grafana** ([AGPL-3.0](https://github.com/grafana/grafana)) runs `docker.io/grafana/grafana` (pinned, semver
  `13.x`) on port 3000. It keeps its own login (user `admin`, a generated password: `cs credentials reveal grafana
  admin_password`), so it needs no Stackhull login: it defaults to `domain` (and to `lan` while the host has no domain, see
  [No domain yet?](#no-domain-yet)); the Stackhull login can be added in Settings. The generated password is
  used on the first start only: change it in Grafana afterwards (the stored value then no longer matches, and Stackhull
  never overwrites it). Stackhull provisions the datasources from links: a `metrics-store` (Prometheus) becomes the
  default datasource, a `log-store` (Loki) another one. They are read-only in the UI. Removing a link
  deletes the datasource again. An `alert-sink` (ntfy) becomes a contact point named `ntfy` (see the ntfy entry
  below). Stackhull also provisions one dashboard, **Stackhull overview**, in the folder Stackhull: scrape target status,
  Traefik traffic, log lines and errors per app, the Observe stack itself, and an Arr and downloads row (missing
  media, cutoff unmet, app health warnings, SABnzbd speed and queue, qBittorrent speed, Arr and Prowlarr history). It is read-only (copy it to change it,
  edits and deletes are refused), and a panel shows "No data" until the app behind it is installed and linked. The
  Uptime Kuma monitors panel fills in once Kuma's API key is saved (see the Uptime Kuma entry). Build your own
  dashboards next to it, or import one from grafana.com.
- **Loki** ([AGPL-3.0](https://github.com/grafana/loki), run unmodified) runs `docker.io/grafana/loki` (pinned,
  semver `3.x`) on port 3100. It has no login of its own, so it defaults to `domain` behind the Stackhull login;
  `internal` is available on request, and it is never a LAN port. Grafana and Alloy still reach it over `cs-observe`.
  It keeps 14 days of logs (fixed: a bigger window is a follow-up) and the compactor
  deletes what is older. The store lives under the config dir (`<config_root>/Loki/data`) and is not part of a
  snapshot. Open Grafana, then Explore, then Loki, and filter on the labels below.
- **Alloy** ([Apache-2.0](https://github.com/grafana/alloy)) runs `docker.io/grafana/alloy` (pinned, semver `v1.x`)
  on port 12345. Like Loki it has no login of its own, so it defaults to `domain` behind the Stackhull login
  (or `internal` on request) and is never a LAN port. It reads the log of every container Stackhull manages (an app, its helper
  containers) and pushes it to Loki. Each line carries exactly four labels: `app`, `service`, `container` and
  `stream` (`stdout` or `stderr`); no environment variable and no other container label is sent. Loki's own
  log and the Docker API proxies' are not read. Until Loki is installed Alloy reads nothing.
  Alloy is one of two bundled apps that read the Docker API (the other is Homepage), and it does so **only
  through a read-only proxy** (`cs-alloy-dockerapi`: GET only, on no network): it never holds the Docker
  socket. Through that proxy it can read every container's environment, which includes the secrets other apps
  are started with (see [security](security.md), documented exceptions), so it stays an allowlisted bundled
  app. Homepage's own proxy is narrower: the container list and one container's stats, no inspect and no logs.
- **ntfy** ([Apache-2.0 / GPL-2.0](https://github.com/binwiederhier/ntfy)) runs `docker.io/binwiederhier/ntfy`
  (pinned, semver `v2.x`) on port 80. Phones and browsers subscribe to it, so it defaults to `domain` (an https
  hostname, with ntfy's own login rather than the Stackhull login in front); `internal` and `lan` work for a LAN-only
  setup. Access is **deny-all**: nobody reads or writes a topic without a login. Stackhull creates two users from one
  generated password (`cs credentials reveal ntfy admin_password`): `admin`, who can read everything and is the login
  for the phone app and the web page, and `cs-bot`, who can only **publish** to topics that start with `cs-` and has
  no read access. `cs-bot`'s access token is made by Stackhull (`cs credentials reveal ntfy token`) and is the credential
  Grafana and Stackhull itself use to publish. The token is written into ntfy's `server.yml`, `stacks/ntfy/files/server.yml`
  (mode 0640, readable by the media group only), the one place ntfy reads it from, so treat that directory like the
  secret store. Metrics are served on port
  9091, which the edge never routes, and Prometheus scrapes them over the Stackhull network.
  - **Alerts from Grafana.** The `alert-sink` link provisions a contact point named `ntfy` that posts to the topic
    `cs-grafana` with the Bearer token. Stackhull never provisions a notification policy (that would replace the one you
    edit), so one step stays yours: in Grafana, Alerting, Notification policies, set the default contact point to
    `ntfy`. The same checklist item is on the Grafana card. Removing the link deletes the contact point again.
  - **Stackhull's own notifications.** With ntfy installed and on `domain`, Stackhull adds a notification channel named
    `ntfy-local` (topic `cs-alerts`, the same token) under Settings, Notifications, with the default events on.
    You can mute it or change its events and Stackhull keeps that; the server, topic and token are put back whenever they
    differ. Subscribe to `cs-alerts` and `cs-grafana` as `admin` in the ntfy app. Uninstalling ntfy removes the
    channel; moving ntfy off `domain` removes it too (the ntfy sender needs an https server), and moving it back
    adds it again.
- **Uptime Kuma** ([MIT](https://github.com/louislam/uptime-kuma)) runs `docker.io/louislam/uptime-kuma` (pinned,
  semver `2.x`, so the 3.0 betas are left out) on port 3001, with its data (the SQLite file `kuma.db`) under
  `<config_root>/UptimeKuma`. It is an optional member of the stack: the Observe install does not take it, so you
  install it on its own. **Whoever opens a new Kuma first creates its admin**, so it has its own login
  (`app`) and Stackhull claims the first admin itself, with a generated password shown under Credentials (Uptime Kuma,
  Admin password): nobody else can take it. A first install renders with the Stackhull login in front (`sso`) and moves to
  Kuma's own login as soon as Stackhull has verified that login; if it cannot verify it, the Stackhull login stays on and
  the checklist says so. With no domain yet it installs on a LAN port instead (see
  [No domain yet?](#no-domain-yet)), where Stackhull still claims the admin as soon as the app is up, but until it does
  anyone who reaches the port could take it, so Stackhull asks you to acknowledge that risk before it installs there.
  Three steps stay yours, in the app's checklist:
  - **Make the metrics key.** Kuma guards `/metrics`, and shows an API key only once, in the clear, so Stackhull cannot read
    it back. In Kuma open Settings, API Keys, create a key named `Stackhull`, and save it in Stackhull under
    Credentials (Uptime Kuma, Metrics API key). Prometheus then scrapes Kuma with it as the password of a basic login
    (the user name is ignored). Until it is saved, the link to Prometheus waits and nothing is written; if you delete
    the key in Kuma, the scrape gets 401 and the target shows as down in Prometheus, so make a new one and save it
    again.
  - **Add the monitors.** Add one for each app you want watched; the addresses are on Stackhull's Installed page. Stackhull adds no
    monitor itself.
  - **Optional, with ntfy installed:** in Kuma, Settings, Notifications, add ntfy with ntfy's address and the topic
    `cs-kuma`. Use an access token made in ntfy's web app (Account, Access tokens) as `admin`, not Stackhull's publish token:
    `cs-bot` can write only to the topics Stackhull owns, and its token stays Stackhull's own.
- **The Observe network.** Loki, Prometheus and Alloy are on a private network, `cs-observe`, with Grafana,
  ntfy, Uptime Kuma and Traefik; the other apps cannot reach them there. They join the Stackhull network only when
  exposed on a domain (the default). Two manifest fields on the main container say so:
  `link_networks: [observe]` (the only name there is) and `on_default_network: false` (off the Stackhull network while
  the exposure is `internal`). Only these seven bundled apps may use them; a custom app cannot. A sidecar may join
  `cs-observe` too, but only an allowlisted `(app, sidecar)` pair: the six download-pipeline exporters. See
  [networking.md](networking.md#the-observe-network).
- **Logs can hold secrets.** An app that prints a password, a token or a cookie into its log has that line stored
  in Loki for 14 days, and Grafana's admin can read it. Stackhull cannot know what an app prints; at the default
  `domain` exposure the Stackhull sign-in is the only barrier, so keep both it and the Grafana admin login to people
  who may read every log (move Loki to `internal` to take the page off the domain altogether).
- **Data.** `<config_root>/Grafana/data` holds `grafana.db` (dashboards, users, preferences; SQLite, backed up with
  the online backup API). Telemetry, update checks, sign-up and plugin downloads are off.

## Music, Usenet and download cleanup: Lidarr, SABnzbd and Cleanuparr

Three apps complete the Arr automation and Downloads stacks. Each is an ordinary bundled app: Stackhull installs it, creates
its login, and links it to the apps that are there (see [capabilities.md](capabilities.md#3-app-to-app-wiring)).

| App | Stack | What it does | Default exposure | Who signs in |
|---|---|---|---|---|
| Lidarr | Arr automation | Music library manager; the `arr:music` provider | `domain` (`lan` with no domain yet) | Its own login (`admin`, generated password); the Stackhull sign-in can be added |
| SABnzbd | Downloads | Usenet download client; the `usenet-client` provider | `domain` (`lan` with no domain yet) | Its own login (`admin`, generated password); the Stackhull sign-in can be added |
| Cleanuparr | Downloads | Removes stalled, failed and blocked downloads from qBittorrent, SABnzbd and the Arrs | `domain`, or `internal`; never `lan` | Its own login (`admin`, generated password); the Stackhull sign-in can be added |

- **Lidarr** ([project](https://github.com/Lidarr/Lidarr)) runs the LinuxServer image `lscr.io/linuxserver/lidarr`
  (pinned, on port 8686). It is an Arr like Sonarr: StackHull passes it its API key at the first start and sets its login
  during install, once the app answers (a Forms login, required from every address). With a domain the app starts behind
  the StackHull sign-in. With no domain yet it is published on the host's LAN address and has no login until that step
  has run, so anyone on the LAN who reaches it in that short window could set one first; install it on a network you
  trust. StackHull links it to qBittorrent, SABnzbd and Plex, and Prowlarr gets a
  `Lidarr (CS)` application that syncs indexers to it. It can run behind the shared VPN. It saves into the `music`
  library (`<data_root>/media/music`) and sends downloads to the category `lidarr`. On a host that predates
  Lidarr, installing it adds both names to Settings, Media and creates the folders (names already there are never
  removed or renamed). The root folder Stackhull adds is called Music and takes the lowest-numbered quality and metadata
  profile; change the profiles in Lidarr if you want others.
- **SABnzbd** ([project](https://github.com/sabnzbd/sabnzbd)) runs `lscr.io/linuxserver/sabnzbd` (pinned, on port
  8080). **You bring your own Usenet provider:** SABnzbd downloads nothing until you add one under Settings,
  Servers (host, port 563, SSL, your username and password, a number of connections); Stackhull cannot do this for you, so
  it is a checklist item on the app's card. Stackhull writes the API key and a login into `sabnzbd.ini` before the first
  start, creates `usenet/incomplete` and `usenet/complete` under the data root (inside the same bind mount as
  the media, so imports hardlink), makes one SABnzbd category per media category (`tv-sonarr`, `radarr`, `lidarr`,
  ...), and adds a `SABnzbd (CS)` download client to Sonarr, Radarr, Lidarr and Whisparr, and to Cleanuparr. Its API
  key belongs to SABnzbd: one you make under Config, General is picked up at the next configure and pushed to the
  linked apps, which show it masked. **SABnzbd never runs behind the VPN:** it listens on 8080 like qBittorrent,
  and two apps cannot share the tunnel's one 8080; a Usenet account is a TLS login with your provider, not a swarm
  that needs a tunnel. If you turn the Stackhull sign-in on for SABnzbd, `/api` still skips it, because the API key
  guards it and the Arrs and the phone clients use it. To keep the web UI off the internet, set SABnzbd's exposure
  to `lan` or `internal` in StackHull rather than editing its own `inet_exposure`: a stock `0` there is raised to
  `4` (every client signs in) at the next configure, because at `0` a local client gets the UI without signing in.
- **Cleanuparr** ([project](https://github.com/Cleanuparr/Cleanuparr)) runs `ghcr.io/cleanuparr/cleanuparr`
  (pinned, on port 11011). It removes downloads, so Stackhull is careful with it:
  - **It starts in dry run, with every cleaning rule off.** Stackhull makes the account, closes Cleanuparr's first-run setup
    (so the first visitor cannot take the admin) and turns dry run on, once. It never turns a rule on and never turns
    dry run off. The rules are yours: read what a rule removes under Settings, turn it on, and turn dry run off
    last. The app's checklist says so.
  - **Updates are off by default** (`auto_update: false`), because a new release can change what a rule removes. Turn
    them on per app, or update by hand after reading the notes.
  - **Never on a LAN port.** With no domain yet, Cleanuparr is refused (see [No domain yet?](#no-domain-yet)): use
    `internal` or set a domain first.
  - **Connections are made for you.** qBittorrent, SABnzbd, Sonarr, Radarr, Lidarr and Whisparr, when installed, are
    added as `<App> (CS)` entries with their keys; the entries an operator made are left alone, and unlinking removes
    only Stackhull's own. If someone made the account before Stackhull did, Stackhull reads the key and writes nothing, and the stored admin
    password is not theirs.
- **Metrics.** Lidarr and SABnzbd get an `exporter` like the other download-pipeline apps (see the Observe section
  above). **Whisparr has none**: the exporter image (exportarr) has no Whisparr command, and running its Sonarr command
  against Whisparr was not tried. **Cleanuparr has none** either (exportarr has no command for it), and it provides no
  `metrics` of its own in this release.

## Media servers and the start page: Jellyfin, Audiobookshelf, Immich and Homepage

Two more media servers (Jellyfin, Audiobookshelf), a photo and video library (Immich) and the Manage stack's start
page (Homepage). Each is an ordinary bundled app: Stackhull installs it, creates its login, and links it where a link
applies (see [capabilities.md](capabilities.md#3-app-to-app-wiring)).

| App | Stack | What it does | Default exposure | Who signs in |
|---|---|---|---|---|
| Jellyfin | Media servers | Media server; the second `media-server` provider after Plex | `domain` (`lan` with no domain yet) | Its own login: Stackhull claims Jellyfin's first-run wizard with Stackhull's admin password and moves it to its own login; the Stackhull sign-in can be added |
| Audiobookshelf | Media servers | Audiobook and podcast server | `domain` (`lan` with no domain yet) | Its own login; the Stackhull sign-in can be added |
| Immich | Files and documents | Photo and video library, with on-device machine learning | `domain` (`lan` with no domain yet) | Its own login (`app`); a first install starts behind the Stackhull sign-in until Stackhull has set the admin up |
| Homepage | Management | A start page: one tile per installed app, grouped by stack, plus a widget per linked provider | `domain` or `internal`; never `lan` | Stackhull's sign-in (Homepage has no login of its own) |

- **Jellyfin** ([project](https://github.com/jellyfin/jellyfin)) runs the official image `docker.io/jellyfin/jellyfin`
  (pinned, the long form of the `12.x` line, on port 8096). Stackhull claims the first-run wizard with its own admin
  password (shown under Credentials) before a first visitor can, so the app starts behind the Stackhull sign-in and moves
  to its own login once that login is confirmed. Clients (apps, TVs) log in to Jellyfin directly at
  `/Users/AuthenticateByName`, so the Stackhull sign-in punches through the few discovery and login paths a client needs
  until the policy flips. It can run behind the shared VPN and take a GPU. **If the wizard was already completed with
  another admin, the hook refuses rather than retry against Jellyfin's lockout:** make an API key named
  `Stackhull` under Dashboard > Advanced > API Keys and enter it as the `api_key` credential (the step the
  app's own checklist names). If you turn the Stackhull sign-in on for Jellyfin, `/System/Info/Public` and `/Users` still
  skip it (client discovery and login).
- **Audiobookshelf** ([project](https://github.com/advplyr/audiobookshelf)) runs the bundled image (pinned, on port 80).
  Its API is the mobile apps' whole path, so on the Stackhull sign-in mode `/api`, `/login`, `/logout`, `/auth/refresh`,
  `/status`, `/ping`, `/socket.io`, `/hls` and `/public/session` skip it; each is answered by Audiobookshelf's own
  check. Stackhull holds no credentials for a server whose root account someone else claimed first: it marks the password not
  in use and leaves the libraries and the key to you. A key you revoke in the app while it stays stored is not
  noticed: delete the credential to make a new one.
- **Immich** ([project](https://github.com/immich-app/immich)) runs `ghcr.io/immich-app/immich-server` (pinned, on port
  2283), with its database (Postgres), Redis and machine learning in three sidecars. **It needs about 2 GB of RAM,
  more while it indexes photos, and machine learning is heavy on small hosts**; the install note says so. Its photos
  stay out of Stackhull backups (the media folder under the data root is mounted, not archived). The **Postgres image stays
  pinned by tag** (`14-vectorchord0.4.3-pgvectors0.2.0`): it is not a version Stackhull can rank, so updates only check its
  digest and never move it on their own, and an Immich major is blocked until you move the database, Redis and machine
  learning together. The mobile app cannot connect through the Stackhull sign-in, so Immich's own login (`app`, the default
  once the install settles) is the mode for mobile use.
- **Homepage** ([project](https://github.com/gethomepage/homepage)) runs `ghcr.io/gethomepage/homepage` (pinned,
  `v2.8.0`, on port 3000). It has no login of its own: it is `domain` or `internal` behind the Stackhull sign-in and never a
  LAN port. Stackhull writes its `services.yaml`, `settings.yaml` and `docker.yaml`, so a tile appears for every installed
  app and a widget for each linked provider that has a stored key (Plex, Jellyfin, the Arrs, Prowlarr, SABnzbd,
  qBittorrent, Prometheus). The widget keys (including the qBittorrent WebUI login) live in `services.yaml`, mode
  0640 `root:<media.pgid>`; they never reach the browser, but they are readable inside the Homepage container (see
  [security](security.md) §8). Its Docker status and stats come through a read-only Docker API proxy:
  the container list plus one container's stats, no inspect, no logs, no write (read-only Docker access). Any
  container on the Stackhull network can ask Homepage for those read-only widget reads; narrowing who can reach its port is
  a known follow-up (see [security](security.md) §8).
- **Plex and Jellyfin can run together.** Plex stays the first media server; Jellyfin provides the same `media-server`
  capability. When both are installed, the consumers that take only one media server (Tautulli, Maintainerr, Seerr,
  Wizarr) **prefer Plex** (`prefer: [plex]`), so their link keeps pointing at Plex. With Jellyfin alone those hooks
  leave their Plex slot alone and show a checklist step: point the app at Jellyfin by hand. Homepage, which can show
  both, gets a widget for each one whose key is stored.

## Remote desktop: three servers, one group

`betterdesk`, `cortendesk` and `rustdesk` are the three members of the `remote-desktop` switch group. The group
is exclusive: install one, and a second is refused until you switch (see [operator/switch.md](operator/switch.md)).
All three serve the same client ports: forward 21115-21117 TCP and 21116 UDP to the host (BetterDesk also uses
21118, 21119 and 21122 TCP; its client API on 21114 is the console's own, shares the server with the admin API
and stays off the host — a client still using an old API URL can go through the console's legacy compat proxy
by binding 21121, which is not published by default). Point clients at
`desk.<zone>`, the group's own name: it always follows the installed member, so a switch needs no client
change. The app's own name (`rustdesk.<zone>`, ...) works too, but it changes when you switch desk servers, so
use `desk.<zone>`. Any of the three switches to any other (all six directions): `cs switch <from> <to>` moves
the server key across, so clients need no re-keying; the old app is parked for 7 days and can be rolled back.

CortenDesk is a third-party image from a single maintainer (AGPL-3.0). Stackhull pins it to an exact version and
digest, but trusting that image is your decision.

## Installing an app

From the app store, or:

```
cs install sonarr
cs install plex --secret claim=-          # a one-shot input read from stdin
```

The install dialog shows:

- **Requirements:** apps it needs (a database, a download client). The panel offers to install them
  first; on the CLI, `--yes` installs them.
- **Options:** the app's settings (exposure, login mode, static address, VPN, GPU, ...). Each is
  validated before anything is deployed.
- **One-shot inputs** such as the Plex claim token: used for the first start and deleted afterwards.
- **Notes:** a short app-supplied line (its manifest's `install_note`) about what the app needs, such
  as Immich's memory footprint before it indexes photos. It is informational only and never blocks
  the install.
- **Immich and its mobile app:** a first install is behind Stackhull's sign-in (`sso`) with nothing exempted, because
  Immich's first-run admin claim lives in its API. The Immich mobile app cannot connect through the Stackhull sign-in, so
  Immich's own login (`app`), which Stackhull moves it to once it has set the admin up, is the mode for mobile use.

The install pulls the images by digest, renders the app's compose project (`cs-<app>`), creates its
config directory under `config_root`, generates its secrets, starts it, waits for its health probe,
then configures it and **links** it to the other installed apps (API keys, download clients,
indexers, notification hooks). `cs links list` shows the links and their state; `cs links sync`
reconciles them now. The end-to-end view of what a fresh deployment automates, and the full map of
which app is wired to which, is in [capabilities.md](capabilities.md).

Every app runs in its own compose project. `cs remove <app>` takes the app down and forgets it; its
config, data and secrets are kept, and it is refused while another app requires it.

## Exposure

| Exposure | Reachable from |
|---|---|
| `internal` | Only other apps, by name on the bridge |
| `lan` | A host port on the LAN ([networking.md](networking.md)) |
| `domain` | `https://<app>.<domain>` through the built-in Traefik, with a certificate ([certificates.md](certificates.md)) |

## Moving an installed app

An installed app can be moved between the exposures its definition allows, in either direction, from **App →
Settings → Access → Address**: a radio group of Internal, LAN port and Domain, each with what it means and its
address. The same move is `PUT /api/apps/{id}/exposure` (a 202 with a job id) and
`cs app settings <app> --exposure internal|lan|domain`.

The server decides the sign-in, never the client:

- **To Domain**, an app with no login of its own (Prometheus, Loki, Alloy, Heimdall) always gets the Stackhull
  sign-in. An app with its own login keeps the mode it had (the Login switch's choice) if it comes from Internal,
  and takes its definition's default from a LAN port, where the stored choice was inert.
- **To a LAN port**, an app with its own login runs on that login: a LAN port skips the Stackhull sign-in, so there is
  nothing else in front of it. An app with **no** login of its own is **refused**, whatever its definition lists:
  the port would be open to everything on the network. If the app's own login is off (or could not be checked) when
  it lands on the domain with `app` mode, the move still happens but behind the Stackhull sign-in, so it is never left open
  by it.
- **To Internal**, the route and the address go away; the mode is kept for a later move back.

A landing place that is risky (the same three codes a new install checks, with the same sentences) needs the
checkbox under the choices, or `acknowledge: [<app>]` on the API; the CLI asks, or takes `--yes-risk`. The move
restarts the app once, then makes the rest follow: the published ports, the DNS names (a domain name added or, for
Internal, removed through the normal reviewed change), the certificate names (the host is added, or dropped at the
next renewal; it is not re-issued just for a removal) and the app's links (Grafana's datasources and the Stackhull ntfy
channel re-sync).

Every move checks what it wrote before it reports success: on the domain the app's route exists on its host, on
HTTPS with TLS, behind the Stackhull sign-in (or the Stackhull cookie strip for `app` mode), and an app with no login of its own
has no route without it; anywhere else no route is left; the published ports are exactly the ones the exposure calls
for. If any check fails, the app is put back where it was (row, ports and route) and the job fails with the reason,
so a broken render never leaves an app public. See [security.md](security.md) S24.

## No domain yet?

Most apps default to `domain`, and a domain app has no address until the host has a domain (Settings, Domain).
With no domain (none set, or the step skipped) a **new install** therefore takes this rule:

- An app whose manifest allows `lan` installs on a **LAN port** instead. This is the case for most apps, Plex,
  Jellyfin and Grafana included. The Store's install summary shows `lan` and the address, and the Advanced exposure
  select starts on it. In the stack checklist and the setup wizard's Apps step every row carries a small label that says where it
  will live (Domain, LAN or Internal). Existing installs keep their stored exposure and only new installs follow
  this rule, so setting a domain later does not move an installed app: move it with the Address control in its Settings tab (see "Moving an installed app" above).
  When two new LAN apps serve their web UI on the same port (qBittorrent and SABnzbd both use 8080), the later
  install takes the next free web port and the install log says which; the Open link shows it. That web port is
  published on the LAN only: it is dropped when the app moves to a domain and returns on a move back to LAN. A port
  the manifest fixes is never moved (D48, [networking.md](networking.md)).
- An app that **needs a domain** is refused: **Stalwart** (it is served on the domain only), **Chrome** and
  **Firefox** (a LAN port would publish an unauthenticated browser, so SSO on a domain is their only gate),
  **Cleanuparr** (it removes downloads, so it is never put on a LAN port), **Vaultwarden** (the web vault needs
  https, and a LAN port is plain http), **SnappyMail** (its session cookie is only sent over https, so a login would
  not stay on a LAN port), and **Heimdall**, **Maintainerr**, **Threadfin**, **Homepage**,
  **Prometheus**, **Loki** and **Alloy** (they have no login of their own, and a LAN port skips the Stackhull
  sign-in, so the app would be open to your network). In the stack checklist and the wizard its row is disabled
  and says "Needs a domain", with a link to Domain settings (in the wizard, back to the Domain step).
  In the Store, Confirm install stays off until you set a domain, or choose another exposure the app allows under
  Advanced. The CLI and the API answer with the same message, and nothing is written.
- A stack install and the wizard leave those apps unticked.
- A **LAN port skips the Stackhull login.** An app with no login of its own may not take one: no bundled app with a web
  port is without either its own login or an internal/domain-only exposure. A custom app that still allows `lan`
  without a login is warned about in the stack checklist, the wizard and the Store's install summary (the summary
  also when you pick LAN under Advanced). An app already on a LAN port keeps working: `cs doctor` says how to move it
  ("App → Settings → Address"), and nothing is moved automatically.
- A **LAN port can hand the administrator to the first visitor.** An app that has a login of its own but makes its
  administrator when the first person opens it gives that account to anyone on your network who gets there first:
  today Better-ccflare, Uptime Kuma, Wizarr and Seerr. Create the account (for Better-ccflare, its first API key)
  right after the install. Stackhull claims Uptime Kuma's admin itself as soon as the app is up, so there only the gap
  before the claim is exposed.
- A **LAN port is plain http**, and an app that needs https may not work properly there: today SnappyMail and
  Vaultwarden. A browser keeps the vault's encryption off an http page and does not send SnappyMail's secure session
  cookie back, so each is refused with no domain unless you choose LAN under Advanced, and that choice shows this
  warning.

### Acknowledging a risky install

Each of the LAN risks above (`no_login`, `first_visitor_admin`, `needs_https`) is a **warning**, in plain words, on
the app's row in the stack checklist and the wizard's Apps step and in the Store's install summary. The server
also **refuses** to place a new app on a LAN port with a risk until the request says it was shown: a 422 that names
the apps and the risks, in the same words. The API takes `acknowledge`, a list of app ids (at most 64), on the ways an
app is installed: `POST /api/apps/{id}/install`, `POST /api/stacks/{id}/install` and the wizard's
`POST /api/system/setup/install/start`, and on a switch (`POST /api/apps/{id}/switch`, whose target is a new install).
The dashboard sends it for exactly the ticked apps whose warning is on screen,
and says so above the Install button ("Installing Uptime Kuma accepts the warning above"); it never sends one
silently, and a 422 shows the server's message. An acknowledgement for an app with no risk is ignored. Only a new
risky placement needs it: an app that is installed already (a re-install, an adoption) is not refused, and nothing
moves an installed app to a LAN port. The stack and app lists and the install preview carry the `lan_risks` codes and
a sentence for each, so a client can show what the server will require.

**A domain can have the same risk.** An app whose only login is its own (`auth: app`, no Stackhull sign-in in
front of it) and that makes its administrator from the first visitor is open to the whole internet on a domain, not
only to your network: today Seerr and Wizarr. They are a risk by default, so installing either needs the
acknowledgement ("Anyone on the internet who opens it before you finish its setup becomes its admin. Finish setup
right after install."), and their checklist item says the same. The apps Stackhull sets the login up for itself (a claimed
first admin, as for Uptime Kuma) have none, even on their own login: Stackhull already owns the admin. An app
Stackhull cannot set up, such as Better-ccflare (its first key is yours), shows the warning in the Login switch, and an
install or switch to its own login then needs the acknowledgement too.

**`internal` can close ports (`internal_ports_closed`).** An app on `internal` publishes no host ports, so an install
or a move that explicitly places an app on `internal` does not publish the host ports it would otherwise publish (its
default ports and your `network.binds`), and the message names them. Acknowledge it, the same way, to go ahead.

**The install job enforces it too.** The 422 above is the early answer; the job that installs the app asks again,
before it writes anything, so a client that skips the check gets nothing from skipping it. That closes four ways
past the request: an app row left behind by a removal or an options edit that already says `lan`, a plan's retry and
skip (the wizard and a stack store which apps were acknowledged, so a retry carries them; a plan stored before
Stackhull 1.6.1 asks again), a domain cleared after you acknowledged (the install falls back to a LAN port with
no login, and the job refuses it), and a switch (checked in its preflight, before the old app is removed). The job's
error carries the same sentence as the 422.

On the command line `cs install <app>` prints the same sentences and asks `Install <app> on the LAN anyway? [y/N]`
(`on your domain` for the domain case) on a terminal. Off a terminal it refuses and tells you to pass `--yes-risk`
(`--yes-lan-risk` is the old name and still works), which acknowledges the app in that install.

## Login (domain apps)

Each app has one Stackhull login mode that the panel switch turns on. For most apps it is `sso`. An app that
declares `bypass_paths` (paths such as `/api` that skip the panel check, so mobile apps and other services can use
the app's own key) uses `sso+bypass` instead: adguard, audiobookshelf, bazarr, jackett, jellyfin, lidarr, prowlarr,
radarr, sabnzbd, sonarr, tautulli and whisparr. Better-ccflare is the exception: its switch sets `sso+strict` (the
sign-in on every path, its bypass paths included), and `sso+bypass` is a second mode only the API and an install
request can set.
An app with its own login gets one **Require Stackhull login** switch in its Settings:

- **On**: the Stackhull login applies (the app's mode above; a mode set through the API is kept as it was).
- **Off** (`app`): the Stackhull login is skipped and only the app's own login protects it. Allowed only while
  that login is on; a guard checks every 15 minutes and turns the Stackhull login back on if it is off.

An app with its own login keeps it by default (AdGuard is the one exception: a new install starts behind the
StackHull sign-in, see [AdGuard](#adguard-the-stackhull-sign-in-goes-first)): Stackhull sets the login up (a generated or seeded
password, a claimed first admin) and shows it under Credentials. A **new install** of an app whose login Stackhull
sets up renders with the Stackhull login in front first, and moves to the app's own login once Stackhull has verified it
works. If the check cannot confirm the login, the Stackhull login stays on, the app's checklist says so, and
`cs doctor` warns; nothing is left open. On upgrade Stackhull makes the same check once per host: an app still on
its old SSO default moves to its own login once it is confirmed, and a mode you chose yourself is left alone.

An app with only one possible state (no own login, or only its own login) shows a one-line note instead.

Some apps are locked to one mode (chrome and firefox to SSO; plex, seerr and wizarr to their own login).
CrossSeed has no web login and stays internal-only. Changing the mode asks for re-auth. See
[security.md](security.md#which-apps-use-which-login) for the app-by-app table.

Chrome and Firefox are more than a browser tab behind that sign-in. Each is a full desktop in its container: the
profile (cookies, saved logins, history) survives restarts, and the browser reaches whatever the host's network
reaches, your LAN included. Anyone signed in to StackHull can therefore use that browser with its saved logins
and its LAN reach. Treat the panel login as the key to it, and remove the app when you no longer need it
([security.md](security.md#documented-exceptions)).

SnappyMail shows why a new install can wait behind the StackHull sign-in. Its own login is the admin password the
app generates on the first visit to its admin page, which StackHull makes at install and then stores under
Credentials. Until the app has that password, its admin page would let anyone in without one, so the app's login
check never reads `on` (it reads `unknown` before the app has written its configuration file, then `off`), the
StackHull sign-in stays on, and `cs doctor` lists the app under `auth.login_policy`. On a
domain nothing is reachable without a login in that window. The check runs right after the install, then every
15 minutes, and moves the app to its own login once the password is set.

Plex can additionally be served on its own client port through the edge: turn on **Settings → Domain & certs →
Raw TCP routes** and Traefik publishes 32400 on its own entrypoint, forwarding the connection to Plex without
terminating TLS. The direct host port (64209 at install) keeps working beside it until you remove it; the route
has no Stackhull sign-in, so Plex's own login is the only gate
([networking.md](networking.md#raw-tcp-routes)).

## App settings

An app can declare editable environment settings in its manifest (`settings:`). They show as a
"Settings" section on the app's Settings tab (a select, number, toggle or text field, with help text
and a reset-to-default button) and are saved with the rest of the app's options. A change takes
effect when the app is redeployed: the panel offers "Apply now".

```
cs app settings <app>                       # key, env, type and value (a default is marked)
cs app settings <app> --set strategy=session --set retries=3
cs app settings <app> --reset retries       # back to the default
```

Apps that opt in also accept **extra environment variables**: any name and value except the ones Stackhull or
the manifest already sets (PATH, HOME, TZ, PUID, PGID, UMASK, NODE_OPTIONS, JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, BASH_ENV, ENV, PERL5OPT, RUBYOPT, GCONV_PATH, HOSTALIASES, NVIDIA_VISIBLE_DEVICES, NVIDIA_DRIVER_CAPABILITIES, `*_PROXY`, `LD_*`, `DOCKER_*`, `COMPOSE_*`, `CS_*`, `PYTHON*`, `SSL_CERT_*`),
at most 50, each value printable and at most 4096 characters.

```
cs app settings <app> --env LOG_LEVEL=debug
cs app settings <app> --env API_TOKEN=- --secret    # the value is read from stdin, not argv
cs app settings <app> --unset-env LOG_LEVEL
```

A secret variable is write-only: it is stored with the other credentials, shown as "set", needs a
recent re-auth to change (so does any change to the extra variables) and is never written to a log or the database.

## Credentials

```
cs credentials list sonarr
cs credentials reveal sonarr api_key
cs credentials rotate sonarr api_key
cs credentials set qbittorrent webui_password --current < pw.txt
```

A reveal, a set and a rotate ask for re-auth in the panel and are recorded in the audit log. A value is
never shown by `list` or written to a log.

Some apps read their password only on their first start, so changing the stored value would leave the app's
own login on the old one: those secrets cannot be rotated by Stackhull, and the password is changed inside
the app. For wg-easy, use Account → Password in its panel (the user menu), or the image's own CLI inside the
container: `cli db:admin:reset` (it asks for the new password, which must be at least 12 characters, and clears
two-factor authentication) or `cli db:admin:reset --password <new password>`. Record the new value back with
`cs credentials set wg-easy password --current` (the value is read from stdin); otherwise the daily check
reports the stored password as rejected.

For an app with a credentials check, `cs credentials set <app> <name> --current` waits for the check it starts
and prints the verdict: `stored and verified: the app accepts it`, `stored, but the app rejects it (<reason>)`
(exit 1; the value stays stored, so fix it in the app or set the right one) or `not confirmed (<reason>)`.
When the check could not run (the app was busy the whole time, or has no image to check with) the command prints
`not checked; run cs credentials verify <app>` and exits 0; when the check job itself failed it prints
`the check did not finish (<status>): cs credentials verify <app>` and exits 0. `--no-wait` prints the check's job
id instead. The panel shows the same check as a job.

The check also runs after every install, redeploy, start, restart and rotation of the app and once a day. When
an automatic check finds a stored value the app now refuses, Stackhull sends a `credential_rejected` notification
(warning) once; it sends no further login with that value until the value changes or you check it by hand
(`cs credentials verify <app>`).

A rotation stores the new value only after the app has started with it and passed its health gate. An app pack
can ship a `rotate` hook that also writes the new value into the app's own copy; see
[App packs](app-packs.md#credentials-a-pack-seeds-itself).

## Container hardening

Every container Stackhull creates is hardened by default: `no-new-privileges` (a process cannot gain a privilege,
through setuid or a capability, that its image user did not have) and a `pids_limit` of 1024 (512 on the shared
gluetun, 256 on the Docker-API proxy). It applies on a container's next creation, so after an update the
doctor's `apps.pending_redeploy` check lists the installed apps whose render changed and a redeploy each
applies it; nothing is redeployed for you. A custom app that is privileged or on the host network gets neither
setting. Why some bundled apps opt out, and the memory limits you can set yourself, are in
[security.md](security.md#network-isolation) under "Container hardening". A manifest opts an app out with
`no_new_privileges: false` or `pids_limit: null` plus a `hardening_note` explaining why; a sidecar can ask main
to wait for its image's HEALTHCHECK with `wait_healthy: true`.

## Custom apps

**code-server and the app configs.** code-server's workspace is `config_root/Code-Server/workspace`. To edit
the other apps' config files from it, set the option `workspace_configs` to `true` (default `false`) and
redeploy (turning it on asks for a recent login, and `cs doctor` check `apps.workspace_configs` warns while it
cannot be honoured): the whole `config_root` then appears read-write at `/home/workspace/configs`. Stackhull refuses the option
when `config_root` is `/` or holds the Stackhull state, the install dir or the secrets dir, and it never mounts
`/home`, the data root or any `.env`. code-server runs as the media user (`puid:pgid`, default 911:911, umask
002); Stackhull does not chown or chmod anything for it, so a config file owned by another user is read-only to it.

You can add an app that is not bundled from a definition file (an image, a tag, a web port, mounts,
environment and secrets):

```
cs custom preview --file myapp.yml
cs custom add --file myapp.yml --acknowledge privileged
cs custom edit custom-myapp --file myapp.yml
cs custom rm custom-myapp
```

A custom app's id is `custom-<slug>`, so it can never shadow a bundled app. Custom apps get no
hooks and no links. **Guardrails:** these settings hand the container part of the host, and each one
must be acknowledged (in the form, or with `--acknowledge <id>`); editing the definition voids the
acknowledgement:

| Guardrail | Risk |
|---|---|
| `privileged` | The container gets every device and capability on the host |
| `host_network` | It shares the host network stack and bypasses the bridge and any port isolation |
| `docker_sock` | Docker socket access is root on the host |
| `cap_add` | Added capabilities widen what the container can do on the host |
| `host_path_outside_roots` | It can read or change host files outside Stackhull's directories |

A custom app behind the VPN may not use host networking, privileged mode or a capability that could
get around the tunnel.

## App packs

Apps that are not in the bundled catalog — including a private app whose image sits behind a
registry login — can be added as a **pack**: a directory with a `pack.yml` and one
`apps/<id>/app.yml` per app, installed with `cs pack add`. Pack apps are first-class once loaded.
A pack's `hooks.py` runs as root, so a pack loads only after you confirm its content hash. See
[app-packs.md](app-packs.md).
