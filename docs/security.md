# Security

This page explains what StackHull protects, how the login works, which actions ask for the
password again, and the places where it knowingly does something a careful reader might not expect.

## The trust model in one paragraph

The manager runs **as root** and controls the Docker socket, because deploying containers, binding
host ports and writing app config needs it. So **whoever holds the admin login controls the host.**
There is exactly one admin account. The panel is the only door: protect the password, enrol the
second factor when the panel is reachable from the internet, and keep the host's own SSH access
separate from it.

## What is protected

- **The admin login** (password and second factor) and the sessions it creates.
- **App secrets** (API keys, passwords, tokens) in the secrets store under the state directory,
  readable by root only. The panel and the CLI show a secret only when you ask to reveal it, and
  that asks for re-auth.
- **The certificates' private keys** and the Cloudflare tokens.
- **The backup key** (`backups.key`). It is never written to a backup target.
- **The database** (`cs.db`), which holds the settings, jobs and session records.

No secret value is written to a log, a job record, an event or a notification. The daemon writes
every log record, tracebacks included, through one redacting handler, so a registered secret is
masked even inside an exception message. A log call with a bad format string writes only a fixed
line naming its logger and source location, never its arguments or a traceback.

The stack-file drift baseline follows the same rule. At deploy completion StackHull records a
sha256, the size and the permission bits for `compose.yml`, `.env` and every regular file under
`files/` — never a file's contents and never a per-secret digest — and the nightly check reports
changed relative paths only. A digest of a whole file is not a practical oracle for a secret inside
it, and no path or digest is ever logged alongside a value.

## The admin login

- One admin, created in the setup wizard with the **setup token** that `install.sh` prints. A setup
  token is valid for 24 hours and works once. `cs setup --issue-token` prints a new one;
  `cs setup --reset-admin` deletes the admin (and every session) so you can create it again.
- The password is 12 to 1024 characters and must differ from the username. There are no
  composition rules. It is stored as an argon2id hash.
- **Failed logins are rate limited:** 5 failures in 15 minutes from one address lock that address,
  starting at one minute and doubling up to one hour. A global slow-down also covers many addresses
  at once: 20 failures within that same 15-minute window (loopback failures do not count) lock every
  non-loopback address — the operator's included — for at most 5 minutes, and a sustained spray
  re-arms it. A completed sign-in clears it for everyone at once; with a second factor on, a correct
  password alone only earns a challenge and does not clear it. Loopback is never locked by the
  global slow-down.
- **The second factor** is TOTP (RFC 6238, any authenticator app), with 10 one-use recovery codes.
  Enrol it in Settings, Auth. `cs auth totp status` shows it, and `cs auth totp disable` turns it
  off from the host (when you lost the device and the recovery codes). Keep the host clock in sync:
  a clock off by more than about 30 seconds rejects every code (doctor `os.time_sync`).

### Sessions

- The panel cookie (`cs_admin`) is host-only, `SameSite=Strict`, and paired with a CSRF token.
- With a domain set, a second cookie (`cs_sso`) lets the built-in Traefik check your login in front
  of apps. It can only verify; it cannot change anything in the panel.
- `auth.session_ttl` (at most 90 days), `auth.session_idle` (at most 7 days) and
  `auth.reauth_window` (at most 1 hour) are capped. A larger stored value is clamped and
  `cs doctor` warns (`auth.session_caps`) until you save Settings, Auth once. A session older than
  `session_ttl` is refused whatever its stored expiry.
- Changing the password signs out every other session.

### Re-auth

These actions ask for the password again (and the second-factor code when it is on), unless you
confirmed it within `auth.reauth_window`:

- revealing a secret, setting a secret's value, rotating a secret;
- changing an app's login mode;
- the web shell;
- any restore, and an update rollback;
- the migration's apply, rollback and finalize;
- changing the session policy (`session_ttl`, `session_idle`, `reauth_window`);
- storing a Cloudflare token;
- creating a notification channel with a secret, or changing a channel's destination, kind or
  secret;
- changing the VPN credentials or endpoint;
- starting a self-update from the panel;
- changing the password while the second factor is on (needs a code).

The CLI on the host uses a local token that only root can read; it counts as re-authenticated,
because root on the host already controls everything.

## Publishing apps

Each app has an **exposure**: `internal` (only other apps reach it), `lan` (a host port) or
`domain` (`<app>.<domain>` through the built-in Traefik, with TLS). For a `domain` app you choose
the **login mode**:

- **StackHull login on** (`sso`, or `sso+bypass` where the app declares `bypass_paths` such as `/api`;
  better-ccflare also has `sso+strict`, the sign-in on every path including its bypass paths):
  you must be logged in to the panel to reach the app; a bypass path skips the panel check so other
  apps and mobile clients can use them with the app's own key.
- **StackHull login off** (`app`, the "Require StackHull login" switch): the panel check is removed; the app's own
  login is the only gate.

StackHull allows "off" only while the app's own login is on, and a guard checks it every 15 minutes: if the
app's own login turns out to be off, the StackHull login is turned back on. The guard covers only apps that
allow a StackHull sign-in mode. An app whose manifest allows its own login only (plex, rustdesk, stalwart) has
no sign-in to go back to, so the guard skips it and nothing turns a StackHull sign-in on for it.
For those apps the signal is `cs doctor`: it warns about every app published on its own login only
(`edge.app_login_only`) and fails when an app's own login is off (`edge.app_login_off`).

The panel's cookies are stripped from every request before it reaches an app, in every mode.

**Host ports follow the exposure.** An `internal` app publishes no host port: no manifest default and no
operator bind. Apps reach each other by container alias on the Docker network, so nothing depends on a host
port. The reason is Docker: it writes its own DNAT rules, which take a packet before ufw's rules see it, so a
port published on the wildcard (`0.0.0.0`, `::`) is reachable by whatever can reach the host, whatever ufw says.
The edge (Traefik 80/443) and `lan`/`domain` apps are unchanged. A manifest port marked `forward: required` (a
DNS-over-TLS port, say) cannot work at `internal`: move that app to `lan` or `domain`.

**Raw TCP routes.** An app can declare a raw TCP route that the edge serves on its own port (Plex: 32400). It is
opt-in per host (`edge.raw_tcp`, off by default) and rendered only on the `domain` exposure, while the app's
effective login mode is its own (`app`). There is no StackHull sign-in on it and StackHull never terminates its
TLS: the app's own login is the only gate, so an app that declares one must have its own login. Every client looks
like the Traefik container to the app, because nothing forwards the client address; treat the app's IP-based trust
lists as meaningless for these connections. The ports must be forwarded at the router, and protection is whatever
the app itself enforces. Only Plex's client port is routed: its Companion (8324), DLNA (32469), GDM discovery
(32410-32414/udp), SSDP (1900) and mDNS (5353) ports are not. See
[networking.md](networking.md#raw-tcp-routes).

**Grandfathered installs.** An app already `internal` when this rule arrived keeps exactly the ports it
published (a flag set once by the upgrade, `publish_legacy`), so nothing stops working. `cs app legacy-ports`
lists them and `cs app close-ports <app>` (or the panel) closes them by redeploying the app, so it restarts; `cs doctor`
reports them as `net.wildcard_published` (warn). To narrow a `lan`/`domain` port to one address instead of the
wildcard, set a publish address ([networking.md](networking.md#the-publish-address)); it applies to app ports without
a router forward, while the edge (80/443, Traefik's TCP entrypoints such as mail) and forward-declared ports (for
example AdGuard's DNS-over-TLS) stay on the wildcard because the router forward and the forward check read them. A `p2p` port is never
published while its app is on the shared VPN.

## Which apps use which login

Every installable app is one of four login classes. The class comes from the app's own definition, not from you:

- **Own login** — the app has its own login and the StackHull sign-in is off from its first start.
- **StackHull sign-in, then own login** — a new install starts behind the StackHull sign-in while StackHull sets the app's login up, then moves to the app's own login once StackHull has verified it works. AdGuard also starts there but stays there (see [AdGuard signs in twice](#adguard-signs-in-twice)).
- **StackHull sign-in only** — the app has no login of its own; the panel login protects it.
- **No web login** — the app has no login of its own and stays on an internal network.

| App | Stack | Own login | Default on install | After install | Bypass paths | How to change |
|---|---|---|---|---|---|---|
| Bazarr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | /api | Login switch |
| Jackett | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | /api, /dl | Login switch |
| Lidarr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | /api, /ping | Login switch |
| Maintainerr | Arr automation | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| Profilarr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | — | Login switch |
| Prowlarr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | /api, /ping | Login switch |
| Radarr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | /api | Login switch |
| Seerr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once setup is finished | — | Login switch |
| Sonarr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | /api, /ping | Login switch |
| Whisparr | Arr automation | Yes | StackHull sign-in, then own login | Own login, once verified | /api | Login switch |
| Audiobookshelf | Media servers | Yes | StackHull sign-in, then own login | Own login, once verified | /api, /login, /logout, /auth/refresh, /status, /ping, /socket.io, /hls, /public/session | Login switch |
| Jellyfin | Media servers | Yes | StackHull sign-in, then own login | Own login, once verified | /System/Info/Public, /Users | Login switch |
| Plex | Media servers | Yes | Own login | Own login | — | Locked to its own login |
| Stash | Media servers | Yes | StackHull sign-in, then own login | Own login, once verified | — | Login switch |
| Tautulli | Media servers | Yes | StackHull sign-in, then own login | Own login, once verified | /api | Login switch |
| Threadfin | Media servers | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| Wizarr | Media servers | Yes | StackHull sign-in, then own login | Own login, once setup is finished | — | Login switch |
| Autobrr | Downloads | Yes | StackHull sign-in, then own login | Own login, once setup is finished | — | Login switch |
| Byparr | Downloads | No | No web login | No web login | — | Locked (internal only) |
| Cleanuparr | Downloads | Yes | StackHull sign-in, then own login | Own login, once verified | — | Login switch |
| CrossSeed | Downloads | No | No web login | No web login | — | Locked (internal only) |
| FlareSolverr | Downloads | No | No web login | No web login | — | Locked (internal only) |
| Qbittorrent | Downloads | Yes | Own login | Own login | — | Login switch |
| SABnzbd | Downloads | Yes | Own login | Own login | /api | Login switch |
| Trawl | Downloads | No | No web login | No web login | — | Locked (internal only) |
| SnappyMail | Mail | Yes | StackHull sign-in, then own login | Own login, once verified | — | Login switch |
| Stalwart | Mail | Yes | Own login | Own login | — | Locked to its own login |
| Immich | Files and documents | Yes | StackHull sign-in, then own login | Own login, once verified | — | Login switch |
| Paperless | Files and documents | Yes | Own login | Own login | — | Login switch |
| SFTPGo | Files and documents | Yes | Own login | Own login | — | Login switch |
| AdGuard | Network | Yes | StackHull sign-in, then own login | StackHull sign-in, then own login | /dns-query, /apple | Login switch |
| Better-ccflare | Network | Yes | StackHull sign-in, then own login | Own login, once verified | /v1, /health | Login switch |
| WG-Easy | Network | Yes | Own login | Own login | — | Login switch |
| BetterDesk | Remote access | Yes | Own login | Own login | — | Login switch |
| Chrome | Remote access | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| CortenDesk | Remote access | Yes | Own login | Own login | — | Login switch |
| Firefox | Remote access | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| RustDeskServer | Remote access | Yes | Own login | Own login | — | Locked to its own login |
| Vaultwarden | Security | Yes | Own login | Own login | — | Login switch |
| Code-Server | Management | Yes | Own login | Own login | — | Login switch |
| Heimdall | Management | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| Homepage | Management | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| Portainer | Management | Yes | Own login | Own login | — | Login switch |
| Alloy | Observe | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| Grafana | Observe | Yes | Own login | Own login | — | Login switch |
| Loki | Observe | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| ntfy | Observe | Yes | Own login | Own login | — | Login switch |
| Prometheus | Observe | No | StackHull sign-in only | StackHull sign-in only | — | Locked to StackHull sign-in |
| UptimeKuma | Observe | Yes | StackHull sign-in, then own login | Own login, once verified | — | Login switch |

**Login switch** is the app's Settings → **Require StackHull login** switch. Turning it off makes the app's own login the only gate; StackHull allows that only while that login is on, and a guard checks every 15 minutes and turns the StackHull sign-in back on if it is off. The guard covers only apps that allow a StackHull sign-in mode; crossseed, plex, rustdesk and stalwart allow their own login only, so the guard skips them and the `edge.app_login_only` doctor warning is the signal for those. Changing the mode asks for re-auth. There is no `cs` verb for the login mode today: the panel switch calls `PUT /api/apps/<app>/auth-mode`, and the CLI has none. The other values are fixed by the app's definition — an app with no login of its own can never get one, and an app whose login exists only after its setup (Seerr, Wizarr, Autobrr) starts behind the StackHull sign-in on a new install and then moves to its own login.

StackHull moves a "StackHull sign-in, then own login" app to its own login once that login (or, for an app with no account until setup, its setup) checks out (retrying every 15 minutes until then). If StackHull cannot confirm it, the StackHull sign-in stays on and nothing is left open. An app already installed when this behaviour arrived keeps the mode it has. AdGuard is the exception: it starts behind the StackHull sign-in and stays there (see below). See [apps.md](apps.md#login-domain-apps).

Better-ccflare starts on `sso+strict` on a new install: the StackHull sign-in covers every path, its bypass paths (`/v1`, `/health`) included, so until the app's own login is verified `/v1` is not reachable. The policy moves it to its own login once a `btr-` API key exists (the app answers 401 on `/api/accounts`), after which `/v1` is guarded by that key. An upgrade does not restyle a stored mode: a host that stored `sso+bypass`, or a plain `sso` from an earlier release, keeps its bypass, and a stored `app` is unchanged. Only a policy row that is still `pending` or `unconfirmed` is moved to `app` once the key check passes; a settled row stays where it is until the operator changes it. `cs doctor` reports `apps.ccflare_api_keys` as a failure while the app is on the domain, has no active key and its mode leaves `/v1` open.

`cs doctor` covers the result: `auth.login_policy` (an app still waiting for its own login), `edge.lan_without_login` (an app with no login of its own on a LAN port), `edge.app_login_only` (an app published on its own login only) and `edge.app_login_off` (an app's own login is off, so the StackHull sign-in is forced back on).

**Bypass paths differ between the Arr apps.** Sonarr, Lidarr and Prowlarr bypass `/api` and `/ping`; Radarr and Whisparr bypass `/api` only. Every one of them answers `/ping` without a login itself, so a monitor pointed at `https://<app>.<domain>/ping` gets the app's answer from Sonarr, Lidarr and Prowlarr but the StackHull sign-in redirect from Radarr and Whisparr while their StackHull login is on. StackHull's own health check reads `/ping` inside the container and is not affected; an external monitor of Radarr or Whisparr should call `/api/v3/system/status` with the app's API key instead.

RustDeskServer has no web interface and no login at all. Its **Own login** row only mirrors a flag its sign-in mode needs; its clients authenticate with the server key pair, not a password.

Traefik is the built-in edge: it has no login of its own, is not an app you install, and is not in the table.

### AdGuard signs in twice

AdGuard's own sign-in limiter sees every visitor as the proxy address, so failed sign-ins from anyone pause everyone's
sign-in, the admin's included. A new AdGuard install therefore starts on `sso+bypass`: the StackHull sign-in goes first,
AdGuard's own login stays on behind it, and only the DNS client paths skip the StackHull sign-in because DNS clients cannot
sign in to the panel: DoH (`/dns-query`, and the ClientID form `/dns-query/<id>`) and the Apple profile downloads
(`/apple/...`). They stay reachable.

The trade-offs:

- The admin signs in twice: the StackHull sign-in, then AdGuard's own login.
- A client that signs in to the AdGuard panel host with Basic auth (a mobile app, a script) no longer has the direct path:
  the StackHull sign-in answers it first.
- Turning **Require StackHull login** off puts AdGuard back on `app` mode (its own login only) and restores that direct
  path. It also brings the exposure above back, so failed sign-ins from anyone pause the admin's sign-in again.
- Only a new install starts this way, unless a stored login setting survived from a previous install (a removed and
  reinstalled AdGuard keeps the login it had stored). An AdGuard that is already installed keeps the mode it has stored,
  and nothing changes on upgrade. While an installed AdGuard on the domain runs on its own login only, `cs doctor` names it under
  `edge.app_login_only`.

## Network isolation

Apps are segmented by stack: each stack has its own Docker bridge (`cs-<stack>`), an app's containers
join only their own stack's bridge, and a consumer joins a provider's bridge only while an active link
keeps it there. The container-to-container reach that one shared bridge used to give every app — Chrome
reaching Vaultwarden's internal port, a media app reaching Stalwart — is what closes. See
[networking.md](networking.md#what-the-isolation-covers).

The boundary is **container to container only**. Host-published ports (`lan`) and Traefik routes
(`domain`) are unchanged, so this is not a perimeter against the internet or the LAN; it is a boundary
between containers. Traefik and the manager reach every network by design, because a route and a probe
must resolve wherever the app sits.

The boundary runs between stacks, not inside one: containers of the same stack reach each other's ports. One
port worth knowing is SnappyMail's PHP FastCGI listener on 9000. The image's own web server talks to it over
loopback, but the image's php-fpm listens on every address and has no login, so any container on the Mail
stack's network can hand it a request directly and make it run PHP code in SnappyMail's container. The image
fixes that listener (changing it would drift from upstream on every update), so StackHull leaves it as it is and
relies on the stack boundary. What reaches it: the Mail stack's own containers, the main container of any app
linked to a Mail app (a linked consumer joins the provider's stack network while the link is active), a tool you
grant temporary access to that network, Traefik and the manager by design, and, with the VPN on for SnappyMail,
every other VPN member (see the VPN trust zone below).

The manager's bridge listener (`<gateway>:<port>`) answers a container with exactly two things: forwardAuth
(`GET /api/auth/verify`) and the health probe (`GET /api/health`, `/api/health/...`). Health answers `{"status": "ok"}` to an unauthenticated caller (and `/api/health/ready` answers 401); the version and the readiness checks (`/api/health/ready`) are for the loopback listener, the local token and a signed-in panel session. Any other request from a
container, including login, setup, the ACME webroot and the panel itself, is refused with 403 `forbidden`. Only
Traefik (the edge proxy, found by its core-network address) reaches the whole app over that listener, because it
proxies the panel and the certificate challenge through it. The loopback listener is unchanged.

**The VPN trust zone.** Every app with the VPN on runs inside the one shared tunnel namespace,
`cs-vpn-gluetun`. Those members therefore share a namespace and can reach one another whatever stack
they are in. From outside the namespace, a VPN member is reachable at `gluetun-IP:<port>` from a
container on a network the tunnel joined **only on the ports that network's members publish**: the tunnel
writes a port filter (`vpn.port_filter`; see [networking.md](networking.md#vpn)), so
another app on a joined network, and a compromised helper container on a member's sidecar network, sees
that subnet's member ports and nothing else. The trust boundary the filter does *not* narrow is inside
the namespace: turning the VPN on for apps in different stacks merges those members into one zone, and
`cs doctor` warns (`vpn.trust_zone`) while your members span stacks.

What that means today, concretely. The members share one loopback and one set of ports, so a member
can connect to `127.0.0.1:<port>` of every other member with no Traefik, no StackHull sign-in and no stack
network in between. Example: with qBittorrent and Chrome both on the VPN, qBittorrent can open
Chrome's web port on `127.0.0.1:3001`, which has no login of its own (derived from the code: Traefik
reaches that port at the tunnel's bridge address, so Chrome binds all addresses, loopback included;
not measured).
listens on `127.0.0.1:6379` for every member to reach. The tunnel also sits on every network its
members need, and the filter above covers *incoming* connections only: a member can open a connection
to any port of any container on those networks, including a stack the member is not in. With the VPN
on, an app's helper containers (for example Paperless's Redis, Gotenberg and Tika) sit on a network the
tunnel joins, so every member reaches them too. Whether to go further was an operator decision, taken
2026-12-06: today's behaviour is documented and accepted.

**Container hardening.** Every container StackHull renders is created without the ability to gain privileges and
with a process limit: `security_opt: ["no-new-privileges:true"]` on the main container and on every hardened
sidecar (a sidecar that needs its capabilities back sets `hardened: false` in its manifest, with the reason),
and `pids_limit` on every container (1024; the Docker-API proxy 256, the shared gluetun 512, which only runs a
few dozen processes). A main container does not drop capabilities and is not read-only: an app's image is the
unit that needs them, and the goal here is to stop a compromised process from becoming more privileged than
the image's own user, not to sandbox the image. A custom app that is privileged or on the host network gets
neither default, because a privileged container ignores both and a host-network one is already outside the
model. A bundled manifest may opt an app out with `no_new_privileges: false` or `pids_limit: null` and a
`hardening_note` stating the reason and the evidence, and no bundled app opts out of the new defaults today.
The one pre-existing sidecar exception is Immich's postgres, which sets `hardened: false` (it keeps the
image's capabilities to chown its data dir and drop to postgres) and records the reason as a manifest comment.

The limits apply when a container is created, so an installed app keeps its old settings until its next
redeploy. After the 1.8 update `cs doctor` (`apps.pending_redeploy`) lists every app whose render changed and
says why; nothing is redeployed automatically. The check cannot tell which part of a definition
changed, so a domain change and a render change read alike.

**Suggested memory limits (not enforced).** StackHull renders `mem_limit` only where a manifest asks for it; it does
not impose one, because a too-low limit OOM-kills a healthy app. These are starting points for editing a
manifest, not defaults:

| App | Suggested `mem_limit` | Why |
|---|---|---|
| chrome, firefox | 2048m (already set) | A browser per profile, several tabs |
| plex | 4096m | Transcoding buffers a stream's frames |
| jellyfin | 4096m | Same, with more hardware-accelerator drivers |
| immich-machine-learning | 2048m | Model inference, spikes on a first run |

**Temporary access grants.** An operator can grant an installed tool (a browser, an admin tool) live
access to an app's whole stack network for a bounded time (1 minute to 24 hours; `cs net grant`, or
the panel's Networking, Networks & ports page). The grant joins the tool's containers to that network with no aliases, so it
opens the whole stack net in both directions for as long as it is active, and the app's internal ports
are reachable from the tool as if it were a member. That is deliberate and bounded: it is refused for a
legacy (core-network) app, the edge and `cs-observe`, and a tool inside the shared VPN; it is removed
within a minute of expiry (and at daemon startup), or at once on revoke; and every grant, extension,
revoke and expiry is written to the activity log with the apps and the network, never an address.
`cs doctor` reports active grants and fails on one that outlived its expiry.

**The log and Docker-API exposure.** Alloy reads every app's logs
through the GET-only socket proxy, and that exposure is accepted because it is behind StackHull sign-in: logs
can hold secrets an app prints, so treat Loki as secret-bearing. The proxy sits on no network
(`network_mode: none`, a unix socket in a volume mounted only by the proxy and Alloy's own container), so no container on any net can
reach it. The `:ro` bind of the host Docker socket is **not** a write barrier; the proxy's GET allowlist
is the only control, which is why it is closed per app and never handed to a custom app. Homepage keeps
its read-only access (the container list and one container's stats, never inspect or logs).

## Install and update integrity

- `install.sh` is fetched at a **release tag**, never at a branch head (see
  [install.md](install.md)).
- It installs a pinned uv and a uv-managed Python, then the PyPI package **hash-pinned**
  (`--require-hashes`, against the sha256 PyPI publishes for that release). An offline install or
  self-update takes a local wheel (`--wheel`); a local wheel has no published hash to check, so
  only use one you built or verified yourself.
- A self-update installs into a new venv, runs `cs selftest` there, and switches only when it
  passes; a failing health check after the switch rolls back (see
  [updates-and-backups.md](updates-and-backups.md)).

## Backups

Backups are encrypted at rest by default on a fresh install (AES-256-GCM). The key is the secret
`backups.key`, kept on the host and never written to the target. Save the recovery key
(`cs backup recovery-key`, then `cs backup recovery-key --ack`): without it, an encrypted set
cannot be restored on a new host. Restores never follow a symlink, and a symlinked app config root
fails that app's backup.

## Documented exceptions

These are deliberate. Each is a place where StackHull does something with more privilege or wider access
than its general rules, because the feature needs it.

- **Portainer** gets the Docker socket. Installing it is the same as giving it root on the host.
- **Alloy** (the Observe app stack's log shipper) reads the Docker API: it lists the StackHull containers and follows their
  logs. It never holds the socket: a sibling `cs-alloy-dockerapi` container holds it read-only, sits on no network,
  and answers `GET` on a short list of paths only. The `:ro` bind is not a write barrier; the GET allowlist
  is. Through it Alloy can still read every container's environment,
  where apps keep their secrets, so only a bundled, reviewed app can use it; a custom app cannot ask for it.
  Logs themselves can hold secrets an app prints: Loki keeps them for 14 days, and Grafana's admin can read them.
  Loki, Prometheus and Alloy have no login of their own, so each defaults to the domain behind the StackHull
  sign-in, or internal on request; never a LAN port. They sit on their own `cs-observe` network, so the other apps
  cannot reach them there ([networking.md](networking.md#the-observe-network)).
- **Homepage** (the Manage stack's start page) also reads the Docker API, through its own
  `cs-homepage-dockerapi` proxy: GET only, on no network, and limited to the container list and one container's
  CPU and memory stats. It cannot inspect a container or read a log, so it cannot see any app's environment.
  For its tiles' widgets it keeps the keys of the apps you link to it in `config/services.yaml`, in plain text,
  readable by root and the media group (mode 0640), and inside the Homepage container; the qBittorrent entry is
  its WebUI username and password. Those never go to the browser. Homepage has no login of its own: the StackHull
  sign-in covers it at the edge, and it is never offered on a LAN port. Another container in the Manage stack can
  still call its API port directly and make it ask a linked app for the numbers a widget shows (never a key),
  which is why the widget set stays small and read-only.
- **The download-pipeline exporters** (Sonarr, Radarr, Lidarr, Prowlarr, SABnzbd and qBittorrent each have one) sit on
  their app's stack network, where they reach the app, and on `cs-observe`, where Prometheus reaches them. Only those six
  listed sidecars may; a custom app cannot. An exporter publishes no port and has no web route. Its app's API key (or
  qBittorrent's WebUI login) is an environment variable of the exporter container, like every StackHull secret; it does not
  read the app's config file. The qBittorrent exporter holds the WebUI login itself, which is admin-equivalent: an
  admin can set a `Run external program` command that runs as the media user. Any container on its app's stack network
  can read an exporter's `/metrics` without a login: it shows library counts, queue state and speeds. See
  [networking.md](networking.md#the-observe-network).
- **wg-easy** runs as root with `NET_ADMIN`, and **gluetun** (the VPN tunnels) has `NET_ADMIN` and
  `/dev/net/tun`. A VPN cannot work without them.
- **Chrome and Firefox** (the browser desktops) have no login of their own, so the StackHull sign-in is their only
  gate. Behind it is a desktop with a profile that persists across restarts (cookies, saved logins, history) and
  the network reach of the host, LAN included, so anyone signed in to StackHull can use that browser with its
  saved logins and its LAN reach. Neither is ever offered on a LAN port.
- **A custom app may ask for privileges** (privileged mode, host networking, the Docker socket,
  added capabilities, host paths outside StackHull's directories). The custom-app form shows each one
  with its risk, and you must acknowledge it (`--acknowledge` on the CLI). Editing the definition
  voids the acknowledgement. An app behind the VPN may not be privileged or add a capability that
  could get around the tunnel.
- **The manager runs as root** without `ProtectHome` or `ProtectSystem`, because it writes app
  config and data under the paths you choose. The bundled app hooks run inside the manager, as
  root.
- **The local token counts as re-auth** for the CLI (see above).
- **The web shell** opens a shell in an app's container from the browser. It asks for re-auth every
  time.
- **Traefik publishes ports 80 and 443** on the host when a domain is set, and any port of an app's raw TCP route
  while `edge.raw_tcp` is on (Plex: 32400). Those raw ports are outside the StackHull sign-in, by design: the
  app's own login is the only gate, and the app sees every client as the Traefik container
  ([networking.md](networking.md#raw-tcp-routes)).
- **SABnzbd keeps its UI password and API key in `sabnzbd.ini`** (plain text). It takes its login only from that
  file, and the login must be there before the first start, or the first visitor can set it. StackHull writes it before
  the container starts, so SABnzbd is never reachable without a login, and the file is 0660 owned by the app's own
  user, who rewrites it. qBittorrent's `qBittorrent.conf` holds only a password hash.
- **Some files are readable by the media group** (mode 0640, owner root, group = the media group
  id): the rendered compose projects and the certificate files, so apps that run as the media user can
  read their own config and the certificates. The ACME webroot is world-readable (0755), because
  Traefik serves the challenge from it. `webhooks.env` and Portainer's password file are 0640 for
  the same reason.
- **An adopted app may mount paths outside `config_root`**, kept from the v1 layout so the
  migration moves no data.
- **A registry on loopback may use plain HTTP** (for a local mirror). Every other registry needs
  HTTPS.
- **The IPv6 and connectivity probes** contact public test addresses.
- **`[dev] fixture_apps_dir`** in `cs.toml` loads app definitions from a directory; it exists for
  development only, and `cs doctor` fails while it is set (`dev.fixture_apps`).

## Reporting a problem

Report a security problem privately to the maintainers, not in a public issue. Include the version
(`cs --version`) and the output of `cs doctor --json` with any domain and address replaced.

## HTTP Strict Transport Security

Every HTTPS response from the panel, the apps and the external routes carries
`Strict-Transport-Security: max-age=31536000`, one year, with no `includeSubDomains` and no `preload`. The manager
adds it only to a request that arrived over HTTPS through the edge, and the edge adds it only on its HTTPS
entrypoint, so the plain-HTTP redirect, the ACME challenge and loopback calls never carry it. HSTS applies to the
whole host name, not to one port: once a browser has seen the header for a host, a plain `http://host` request is
upgraded to `https://host:443` before it is sent, so the plain-HTTP entry's redirect is never reached. With the
default `edge.https_port` of 443 that upgrade reaches the edge; with any other `edge.https_port`, nothing listens
on 443, so the plain-HTTP entry dead-ends instead of reaching the redirect, and the host must be used as
`https://host:<https_port>`.
