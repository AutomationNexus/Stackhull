# Changelog

All notable changes to StackHull are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The authenticator issuer stays `Stackhull`; an authenticator enrolled before a display rename of the
  product keeps its label, with no re-enrolment needed.

## [1.1.1] - 2026-12-12

A follow-up to 1.1.0: the mail DNS plan reads every key a Stalwart 1.x host publishes, the Wizarr
backup no longer stops the app, and the CI workflows are green again. No migrations or schema
changes; an installed host needs nothing beyond the update itself.

### Fixed

- The mail DNS plan reads the wrapped DKIM records a Stalwart 1.x host writes. A key whose value
  spans several lines (the RSA key) was reported as an unexpected entry, so its DNS record was
  skipped. Parentheses inside a quoted value or a comment no longer merge two records or cut one
  short, a record whose parenthesis opens on the following line reads in full, and a record still
  open at the end of the file is refused with its own reason instead of being taken as a malformed
  entry.
- Wizarr declares its cache database in the manifest, so its backup takes a hot snapshot instead of
  stopping the app and copying files.

### Changed

- The two CodeQL steps run the same version again (they had drifted apart, which failed the job for
  a pull request that bumped only one of them), and the panel shell tests wait for the tab title
  instead of reading it before the route has settled.

## [1.1.0] - 2026-12-13

A hardening and truthfulness release: backups, certificates, the edge and background jobs survive a
manager restart, monitoring and the CLI report what is really going on, and many app definitions are
repaired. It adds one additive database migration and a few image pin changes.

### Upgrade notes

- One migration (`runtime_state`, a new table; nothing else changes in the schema). It is forward-only:
  an older release refuses to start on a database that has it. `cs self-update` rollback restores the
  database taken before the update, so it is safe; a hand-made downgrade of the package is not.
- These apps show a pending redeploy after the upgrade because their rendered output changed. Redeploy
  them when convenient (`cs redeploy <app>`); containers are recreated and app data is untouched:
  better-ccflare (start command), Whisparr (one variable fewer), Seerr (runs under Docker's init),
  Plex (an unused variable is gone), Wizarr (proxy trust, health path, one mount fewer), Byparr,
  Prometheus (retention moved into its config), Alloy, Homepage and every other app with a Docker API
  proxy (watchdog flags), BetterDesk (port 21121 is no longer published), Firefox on the shared VPN,
  and SFTPGo, Immich, autobrr and Paperless (forwarded-address trust now limited to the edge network).
  Traefik restarts once when the static config is next applied (long-upload timeouts, HSTS middleware).
- Stalwart and qBittorrent get their trusted-proxy lists rewritten by the next links sync, or by
  `cs redeploy stalwart` / `cs redeploy qbittorrent`, without showing a pending redeploy.
- Stalwart: the step that adds permissions to its default roles now records the exact release it ran
  for. A host that already ran it on 1.2.4 runs it once more on the next update, `cs redeploy stalwart`
  or turning Exchange on. It pauses the mail server briefly. `cs doctor` warns until it has run.
- CLI exit codes changed; scripts may depend on them. A declined confirmation, or one needed without a
  terminal and not given, now exits 2 for every verb and changes nothing (before: 1, or 0 for
  `cs self-update` and its rollback). `cs remove` now previews and asks `[y/N]`; without a terminal it
  needs `--yes`. `cs update --json` (without `--check`) and `cs switch --json` for a switch, rollback
  or finalize are refused with exit 2. `cs links sync` exits 0 for intended states (a deferred link, a
  checklist step), 1 for a link in `error`, `conflict` or `exists-unmanaged`, and 2 when the sync job
  itself failed; `--strict` restores the old rule. `cs adopt` exits 1 when a broken `auto` link is found
  at the end of an adoption. The full table is in `docs/cli.md`.
- New or newly visible doctor checks may turn yellow or red on an existing host:
  - `links.status`, `db.integrity`, `apps.adguard_doh`, `apps.webhook_delivery`,
    `apps.definition_missing`, `dns.old_zone` and `edge.raw_tcp` are new.
  - `auth.login_policy`, `edge.lan_without_login` and the ten DNS checks existed but were missing from
    `cs doctor` and the panel's doctor in practice; they now run in every process, so DNS drift, a
    pending review queue or a broken DNSSEC chain can show up for the first time.
  - `apps.adguard_dot` warns when the allowed-clients list holds ClientIDs but no network, and
    `apps.credentials_in_use` no longer warns for an app whose login the operator manages.
  - `apps.ccflare_api_keys` judges by login mode: it fails with no active key when `/v1` is left open.
  - `edge.app_login_only` names an installed AdGuard that runs on its own login only.
- New AdGuard installs start behind the StackHull sign-in (DoH and Apple profile paths stay open). An
  installed AdGuard keeps its stored mode. Turning "Require StackHull login" off restores the old state.
- New better-ccflare installs start on the strict StackHull sign-in until an API key exists, then move
  to the app's own login as before.
- Prometheus, Loki and Alloy now default to a page on the domain behind the StackHull sign-in. Without
  a domain a new install needs one (or an explicit `internal` choice). SnappyMail likewise needs a
  domain on a first install. Installed apps keep their stored exposure.
- Image pins: a new Paperless install gets Tika 3.3.1 (update ceiling 3); a host already on Tika 4
  keeps it and must move its Tika container to a 3.x tag by hand. A new SFTPGo install pins
  `v2.8.0-alpine-slim` (ceiling 2.8) instead of the rolling edge build; an installed SFTPGo keeps its
  image until updated, and 2.8 supports upgrades from 2.7.x only and switches its SQLite database to WAL.
  The two helper probe images are re-pinned to current digests.
- wg-easy's `password` secret is no longer rotatable from StackHull (v15 reads it on first start only).
  Change it in the app: Account, Password, or the image's `cli db:admin:reset`.
- Pack authors: a pack that ships a `rotate(ctx, name)` hook, or uses `{{ network.trusted_cidrs }}` /
  `network.trusted_subnets` in a template, must set `min_manager: 1.1.0`; older managers refuse the
  hook and fail that render. Installing a pack, or replacing one with a new app id, now refuses ids that
  start with `custom-`; ids an installed pack already has still load. A webhook-sink `provide` must
  declare its `webhook:` block (a pack that does not is logged as a warning and stays loaded).
- Browsers remember HSTS for a year (`max-age=31536000`) for each host served over HTTPS. Anonymous
  calls to `GET /api/health` through the edge now get only `{"status": "ok"}`; monitors that read the
  version or checks there need the local token or a session.
- DNS: a record whose note already reads `managed by StackHull [..]` is now treated as owned, so a
  content or TTL difference becomes a normal update instead of a review-gated adopt.
- After the first start, Needs attention can show `jobs.interrupted` items once for jobs a restart cut
  off in the last 24 hours, until the same kind succeeds again.
- Each credential check now also runs once a day and after every install, redeploy, start, restart and
  rotation. A stored value the app refuses sends one `credential_rejected` notification.

### Added

- Opt-in raw TCP routes served by the edge: setting `edge.raw_tcp` (off by default, nothing renders
  while off), app definitions declare `raw_tcp` routes, and the bundled Plex app declares one on 32400.
  Settings > Domain & certs gets a "Raw TCP routes" switch that states what the route bypasses. The
  `edge.raw_tcp` doctor check reports a missing entrypoint, router or publish; `cs forwards` counts
  the route as a required forward; saving edge settings refuses a host port another listener uses.
- Apps whose own login only exists after first setup (Seerr, Wizarr, autobrr) install behind the
  StackHull sign-in and move to their own login once, when the app reports its first account exists.
  The move is recorded in activity and emits `app_login_ready`.
- Doctor check `links.status` and a link-aware `links.sync` summary that names failed links.
- `cs dns old-zone` lists the records the previous zone still holds after a domain change
  (`--export <file>` writes them atomically as 0600 JSON, `--forget` clears the note); doctor check
  `dns.old_zone` warns while the note exists. A domain change now remembers the zone it leaves.
- `cs dns restamp` lists records a previous owner's note marks as exact copies of what StackHull wants;
  `--apply` (with `--yes` off a terminal) re-stamps them through `POST /api/dns/pending/restamp`, after
  a backup, writing only the note. While `dns.mode` is `off` nothing is approved.
- Doctor check `db.integrity` (SQLite `quick_check`) and Needs attention items `jobs.stalled`
  (a queued job waiting over 30 minutes), `jobs.overdue` (a running job past its kind's limit, report
  only), `jobs.interrupted` (jobs a restart cut off) and `update.interrupted`.
- `cs update <app> --rollback` and the app's Roll back action accept the snapshot of an update the
  manager stopped in the middle of; the preview warns that containers may already run new images.
- Queued system jobs (`edge.apply`, `edge.reconcile`, `links.sync`, `system.drift_check`,
  `update.check`, `cert.issue`) queued by the scheduler or manager are replayed once after a restart.
- A credential is checked when it is set or rotated: `cs credentials set <app> <name> --current` (and
  the panel and API) waits for the app's verdict via a `credentials.verify` job. Packs may define
  `rotate(ctx, name)` in `hooks.py`; the panel's Credentials tab gains Reset for rotatable secrets.
- Doctor check `apps.webhook_delivery` and failure files for webhook sinks (see Fixed), `apps.adguard_doh`
  for AdGuard's DoH state, and `apps.definition_missing` for installed apps whose pack was removed.
- A new StackHull mark in the panel header, login and setup pages, tab and home-screen icons, the docs
  header and the README, plus a "<page> - StackHull" browser title on every route.
- `NOTICES` (fonts, icons, app logos and bundled JavaScript licences) ships in the package and sdist.

### Changed

- Monitoring and Needs attention: the update line accounts for every app ("N apps have an update -
  k auto, m manual only, j auto-update off"), and the dashboard tile, the `cs updates` header, the
  attention item and the apps list all use one rule for "an update is available" (a rolled-back digest
  or version no longer counts). Missing and unhealthy apps are named, and supporting containers are
  grouped under their app on the Updates page, with one Apply per app.
- `cs remove` previews what it will do and asks first; an app other apps require is refused.
  `--json` is refused where only text is printed, a call that outlives the client wait is reported as a
  timeout rather than as the service being down, and `cs logs --container NAME` reads sidecars.
- Clearing `edge.domain` queues an `edge.apply` at once, so routes and certificates stop being served
  right away instead of at the nightly reconcile.
- The login lockout: a successful sign-in clears the global lock, which now lasts at most 5 minutes
  (the per-address lock is unchanged).
- `cs adopt --apply` and `--resume` check the app links at the end through the running service. While
  an app still mounts the old state dir no sync is queued and the stored state is printed.
- Link tests: a webhook sink is not probed, and the Test result carries `checked`; the Connections tab
  shows "not checked" instead of "ok". A link waiting for its consumer to join the shared VPN says so.
- Settings that tell the truth: the storage jobs "Fix ownership" and "Re-create layout" ask first and
  need a recent re-authentication; refused saves name the field; save buttons stay busy until done.
- New AdGuard, better-ccflare and monitoring-app defaults: see Upgrade notes.
- A failed link unlink keeps its row as `error` with the reason ("the entries it created stay in
  <consumer>: remove them there") instead of deleting it; switching the link to `off` retries it.
- The authenticator issuer stays `Stackhull`; an authenticator enrolled before a display rename of the
  product keeps its label, with no re-enrolment needed.
- Release notes shipped in the package now carry the 1.0.0 to 1.0.2 sections, so `cs self-update --notes`
  and the panel show notes for the installed version.

### Fixed

- Backups: a restored set no longer reads `incomplete` and gets pruned; a symlink that points outside
  the config dir is left out of the archive and recorded as `skipped_links` instead of making the set
  unrestorable; a stop that did not stop the app fails that app's part of the set (the running check
  covers every container of the project); a damaged manager database makes the set `partial` and fires
  `backup_failed`; a half-done config swap undoes itself; retention runs after partial runs and gives
  full sets their own slots; a stop-for-copy no longer leaves a restore marked as stopped on purpose;
  a restore on a new host lists installed apps nothing defines and finds sets moved under the target.
- Backups follow the recorded intent after the stop: an app recorded as stopped is not started again
  after a backup; a corrupt set index no longer stops retention, and `cs backup verify` reports a bad
  entry as failed instead of crashing.
- Certificates: an issued certificate is kept when the store swap is interrupted, so a restart or a
  cancelled lock wait does not place a second order against the CA's duplicate limit. A startup hook
  finishes the swap; an unfinished issue leaves a record in `cert status` and the panel.
- The edge: a pending `edge.apply` survives a manager restart and runs at the next start; a remove
  records the apply before rewriting the dashboard watchers; a removal ends the route-takeover undo
  window right after the app is gone. Pending exposure changes (`edge.set_app`, `app.close_ports`) are
  settled at the next start: a change that would leave the app more exposed is rolled back, one that
  only narrows is completed, and an "undone" info item appears under Needs attention.
- Choosing a domain checks raw-TCP host ports stored while no domain was set (a 422 naming the field)
  instead of letting the apply job fail.
- The hourly health sweep keeps its failure counts and reported apps across a restart, skips containers
  still starting right after a host boot, and runs soon after start when the last run is overdue.
- Monitoring: a lost Docker daemon is reported once per episode (`docker_unreachable`); an app still in
  its old tunnel is not judged by the shared VPN tunnel; an adopted container carrying only the earlier
  labels is grouped with its app; an unhealthy shared VPN tunnel gets one warning; an installed app
  whose definition disappeared stays listed as `definition-missing` and `cs credentials verify` skips it.
- Updates: the weekly digest job no longer fails before it runs; a Firefox release published only as a
  build tag is offered; an update's own snapshot is usable after an interruption.
- DNS: SRV data and the proxied state survive a round trip (an update no longer turns the proxy off);
  `cs dns verify` exits non-zero on a bad token or zone; either ownership-note spelling is recognised
  for records, restore and LAN rewrites; `cs dns apply` / `reject` with a non-numeric id is a usage
  error; the reverse-lookup doctor check cannot hang on a stuck resolver; `cs dns old-zone --export`
  replaces the file atomically and its help no longer says "read-only".
- Links: legacy webhook sink rows no longer become a body-less GET, failed webhook calls leave
  `webhook-delivery/<sink>.failed` in qBittorrent's config dir, profilarr can unlink its managed
  entries, a link whose declaration is gone is pruned or reported, an unlink on an app still on its v1
  image is deferred and recorded as `link.unlink_failed`, and entries named under either display
  suffix are found and reused instead of duplicated.
- Packs and custom apps: a pack app id starting with `custom-` no longer makes operator custom apps
  disappear; creating a custom app with a held id answers 409 naming the holder; the pack archive size
  cap is enforced while extracting, not after reading.
- Apps: Plex library creation and the remote-access write wait out the post-claim sign-in window, and an
  unclaimed first install is stopped before it fails; SABnzbd on the domain is reachable behind its
  sign-in; trawl is healthy only once its solver answers; AdGuard enables and reports DoH on
  adopted hosts, trusts the edge subnets for client addresses and logs in under the config's own admin
  name; AdGuard `sso` keeps DoH and Apple profiles reachable; Seerr, Wizarr, Paperless, SFTPGo,
  Whisparr, Byparr, CrossSeed, wg-easy, SnappyMail, BetterDesk, Chrome and Firefox manifests are
  corrected; better-ccflare starts with the image's own command; Maintainerr's health gate needs the
  readiness probe; Stalwart's upgrade answers the forwarded-header question and logs unmapped settings;
  wg-easy's v14 to v15 guidance says to start once with `INIT_ENABLED=false`.
- Servarr login: a redeploy no longer rewrites an operator's External or OIDC authentication or a
  Forms/Basic login with a username; the doctor records such logins as operator-managed.
- Wizarr and autobrr staged-login probes match what the pinned images answer, so the move to their own
  login happens.
- The panel: an unreachable server shows "Cannot reach the server" with Retry instead of looking like a
  sign-out; log streams reconnect with backoff; unknown addresses show "Page not found"; Activity
  filters follow the address; Tab leaves the shell terminal; one password answer settles every waiting
  call. The setup wizard names the older install by its package name and version.
- Display text says StackHull, not the old two-letter tag; homepage, Jellyfin, Audiobookshelf, autobrr
  and AdGuard markers written by an earlier install under another spelling are recognised as ours,
  so a display rename reuses them in place instead of listing them as foreign.
- A v1 migration probe reports a stored key of an unexpected type as unreadable, not present.
- Needs attention: a lost Docker daemon turns critical only after three minutes unreachable, and a
  daemon error from another call after the container list answered no longer opens or ends the alarm;
  an interrupted update that can still be rolled back shows once, as a warning, and a successful
  rollback of that app stops asking for the update to be retried. The panel has icons for the VPN
  tunnel, Docker unreachable and interrupted update items.
- The weekly update digest fails its job when sending raises, says whether the notifiers got it, and
  is retried by the next daily run.
- A queued DNS change whose action no longer exists is dropped once with a plain reason (counted as
  skipped in the approval summary) instead of failing every later apply.
- The panel's attention page gives a rolled-back exposure change its own icon (it showed the generic
  bell), and an interrupted job now shares the failed-job icon instead of the clock used for late jobs.
- Stalwart: turning Exchange on or off, or reading its status, when the app's container is missing no
  longer raises and writes a misleading security entry to Activity. The job fails with
  "container missing: run `cs redeploy stalwart`" (or asks for an install), and the status read answers
  with the same hint.
- Error messages, CLI output, help text, hints, migration reports, the installer header and the
  published docs no longer carry internal planning labels or references to documents outside
  this repository; `cs backup list` and `cs backup encryption` point at
  `docs/updates-and-backups.md`. A switch preview taken before the upgrade is reported as stale once
  after it (preview again and confirm).

### Security

- HSTS (`Strict-Transport-Security: max-age=31536000`, no `includeSubdomains`, no `preload`) is sent on
  HTTPS responses only, never on the plain-HTTP redirect, ACME challenge or loopback calls. Anonymous
  callers of `GET /api/health` that arrive through the edge get only `{"status": "ok"}`, and
  `GET /api/health/ready` answers them 401.
- Forwarded client addresses are trusted only from the edge network for SFTPGo, Immich, autobrr and
  Paperless (proxy hop count 1 on `domain`, 0 on `lan` and `internal`); a network's own gateway
  address is never trusted. SFTPGo's login defender now scores the real client.
- A new better-ccflare install keeps `/v1` behind the StackHull sign-in until an API key exists; a new
  AdGuard install no longer exposes its own sign-in form to anonymous visitors.
- The pack archive size cap is enforced during extraction with a bounded stream, so a small archive
  cannot inflate past it in memory.
- An unclaimed Plex server is stopped when the first install's claim fails, so nobody else can claim it.
- Raw TCP routes document that they bypass the StackHull sign-in and TLS termination; the app's own
  login is the only gate.

### Docs

- Browser desktop apps (Chrome, Firefox): the StackHull sign-in is the only gate; SnappyMail's first
  login and its FastCGI port 9000 boundary; the adopt hint now points to the panel's Jobs page.
- The CLI reference lists the dns, updates, grant, forward, legacy-port and credential-verify commands
  and one exit-code table; `--no-start` is in the installer flags.
- `docs/security.md` states the lockout thresholds, HSTS, the reduced anonymous health answer and which
  apps the login guard skips; `docs/operator/dns.md` covers ownership-note spellings, `old-zone`,
  `restamp` and changing the domain; docs for networking, certificates, troubleshooting, backups and
  `docs/operator/mail-exchange.md` follow the behaviour above.
- `docs/development/testing.md` explains what CI runs and which tiers it skips.
- Every repository link, badge, the docs site address and the package metadata name the repository
  `StackHull`.

### Internal

- CI and release: every action is pinned to a commit SHA; a `bandit` job, an `integration (docker)` job
  and a `lock` job (hash-locked host install) run; coverage floors apply; `release.yml` verifies that
  the tag matches `pyproject.toml`, refuses a local version and a tag off `main`, and pins `build` and
  `hatchling`; the GitHub release title reads `StackHull <tag>`.
- Tests: Docker tests are selected by marker, every registered job kind is checked against the runner
  contract, the display-wording and planning-tag scans fail if old names return, and new unit and
  contract tests cover every change above.
- Tests: 41 more background job kinds run end to end through the real job runner, and a ratchet makes
  every new kind either driven or explicitly listed. The panel's attention icon table is checked against
  every kind the server can send, and against a kind listed twice. Test files, golden cases and test
  functions are named after the behaviour they check; the hardening gate's steps have word names and
  an unknown step name stops the gate before it runs.

## [1.0.2] - 2026-12-09

Follow-ups from the first in-place adopt of a production host. No migrations, no pin changes.

### Added

- `cs pack add <src> --replace` upgrades a pack in place while its apps are installed. The
  new tree is staged, checked (ownership, manifest, `min_manager`, digest, app ids, registry)
  and swapped in with its trust entry; any failure puts the old pack back. A replace is
  refused only when the new pack drops an installed app. It waits for running app jobs, and
  reports each installed app's pending redeploy. A pinned tag never moves backwards.
- `cs pack add --replace --restart` restarts `stackhull.service` so the new definitions load
  at once.
- Doctor check `adopt.legacy_mounts`: warns about containers still bound to the state dir an
  adopt renamed. They cannot start again after a restart or reboot until redeployed.
- Doctor check `install.cli_link`, and `cs doctor --fix install.cli_link` to create a missing
  `stackhull` command link. It never replaces an entry it did not create.

### Changed

- `cs pack add` run without a terminal (a script, or a remote command with no tty) needs
  `--yes` to trust a pack. Before, it trusted the pack without asking. It now refuses, exits
  2 and changes nothing. The prompt on a terminal is unchanged.

### Fixed

- `cs pack remove` and the panel's pack delete wait for a running install, update or
  redeploy on the pack's apps instead of racing it. The installed-apps check and the panel's
  registry reload run under the same locks.
- The API and the panel no longer offer to import a v1 install whose migration was
  finalized. `GET /api/migrate/v1` reports it as `retired`, and the v1 import page shows
  "Already migrated". `cs migrate --dry-run`, the dry-run and apply endpoints refuse to start
  a second migration of it; `--v1-state` stays a deliberate override.
- `cs pack add` installs a pack with the state dir's modes (0700/0600), so the first pack no
  longer turns `state.perms` red. Trust is unchanged: the pack digest does not cover modes.
- `cs adopt --purge-old` refuses while a container still mounts the old state dir, or while
  Docker is unreachable. `cs adopt --apply` and `cs adopt --resume` end by listing the
  `cs redeploy <app>` commands needed first.
- `cs adopt --resume` compares containers again (it skipped the check before), and only
  fails when managed containers disappeared.
- `install.sh` links `stackhull` on hosts that were migrated from v1, unless something else
  already provides the command.
- A finalized v1 migration's leftover state file no longer reads as a live v1 install. The
  preflight shows it as `v1.leftover_state` and never opens it.
- A plain `cs pack add` refuses an app id that another pack already provides.

### Docs

- Panel screenshots in the docs home page and the comparison page, and how to re-capture
  them (`docs/development/testing.md`).
- "Upgrading a pack" in `docs/app-packs.md`.
- The adopt guide describes the purge guard and the redeploy step. The install,
  migration and troubleshooting pages describe the `stackhull` link and the leftover v1
  state file.

## [1.0.1] - 2026-12-09

Polish found by the 1.0.0 fresh-install smoke test. No migrations, no pin changes.

### Fixed

- Doctor: a host without IPv6 egress is a warn naming `stackhull setup --v6-mode off`,
  not a v6 masquerade failure; a host with egress whose containers cannot reach the
  probe target still fails with the masquerade/return-route hint.
- Doctor: `storage.transcode_capacity` reads as one plain sentence and names Plex only
  when Plex is installed.
- Updates: the registry tag listing follows up to 100 pages with its own 180 s deadline,
  so a long lexical listing no longer cuts off the newest tags and reports the check
  truncated.
- Panel: a job's step list and health-gate result now render (the stored log's ISO
  timestamp prefix is tolerated).
- Panel: update rows show states as words, keep the `v` on both tags of an offer, and
  the dashboard Updates tile counts version offers as well as digest offers.
- Panel: installed apps show an "Update available" badge.
- Store: card names wrap between words beside their badges; the custom stack is titled
  "Custom apps" and listed after the bundled stacks.

### Changed

- Release notes in the panel render a small, safe Markdown subset (paragraphs, headings,
  bullets, bold, emphasis, code, and http(s) links); raw HTML stays literal text.
- README: CI, PyPI, Python, license and docs badges.
- Frontend development dependencies: npm minor/patch group update.

### Docs

- The nat66 `/48` pool comment and `docs/networking.md` now say the pool covers stack and
  sidecar subnets, not the core network's `/80`.

## [1.0.0] - 2026-12-08

### Added

- First public release under the StackHull name.
- App packs: install a private or third-party app from a signed, hash-pinned pack
  without adding it to the bundled catalog.
- Update profiles with safe automatic updates as the onboarding default.
- "Apply all safe" takes only patch, minor and tracked releases at or below the tested
  ceiling (never held, never a digest-only image move); the panel previews the exact
  list first and `stackhull update --all --safe` prints the same preview.
- A weekly update digest (optional per channel) and a second line on the Attention
  entry that separates safe from manual offers.
- A global "Recent update activity" list on the Updates page (every app, not one).
- `POST /api/jobs/{id}/retry` retries a failed, cancelled or interrupted job of a kind
  that re-reads live state (installs, redeploys, backups, certs, edge and update runs);
  one-shot kinds (migrations, cleanup previews, secret rotation, switch) refuse.
- A warn or fail in Doctor now links to the settings page that fixes it.
- Import an existing docker-compose file into a custom app: `POST /api/custom-apps/import`
  reads the file (nothing is stored) and the new-app form opens one service as a draft;
  named volumes, port ranges and variable values that cannot be carried are listed, not guessed.
- The setup wizard has a read-only "This machine" step (cores, memory, free space, GPU)
  with notes where the host may be tight; it never blocks setup.
- Backups can be drilled and copied off-site: `POST /api/backups/{set}/verify`
  (or `stackhull backup verify`) reads every archive of a set back, checking its
  size and sha256 and then every member's data, without extracting anything; the
  result is a `backup.verify` activity row and a failed job when any archive is bad.
  `GET /api/backups/{set}/export` (or `stackhull backup export`) streams the whole
  set as one tar for an off-site copy, and the panel's Export button mints a
  one-time, re-auth'd download link.
- The dashboard installs as an app (PWA): a manifest, 192/512/maskable icons and an
  apple-touch icon, and a service worker that deliberately caches nothing — a phone
  opens the panel standalone and a stale shell can never show old state.
- A gitleaks secret scan runs in CI over the whole history; `.gitleaks.toml` silences
  only the synthetic values the tests plant.
- Both install dialogs list the host ports an install would clash over — the holder,
  the next free port when there is one, and where a first install's web port would
  move — before it starts; the stack dialog previews the whole batch in one read.
- A digest-only image move (same tag, new digest) is shown as a diff under
  "same tag", on the Updates page and an app's Actions tab.
- A running job's view names the steps it has reached and shows the health gate's
  live line: what it is waiting for, the passing probe with its elapsed seconds, or
  the failure's own words.

### Changed

- The Python package and CLI are `stackhull`; `cs` remains as a compatibility alias.
- Bundled app pins moved to current upstream patch and LSIO rebuilds (Bazarr, Chrome,
  Cleanuparr, Heimdall, Jackett, Lidarr, Plex, qBittorrent, Radarr, SABnzbd, Sonarr, Tautulli,
  Uptime Kuma, Firefox, better-ccflare, and Stalwart generation 1); each stays inside
  its tested ceiling.
- A VM-gated pin wave raises the tested ceilings for AdGuard Home `1.0` (0.107 → 1.0.2),
  WG-Easy `15.5` (the breaking v15 rewrite), Autobrr 1.92, BetterDesk 3.6, code-server 4.149,
  CortenDesk 1.24, Homepage 2.9, Maintainerr 3.33, Prowlarr 3.1, SnappyMail 3.2, Trawl 1.13
  and Wizarr 2026.12; AdGuard's 1.0 and WG-Easy's new major are no longer blocked.
- A release above its tested ceiling (and every major) is offered but never applied
  automatically; the updates view says which and why.
- Webhook sinks declare their own request fields in the app manifest; no app name is
  hard-coded in the qBittorrent integration.

### Removed

- Private first-party apps are no longer bundled in public builds.

### Fixed

- SFTPGo's untested edge image no longer moves on the schedule: a manifest can pin a
  container with `auto_update: false`, the digest offer waits for a manual update, and
  the app badge reports it as manual-only.
- A version listing the registry cuts short (a repo with thousands of tags, such as
  Prowlarr's) no longer hides the catalog pin: a build the pin already moved to is
  still offered, so updating past a cut listing cannot strand an app on an old tag.
- WG-Easy's v15 credential check sends the `remember` field its login schema requires;
  a bare username/password pair was rejected as a validation error instead of a login.
- WG-Easy's v15 tunnel is IPv4-only (`DISABLE_IPV6`): the IPv6 path runs `ip6tables`,
  whose module v15 can only load with `SYS_MODULE` plus a `/lib/modules` mount, which
  the container registry forbids — on a host without `ip6_tables` preloaded, `wg-quick`
  failed and the app crash-looped.
- The Stalwart 0.15 → 1.2 upgrade's final verification only requires the `/opt/certs`
  mount when a certificate actually exists for the app (a host that never issued one is
  checked against its own mail configuration instead), and only a lost DKIM selector
  fails the upgrade — selectors a 0.15 store without DKIM had generated during the
  migration are logged, not treated as data loss.
- The health gate starts a container that Compose created but never ran (a racing
  recreate can leave one in the `created` state) instead of waiting out its timeout
  with "no address this host can reach".
- `GET /api/apps` and the panel's app list accept an app that comes from an installed
  pack; a loaded pack answered the list with a 500 ("source" only knew bundled, custom
  and fixture).
- A manual update re-takes the version a rollback restored away from before the next
  scheduled check re-offers it: the rollback clears `available_tag`, so a manual apply
  now falls back to `held_tag` instead of reporting the app "up to date".
- `stackhull self-update` returns as soon as a job fails before the swap (a refused
  wheel or version): it no longer waits out the full result-poll timeout for a result
  file that a pre-swap refusal never writes.

[Unreleased]: https://github.com/AutomationNexus/StackHull/compare/v1.1.1...HEAD
[1.1.1]: https://github.com/AutomationNexus/StackHull/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/AutomationNexus/StackHull/compare/v1.0.2...v1.1.0
[1.0.2]: https://github.com/AutomationNexus/StackHull/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/AutomationNexus/StackHull/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/AutomationNexus/StackHull/releases/tag/v1.0.0
