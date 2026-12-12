# Changelog

All notable changes to StackHull are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The authenticator issuer stays `Stackhull`; an authenticator enrolled before a display rename of the
  product keeps its label, with no re-enrolment needed.
- The release notes shipped with the package now cover the 1.0.x releases, so the update preview and the
  panel show notes for the installed version.
- Error messages, CLI output, migration reports and the published docs no longer cite internal tag numbers.
- Third-party licence notices (`NOTICES`) ship with the wheel and sdist.
- The CLI reference lists every command; the testing page states what CI runs.
- Entries the product created in other apps (download clients, notifications, indexer proxies and their
  tag) are recognised under either display suffix, so a display rename reuses them in place instead of
  listing them as foreign and creating duplicates.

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

[Unreleased]: https://github.com/AutomationNexus/StackHull/compare/v1.0.2...HEAD
[1.0.2]: https://github.com/AutomationNexus/StackHull/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/AutomationNexus/StackHull/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/AutomationNexus/StackHull/releases/tag/v1.0.0
