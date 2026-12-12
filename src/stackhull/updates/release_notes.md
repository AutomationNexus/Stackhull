# StackHull release notes

The panel and `cs self-update` show the sections between the version you updated from and the one you
run. One `## X.Y.Z` heading per release, newest first. The full notes are in the project changelog
(`CHANGELOG.md`).

## 1.1.1

- Fixed: the mail DNS plan reads the DKIM keys a Stalwart 1.x host publishes when a key's value spans
  several lines (the RSA key). Parentheses inside a quoted value or a comment no longer merge two
  records or cut one short, and a record still open at the end of the zone file is refused with its
  own reason. No action needed; the next DNS reconcile publishes the records the host already holds.
- Fixed: the Wizarr backup takes a hot snapshot again instead of stopping the app, now that the
  manifest declares the cache database.
- Changed: both CodeQL steps run the same version again, and the panel shell tests wait for the tab
  title.

## 1.1.0

- Upgrade: one additive migration (a new `runtime_state` table). `cs self-update` rollback restores the database
  taken before the update; a hand-made package downgrade is not safe. Several apps show a pending redeploy because
  their rendered output changed; run `cs redeploy <app>` when convenient (app data is untouched).
- CLI exit codes changed: a declined or missing confirmation exits 2 and changes nothing; `cs remove` previews and
  asks first; `cs links sync` exits 0 for intended states, 1 for a broken link, 2 when the job failed (`--strict`
  keeps the old rule). The full table is in the CLI reference.
- New doctor checks may turn yellow on an existing host: `links.status`, `db.integrity`, `apps.adguard_doh`,
  `apps.webhook_delivery`, `apps.definition_missing`, `dns.old_zone`, `edge.raw_tcp`; the DNS checks and the
  login-policy checks now run in every process.
- Backups: a restored set survives the next prune; a symlink pointing outside the config dir is skipped and
  recorded instead of breaking the restore; a failed stop fails that app's part; an app recorded as stopped is not
  started again after the copy; a damaged manager database marks the set partial and alerts.
- Restarts are survivable: a pending edge apply, queued system jobs, an interrupted exposure change, the health
  sweep's counts and an interrupted certificate swap are picked up at the next start. Needs attention lists jobs a
  restart cut off, queued jobs that wait too long and running jobs past their expected time.
- An update the manager stopped in the middle of can be rolled back from its own snapshot.
- Credentials are checked when set or rotated (`cs credentials set <app> <name> --current` waits for the app's
  verdict), once a day and after every install, redeploy and restart. Packs may ship a `rotate` hook; such packs
  set `min_manager: 1.1.0`.
- New installs: AdGuard and better-ccflare start behind the StackHull sign-in (better-ccflare until an API key
  exists); Prometheus, Loki and Alloy default to a page behind the sign-in; Seerr, Wizarr and autobrr move to their
  own login once their first account exists. Installed apps keep their stored modes.
- Security: HSTS on HTTPS responses; anonymous `GET /api/health` through the edge answers only `{"status": "ok"}`;
  forwarded client addresses are trusted only from the edge network, never a network's gateway; an unclaimed Plex
  server is stopped when the first install's claim fails.
- DNS: SRV data and the proxied flag survive an update; `cs dns old-zone` lists and exports the records a previous
  zone still holds; `cs dns restamp` re-stamps records an earlier install tagged, writing only the note.
- Links: a failed unlink keeps its row with the reason; webhook sinks record failed deliveries; adoption ends with a
  link check; entries created under either display suffix are recognised.
- Opt-in raw TCP routes on the edge (`edge.raw_tcp`, off by default); the bundled Plex declares one on 32400.
- Many app definitions are corrected (Plex, SABnzbd, trawl, Paperless with Tika 3.x, SFTPGo pinned to 2.8,
  Maintainerr, Stalwart, wg-easy, Whisparr, Byparr, BetterDesk and others). See the changelog for details.
- The panel: "Cannot reach the server" with Retry instead of a sign-out look, confirmed destructive actions, a new
  StackHull mark and icons, and "<page> - StackHull" titles. Display text says StackHull everywhere.

## 1.0.2

- `cs pack add <src> --replace` upgrades a pack in place while its apps are installed. The new tree is staged,
  checked and swapped in with its trust entry; any failure puts the old pack back. A replace is refused only when
  the new pack drops an installed app. `--restart` restarts the service so the new definitions load at once.
- `cs pack add` run without a terminal now needs `--yes` to trust a pack; before, it trusted the pack without
  asking. It refuses, exits 2 and changes nothing. The prompt on a terminal is unchanged.
- New doctor checks: `adopt.legacy_mounts` warns about containers still bound to the state dir an adopt renamed
  (redeploy them before the next restart), and `install.cli_link` with `cs doctor --fix install.cli_link` creates a
  missing `stackhull` command link without replacing an entry it did not create.
- `cs pack remove` and the panel's pack delete wait for a running install, update or redeploy on the pack's apps.
- `cs adopt --purge-old` refuses while a container still mounts the old state dir, or while Docker is unreachable;
  `cs adopt --apply` and `--resume` end by listing the `cs redeploy <app>` commands needed first.
- The API and the panel no longer offer to import a v1 install whose migration was finalized.
- `install.sh` links `stackhull` on hosts migrated from v1, unless something else already provides the command.

## 1.0.1

- Doctor: a host without IPv6 egress is a warn naming `stackhull setup --v6-mode off`, not a masquerade failure;
  `storage.transcode_capacity` reads as one plain sentence and names Plex only when it is installed.
- Updates: the registry tag listing follows up to 100 pages, so a long listing no longer cuts off the newest tags.
- Panel: a job's step list and health-gate result render, update rows show states as words, installed apps show an
  "Update available" badge, and the dashboard Updates tile counts version offers as well as digest offers.
- Store: card names wrap beside their badges; the custom stack is titled "Custom apps" and listed last.
- Release notes in the panel render a small, safe Markdown subset; raw HTML stays literal text.

## 1.0.0

- First public release under the StackHull name. App packs install a private or third-party app from a signed,
  hash-pinned pack without adding it to the bundled catalog.
- Update profiles with safe automatic updates as the onboarding default; "Apply all safe" takes only patch, minor
  and tracked releases at or below the tested ceiling, and the panel previews the exact list first.
- A weekly update digest, a global "Recent update activity" list, and a diff for digest-only image moves.
- `POST /api/jobs/{id}/retry` retries a failed, cancelled or interrupted job of a kind that re-reads live state.
- Import an existing docker-compose file into a custom app; a read-only "This machine" step in the setup wizard.
- Backups can be verified (`stackhull backup verify`) and exported as one tar for an off-site copy.
- The dashboard installs as an app (PWA); the service worker deliberately caches nothing.
- Both install dialogs list the host ports an install would clash over before it starts.
- A release above its tested ceiling (and every major) is offered but never applied automatically.
- The Python package and CLI are `stackhull`; `cs` remains as a compatibility alias.
- Private first-party apps are no longer bundled in public builds.
- Fixes: SFTPGo's untested edge image no longer moves on the schedule; a version listing the registry cuts short no
  longer hides the catalog pin; WG-Easy's v15 login check and IPv4-only tunnel; the Stalwart 0.15 to 1.2 upgrade's
  final verification; the health gate starts a container Compose created but never ran; the app list accepts apps
  from an installed pack; `stackhull self-update` returns as soon as a job fails before the swap.
