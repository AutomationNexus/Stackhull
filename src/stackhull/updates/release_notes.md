# StackHull release notes

The panel and `cs self-update` show the sections between the version you updated from and the one you
run. One `## X.Y.Z` heading per release, newest first. The full notes are in the project changelog
(`CHANGELOG.md`).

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
