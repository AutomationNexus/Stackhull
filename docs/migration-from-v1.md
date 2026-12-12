# Migrating from v1

> **Do not upgrade v1 in place.** v1 is the `cognitivesystems` package (0.1.x). StackHull is a
> different PyPI package, installed into its own venv by `install.sh`, so it never replaces v1 by
> accident; this guide adopts a running v1 host in place instead.
>
> The old `cognitivesystems` PyPI project is retired and its releases are no longer available
> from PyPI. If you may need to reinstall v1 before migrating, keep the wheel you already have.
> StackHull's `cs`,
> run from v1's venv, refuses every verb except `--version`, `doctor` and `migrate --dry-run` and
> prints the recovery.

Running CognitiveSystems 1.9.1 or newer rather than v1? That host moves with `cs adopt`, not
`cs migrate`; see [adopting-from-cognitivesystems.md](adopting-from-cognitivesystems.md).

The migration adopts a running v1 host **in place**. It keeps your app data and config
(`config_root`, `data_root`), the Docker network (name and subnets unchanged), the certificates
and the secrets each app needs. It moves every app from v1's shared compose project to its own
`cs-<app>` project, one app at a time, and swaps v1's Traefik and cert dumper for the built-in
edge and certificate store.

The whole procedure, in order:

1. [Preconditions](#1-preconditions): backups, and the v1 update timer stopped.
2. [Install the manager](#2-install-the-manager) next to v1 on a free port.
3. [Dry-run](#3-dry-run) until it reports no blockers.
4. [Apply](#4-apply) with the typed phrase.
5. [Watch the rollback window](#5-the-rollback-window) (7 days recommended), or
   [roll back](#6-rollback).
6. [Finalize](#7-finalize): the point of no return.
7. [After finalize](#8-after-finalize): the second factor, and two one-time image upgrades.

Everything here also works from the panel (System → v1 import). The CLI verbs are listed in
[cli.md](cli.md).

## 1. Preconditions

The manager cannot check these four, so do them before the apply. The `--apply` confirmation
prompt (CLI and panel) names all four, and typing the phrase confirms them:

1. a snapshot or full backup of the VM (or host) that runs v1;
2. an off-host copy of the v1 config and state. It holds secrets, so keep it private;
3. a snapshot of the NAS export behind `data_root`, if the NAS supports one;
4. the v1 update timer (`cognitivesystems-update.timer`) stopped on every host that runs one, so no
   v1 update changes an image between the copies and the apply. The apply then stops and disables
   it on this host.

**Never repair, re-run or re-render the v1 updater.** A v1 host may show a failed
`cognitivesystems-update.service`; leave it as it is. The migration replaces it.

Also before you start:

- Set a notification channel in the panel (Settings, Notifications) and send a test, once the
  manager is installed, so a failure during the window reaches you.
- Keep a console you can reach without the network (for a VM, a serial or hypervisor console).
- Check the support matrix in [install.md](install.md): Docker and Compose versions, disk space.

## 2. Install the manager

v1 keeps running while you install the manager next to it. Fetch `install.sh` at the **release
tag** (see [install.md](install.md) for the download), read it, and install on a free port,
because v1's dashboard holds 8800:

```
curl -fsSL "https://raw.githubusercontent.com/AutomationNexus/StackHull/v<X.Y.Z>/install.sh" -o install.sh
less install.sh
sudo bash install.sh --port 8801
```

- The preflight refuses port 8800 while v1's dashboard holds it. Any free port works; you can move
  the panel to 8800 at finalize.
- On a v1 host the installer links `/usr/local/bin/cs` and `/usr/local/bin/stackhull`, unless something
  else already provides `stackhull`. v1's own command is `cognitivesystems`, so the names do not clash.
- The installer never touches v1's venv, units or state.

Open the panel on the new port and create the admin account. The setup wizard detects v1 and
sends you to **System → v1 import**. It skips the storage, network, domain and apps steps, because
the migration adopts them.

## 3. Dry-run

```
sudo cs migrate --dry-run
sudo cs migrate --dry-run --json          # the same report as JSON
sudo cs migrate --dry-run --mounts mounts.yml
```

The dry-run is read-only against v1: it changes nothing. It discovers v1's state on its own
(`--v1-state FILE` points it at a different `state.json`). It exits 0 with no blockers, 2 with
blockers and 1 when it found no v1 install or could not read it. Each report is stored, and the
panel shows the same report.

If v1's code-server mounted a host directory that equals or contains the app config root (the shipped v1
profile mounted `/home`), the report says `code-server: workspace_configs will be enabled`, and the apply sets
that option: the config root is mounted at `/home/workspace/configs`. The v1 install dir, which holds every
`.env`, is still not mounted, and the old source stays refused. If a v1 state, install or compose directory
sits inside the config root, the option is not enabled and the report warns about it.

The report lists, per section: the v1 version and apps, the mapping of each app to its new
project, the path continuity check, the network to adopt, the secrets and certificates to import,
the subnet-dependent settings, the firewall rules that mention the bridge subnets, and the
reminders, and v1 Traefik's file-provider routes (backends that are not containers): each one is
listed as imported (as an external route with no StackHull login, as in v1; see
[networking.md](networking.md#external-routes)), skipped because its backend address refused or did
not answer a TCP connect within 2 seconds (add it later with `cs routes add`), or not imported with the
reason. A backend name this host cannot resolve, or one left unprobed once the 20-second probe budget
is spent, is still imported, with a warning.
**Blockers come first.** Fix each one on the v1 host, then run the dry-run again.
Common blockers:

| Blocker | What to do |
|---------|------------|
| `docker_version` | Upgrade Docker to the supported version, then re-run |
| `disk_space` | Free space under the path it names (images and the migration snapshot need room) |
| `v1_dashboard_process` | v1's dashboard runs as a bare process, not a unit; stop it or run it as a unit |
| `hardlinks_split` | `torrents/` and `media/` must be on the same device or mount, or hard links break |
| `root_squash` | The NFS export squashes root; the ownership change needs `no_root_squash` |
| `manifest_missing` | An installed v1 app has no app definition yet; remove it from v1 or wait |
| `adguard_web_port` | Move AdGuard's web UI back to the port the definition expects |
| `network_adopt` | The v1 network is not as expected (IPv6 off, or a subnet missing); fix it |
| `path_continuity` | A path an app uses would stop resolving after the move; the hint says how |
| `vaultwarden_admin_token` | Vaultwarden's live `ADMIN_TOKEN` differs from the one v1 holds; make them match |
| `v1_outside_install_root` | A container of the v1 project has its compose dir outside v1's install root |
| `v1_compose_in_run_dir` | A v1 container's compose label names a CognitiveSystems snapshot copy and no v1 compose file defines it; put its compose file back and recreate it from there |

Two v1 registry entries that map to one secret name are refused at the apply (step 3); fix the v1
entries so each registry has its own secret.

The report also compares the trusted networks it will render (Traefik trusted IPs, Stalwart's
PROXY trusted networks) with v1's values. The rendered set must include every v1 value.

### Network mounts: the answers file

If `config_root`, `data_root` or an app's config bind sits on its own mount (NFS, CIFS, a second
disk), the report **proposes** a mount declaration for it. Nothing is inferred from a path, and an
unconfirmed proposal is not imported. Confirm the ones you want in a YAML answers file and pass it
with `--mounts`:

```yaml
mounts:
  data_root:
    sentinel: .cs-mounted        # a directory inside the mounted root; omit for no sentinel
  config_root: {}
foreign_guards:
  - example-mount-guard.service  # a host unit that stops and starts containers on its own
```

- A `sentinel` is relative to the mounted root (no `..`, not absolute). A missing sentinel counts
  as the mount being **absent**: setup, `cs doctor`, the start gates and the sweep all treat it so.
- With no declaration confirmed, the report says "no declarations — legacy restart path" and every
  container keeps `unless-stopped`.
- Keep your own host units that wait for the mount or bind a scratch disk. They are not v1 units,
  and nothing in the migration touches them. The empty mountpoint directory may stay immutable
  (`chattr +i`): the manager never creates a path under a declared root whose mount is absent.
- A **foreign guard** is a host unit that stops and starts containers by itself (for example a
  mount guard). Name it in `foreign_guards`. The dry-run shows its state, and each app's cutover
  refuses to start while it is active, so two reconcilers never run together. Turn it off **before
  the apply** (the manager never stops, disables or edits it):

  ```
  sudo systemctl disable --now example-mount-guard.timer example-mount-guard.service
  ```

  After a rollback, re-enable it yourself.

See [storage.md](storage.md) for the mount contract and boot ordering.

## 4. Apply

Run the apply **within one hour** of a dry-run with no blockers; an older report is refused
(`report_stale`). A report starts one run only: after a rollback, the report that run used is
refused (`report_used`), so run the dry-run again. The newest stored report is used; `--report-id ID`
picks another.

```
sudo cs migrate --dry-run
sudo cs migrate --apply
```

The apply prints the four preconditions, then asks you to type `migrate stackhull` (or pass
it as `--confirm "migrate stackhull"`). `--yes` is refused. The panel asks for the admin
password again, then for the same phrase.

What it does, each step a checkpoint in `/var/lib/stackhull/migration/<ts>/`. A failed step
stops and undoes that step only, and `--apply` can be run again:

1. **Preconditions:** the report is fresh and has no blockers; a manager backup runs.
2. **Freeze v1:** stops and disables the v1 update timer and the v1 dashboard unit, if any.
3. **Adopt the network** as it is (`external`); nothing changes on it.
4. **Import** the secrets, keys, registry logins and certificates. No certificate is re-issued.
   v1 Traefik's ACME challenge (Cloudflare DNS-01 or HTTP-01), account email, wildcard and
   production choice carry into Networking → Domain & certs, each only while still at its default,
   so StackHull can renew the imported certificate. Anything that cannot carry (TLS-ALPN-01, another
   DNS provider, no email) is a checklist item and a `certs.renewal` doctor warning.
5. **Ownership** of `data_root` and each app's config dir moves to `911:911`.
6. **Cut over each app**, providers first: the v1 container stops, the new `cs-<app>` project
   starts on the same data, ports and network. Downtime is one app at a time. An app v1 never routed
   takes its definition's default exposure, so one with no login of its own (Prometheus, Loki, Alloy)
   now comes up as a signed-in page on the domain; choosing Internal keeps it off the domain.
   A v1 AdGuard migrated without a stored login row now starts behind the StackHull sign-in
   (`/dns-query` and `/apple` still bypass it), so Basic-auth API clients need the login switched
   back to the app's own in Settings > Login.
7. **Edge cutover:** the built-in Traefik replaces v1's Traefik and cert dumper. It is the only
   step that affects every route at once, and it takes under a minute.
8. **Links, subnet-dependent settings, leftovers and a final verify.**

`cs migrate --status` (or System → v1 import) shows the run. When it ends, the run is `applied`.

**Never run** `docker compose -p stackhull down`, any compose command with
`--remove-orphans` against the v1 project, or `docker compose … -v`. Every v1 container shares one
project, so these remove every v1 container, including what rollback needs.

## 5. The rollback window

After the apply, rollback stays possible until you finalize. **Wait 7 clean days.**
`cs migrate --status` and System → v1 import show the day count and warn after day 7; nothing
finalizes or rolls back on its own.

During the window:

- **Scheduled updates are held**, so no app moves off the v1 image that rollback restores. A manual
  update still works, needs re-auth, and warns that a rollback returns that app to its v1 image.
- **Cleanup keeps every image** the migration references, so rollback needs no pull.
- **Do not delete** v1's state root, its compose project directory or its venv.

Check, over the window:

1. **Daily:** `cs status` and `cs doctor` are clean: every app healthy, no failing check.
2. **Links:** `cs links list <app>` shows every link `ok` or `checklist`.
3. **Certificates:** `cs cert status` shows the imported certificate, not near expiry, and
   `cs doctor` has no `certs.renewal` warning. After the
   first renewal, `cs cert verify` shows the new serial on every endpoint.
4. **Backups:** `cs backup list` shows a scheduled backup after the cutover.
5. **Updates:** `cs update --check` lists what is available (applies stay held).
6. **GPU** (if you use it): turn on the per-app GPU option (plex, stash), then check that
   `cs doctor` shows `gpu.dri` green and a hardware transcode runs.
7. **Notifications** arrive on the channel you set up.

**Go:** all of the above are clean for 7 days → [finalize](#7-finalize).
**No-go:** anything you cannot fix → [roll back](#6-rollback).

## 6. Rollback

```
sudo cs migrate --rollback
```

Type `roll back migration` (or pass `--confirm "roll back migration"`). Rollback reverses the
apply: it recreates v1's containers one service at a time from the snapshot (never project-wide,
never `-v`), stops the `cs-*` projects, restarts v1's Traefik and cert dumper, restores the link
entries, and re-enables the v1 timer and dashboard unit. v1's state is never written, and nothing
is pulled.

Last, it writes back the cert dumper's output dir (the PEM/PFX files Plex and Stalwart read) as the
apply's first step saved it, because the recreated dumper can dump an expired certificate when v1's
ACME store still holds one. It waits (up to 3 minutes) for the recreated dumper to write its first
dump, then until the dir is quiet, puts the saved files back (removing files the copy does not
have, in that dir only, never following a symlink inside it), checks they stayed, and restarts
Plex and Stalwart onto them. If the dir is a symlink, the copy and the write-back use its target.
It checks free space before it changes any file. If no fresh dump was seen, it restores anyway and
adds a checklist item. If that part fails, the rest of the rollback still runs, and the log step
`restore v1's cert output` and a checklist item name the dir, the saved copy under the run
directory and what to restart. Run `cs migrate --rollback` again to retry just that part. If the
apply's first step could not save the dir (or the snapshot predates the copy), a checklist item
asks you to check the certificates Plex and Stalwart serve.

The write-back is a point-in-time fix: a later Traefik v1 renewal or re-dump can still rewrite the
folder. If Plex or Stalwart later serve an expired certificate, copy the files back from the saved
copy and restart them, as the checklist item says.

Two things are **not reverted**:

- **Ownership.** Files stay `911:911`. v1 runs its containers as root, so they read and write them
  either way. The run directory lists every changed path with its previous owner, for a manual
  revert.
- **The network**, which was never changed.

For the first few minutes after a rollback, qBittorrent's WebUI may refuse or time out logins.
v1 CrossSeed reconnects all at once and can fill the WebUI's connection limit for about two
minutes. This passes on its own: wait before you check qBittorrent, and don't treat a failed login
in that window as a broken rollback.

Re-enable any foreign guard you disabled. Then you can fix the cause and migrate again from a fresh
dry-run.

## 7. Finalize

After 7 clean days:

```
sudo cs migrate --finalize
sudo cs migrate --finalize --move-panel-port   # also move the panel to 8800
```

Type `finalize migration` (or pass `--confirm "finalize migration"`). Finalize:

- takes a **pinned** manager backup;
- removes v1's units, the recorded v1 install (its pipx venv and console-script links) and the
  migration snapshot. A v1 install that is not a pipx venv is listed with the command to remove it,
  never guessed at;
- links `/usr/local/bin/cognitivesystems` to `cs`, when nothing else provides that name;
- with `--move-panel-port` (or "yes" at the prompt), writes `port = 8800` to `cs.toml`, which v1's
  dashboard no longer holds. Restart the manager to use it:
  `sudo systemctl restart stackhull`;
- **keeps v1's state root** and prints its path. It holds v1's secrets: copy it off-host if you
  want it, then delete it by hand;
- releases the held scheduled updates.

**After finalize there is no rollback.** The only way back is the VM snapshot from the
preconditions.

## 8. After finalize

- **Enrol the second factor** (Settings, Auth; TOTP with recovery codes). It is optional, but with
  a domain set and no second factor, a guessed password opens the panel. See
  [security.md](security.md).
- **Two images need a one-time, operator-run upgrade**, because the migration kept them on their v1
  images. Do each only after finalize, one at a time:
  - **Profilarr v1 → v2.** v2 does not read v1's data. Stop the app and copy its whole `/config`;
    record the id of each Arr quality profile; start the v2 image on a fresh `/config`; let the
    setup and mirror-link hooks run; `cs links sync profilarr`; choose the profiles to sync in
    Profilarr's UI; sync; check that each profile kept its id. Profilarr's sync replaces the whole
    Arr profile, so a custom format that exists only in the Arr is reset to score 0. Rollback:
    restore the `/config` copy and the v1 image, and restore the Arr profiles from a backup.
  - **Maintainerr 2.x → 3.x.** Its database migration is **not backwards compatible.** Stop the
    app and copy its whole `/opt/data`; switch to the 3.x image (pinned by digest) and start it;
    check that `/api/health/ready` answers (the install gate probes both the port and this path),
    the UI loads through the edge, and `cs links list maintainerr` shows its links `ok` or
    `checklist`. Rollback: restore the data copy and the 2.x image.
- Day-to-day operation from here is in [updates-and-backups.md](updates-and-backups.md) and
  [troubleshooting.md](troubleshooting.md).

The migration never enables a VPN. Afterwards, set the shared tunnel up (Networking, Shared VPN), turn it on per app, then
run `cs vpn verify`.

## What not to do

- Never `pip install -U stackhull` or `pipx upgrade stackhull` in v1's venv.
- Never repair or re-run the v1 updater.
- Never run `docker compose -p stackhull …` with `down`, `--remove-orphans` or `-v`.
- Never delete v1's state root, compose directory or venv before finalize.
- Never finalize before the window is clean: finalize is the point of no return.
