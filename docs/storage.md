# Storage

## The two roots

| Setting | Default | Holds |
|---|---|---|
| `paths.config_root` | `/srv/stackhull/config` | One directory per app with its config (backed up) |
| `paths.data_root` | `/srv/stackhull/data` | Downloads and media (not backed up) |
| `paths.backup_target` | `backups/` in the state directory | Backup sets ([updates-and-backups.md](updates-and-backups.md)) |

Choose them in the setup wizard (or `cs setup --config-root DIR --data-root DIR`), and see them in
Settings, Storage. StackHull's own state is separate, in `/var/lib/stackhull`.

## The data layout and hardlinks

`data_root` is mounted as **one** bind mount, at `/homeserver/data`, in every app that handles media
(qbittorrent, sabnzbd, crossseed, sonarr, radarr, whisparr, lidarr, bazarr, plex, jellyfin, stash
read-only, and sftpgo). "Create layout" (Settings, Storage) creates:

- `torrents/<category>/`, from `media.categories`;
- `media/<library>/`, from `media.libraries`;
- `usenet/complete/` and `usenet/incomplete/`, SABnzbd's finished and in-progress downloads;
- `cross-seeds/`.

Because downloads and the library are on one mount, the Arr apps can **hardlink** a finished download
into the library instead of copying it. That only works when `data_root` is on **one filesystem,
mounted once**: separate mounts for `torrents/` and `media/` break hardlinks even on the same disk.
The doctor checks this with a real hardlink test (`storage.same_device`, `storage.hardlink`).

## Ownership: the media user

Apps run as the media user, **`911:911`** by default (`media.puid`, `media.pgid`, with
`media.umask` `002`). LinuxServer images get it as `PUID`/`PGID`/`UMASK`; others run as
`<puid>:<pgid>`; a few keep their image's own user.

The **ownership fix** (Settings, Storage) makes the installed apps' config directories and
`data_root` owned by the media user. It shows a dry run first (counts and sample paths), never
follows a symlink, never leaves the roots and skips other mounts. `cs doctor` reports wrong
ownership (`storage.ownership`).

## NFS and other network mounts

A root may be on NFS or another network filesystem.

- **Root squash:** StackHull needs root to set ownership. The doctor tests it (`storage.root_squash`).
  Allow root for this host on the export (`no_root_squash`), or pre-own the directories as
  `911:911` on the server.
- **Declare the mount** (Settings, Storage) for a network-backed `config_root`, `data_root`,
  `backup_target` or an app's extra bind (for example the Plex transcode scratch). A declared
  root that is not mounted fails `storage.mountpoint`; the apps on it are not started, and StackHull never
  creates paths under an absent mount, so nothing is written to the local disk underneath. A
  sentinel directory inside the mount makes "mounted" provable. StackHull never mounts anything itself.
- **Boot ordering:** if you bind a network path somewhere else, or guard it, do it with a oneshot
  systemd unit that has `After=` and `Requires=` on the network mount unit. **Never put a bind over
  an NFS path in `/etc/fstab`**: if the network mount fails at boot, the bind fails too and the host
  can come up with the root filesystem read-only.
- The empty directory under a mountpoint may be made immutable (`chattr +i <dir>` while the mount is
  absent), so nothing can write to the local disk there.
- Keep a console you can reach without the network (for a VM, a serial console such as
  `console=ttyS0,115200` next to `console=tty0`), so a host that fails to mount at boot can still be
  repaired.

## What StackHull keeps and for how long

StackHull's own state is one SQLite database (`cs.db`) plus the files under the state directory. Every table
is classified in `core/retention.py`; a unit test fails for a table nobody classified. The `activity`
table is **append-only**: the database itself refuses `UPDATE` and `DELETE` on it, and no retention
rule may name it.

The nightly `jobs.prune` (04:15, jittered) also prunes the expired rows below, sweeps orphan job files
and checkpoints the WAL.

| Table | Class | Kept |
|---|---|---|
| `sessions` | prune | until `expires_at`; a live session is never matched |
| `login_challenges` | prune | the 5-minute TTL plus a minute of slack |
| `login_limit` | prune | failures quiet for a whole window, once the lock has ended; a locked address is kept |
| `setup_tokens` | prune | a used token or an unused expired token, 30 days; an unexpired token is kept |
| `net_grants` | prune | a revoked grant, 30 days; an active or unprocessed grant is kept |
| `jobs` (and `jobs/<id>.log`/`.lock`) | owned by `core/jobs.py` | 30 days, never the newest 200; a quiet kind's succeeded scheduler run, 1 day |
| `stats_host` / `stats_container` | owned by `core/stats_history.py` | 7 days and 12 000 rows / 1 day and 200 000 rows |
| `migrate_reports` | owned by `migrate/reports.py` | the newest 20 |
| `dns_backups` | owned by `dns/store.py` | the newest 20 |
| `external_route_takeovers` | owned by `lifecycle/route_takeover.py` | 7 days, once closed or its app is installed |
| `backups` | owned by `backups/run.py` | GFS from settings; failed sets after 24 h |
| `forward_cells` | bounded | replaced per target on every forward check |
| `activity` | permanent | append-only history |
| `apps`, `deployments`, `custom_apps`, `app_generations` | permanent | one (or one history) per installed app |
| `updates` | permanent | one row per (app, container) |
| `ports`, `addresses`, `links`, `external_routes`, `cert_assignments`, `certs` | permanent | installed state, bounded by the object count |
| `settings`, `secrets_index`, `schema_version`, `notify_channels` | permanent | configuration and names; one row per key/object |
| `admin`, `admin_totp`, `admin_recovery_codes`, `login_policy` | permanent | credential and policy state |
| `switches`, `switch_aliases`, `app_generation_upgrades`, `stalwart_upgrades` | permanent | rollback/restore windows; never deleted |
| `net_segment_state`, `net_segmentation`, `stack_networks` | permanent | rollback state and one row per stack/network |
| `dns_manual`, `dns_state`, `dns_pending` | permanent | zone state, bounded by the record count |
| `setup_install_plan` | permanent | one plan; a new plan replaces its rows |
| `runtime_state` | permanent | small facts that survive a restart; each row is deleted by the module that owns its key |

A job file with **no** `jobs` row (a regular `^\d+\.(log|lock)$` file older than 7 days) is an orphan
and is removed, at most 5000 per run. `runner.lock`, a symlink and any other name are never touched.

## The database and its WAL

- **The WAL is bounded.** Every connection sets `PRAGMA journal_size_limit=67108864` (64 MiB), and the
  nightly prune ends with `PRAGMA wal_checkpoint(TRUNCATE)`. A checkpoint that a reader or writer
  blocks is skipped and logged at info, never an error.
- **No `VACUUM` and no `auto_vacuum` change.** Most of the file is `activity`, which is never pruned, so
  there is little to give back. `VACUUM` takes an exclusive lock (every writer waits) and needs free
  disk roughly equal to the database; switching `auto_vacuum` only takes effect after a `VACUUM`. Free
  pages are reused by new rows.
- `cs doctor` reports `db.size`: the database, `-wal` and free-page bytes. It warns when the WAL is over
  256 MiB (the checkpoint is being starved), and never fails.
- `cs doctor` reports `db.integrity`: SQLite's `quick_check` on the database. It fails when the file is
  damaged. A backup run whose copy of the database fails the same check still archives the raw file, but
  marks the set `partial` (error `manager_db`) so it never looks like a good set.

## Free space

The doctor reports low free space on each root (`storage.free_space`) and how full the Plex
transcode scratch is (`storage.transcode_capacity`). See [troubleshooting.md](troubleshooting.md).
