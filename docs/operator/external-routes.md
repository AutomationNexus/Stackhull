# External routes: taking one over

An external route publishes a service that is not a StackHull app (another LAN host) on `<host>.<domain>`. When you move
that service into StackHull as an app under the same name, one install can do it, with its data, and put everything back
if it fails.

## Install over a route

```
cs install <app> --take-over-route <host> [--import <data.tar.gz>]
```

- `<host>` must be a stored external route and one of the app's own host names. Otherwise the install is refused
  (422 on the API, a field error on `take_over_route`). Without the option an install on a route's host is refused,
  and the message names the option.
- The install job saves the whole route row and deletes the route in one transaction, then installs the app on
  the host. On any failure after that (preflight, import, deploy, health) or a cancel, it removes the half-installed
  app (its config and data stay), puts the saved route back unchanged, queues the edge apply and fails with the
  original error plus `external route <host> restored`.
- If the half-installed app cannot be removed, the route is **not** put back: the error says
  `app <x> could not be removed; external route <host> NOT restored (cs app takeover-undo <x>)`. If the restore
  itself fails, the error keeps the original cause and appends the restore error.
- A restore applies the same checks as creating a route (valid host and backend, not held by a group, another
  route, an app or a switch). When one refuses, nothing changes: the takeover stays open, the error says
  `NOT restored: <why>`, and `cs app takeover-undo <app>` can retry once the host is free.
- Crash recovery: if the daemon dies between the delete and the install's end, the next start restores every open
  takeover whose app is not installed (and has no install job in flight) and logs it. An open takeover of a
  missing app is never pruned.
- One open takeover per app: a new one closes the older rows. Removing the app normally closes its open takeover,
  so a later `takeover-undo` cannot remove a fresh reinstall.
- The panel's install dialog shows **Replace external route `<host>`** when an app's host is a stored route.
- The audit log records `app.route_takeover` and `app.route_takeover_restored` with the host name only; the backend URL
  is kept in the saved row and never logged.

## Seed the app's data: `--import`

`--import <tar>` (or `"import": "<name>"` on the API) fills the app's config dir from a `.tar` or `.tar.gz` before
the first start. The CLI copies the file into `<state dir>/imports/` (0700) under a unique name (never overwriting
another file; it checks the free space first, and deletes the copy if the API refuses the install); the API takes
a file that is already there. Setting `import` needs a recent password confirmation (re-auth) like other sensitive
actions; the local operator token passes. The panel has no upload field: use the CLI or the API.

Before one byte is written the whole archive is checked: regular files and directories only (no symlink, hardlink,
device or FIFO), no absolute path, no `..`, no control character in a name, no file listed twice, no extended
(GNU long-name or pax) header over 1 MiB, at most 200000 members, at most 20 GiB in total (`CS_IMPORT_MAX_BYTES`
changes the cap), and enough free disk. The archive is opened once (no symlink followed) and both passes read that
same file; the caps are enforced again while writing. The target (the dir the app's first `config` mount maps)
must be empty or absent: nothing is overwritten. The import is refused when the app has a `mount_sources` override
for that mount, and it runs the same layout checks as a redeploy (mount present, config dirs created) first.

Files are owned by the app's runtime user. Modes are masked: files keep at most `0750` (so an owner execute bit
survives and a stricter source mode stays), directories are `0750`, and setuid, setgid and sticky bits are
dropped.

The tar is deleted only after the install's deploy and health succeed. If anything fails after the extract, the
imported files are removed again (the target was empty before) so a retry works; the tar is kept and the error
names it.

## Undo

```
cs app takeover-undo <app> [--yes]
```

For 7 days after the install, this removes the app (config and data stay), puts the saved route back and queues the
edge apply. It refuses when the takeover is older than 7 days, was undone already, or when the host is now held by
another route, app or group name.
