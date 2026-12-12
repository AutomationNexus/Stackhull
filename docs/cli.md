# The `cs` command line

`cs` runs on the host as root. Most verbs talk to the running service through its local API with
the local token (readable by root only), so they need the service running; `cs setup`, `cs serve`,
`cs doctor`, `cs selftest`, `cs migrate --dry-run`, `cs adopt`, `cs uninstall` and the manager
restore (`cs backup restore <set> --manager`) work on the host directly. `cs self-update` and the
other `cs migrate` modes need the running service: with it stopped they exit 1 and say so. The
local token counts as re-authenticated (see [security.md](security.md)).

Common options:

- `--json` prints machine-readable output where offered.
- `--no-wait` prints the job id and returns instead of following the job.
- `--yes` skips a plain confirmation prompt. It never satisfies a typed phrase (migration, purge).
- Exit codes, so a wrapper script can tell the cases apart:
  - `0` done.
  - `1` failed: the job failed, the service refused the request, or it is not reachable.
  - `2` a usage error, or a confirmation that was declined or that was needed off a terminal and not given
    (nothing was changed). `cs links sync` also exits 2 when the sync job failed.
  - `3` a timeout: the service, the DNS provider or the certificate authority did not answer in time.
    `cs dns apply` reports which stage timed out.
- `cs --version` prints the version. `cs <verb> --help` prints the full help of any verb.

A secret is never taken as a command-line value. Where a verb takes `--secret NAME=-|NAME`,
`NAME=-` reads one line from stdin and `NAME` alone asks on a terminal with echo off.

## Setup and the service

| Command | What it does |
|---|---|
| `cs setup [--config-root DIR] [--data-root DIR] [--v6-mode nat66\|ula\|routed\|off] [--v4-subnet CIDR] [--v6-subnet CIDR] [--yes]` | Choose the paths and the network, create the layout and the Docker network (the CLI form of the wizard's first steps) |
| `cs setup --issue-token` | Print a new single-use setup token (valid 24 hours) for the setup wizard |
| `cs setup --reset-admin` | Delete the admin account and every session, so the wizard can create it again |
| `cs serve [--port PORT]` | Run the API and the panel (the systemd unit runs this) |
| `cs doctor [--json] [--preflight]` | Run the host and network checks ([troubleshooting.md](troubleshooting.md)) |
| `cs doctor --fix ipv6.accept_ra [--yes]` | Apply the IPv6 `accept_ra` fix |
| `cs doctor --fix install.cli_link` | Link `/usr/local/bin/stackhull` to the installed command, and re-point links an earlier install made (root; never replaces another `stackhull`) |
| `cs doctor --fix install.unit_exec` | Point the unit's `ExecStart` at the installed command and reload systemd (root; never restarts the service, the change takes effect at its next restart; a customised `ExecStart` is left alone) |
| `cs auth totp status [--json]` | Show the second factor's state and the recovery codes left |
| `cs auth totp disable [--yes]` | Turn the second factor off (lost device and codes) |
| `cs selftest [--db-copy FILE]` | Check the install: imports, app definitions, database migrations on a copy, settings |
| `cs self-update [--check] [--version X.Y.Z] [--wheel FILE] [--find-links DIR] [--yes]` | Install exactly the newer release `--check` shows into a new venv and switch to it, rolling back on failure ([updates-and-backups.md](updates-and-backups.md#self-update-the-manager)) |
| `cs self-update --rollback [--confirm]` | Return to the version the last update replaced; refused after an app install, removal, switch, generation upgrade or v1 migration ([updates-and-backups.md](updates-and-backups.md#rolling-back-an-update)) |
| `cs self-update --notes` | Show the release notes since the last update and mark them read |
| `cs uninstall [--purge-state] [--purge-apps] [--confirm PHRASE] [--yes]` | Remove the program; keep state, config and apps unless purged ([install.md](install.md)) |

## Apps

| Command | What it does |
|---|---|
| `cs list [--json]` | List the apps |
| `cs status [app] [--json]` | System status, or one app's status |
| `cs install <app> [--yes] [--secret NAME=-\|NAME] [--take-over-route HOST] [--import TAR] [--no-wait]` | Install an app; `--yes` also installs the apps it requires. `--secret` passes a one-shot install input such as the Plex claim |
| `cs remove <app> [--yes] [--no-wait]` | Remove an app; its config, data and secrets are kept (refused while another app requires it). Prints what the remove does and keeps (containers, links, ports), then asks `[y/N]`; off a terminal it needs `--yes` (exit 2) |
| `cs start <app>`, `cs stop <app> [--yes]`, `cs restart <app> [--yes]` | Start, stop or restart an app. `cs stop` asks `[y/N]` and names the apps that need this one (or needs `--yes` off a terminal, exit 2); `cs restart` asks only when other apps require it or link to it, and `--yes` skips the question and confirms. Off a terminal `cs restart` needs `--yes` when it would ask, otherwise it exits 2. Answering no exits 2 |
| `cs redeploy <app> [--no-wait]` | Render the app's compose project again and recreate it |
| `cs logs <app> [--tail N] [-f] [--container NAME]` | Show the app's container logs. `--container` picks a sidecar by its key or its `cs-` name (`cs status <app>` lists them; the default is the main container); an unknown name exits 2 and lists the app's containers |
| `cs credentials list <app> [--json]` | List an app's secrets (names and facts, never a value) |
| `cs credentials reveal <app> <name>` | Print one value alone on stdout; the reveal is recorded |
| `cs credentials rotate <app> <name> [--yes]` | Generate a new value and restart the app with it |
| `cs credentials verify [app] [--json] [--no-wait]` | Check that each stored login still works against the running app (every installed app with a check when none is named) |
| `cs credentials reharvest <app> <name>` | Read a value the app generated back from the running app |
| `cs credentials set <app> <name> (--current\|--reset) [--yes] [--no-wait]` | Store a value read from stdin: `--current` is the value the app already uses, `--reset` makes the app use it. For an app with a check, `--current` waits for the check it starts and prints the verdict (a rejection exits 1 and the value stays stored; `not checked; run cs credentials verify <app>` when the check could not run); `--no-wait` prints its job id instead |
| `cs custom list`, `cs custom show <id>` | List or show custom apps (secret values are never shown) |
| `cs custom preview --file DEF [--json]` | Render a definition's compose and its guardrail warnings; writes nothing |
| `cs custom add --file DEF [--acknowledge ID]` | Add a custom app; each triggered guardrail must be acknowledged |
| `cs custom edit <id> --file DEF [--acknowledge ID]` | Replace a definition; prints the compose diff first |
| `cs custom rm <id> [--yes]` | Delete a custom app's definition and its secrets |

## App packs

| Command | What it does |
|---|---|
| `cs pack add <path> [--replace] [--restart] [--yes]` | Validate a pack directory (or `.whl`/`.zip`), show its content hash, confirm and install it under the state dir; `--replace` upgrades an installed pack in place, also while its apps are installed; `--restart` restarts the service afterwards; `--yes` is required when not run from a terminal |
| `cs pack list [--json]` | Packs on disk, loaded or refused, and every problem |
| `cs pack trust <id> [--yes]` | Re-confirm a pack whose contents changed since it was trusted |
| `cs pack remove <id> [--yes]` | Remove a pack (refused while an app from it is installed) |

A pack's hooks run as root, so it loads only after the hash is confirmed. See [app-packs.md](app-packs.md).

## Links

| Command | What it does |
|---|---|
| `cs links list [app] [--json]` | The links between apps, with their mode and status; always exits 0 |
| `cs links sync [app] [--strict] [--force-secrets] [--json]` | Reconcile the links now and report what was written; run it after changing `edge.domain` |

`cs links sync` exits 0 when every `auto` link is ok or intended (a `pending` one that is deferred
or not attempted yet, a `checklist` step, an `inactive` link), exits 1 when one is `error`,
`conflict` or `exists unmanaged`, and exits 2 when the sync job did not succeed (failed or
cancelled) — that exit comes before the links are read, so a failed job exits 2 whatever the link
statuses are, and the table is not printed. `--strict` exits 1 unless every `auto` link is `ok`.
Only `auto` links count: a `manual` or `off` link never changes the exit code.

## Network

| Command | What it does |
|---|---|
| `cs net segment [--retry] [--no-wait]` | Run or resume the migration to per-stack networks; lists each app's state |
| `cs net grant <tool> <app> [--for DUR] [--json]`, `cs net grants`, `cs net revoke` | Give an installed tool timed access to another app's network, list the grants, or revoke one |
| `cs network grant <tool> <app> [--for DUR]`, `cs network grants`, `cs network revoke` | The same grants under the `network` verb |
| `cs app close-ports <app> [--no-wait]` | Close the host ports an app still publishes from an earlier layout |
| `cs app legacy-ports [--json]` | List the apps that still publish host ports from an earlier layout |
| `cs forwards list [--json]`, `cs forwards confirm [ID ...] [--all] [--undo]` | List the port forwards StackHull checks, or confirm (or undo the confirmation of) one |
| `cs network show [--json]` | The static addresses and host binds of every app |
| `cs network ports [--check PORT/PROTO] [--family v4\|v6\|both] [--host-ip IP] [--json]` | Every host bind; `--check` tests one port and suggests a free one |
| `cs network set-ip <app> [--container C] [--v4 auto\|ADDR\|none] [--v6 auto\|ADDR\|none]` | Set or clear a container's static address on the bridge |
| `cs network bind <app> PORT/PROTO [--container C] [--host-port N] [--family ...] [--host-ip-v4 IP] [--host-ip-v6 IP] [--remove]` | Set or remove a host port for a container port |
| `cs network attach <app> <network> [--container C] [--gw-priority N] [--v4 auto\|ADDR] [--v6 auto\|ADDR]` | Attach a container to an extra network |
| `cs network detach <app> <network>` | Detach an app from an extra network |
| `cs network extra list [--json]` | List the extra networks |
| `cs network extra add <name> --driver macvlan\|ipvlan\|bridge [--parent IF] [--ipvlan-mode l2\|l3] [--v4-subnet ...] [--v6-subnet ...]` | Create an extra network |
| `cs network extra rm <name> [--detach]` | Remove an extra network (`--detach` detaches its apps first) |
| `cs app takeover-undo <app> [--yes]` | Undo an install's external route takeover (7 days): remove the app, keep its data, restore the route |
| `cs routes list [--json]` | The external routes (edge routes to backends that are not StackHull apps) |
| `cs routes add <host> <backend-url> [--no-tls-verify] [--auth sso\|none]` | Publish a backend on `<host>.<domain>` (SSO by default) |
| `cs routes set <host> [--enable\|--disable] [--auth sso\|none] [--backend URL] [--tls-verify\|--no-tls-verify]` | Change an external route |
| `cs routes remove <host>` | Remove an external route |

See [networking.md](networking.md).

## Certificates

| Command | What it does |
|---|---|
| `cs cert status [--json]` | Show the certificates, their names, expiry and last error |
| `cs cert issue [--name NAME] [--wait]` | Queue an issue |
| `cs cert renew [name] [--all] [--force]` | Queue an issue when one is due (`--force`: always) and wait |
| `cs cert verify [name] [--json]` | Handshake the edge and every consumer port against the current certificate |
| `cs cert cloudflare-token [--name NAME]` | Store the Cloudflare API token, read from stdin |
| `cs cert add <name> --domain DOMAIN [--wildcard] [--challenge http01\|dns01_cloudflare]` | Add a named certificate |
| `cs cert rm <name> [--yes]` | Remove a named certificate no app is assigned to |
| `cs cert assign <app> <name>` | Assign an app to a certificate (`default` un-assigns) |
| `cs cert assignments [--json]` | List the app to certificate assignments |

See [certificates.md](certificates.md).

## App generation upgrades

| Command | What it does |
|---|---|
| `cs app settings <app> [--json]` | List the app's editable settings: key, env, type and value (a default is marked) |
| `cs app settings <app> --set KEY=VALUE [--reset KEY] [--env NAME=VALUE [--secret]] [--unset-env NAME]` | Change settings or extra environment variables; follows the redeploy job (`--no-wait` to skip). `NAME=-` reads the value from stdin |
| `cs app settings <app> --exposure internal\|lan\|domain [--yes-risk]` | Move the app between internal, a LAN port and its domain ([apps.md](apps.md#moving-an-installed-app)); asks before a risky landing, `--yes-risk` off a terminal; follows the job |
| `cs app upgrade <app> [--json]` | Print the cheap state: the generation, the offered hop (keeps, loses, notes, release-notes link), the newest run and its rollback window. Changes nothing |
| `cs app upgrade <app> --dry-run [--json]` | Run the full preflight; every refusal with its fix. Exit 2 when it refuses |
| `cs app upgrade <app> --confirm "upgrade <app>"` | Run the one-way upgrade (snapshot first); the phrase is typed, `--yes` is refused; follows the job |
| `cs app upgrade <app> --rollback [--confirm "roll back <app>"]` | Roll the newest upgrade back (until finalized); prints the app's warning first |
| `cs app upgrade <app> --finalize [--confirm "finalize <app>"]` | Release the pre-upgrade snapshot: no rollback after it (asks y/N on a terminal; off one, the phrase is required) |
| `cs stalwart exchange status\|enable\|disable` | Stalwart 1.2 Exchange (ActiveSync) service on or off; `status` also says whether the role permissions are current |
| `cs stalwart upgrade [same flags]` | Alias for `cs app upgrade stalwart`; without a flag it still means the upgrade (it needs the phrase) |

See [apps.md](apps.md#app-generations-and-the-one-way-upgrade).

## Switching apps

| Command | What it does |
|---|---|
| `cs switch <from> <to> [--preview] [--keep-days N] [--yes]` | Switch an installed app for another of its group (for example `betterdesk` to `rustdesk`). Always prints the preview; `--preview` stops there (`--preview --json` prints it as JSON instead); otherwise it asks (or `--yes`) and follows the job. `--json` is refused (exit 2) without `--preview` |
| `cs switch ls [--json]`, `cs switch show <id> [--json]` | List the switches (id, group, from to, state, window end), or show one |
| `cs switch rollback <id> [--yes]` | Roll a parked switch back: the old app returns exactly as parked, data created on the new app is lost (`--json` is refused here and on finalize, exit 2) |
| `cs switch finalize <id> --confirm "FINALIZE <app>"` | Delete the parked app's retained config and snapshot (typed phrase; `--yes` is not enough) |
| `cs switch alias rm <group> <label> [--json]` | Stop routing a kept alias; its DNS record waits in the DNS review |

See [operator/switch.md](operator/switch.md).

## Updates and backups

| Command | What it does |
|---|---|
| `cs update --check [app] [--json]` | Check the registries for newer images and list the results. `--json` is offered with `--check` only; on an update or a rollback it is refused (exit 2) |
| `cs update <app> [--dry-run] [--yes]` | Update one app now |
| `cs update --all [--dry-run] [--yes]` | Update every app that has an update, respecting the toggles |
| `cs update --all --safe [--dry-run] [--yes]` | Apply only safe version offers: patch/minor/track at or below the tested ceiling, never held, never digest-only |
| `cs updates ls [app] [--json]` | Show each container's running version, the offer and why it is blocked |
| `cs updates skip <app> <tag>`, `cs updates hold <app> <tag>`, `cs updates unhold <app>` | Stop offering a version, hold an app at a tag, or release the hold |
| `cs updates notes <app> [--container C] [--refresh] [--json]` | Show the release notes of the offered version |
| `cs updates apply <app> [--allow-major] [--allow-untested] [--yes] [--no-wait]` | Apply the offered version |
| `cs update <app> --rollback [--yes]` | Restore the app's compose project, config and images from before its last update |
| `cs backup run [--app APP] [--pin] [--label TEXT]` | Run a backup now (`--app` is repeatable) |
| `cs backup list [--json]` | List the backup sets |
| `cs backup restore <set> --app APP [--dry-run] [--yes]` | Restore one app's config (a job) |
| `cs backup restore <set> --manager [--dry-run] [--yes] [--key-file FILE]` | Restore the manager's state (offline, stops and starts the service) |
| `cs backup verify <set> [--key-file FILE] [--no-wait]` | Read every archive back and check it end to end (a job) |
| `cs backup export <set> [--out FILE] [--yes]` | Write the whole set as one tar for an off-site copy |
| `cs backup encryption status`, `cs backup encryption on`, `cs backup encryption off` | Show or switch at-rest encryption of new sets |
| `cs backup recovery-key [--ack]` | Print the backup recovery key; `--ack` records that you saved it |

See [updates-and-backups.md](updates-and-backups.md).

## DNS

| Command | What it does |
|---|---|
| `cs dns status [--json]`, `cs dns plan [--json] [--fresh]`, `cs dns pending [--json]`, `cs dns run` | Show the state, compute a plan, list the review queue, or start a reconcile |
| `cs dns apply [--all] [id ...]`, `cs dns accept <id>...`, `cs dns reject <id>...` | Apply, accept or reject queued changes |
| `cs dns verify [--json]`, `cs dns import [--json]` | Verify the records against the resolver, or import existing ones |
| `cs dns backups [--json]`, `cs dns restore <id> [--force]` | List the backups taken before changes and restore one |
| `cs dns old-zone [--export FILE] [--forget]` | Show the previous zone StackHull remembers and the records still in it, export them as JSON, or forget it |
| `cs dns restamp [--apply] [--yes]` | Rewrite the ownership note on records StackHull already owns to the current spelling (a dry run unless `--apply`; nothing else in the zone changes) |
| `cs dns manual add <name> [--kind host\|cname\|txt\|mx\|srv\|caa] [--value V] [--priority N] [--v4 nat\|none\|IPV4] [--v6-suffix IID] [--lan ADDR] [--enable\|--disable]` | Add a manual record |
| `cs dns manual ls`, `cs dns manual set <id> [options as add, --name RENAME]`, `cs dns manual rm <id>` | List, change or remove manual records |

## Notifications, schedules and settings

| Command | What it does |
|---|---|
| `cs notify events [--json]` | The events a channel can subscribe to |
| `cs notify channels list`, `cs notify channels show <id>` | List or show channels (secret values are never shown) |
| `cs notify channels add <id> --kind ntfy\|discord\|telegram\|smtp [--config KEY=VALUE] [--event EVENT] [--secret NAME=-\|NAME] [--disabled]` | Add a channel |
| `cs notify channels edit <id> [--config KEY=VALUE] [--event EVENT] [--secret NAME=-\|NAME] [--enable\|--disable]` | Change a channel; options not given keep their value |
| `cs notify channels rm <id> [--yes]` | Delete a channel and its secrets |
| `cs notify channels test <id>` | Send a test message; exits 1 when it fails |
| `cs vpn verify [--target HOST:PORT]` | Leak self-test of every VPN app (route, bypass, DNS, public IP, sidecars); prints no addresses, exit 1 on any failure |
| `cs schedule list [--json]` | Each schedule's trigger, next run and live job |
| `cs schedule run <name> [--wait]` | Run a schedule's action now (for example `links.sync`, `certs.check`, `system.drift_check`); the next natural run stays |
| `cs settings show [group] [--json]` | Show the settings, or one group (`edge`, `certs`, `updates`, `backups`, ...) |

Settings are changed in the panel (Settings).

## Migration from v1

| Command | What it does |
|---|---|
| `cs migrate --dry-run [--v1-state FILE] [--mounts FILE] [--json]` | Report what the migration would do; change nothing |
| `cs migrate --apply [--report-id ID] [--confirm PHRASE]` | Migrate (asks for the typed phrase) |
| `cs migrate --rollback [--confirm PHRASE]` | Bring v1 back, until finalize |
| `cs migrate --finalize [--move-panel-port] [--confirm PHRASE]` | Remove v1 for good; rollback ends |
| `cs migrate --status [--json]` | Show the migration run |

`--yes` is refused by `cs migrate`: the phrase is always typed. The full procedure is in the
migration guide, [migration-from-v1.md](migration-from-v1.md).

## Adopting from the predecessor (cognitivesystems) 1.x

| Command | What it does |
|---|---|
| `cs adopt [--json]` | Report the adoption plan and any blockers; change nothing (the default, same as `--dry-run`) |
| `cs adopt --apply [--confirm PHRASE]` | Move a `cognitivesystems` 1.x host over in place (phrase `adopt cognitivesystems`) |
| `cs adopt --resume` | Finish an interrupted adoption; no phrase needed |
| `cs adopt --rollback [--confirm PHRASE]` | Restore the predecessor, byte-for-byte from the snapshot (phrase `roll back adoption`) |
| `cs adopt --purge-old [--confirm PHRASE]` | Remove the predecessor unit and `/opt` tree after a verified adoption (phrase `purge the old install`) |

`--yes` is refused by `cs adopt --apply/--rollback/--purge-old`: the phrase is always typed.
Install StackHull with `install.sh --no-start` first. The full procedure is in the adoption
guide, [adopting-from-cognitivesystems.md](adopting-from-cognitivesystems.md).

Two hidden verbs, `_install-unit` and `_selfupdate-finish`, are used by `install.sh` and the
self-update finisher. Do not run them by hand.
