# Adopting a host that runs the predecessor (cognitivesystems) 1.x

StackHull is the continuation of the predecessor, the `cognitivesystems` package's 1.x line. A host
already running `cognitivesystems` 1.9.1 or newer moves over **in place**: no data is copied
elsewhere, no container is recreated, and the panel port, the apps, the database and the secrets
stay exactly where they are. The same Docker engine serves both managers, so container and
network ids survive.

This is separate from [migration-from-v1.md](migration-from-v1.md): that guide takes a v1
(`schema 7`, `state.json`) host to Stackhull and is run by the migration verb, `cs migrate`.
`cs adopt` refuses a v1 host and points there.

The whole procedure, in order:

1. [Preconditions](#1-preconditions): a host backup, and the predecessor version floor.
2. [Install Stackhull next to it](#2-install-stackhull-next-to-it): `install.sh --no-start`.
3. [Dry-run](#3-dry-run) until it reports no blockers.
4. [Apply](#4-apply) with the typed phrase.
5. [Verify](#5-verify).
6. [Roll back](#6-rollback) if anything is wrong.
7. [Purge the old install](#7-purge-the-old-install) once you are satisfied.

The manager cannot check the backup, so take one first: a snapshot or full backup of the VM (or
host) that runs the predecessor, plus an off-host copy of `/etc/cognitivesystems` and
`/var/lib/cognitivesystems`. Both hold secrets; keep the copy private.

## 1. Preconditions

`cs adopt` reports everything else as a blocker in the dry-run:

- `cognitivesystems.service` exists and its `ExecStart` is `/opt/cognitivesystems/current/bin/cs`;
- `/etc/cognitivesystems/cs.toml` parses (an integer `port`, an absolute `state_dir`), and the
  state dir sits inside `/var/lib` so the rename stays on one filesystem;
- `/var/lib/cognitivesystems/cs.db` exists and is readable — a v1 host has `state.json` instead
  and belongs in the migration guide;
- the installed version is 1.9.1 or newer (older releases lack the schema and layout the
  adoption relies on);
- the Stackhull install is present (step 2), and nothing is serving on its unit yet.

## 2. Install Stackhull next to it

Run the installer with `--no-start`:

```
sudo ./install.sh --no-start
```

It creates the Stackhull venv and unit, the empty state skeleton at `/var/lib/stackhull`, and
the config at `/etc/stackhull/cs.toml` — and starts nothing, so nothing competes for the
predecessor's port. The old service keeps serving until the apply.

## 3. Dry run

```
sudo cs adopt
```

The default mode is a dry-run: it prints the source (version, port, schema, app count, sizes),
the target paths, the ordered steps and the things that are kept, and changes nothing. Exit
code `0` means no blockers; `2` means a blocker above, with the remedy. `--json` prints the
same plan for tooling.

## 4. Apply

```
sudo cs adopt --apply
```

Apply asks you to type **`adopt cognitivesystems`**. `--yes` never satisfies it; `--confirm`
takes the phrase for scripted use. Then it runs, in order:

1. **quiesce** — stop and disable every `cognitivesystems*` unit;
2. **snapshot** — copy `cs.db` consistently and archive the app data dirs and
   `/etc/cognitivesystems` into the run directory (below);
3. **rename-state** — move `/var/lib/cognitivesystems` to `/var/lib/stackhull`;
4. **rename-etc** — move `/etc/cognitivesystems` to `/etc/stackhull` and rewrite `state_dir` in
   `cs.toml` to the new tree;
5. **install-unit** — write `stackhull.service` (same port, same user);
6. **start** — enable and start it, then wait for `/api/health`;
7. **verify** — the app count matches the predecessor's, and its containers are still running;
8. **finalize** — point `/usr/local/bin/cs` at the Stackhull executable.

Every step is idempotent and probes the filesystem for its own completion, so an interrupted
run finishes with the same command plus `--resume` — including after a reboot: while a run is
unfinished and the state tree has not moved into place, the service refuses to start (and says
so in the journal) rather than create an empty database.

The run directory is `/var/lib/stackhull-adoption/<timestamp>-<id>/` (mode `0700`), outside both
state trees because the adoption renames them. `ledger.json` (`0600`) records the steps, states
and hashes only — never secrets; `snapshot/` holds the database copy and the archive a rollback
restores from.

## 5. Verify

- the apply ends with `adoption complete`; `sudo systemctl status stackhull.service` is active;
- `sudo cs doctor` and the panel show the same apps the predecessor had;
- `docker ps` shows the same container ids as before the apply (`sudo docker ps --no-trunc`);
- containers keep their `io.cognitivesystems.*` labels until each app next deploys; Stackhull
  reads both namespaces, so updates and the panel work either way, and labels converge on the
  next ordinary redeploy.
- the apply lists a `cs redeploy <app>` for every app whose containers still mount the old state
  dir; do these before the [purge](#7-purge-the-old-install).
- **DNS:** the predecessor's Cloudflare records carry its own owner comment, so StackHull reads them
  as foreign, not as its own. After you switch DNS on (Settings → DNS), run `cs dns run` first, wait
  for the dns.reconcile job to finish (watch it on the Jobs page in the panel), then open the review queue with `cs dns pending` (it
  only lists the queue) and approve with `cs dns apply --all`. Only records that conflict with a
  StackHull record, or are exact duplicates, become review items; the rest are listed as foreign.
  `cs dns status` shows the mode, the last run and how many items wait for review. Nothing is
  re-tagged or written before you approve it.

**The first start converges the per-stack networks.** On a host with per-stack Docker networks
(1.7 and later) the new manager finds and reuses them — container ids are unchanged, as above.
On an older layout (every app on one shared network) it creates the missing networks and moves
each app onto its own, which redeploys the app once: its data is untouched and it keeps serving,
but its container id changes at that point and its labels become `io.stackhull.*`. The adoption
itself never recreates a container; this is the same convergence every Stackhull host performs.

**Links.** After the steps above, the apply (and `--resume`) checks the app links through the
running service. While a container still mounts the old state dir (the `cs redeploy <app>` list
above), it queues no sync: a sync may restart a consumer whose config it rewrites, and such a
container cannot start again until its app is redeployed. It then only reads the stored link
state, prints it (`links: N read, K not ok; not synced while …`), and ends with "redeploy the
listed apps, then run `cs links sync`"; this never changes the exit code, because those statuses
are not re-checked by this run, and the redeploys plus that sync settle them. The same happens
when Docker could not tell which containers still mount the old dir.

With no container left on the old dir, the apply asks the service to sync every app link, the
same job `cs links sync` queues, waits for it (up to 10 minutes) and checks each link. A link that
is ok or intended (`checklist`, `inactive`, deferred until the consumer is redeployed or updated,
or set to `manual` or `off` by you) is printed as a warning at most. A broken `auto` link is
listed with its consumer, provider, status and reason, and `cs adopt` exits `1`; the adoption
itself stays applied and rollback stays available. Fix the cause the line names (an entry the app
already holds that StackHull did not make shows as `exists-unmanaged` or `conflict`: take it over
in the panel, or set the link to manual), then run `sudo cs links sync` until it exits `0`. A link
whose reason says the entries it created stay in the consumer (the manifests no longer declare it,
or its unlink failed) is one a sync never clears: set the link to off (this retries the unlink and
clears the error) or to manual. If the service cannot be asked, answers in an unexpected shape, or
the sync does not finish in time, the apply only warns; run `sudo cs links sync` once the service
answers.

## 6. Rollback

```
sudo cs adopt --rollback
```

The phrase is **`roll back adoption`**. Rollback stops and disables `stackhull.service`, moves
the state and `/etc` trees back, replaces `cs.db` with the snapshot's copy (byte-for-byte, which
is why the snapshot is taken before anything moves), restores `cs.toml` from the snapshot,
re-enables and starts the predecessor, and points `cs` back at it. The Stackhull install and
`/opt/stackhull` stay on disk, so you can retry the apply afterwards.

Rollback refuses without a complete snapshot, and refuses when both trees hold data it cannot
tell apart — inspect the run directory by hand in that case.

Two things stay behind on purpose. The Stackhull install, `/opt/stackhull` and any per-stack
Docker networks the new manager created on its first start are left in place (the apps are
attached to those networks and keep serving; the predecessor lists them running). A preceding
manager that predates per-stack networks reports those names as unmanaged in its own
network job — if you are rolling back for good, redeploy the apps from the predecessor and then
remove the leftover `cs-<stack>` networks (`docker network rm`), or simply adopt again.

## 7. Purge the old install

```
sudo cs adopt --purge-old
```

The phrase is **`purge the old install`**. It removes `cognitivesystems.service`, the
`/opt/cognitivesystems` tree and the `cognitivesystems` alias, and marks the run purged. The
snapshot stays. Until you purge, rollback remains possible; after a purge it does not.

The purge refuses while any container still binds the old state dir. The adoption never
recreates a container, so every app deployed before it still mounts the old path and cannot
start again after a restart or reboot until it is redeployed. The apply prints a
`cs redeploy <app>` list for these apps, and `cs doctor` shows the same containers under
`adopt.legacy_mounts`. Redeploy each app, then run the purge. If Docker cannot be asked, the
purge refuses too.

## Exit codes and the ledger

| Exit | Meaning |
|---|---|
| `0` | the dry-run has no blockers, or the apply/resume/rollback/purge finished |
| `1` | the run started and failed; the message names the step and the `--resume`/`--rollback` way out |
| `1` | the adoption is applied, but the link sync found a broken `auto` link: fix it, then run `cs links sync` (never while a container still mounts the old state dir: the stored link state is then only reported) |
| `2` | blockers in the dry-run, a missing or wrong phrase, or `--yes` on a phrase-gated mode |

The newest run's state is in its `ledger.json`; `cs adopt` (dry-run) warns when an unfinished
run exists. The verbs and their flags are also listed in [cli.md](cli.md).
