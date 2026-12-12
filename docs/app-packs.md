# App packs

A **pack** adds app definitions to Stackhull without changing the package: apps that are not in
the bundled catalog, or a private set you distribute by hand. Pack apps are first-class once
loaded — they install, update, render, link, back up and appear in the store exactly like bundled
apps.

Packs live in the state directory (`/var/lib/stackhull/packs/<id>` by default) and load at
service start. They are not downloaded by Stackhull; you place them there with `cs pack add`.

## Why packs exist

The bundled catalog ships inside the wheel. Packs are for definitions that are not public: a
private app whose image is behind a registry login, or an app you maintain yourself. The public
package never references them, and their definitions are never fetched from the internet.

**A pack's `hooks.py` is arbitrary Python that runs as root.** That is why a pack loads only
after you have seen and accepted its exact content hash — see "Trust" below.

## Format

```
mypack/
  pack.yml
  apps/
    myapp/
      app.yml
      hooks.py        # optional
      files/          # optional templates, like a bundled app
      icon.svg        # optional
```

`pack.yml`:

```yaml
id: mypack             # also the directory name
name: My apps
version: 0.2.2
description: Private apps for this host.
min_manager: 1.0.0     # optional: refuse to load on an older Stackhull
apps: [myapp]
```

Each `apps/<id>/app.yml` is the same manifest a bundled app uses, with the same validation,
privilege allowlist, login policy, host-collision rules and dependency graph. Two limits:

- a pack app may not use `group: custom` (that group is reserved for `cs custom`);
- app generations (`app.g<N>.yml`) are not supported in packs yet;
- a new pack app id may not start with `custom-` (that prefix belongs to operator custom apps); an id a
  pack already provides keeps working when the pack is replaced;
- a pack app id may never shadow a bundled app, a dev fixture app or another pack's app.

A `webhook-sink` provide declares the `webhook:` block its endpoint accepts (`fields`, optionally
`require`); a pack whose sink omits it still loads, with a warning in the log, so an app that is
already installed and linked keeps working.

Because pack apps are not in the bundled privilege allowlists, they cannot add capabilities, set
sysctls, bind the Docker socket, open the Docker API, join link networks or use `config_root`. A
pack that needs one of those belongs in the bundled catalog.

## Trust

`cs pack add` validates the tree (no symlinks, no device files, no `__pycache__`), computes a
sha256 over every file and directory name and every file's bytes, shows it to you, and asks you to
confirm. The hash is recorded in `<state>/packs/.trusted.json` (mode 0600).

At every start, each installed pack is hashed again. A pack whose hash does not match — because
someone edited it after it was trusted, or because it was copied in by hand — **does not load**,
and `cs pack list` / doctor `apps.packs` say so. Re-confirm it with `cs pack trust <id>`, which
shows the new hash before recording it.

Hooks are loaded only for trusted packs; a fixture app (`[dev] fixture_apps_dir`) still refuses
hooks entirely.

## Commands

```
cs pack add ./mypack            # validate, show the hash, ask, copy and trust
cs pack add ./mypack --replace  # upgrade an installed pack in place (re-trusts the new hash)
cs pack add ./mypack --replace --restart  # ... and restart the service so it loads the new pack now
cs pack add ./mypack.whl --yes  # a wheel/zip archive; --yes skips the prompt (automation only)
cs pack list                    # packs on disk, loaded or refused, with problems
cs pack trust mypack            # re-confirm a pack whose contents changed
cs pack remove mypack           # refuse while an app from it is installed
```

`cs pack add` asks you to type the pack id; when it is not run from a terminal it refuses unless you pass `--yes`.

Adding or removing a pack changes the files on disk; restart the service
(`systemctl restart stackhull`) to load the new registry. The panel's Settings → App packs page
lists what the service has loaded and can remove a pack whose apps are not installed.
Removing a pack (`cs pack remove` or the panel) waits for a running job on one of the pack's apps and is
refused, with nothing changed, if that job does not finish in time.

Removing a pack does not remove installed apps: remove those first (`cs remove <app>`), so their
config and data are handled by the normal uninstall path. A pack app removed from the catalog
while installed would leave its stack unrenderable — Stackhull refuses that.

## Upgrading a pack

`cs pack add <path> --replace` upgrades a pack in place, also while its apps are installed. It is
refused only when the new version no longer provides an app that is installed (`cs remove <app>`
first); an installed app that stays, and any app the new version adds, are fine.

The upgrade is all-or-nothing:

1. the new tree is copied to `<state>/packs/.stage-<id>-<random>`, set to the state dir's modes and
   checked exactly as the service will load it — ownership, `pack.yml`, `min_manager`, its hash
   (which must equal the hash you confirmed: a source that changed after the hash was shown is
   refused), the app manifests, no app id another pack provides — and the whole pack set is checked
   against the app registry;
2. holding the `packs` lock and the lock of every app in the pack (so a running install, update or
   redeploy of one of them finishes first), the old tree is renamed to
   `.replaced-<id>-<random>`, the new one renamed into place and its hash trusted. A failure
   before the new hash is recorded renames everything back, and the old hash stays trusted; a
   failure after it is recorded keeps the new, trusted tree (renaming back would leave the old
   tree under the new hash, which would not load);
3. the set-aside old tree is deleted.

If the host stops in the middle, the next `cs pack add <path> --replace` restores the set-aside
tree first. Until then, `cs pack list` and doctor `apps.packs` name any leftover `.stage-*` or
`.replaced-*` directory; neither is ever loaded. A stop between the rename and the trust write
leaves the new tree untrusted, so it does not load at the next start; run the same replace again.
`cs pack remove <id>` also deletes that pack's own leftovers, so a later add cannot restore an old
tree.

Afterwards the command prints `<id> <old version> -> <new version>` and, for each installed app of
the pack, whether the new definition leaves a redeploy pending:

```
mypack 0.2.4 -> 0.2.5
myapp: redeploy pending: definition - `cs redeploy myapp` after the restart
```

A change confined to the health probe or the update policy is not pending. A new image tag is not
pending for a container with an `update:` block, which keeps its running tag; for a container
without one the tag is part of the definition, so the change is pending. When the new definition
does not render, the command says it cannot tell (naming the error) rather than "no redeploy
pending"; `cs redeploy <app>` after the restart shows the render error. Doctor
`apps.pending_redeploy` does not list an app whose definition does not render.

Tags never move backwards: a redeploy keeps the running tag of a container with an `update:` block,
and an update never downgrades. Where the new pack pins a tag of the same image below the running
one, the command says the running tag is kept; a higher pin is offered as a normal update.

The running service still holds the old definitions until it restarts, while a job (a redeploy, an
update, the doctor's dry render) reads the templates and hooks from the new tree on disk. Pass
`--restart` to restart it at once. Without it, the command warns: until stackhull restarts, do not
run app jobs for this pack's apps; run `systemctl restart stackhull` (or re-run with `--restart`)
now. The new health probe, update policy and hooks take effect after the restart, and a pending
redeploy should run after it.

## What a pack app gets

Once loaded, a pack app is indistinguishable from a bundled one in the panel and the CLI. It
participates in updates (the same digest poll, ceilings and rollback), links, backups, doctor
checks and the store. It is listed with its pack on the App packs page; `cs pack list` names the
apps each pack provides.

## Credentials a pack seeds itself

Stackhull keeps every secret an app declares in its own store and checks it against the app. A pack can use
three hooks in its `hooks.py` for that; each is optional, and Stackhull never calls one a pack does not define.

- **`verify_credentials(ctx)`** checks the stored values with one login each and returns
  `{name: Verdict}`. It runs after every install, redeploy, start, restart and rotation of the app, once a day
  (05:20) and when the operator asks (`cs credentials verify <app>`, the panel's Check). After
  `cs credentials set <app> <name> --current` the command waits for this check and prints the app's verdict:
  `stored and verified`, `stored, but the app rejects it` (exit 1; the value stays stored) or `not confirmed`.
  When the check could not run, the command says `not checked; run cs credentials verify <app>`; when it failed,
  `the check did not finish`. Either way the command exits 0 and the value stays stored.
  When an automatic check finds a value the app now refuses, Stackhull sends one `credential_rejected`
  notification and sends no further login for that value until it is changed or checked by hand.
- **`login_check(ctx)`** answers whether the app's own login is on (`login_check: hook` in `app.yml`).
- **`rotate(ctx, name)`** runs when Stackhull rotates the app's secret `name` (`cs credentials rotate`, or
  `cs credentials set --reset`). `ctx.secrets.get(name)` returns the **new** value; the hook writes it
  wherever the app keeps its own copy, for example a password hash the pack's `pre_install` seeded into the
  app's database. It must be idempotent. It must return `True` once it has handled a name: any other return
  (including `None`) means "not handled", the job fails and the old value is put back. Raise for a name you
  do not handle from a dedicated check; a bare `return` is read the same way.

A rotation runs in this order: stop the app, `harvest` hook (`ctx.stage == "rotate"`), render, start, health
gate, `rotate` hook (a second health gate if the hook restarted a container itself), then the new value is
stored and links re-sync, and the credentials check runs. The new value is stored as the app's confirmed value
only after every step has passed, the `rotate` hook returning `True` included; a failed rotation may still keep it,
marked unconfirmed (see below). If the hook fails, times out (120 s by default, `TIMEOUTS = {"rotate": ...}` changes it), returns
anything but `True`, or any step or gate fails, the job fails and the old value is put back the same way: the app
is stopped again (a `harvest` hook writes into the app's own config, which a running app may save over), the old
value is harvested, rendered and started, and the health gate runs. The `rotate` hook runs once more, with the old
value, only when it had returned `True`, since only then had it written the new value into the app's own copy; a
hook that declined the name (a bare return, any other answer, or a raise) is not run again.

Stackhull then keeps the value the app most likely holds. The new value can reach these places: the app's
configuration (where a `harvest` hook writes it); the stack's environment file and its rendered files (the render,
but only for a secret the stack carries: an `env:` mapping puts it in the environment file, a `secret()` call in a
template puts it in a file, and either one does the same for a `derived` secret made from it, such as a hash); the
app's containers (the start that recreates them, only for a value in the environment file, which a container keeps
from its creation); and the app's own copy (a `rotate` hook that returned `True`). A step that failed counts as
having placed nothing. For a `harvest: none` secret only the app's own copy counts, since the app reads neither its
configuration nor its environment for that value after its first start (see below).

- If the new value reached none of them, it is discarded and the stored value is left exactly as it was.
- If the restore put the old value back everywhere the new one reached, the stored old value stays as it is.
- Otherwise (a step of the restore failed, or the secret had no stored value to go back to), the new value is
  kept as the stored value, marked unconfirmed, and the job says where it may still be. Recover it with
  `cs credentials reveal <app> <name>` and record it with `cs credentials set <app> <name> --current`, or reset
  the password inside the app and record that value the same way. If even that store fails, the job says so and
  only the reset inside the app is left.

A fresh check is queued whenever a place may still hold the new value, and after a `rotate` hook that failed (it
raised or timed out), since it may have written the value before failing. The job log has a line of its own that
says where the value is now and whether the app is up (whether its last start passed the health gate). When the
restore finished, the job fails with the rotation's own error; when it did not, or there was no earlier value, the
job's error starts with that same text and gives the causes after it. An app left down or unhealthy, or one the
restore could not stop (its state is then unknown), needs the operator.

A `rotate` hook alone does not make a `harvest: none` secret rotatable: that secret must also set
`rotatable: true` **explicitly** in `app.yml`. Stackhull does not place a `harvest: none` value into the app's
own copy, and even when the secret maps an environment variable nothing shows the app reads a changed value
after its first start; only the hook can carry the new value there, and only the pack knows which names its
hook handles. Without the explicit `true` the secret stays
not-rotatable even with a hook, so a hook that handles one name cannot silently make every other name rotatable.
A `readback` secret is made by the app and is still changed inside the app, then re-harvested.

A hooked `harvest: none` secret with no stored value is refused before the app stops: there is no earlier value
to put back if the hook fails. Record the app's value first with `cs credentials set <app> <name> --current`.

**Version.** A Stackhull older than 1.1.0 does not know `rotate` and refuses to load a `hooks.py` that defines
it, so none of that app's hooks run. A pack that ships a `rotate` hook sets `min_manager: 1.1.0` in `pack.yml`.
