# StackHull

**Self-hosted apps on one Linux host, installed and kept wired together.**

StackHull is an all-in-one manager for a self-hosted server, in the spirit of swizzin. Pick an
app from a store of 49 bundled apps across ten app stacks (Arr automation, media servers,
downloads, mail, files, network, remote access, security, management and Observe), and StackHull
renders it, starts it, health-checks it, wires it to the apps it works with, publishes it behind
one login, gives it a certificate, backs it up and keeps it updated. You run it from a web panel
or from the `cs` command line. Most operations are available from both; some, notably first-run
setup, sign-in enrolment (the second factor), app stacks, the service log view and the activity
feed, are panel-only (see [the command line reference](cli.md)).

![The StackHull app store with the install plan for the Media servers stack open](assets/screenshots/store-dark.png)

<div class="grid cards" markdown>

-   **Install in one step**

    ---

    A checked installer that brings its own Python, verifies the host first, and never installs a
    thing before it knows the host will run it.

    [Install :material-arrow-right:](install.md)

-   **The app store**

    ---

    Apps arrive with what they need: ports, mounts, capabilities and a health probe. Links between
    apps are made by the manager, not by copy-pasting API keys.

    [Apps :material-arrow-right:](apps.md)

-   **The edge, built in**

    ---

    Traefik with Let's Encrypt (HTTP-01 or Cloudflare DNS-01 wildcards) and one panel login in
    front of the apps you publish.

    [Certificates :material-arrow-right:](certificates.md)

-   **Updates with a way back**

    ---

    App updates run by image digest inside a window you choose, gated on the app's own health
    check, with a rollback when it does not come up.

    [Updates and backups :material-arrow-right:](updates-and-backups.md)

</div>

## What it does for you

- **An app store, with the wiring done.** Each app declares what it provides and what it consumes
  in a small capability vocabulary (torrent client, Arr, indexer manager, media server, webhook
  sink, mail server and more). Install Prowlarr and Sonarr and the indexer connection exists;
  install a download client and it appears in the Arr apps, with authentication already set.
- **A network per stack.** Apps that talk to each other share a Docker network; static addresses
  are allocated; host ports are checked for conflicts before they are bound. Optional per-app or
  shared VPN, GPU access, extra networks and temporary app-to-app grants.
- **Backups of everything, encrypted at rest by default,** with a restore that does not depend on
  the app still working.
- **Notifications** to ntfy, Discord, Telegram or SMTP — none of them carrying a secret value.
- **A doctor that tells you the truth.** `cs doctor` checks the host, the apps and the manager
  itself and prints one line per check, with a fix.
- **Adoption, not reinstalling.** A host running CognitiveSystems 1.9.1 or newer moves over in
  place with `cs adopt`: same data, same containers, same port, with a snapshot and a byte-for-byte
  rollback. See [Adopting from CognitiveSystems 1.x](adopting-from-cognitivesystems.md).

## Requirements

- Linux with **systemd**, **amd64 or arm64**, run as **root**.
- **Docker Engine 28.0 or newer** (rootful) with the **Compose plugin 2.33 or newer**.
- No Python on the host: the installer brings its own.

The full matrix, with what each check does when it fails, is in [Install](install.md).

## Where to go next

- [Why StackHull](comparison.md) — how it compares with the other ways to run self-hosted apps.
- [The command line](cli.md) — every verb, with the panel's equivalent.
- [Security](security.md) — the trust model, stated plainly.
- [Troubleshooting](troubleshooting.md) — one entry per symptom the doctor can print.
