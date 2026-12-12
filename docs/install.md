# Install

## Support matrix

Severities: `fail` stops setup and `install.sh`, and nothing is installed or changed; `warn` lets
setup continue and the doctor keeps reporting it; `info` is reported only.

| Item | Requirement | Check | Severity | Message |
|---|---|---|---|---|
| Init system | systemd is PID 1 | `os.systemd` | fail | "systemd is not running as the init system. StackHull runs as a systemd service; use a host or VM that boots with systemd." |
| CPU arch | amd64 or arm64 | `os.arch` | fail | "CPU architecture <arch> is not supported. Supported: amd64, arm64." |
| Per-app image arch | The app's image has a manifest for the host arch | install-time check | warn, then the install fails for that app | "<app> has no image for <arch>." |
| Privileges | Runs as root | `os.root` | fail | "Run as root (sudo)." |
| Docker daemon | Rootful Docker Engine on the local socket | `docker.daemon` | fail | "Rootless Docker, Docker Desktop and Podman are not supported. Install Docker Engine (rootful)." |
| Docker from snap | Not snap-confined | `docker.daemon` | warn | "Docker is installed from snap; bind mounts outside allowed paths may fail." |
| Docker Engine | 28.0 or newer | `docker.version` | fail | "Docker Engine <v> is below the supported minimum 28.0. Upgrade Docker Engine, then re-run setup." |
| Docker Compose | Plugin 2.33 or newer | `docker.version` | fail | "Docker Compose <v> is below 2.33 (or the compose plugin is missing). Upgrade the compose plugin." |
| IPv6 NAT | Docker `ip6tables` on, for v6 modes `nat66` and `ula` | `docker.ip6tables` | fail for `nat66` and `ula`; skipped for `routed` and `off` | "Docker has ip6tables disabled, so IPv6 NAT cannot work. Enable it in the Docker daemon config, or choose v6 mode `off` or `routed`." |
| cgroups | cgroup v2 | `os.cgroup` | warn | "cgroup v1 detected. It works, but resource stats and GPU support are tested on cgroup v2 only." |
| Kernel | No floor of its own; Docker Engine 28 sets it | `os.kernel` | info | none |
| Python | None needed on the host; a `--python` interpreter must be CPython 3.12.11 or newer | `python.version` | fail in `install.sh`; warn in doctor | "--python <path> is not a CPython 3.12 interpreter at 3.12.11 or newer" |

`<arch>`, `<v>` and `<app>` are the detected values. Docker and Compose versions are parsed
tolerantly (`v28.1.1`, `28.0.0-ce`, `2.33.1-desktop.1`); a version that cannot be parsed is a warn
showing the raw string. The runtime checks (network, storage, VPN, GPU and the rest) are in
[troubleshooting.md](troubleshooting.md).

## Get `install.sh`

Fetch the script at a **release tag**, read it, then run it. Never fetch it from a branch head.

```
curl -fsSL "https://raw.githubusercontent.com/AutomationNexus/StackHull/v<X.Y.Z>/install.sh" -o install.sh
less install.sh
sudo bash install.sh
```

The script needs no GitHub token and no credentials: the package comes from PyPI, hash-pinned to
the wheel sha256 PyPI publishes for the release.

## What `install.sh` does

1. Checks the support matrix, and that the panel port is free.
2. Installs a pinned `uv` into `/opt/stackhull/bin/` (sha256-checked).
3. Installs Python 3.12 with `uv` into `/opt/stackhull/python/`.
4. Creates `venv-<version>` and installs `stackhull==<version>` from PyPI, hash-pinned
   (`--require-hashes` against the sha256 PyPI publishes). Releases older than the redesign's
   first major are never installed.
5. Writes the systemd unit `stackhull.service`, `/etc/stackhull/cs.toml` and the
   state tree `/var/lib/stackhull`.
6. Creates the local token the CLI uses.
7. Starts the service and waits for it to be healthy.
8. Prints the **setup token** and the panel address.

## Flags

| Flag | Meaning |
|---|---|
| `--version X.Y.Z` | Install this release instead of the newest. On an installed host this hands over to `cs self-update`. |
| `--wheel FILE` | Install a local wheel instead of the PyPI package (`--wheel-sha256 HEX` checks it) |
| `--port N` | The panel port (default 8800). Needed on a v1 host, where v1 holds 8800. |
| `--offline` | No network access: needs `--wheel` and `--find-links DIR` (the dependency wheels), plus `--uv ARCHIVE` (the pinned uv) and `--python PATH` unless an earlier install left them |
| `--python PATH` | Use this interpreter instead of downloading one (CPython 3.12.11 or newer) |
| `--yes` | Do not ask |
| `--preflight-only` | Only check the host, change nothing |
| `--no-start` | Install but do not start the service, so `cs adopt` can put the install in place first |

The installer links `cs` and `stackhull` into `/usr/local/bin`, unless something else on the host already
provides a `stackhull` command (a foreign file or link is never replaced). If the link is missing later, run
`sudo cs doctor --fix install.cli_link`. A v1 host is covered by [migration-from-v1.md](migration-from-v1.md).

## First login

1. The panel listens on `127.0.0.1:<port>`. From another machine, tunnel to it:
   `ssh -L 8800:127.0.0.1:8800 root@<host>`, and open `http://127.0.0.1:8800/`.
2. Enter the setup token and create the admin (a username, and a password of 12 or more
   characters). The token is valid for 24 hours and works once; `cs setup --issue-token` prints a
   new one.
3. The setup wizard walks through the storage roots, the network (IPv4 subnet and IPv6 mode), the
   domain and certificates (staging first), and the first apps. `cs setup` does the paths and the
   network from the CLI instead.
4. Enrol the second factor (Settings, Auth) before publishing the panel on a domain, and save the
   backup recovery key (`cs backup recovery-key`).

## Running it again

`install.sh` is idempotent: running it again repairs a broken install (the unit, the links, a
missing local token) and changes nothing that is right. To move to another release, use
`cs self-update` ([updates-and-backups.md](updates-and-backups.md)).

## Uninstall

```
sudo cs uninstall
```

This stops and disables the service, and removes the unit, the links and `/opt/stackhull`.
**Your data is kept**: the state, the app config, the app data and the apps.

- `--purge-state` also removes `/var/lib/stackhull` and `/etc/stackhull` (secrets,
  certificates, local backups). You must type the phrase `purge state`.
- `--purge-apps` also takes every app down, removes the named volumes StackHull created, and the Docker
  network if StackHull created it. You must type the phrase `purge apps`.
- Without a terminal, pass each phrase with `--confirm "purge state"` / `--confirm "purge apps"`.
  `--yes` skips the plain prompt but never satisfies a purge phrase.
- `config_root` and `data_root` are **never** deleted by any flag; they are only listed.
