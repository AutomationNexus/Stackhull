# Troubleshooting

Start with the doctor. It runs every host, network, storage and app check and prints a hint for each
problem:

```
cs doctor            # or the panel's Doctor page
cs doctor --json     # the same, machine-readable
```

Severities:

| Severity | Meaning |
|---|---|
| `fail` | Something is broken or unsupported. Setup and `install.sh` stop on a host-support fail. |
| `warn` | It works, but something needs attention. The doctor keeps reporting it. |
| `info` | Reported only. |

`cs doctor --fix ipv6.accept_ra` and `cs doctor --fix install.cli_link` are the automatic fixes; every other fix is yours to apply. Run
the doctor again after a fix.

## Reading the daemon log

The service writes to the journal through one handler that redacts registered secrets, including
inside a traceback, and puts the level and the logger name on every line:

```
journalctl -u stackhull -p warning   # warnings and worse
journalctl -u stackhull -f           # follow everything
```

Daemon lines look like `LEVEL logger [job=12 kind=app.install app=sonarr]: message`. The bracket group appears only
on a line written inside a job (`job`, `kind`, `app`) or an API request (`req`, 16 hex digits), and only the fields
that are set are shown. Every API response carries the same id as `X-Request-Id`, so an error seen in the panel can
be found in the journal by it (an unhandled error also logs its `error_id`). The uvicorn access line is logged
from inside the request and carries the same `[req=...]` group.

`CS_LOG_LEVEL` changes the level: the daemon defaults to `INFO` and `cs` commands to `WARNING`, and
`DEBUG` is the most verbose. An invalid value falls back to the default of whichever is starting, with
one warning. Set it in a unit drop-in (`systemctl edit stackhull`, then
`Environment=CS_LOG_LEVEL=DEBUG`) and restart the service, or export it before a `cs` command. Use `DEBUG`
for short troubleshooting sessions only and set it back afterwards. It never includes web-shell or WebSocket
traffic (the frame loggers stay at `INFO`).

The same journal is in the panel under **Operations > Logs** (see "Reading logs in the panel" below); use
`journalctl` on the host for anything older than the panel's tail or its 24-hour **Since** window (the log API
itself accepts a window of up to 30 days; the page's control stops at 24 hours).

A repeated identical unauthenticated-request or bad `Host` warning appears once a minute, with a
`(N similar suppressed)` count; a different value is a new warning. A log call with a bad format
string writes only a fixed line naming its logger and source location; it never writes the message or
its arguments.

### Reading logs in the panel

Open **Operations > Logs** in the panel to read these streams without SSH: Source Daemon is the journal below, Source
App is any installed app's container, and both take Tail, Since (Off up to 24 hours) and a server filter.

The log API streams a container's log (`GET /api/apps/{app_id}/logs`) and the daemon's own journal
(`GET /api/system/logs?source=daemon`). Both take `tail`, `follow`, `since` (seconds back, up to 30 days) and
`grep` (a plain, case-sensitive substring of up to 200 characters, never a regular expression). Lines are
redacted first, so `grep` matches the masked text; `tail` counts lines before `grep` filters them. The daemon
frames also carry `ts` and `priority`. The daemon log is read with `journalctl` for the daemon's unit only; the
daemon runs as root, so it can read the whole journal. If `journalctl` is missing, or the unit is later run as a
non-root user that cannot read it, the stream sends one "not available" error. On a host with a volatile journal
the stream reaches back only to the last boot. A journal field of 4096 bytes or more is exported by
`journalctl` as null, so such a daemon line shows the placeholder "[message too long for the journal JSON
export; view it with journalctl on the host]" with `truncated: true`; read the full line with `journalctl`
on the host.

## Host support

These are checked by `install.sh` and setup as well (`cs doctor --preflight` runs only these). The
full matrix is in [install.md](install.md).

| Check | Meaning | Fix |
|---|---|---|
| `os.systemd` | systemd is not the init system (fail) | Use a host or VM that boots with systemd. |
| `os.arch` | The CPU architecture is not amd64 or arm64 (fail) | Use a supported host. |
| `os.root` | Not running as root (fail) | Run with `sudo`. |
| `os.kernel` | The kernel version (info) | Nothing; Docker Engine 28 sets the floor. |
| `os.cgroup` | cgroup v1 (warn) | It works; resource stats and GPU support are tested on cgroup v2 only. |
| `os.time_sync` | The clock is not synchronised (warn) | Enable `systemd-timesyncd` or chrony. A clock off by more than about 30 seconds rejects every second-factor code. |
| `docker.daemon` | Docker is unreachable, rootless, Docker Desktop or Podman (fail); Docker from snap (warn) | Install rootful Docker Engine from Docker's packages. |
| `docker.version` | Docker Engine below 28.0, or the Compose plugin below 2.33 or missing (fail) | Upgrade Docker Engine or the compose plugin, then run setup again. |
| `docker.ip6tables` | Docker has `ip6tables` off, so IPv6 NAT cannot work (fail for `nat66` and `ula`) | Enable `ip6tables` in the Docker daemon config, or choose v6 mode `off` or `routed`. |
| `python.version` | The running Python is below CPython 3.12.11 (warn) | Run `install.sh` again; it installs a current Python. |

## State directory

| Check | Meaning | Fix |
|---|---|---|
| `state.perms` | A file or directory in the state directory has the wrong owner or mode, or is a symlink (fail) | Restore root ownership and the mode the hint names (`chmod`, `chown`), or remove the stray symlink. |
| `state.secrets` | Secret files without an index row, or index rows without a file (fail) | Restore the secrets from a backup, or set the missing secret again (`cs credentials set`). |

## IPv6 and the network

| Check | Meaning | Fix |
|---|---|---|
| `ipv6.nat_available` | The kernel has no IPv6 NAT support (fail), or neither `ip6tables` nor `nft` is installed to check it (warn) | Load `ip6table_nat` (or the nf_tables nat module), or use v6 mode `off` or `routed`. |
| `ipv6.default_route` | The host has no IPv6 default route (fail for modes that need one) | Fix the host's IPv6, or use `cs setup --v6-mode off`. |
| `ipv6.forwarding` | IPv6 forwarding is off (fail) | Set `net.ipv6.conf.all.forwarding=1` (a sysctl file). |
| `ipv6.accept_ra` | Turning on forwarding made the kernel ignore router advertisements, so the host would lose its IPv6 route (fail) | `cs doctor --fix ipv6.accept_ra`. |
| `install.cli_link` | An `/opt/stackhull` install has no `stackhull` command on the host, or the `cs`/`stackhull` links still point at an earlier entry point (warn); `cs` still works | `sudo cs doctor --fix install.cli_link`. A `stackhull` that something else provides is never replaced. The service also re-points the earlier links when it starts. |
| `install.unit_exec` | The unit systemd has loaded still starts an earlier entry point, or the rewritten file has not been reloaded (warn). Judged from `systemctl show`, so drop-ins count; without systemd the unit file is judged and the result says so. The service rewrites only that path, and reloads systemd, when it starts. A customised `ExecStart` is reported and left alone | `sudo cs doctor --fix install.unit_exec` (rewrites the path and reloads systemd; it never restarts the service, so the change takes effect at its next restart). An `ExecStart=` set in a drop-in or another unit file is yours to edit. |
| `install.legacy_env` | The unit's environment (`Environment=` in any unit file or drop-in, or an `EnvironmentFile=`) sets a variable this version reads, such as `HULL_STATE_DIR` (ok, informational). Read from `systemctl show` when systemd can be asked, else from the `Environment=` lines in the unit's drop-ins; only the variable names are read, never the values | Nothing to do: the setting keeps working. Remove the line from the unit or drop-in when you no longer want it. |
| `ipv6.probe.musl`, `ipv6.probe.glibc` | A test container cannot reach the internet over IPv6 (fail), or prefers IPv4 (warn). If the host itself has no IPv6 egress the result is a warn saying so | If the host has no IPv6, fix it or run `cs setup --v6-mode off`. For an egress failure on a host that has IPv6, check the IPv6 masquerade rule and the host firewall. Preferring IPv4 is harmless. With v6 mode `ula` a ULA result is normal. |
| `net.default_network` | The StackHull Docker network is missing, or differs from the settings (fail) | A missing network: run `cs setup`. A different one is never recreated: fix it by hand, or migrate. |
| `net.bridge_host` | A container on the bridge cannot reach the manager on the bridge gateway and the panel port (fail) | Allow the Docker bridge to reach that port in the host firewall. |
| `net.forwards` | A required port forward is open or broken, a port is misconfigured on this host (`config_bad`: not listening on a public address, or the host firewall drops it), or a port could not be proven live for more than 7 days (warn) | Forward the port at your router; `cs forwards list` shows each port's cells and reasons; `cs forwards confirm <id>` once you checked it by hand. The live probe needs Linux and root (`CAP_NET_RAW`). |
| `net.privileged_ports` | Another process holds the edge ports 80 or 443, or a bound app port (fail) | Stop the process holding the port, or move the edge or the app to another port (Networking, Networks & ports; `cs network ports --check`). |
| `net.stack_networks` | A stack network `cs-<stack>` is missing, is not StackHull's, or differs from its stored subnet, IPv6 or `internal` setting (fail); an app is not on it, or a shared-VPN member has no alias on `cs-vpn-gluetun` there (fail); a container that is neither a member, a linked consumer, Traefik nor gluetun is on it (isolation drift, fail); an app is still on the core network after the migration is done (fail). A missing network, or an app not on it, is a warn when the app was **not redeployed since an update**; so is a stored static address that is not the live one. Before the migration (no stored stack networks) it checks the `cs-observe` link network only, as before | For a fail or a "not redeployed" warn: `cs redeploy <app>` for the app it names. For a container it names: `docker network disconnect <network> <container>`. A network that differs is never recreated while apps are attached: stop its apps, `docker network rm <network>`, then redeploy them. |
| `net.segmentation` | The stack-network migration has not run, is running (`done/total` apps), is partial (names the apps not moved), or is in a phase this version does not know (warn); an app's move failed (fail, with the stored reason). Silent once the migration is done | Re-run the migration job (`cs net segment`); it retries the apps that failed. |

See [networking.md](networking.md).

## VPN

| Check | Meaning | Fix |
|---|---|---|
| `vpn.tun` | `/dev/net/tun` is missing (fail) | `modprobe tun`, or enable TUN for the LXC container or VM. |
| `vpn.namespace_stale` | An app behind a VPN lost its network namespace after the tunnel was recreated (warn) | `cs redeploy <app>`. |
| `vpn.shared` | The shared tunnel (`cs-vpn`) is down or unhealthy (fail) | Redeploy the shared VPN from Settings, VPN, and read its log. After a self-update that changes the gluetun image, redeploy it too. |
| `vpn.applied` | A VPN app's container runs outside any tunnel, on the plain network (fail), or a failed shared-VPN join left it stopped (warn) | `cs redeploy <app>` recreates it on the VPN; for the warn, `cs start <app>` does the same. |
| `vpn.egress` | A VPN app's route or DNS is not through the tunnel: a route via `eth*`, no route, or a resolver other than gluetun's, or one of its sidecars has a default route (fail) | `cs redeploy <app>`, then `cs vpn verify` for the full self-test. |
| `vpn.ipv6` | The tunnel has an IPv6 address but the provider drops IPv6 traffic, which stalls apps that try IPv6 first (warn) | Remove the IPv6 address from the WireGuard addresses (or `::/0` from AllowedIPs) in Settings, VPN; switch to an IPv4 endpoint first if the endpoint is IPv6. |
| `vpn.listeners` | Two apps on the shared VPN listen on the same port, declared or not (one namespace has one set of ports, `127.0.0.1` too), so one of them is broken (warn) | Use the app's alternate port, or turn one of the named apps' VPN off, then redeploy it. |
| `vpn.legacy_own` | Apps still keep settings or credentials of the removed per-app tunnel (warn; names only) | Set the shared tunnel up (Settings, VPN) and redeploy them. Their old settings and `<app>.vpn_*` credentials are kept and unused; the warning stays while they exist. To delete both for one app: `PUT /api/apps/<app>/options` with `{"vpn": {"legacy_own": null}}`. |
| `vpn.pending_join` | Apps set to use the shared VPN have not joined it yet, for example an app upgraded from a per-app tunnel (warn; names only) | Set the shared tunnel up (Settings, VPN), then redeploy each app to join it (`cs redeploy <app>`). Until then an app on its old tunnel keeps running there (the summary names it), and its start, restore and secret rotation are refused. In that old tunnel `vpn.egress` checks only its IPv4 route, DNS and sidecar routes (the route row is a skip: its IPv6 is not checked); `vpn.ipv6` checks the shared tunnel only. |
| `vpn.pending` | The shared tunnel's saved settings are not the ones running: its last redeploy failed (for example its health gate, so the previous settings were put back) or has not run yet (warn). When the saved settings are refused, for example an IPv6-only WireGuard address list, it names the field. | Correct the settings in Settings, VPN (`PUT /api/vpn`), then redeploy the shared VPN there (`POST /api/vpn/redeploy`) and read its job log; or put the previous settings back. |
| `vpn.port_filter` | The shared tunnel does not enforce its port filter (fail): a network gluetun joined has no filter rule, a network's DROP after the allowed ports is missing (the whole subnet would be open), a member port is missing from its network's set (the member would be unreachable through the tunnel), a joined network's actual subnet is not the one the filter uses (the network was recreated on a new subnet), or members exist but no joined subnet is known (nothing is filtered). A network gluetun joined but the filter does not cover is named too (a member's sidecar network with no stored subnets). A post-rules file that is not mounted read-only, and a joined network with only IPv6 subnets while the filter has no IPv6 rules (an IPv4-only tunnel), are warns. The check is skipped while the tunnel is not healthy (`vpn.shared` reports that). | Redeploy the shared VPN from Settings, VPN (`POST /api/vpn/redeploy`): it re-creates gluetun with the regenerated `stacks/vpn/files/post-rules.txt`. For a named sidecar network, redeploy the app it belongs to, which stores its subnets. |
| `vpn.port_forward` | Only while port forwarding is on, qBittorrent runs on the shared VPN and the tunnel is healthy (warn only; skipped otherwise). It warns when the provider has given gluetun no forwarded port, when qBittorrent's listen port could not be read, when it differs from the forwarded port, when qBittorrent refused StackHull's stored WebUI login (HTTP 401), or when qBittorrent banned StackHull's address (HTTP 403, about an hour). | No port: check the provider supports forwarding for the chosen servers (see the tunnel log). Mismatch or unreadable: the VPN self-heal tick corrects it within about 30 minutes, or redeploy qBittorrent to apply it now. Refused: fix the WebUI password in StackHull (Apps -> qbittorrent); StackHull stops logging in for about an hour, then tries once. Banned: wait for the ban to lapse; StackHull retries after it. After you change qBittorrent's WebUI password, redeploy the tunnel (`POST /api/vpn/redeploy`), whose `.env` keeps the old credentials until it re-renders. |
| `net.wildcard_published` | Host ports published wider than the exposure rule says (warn; names and ports only, never fixed for you; informational ok when only host-network apps exist). Six lists: `legacy` (an `internal` app still publishes its grandfathered ports), `drift` (an `internal` app's ports are only dropped at its next redeploy), `wildcard` (a `lan`/`domain` app port without a router forward does not bind the current `network.publish_ip_v4`/`_v6`: it still binds the wildcard or an old address; the edge and forward-declared ports are exempt and stay on the wildcard), `p2p` (a shared-VPN member publishes a `p2p` port), `required_published` (an `internal` app has a `forward: required` port open) and `host_network` (a custom app with `network_mode: host`, outside the rule). | `legacy`: `cs app close-ports <app>` (or the panel; it redeploys, so the app restarts). `drift` and `wildcard`: `cs redeploy <app>`; after setting or changing a publish address, also redeploy the shared-VPN members with a published port the address applies to, whose updates are refused with "redeploy <app> first: its shared-VPN change is pending" until then. `p2p`: redeploy the app. `required_published`: closing the port stops the service, so move the app to `lan` or `domain` first. See [security.md](security.md#publishing-apps) and [networking.md](networking.md#host-ports). |
| activity `vpn.boot_tunnel_down` | After a reboot the shared tunnel did not become healthy, so StackHull stopped every shared member rather than let it run unprotected (activity log, not a doctor check) | Fix the tunnel (Settings, VPN, its log), then start the members (`cs start <app>`). |
| activity `vpn.self_heal` | The shared-VPN watch found a member stuck (a dead namespace after the tunnel was recreated, or stopped while the tunnel runs) and queued `vpn.boot_check` to repair it | Read the `vpn.boot_check` job if the member stays down. The watch submits at most once every ten minutes. |
| activity `vpn.self_heal_gave_up` | Three repair attempts did not clear a member, so the watch stopped submitting for it | Read the `vpn.boot_check` job log and the member's log (`cs logs <app>`); the member is re-armed when it is seen healthy or the tunnel container is recreated. |
| `vpn.notes` | Notes about apps behind a VPN (info): Plex published on the domain behind a VPN, and non-web ports that need the provider's port forwarding | Read the note; nothing is broken. |

## GPU

| Check | Meaning | Fix |
|---|---|---|
| `gpu.dri` | There is no render device under `/dev/dri` (fail), or the devices are owned by `root:root`, so no group is added (warn) | Load the driver (`i915`, `amdgpu`) and check the udev `render` group. |
| `gpu.nvidia` | An app asks for an NVIDIA GPU but Docker has no NVIDIA runtime | Install `nvidia-container-toolkit` and restart Docker; `nvidia-smi -L` must list the GPU. |

## Storage

| Check | Meaning | Fix |
|---|---|---|
| `storage.roots` | A root is not a writable directory, or one root is inside another | Fix the paths in Settings, Storage. A missing root is only noted when its nearest parent is writable; setup creates it. |
| `storage.free_space` | A root is low on free space | Free up space. |
| `storage.fs_type` | The filesystem type of each root (info) | Nothing. |
| `storage.same_device` | Parts of `data_root` are on different filesystems, so hardlinks between downloads and the library fail | Keep `data_root` on one filesystem, mounted once. |
| `storage.hardlink` | A test hardlink inside `data_root` failed | As above. |
| `storage.root_squash` | A network export squashes root, so StackHull cannot set ownership | Allow root for this host on the export, or pre-own the directories as `911:911`. |
| `storage.layout` | The folder layout under `data_root` is incomplete | Run `cs setup`, or the layout fix in Settings, Storage. |
| `storage.ownership` | Folders are not owned by the media user (`911:911` by default) | Run the ownership fix in Settings, Storage. |
| `storage.mountpoint` | A declared external mount is not mounted (fail); apps on it are not started | Mount the filesystem, or change the declaration. StackHull never mounts it. |
| `storage.transcode_capacity` | The Plex transcode scratch is nearly full | Check it with `df -h`; give it more space or clear it. |

See [storage.md](storage.md).

## Edge and apps

| Check | Meaning | Fix |
|---|---|---|
| `edge.external_routes` | An external route is not served because its host is taken by the panel or an app, or its backend no longer validates (fail); or an enabled route has no StackHull login (warn) | Remove the route with `cs routes remove <host>`, fix it with `cs routes set`, or switch it to SSO with `cs routes set <host> --auth sso` (`cs routes list` shows them). |
| `edge.app_login_only` | An app is published on the domain behind its own login only (warn) | Turn "Require StackHull login" on in app detail, Settings, Login, unless that is what you want (new installs now start behind it). |
| `edge.app_login_off` | An app set to its own login has that login turned off (fail) | Turn the app's own login on; the login guard has already switched it back to panel SSO. |
| `edge.raw_tcp` | Raw TCP routes are on but an entrypoint, router or Traefik publish is missing (fail); or an app still publishes its direct host port beside the raw route (warn) | Apply the edge again from Settings > Domain & certs; remove the direct host port once the raw route works. |
| `apps.drift` | An app's running containers, or its stack files (`compose.yml`, `.env`, `files/`), differ from its active deployment (warn). A deployment from before the check has no file baseline and reads unchecked (not a warning). Stale after 48 hours | `cs redeploy <app>`; `cs schedule run system.drift_check` checks again now. |
| `apps.restarts` | A container restarted 3 or more times | Read `cs logs <app>`. |
| `apps.pending_redeploy` | An app runs what an older StackHull rendered: its definition gained a container or a setting since its last deploy (warn). It lists names only, and says whether an app is pending because its definition changed or because it was deployed before the edge domain was set (an app that embeds its own URL, such as Grafana or ntfy, keeps the old URL until redeployed). Traefik is not listed, because the nightly edge check redeploys it | `cs redeploy <app>` for each app listed. An update never redeploys apps by itself, so a container it adds (for example a metrics exporter) only appears at the app's next redeploy, and the app's metrics link shows a checklist step until then. |
| `apps.crossseed_dirs` | A crossseed `dataDirs` or `linkDirs` entry is missing on the host, outside its mounts, or not usable by the media user (a link directory must be writable) (warn) | Create the directory, or fix its owner or mode, then `cs restart crossseed`. StackHull changes nothing. |
| `apps.webhook_delivery` | A qBittorrent webhook sink row has no form fields (written by an older release), so the AutoRun script leaves it out; or the last call to a linked sink failed in the past seven days (warn, with the sink, its age and curl's exit code; never a key or URL). Silent when qBittorrent is not installed or no sink is linked | Sync the sink's link (its Connections tab, or `cs links sync`); a sink app that declares no webhook fields needs an update from its author. For a failed call, check that the sink app is running and its API key is current; the record clears on the next successful call or when the sink is unlinked. |
| `links.status` | An `auto` link is in `error` or `conflict`, or it is `pending` with an error other than a deferral (fail); an entry StackHull did not create needs a decision (`exists-unmanaged`, warn). `ok`, `checklist`, `inactive`, a link not yet synced, a link deferred until its consumer's update or its shared-VPN join, and every `manual` or `off` link is silent | Fix the app's error and run `cs links sync` (or the app's Connections tab); a `conflict` or an `exists-unmanaged` entry is adopted with Take over, or the link is set to manual. |

## DNS

Every `dns.*` check but `dns.mode` is silent while `dns.mode` is `off`. They read what the last `dns.reconcile`
run stored; a run older than 12 hours (twice the interval) makes them warn that it is stale. Messages carry
masked names (`<label>.<zone>`) and counts only, never the token, an address or the zone.

| Check | Meaning | Fix |
|---|---|---|
| `dns.mode` | The DNS management mode and the last run (ok) | Nothing; change it under Settings, DNS. |
| `dns.token_scope` | No Cloudflare token, an invalid one, or one that does not see the zone (fail); a write refused with 403 in the last run (warn) | A token with Zone:Read and DNS:Edit for the zone: `cs cert cloudflare-token`. |
| `dns.drift` | Writes failed, or automatic changes were held for review by a rail (stale facts, a family move, the write cap) in the last run (warn) | Read the `dns.reconcile` job log; held items wait under pending review. |
| `dns.pending_review` | DNS changes wait for review (warn) | `cs dns pending`, then `cs dns apply` or `cs dns reject`; or Settings, DNS. |
| `dns.v4_unproven` | A name is IPv6 only because its IPv4 forward is not proven or failed (warn); a name with neither family is unreachable (fail) | `cs forwards`. |
| `dns.ptr` | With Stalwart: the PTR of the host IPv6 or the public IPv4 is not `mail.<zone>` (warn) | Set it at your provider; it cannot be set in Cloudflare. |
| `dns.dnssec` | The live probe shows the zone does not validate (the DS at the registrar is missing or stale), validation fails outright (fail), or the zone is unsigned while TLSA is on (warn) | Publish the DS record Cloudflare shows at your registrar. |
| `dns.tlsa` | Live probe of what the zone serves, independent of Cloudflare: no served pin matches the served mail key (fail), the record is absent or invalid (fail), the next rotation pin is not published (warn), or a key change is held (warn); TLSA off with pins still published (warn) | `cs dns run`; approve every pin delete together under pending review. |
| `dns.lan_rewrites` | With AdGuard: unscoped legacy StackHull rewrites, an unknown LAN subnet, conflicts with foreign rewrites at StackHull names, or failed writes (warn). The wildcard is never a LAN rewrite. | Remove the foreign rewrite in AdGuard. |
| `dns.mail` | With Stalwart: the DKIM read failed, another MX sits at the apex, or Stalwart still serves the old MTA-STS mode (warn) | Check Stalwart's admin credentials, remove the stray MX by hand, or `cs redeploy stalwart`. |
| `dns.old_zone` | A domain change left a zone behind that may still hold StackHull records (warn). | `cs dns old-zone` lists them; remove what you no longer want in Cloudflare, then `cs dns old-zone --forget`. |

## Backups, auth and development

| Check | Meaning | Fix |
|---|---|---|
| `backups.recovery_key_unsaved` | The backup recovery key was never acknowledged (warn), the first-admin setup is not done so the key does not exist yet (warn), or `backups.key` is missing after setup while encryption is on (fail) | Before the first-admin setup, finish it in the panel (the key is created then). Then `cs backup recovery-key`, store it offline, then `cs backup recovery-key --ack`. See [updates-and-backups.md](updates-and-backups.md). |
| `auth.totp_off_domain_mode` | The panel is published on a domain and the second factor is off (warn) | Enrol it in Settings, Auth; `cs auth totp status` shows it. |
| `auth.session_caps` | A stored session setting is above its cap and is clamped (warn) | Save Settings, Auth once. |
| `dev.fixture_apps` | `[dev] fixture_apps_dir` is set in `cs.toml` | Remove it; it is for development only. |

## Generation upgrades (`cs app upgrade`)

- **`cs doctor` says `apps.generation_upgrade` warn.** A finished upgrade is older than 7 days and not finalized.
  Roll back (`cs app upgrade <app> --rollback --confirm "roll back <app>"`) or finalize
  (`cs app upgrade <app> --finalize`, which releases the pre-upgrade snapshot). Nothing is removed until you choose.
- **"upgrade to ... available".** An ok notice, not a problem: the older generation stays supported.
  `cs app upgrade <app>` shows the offer, what it keeps and loses, and the operator notes.
- **"no upgrade path shipped yet".** The app runs an older generation and no upgrade is shipped for it; nothing to do.

## Stalwart upgrade

- **Preflight refuses.** `cs app upgrade stalwart --dry-run` prints each refusal and its fix. `generation` or `tag`: the app already runs 1.x, or is not on 0.15.x (update to
  0.15.5 first). `migration_unfinalized`: finalize or roll back the v1 migration. `script` or `pin_missing`: the
  pinned migration script could not be downloaded or does not match its hash (check egress, then try again).
  `data_dir`: redeploy Stalwart, or remove a symlinked upgrade work directory. Disk space is checked too.
- **A job died or was interrupted.** `cs app upgrade stalwart --rollback` accepts a run that is no longer alive:
  before the cutover it removes the work directory and the 1.x store and starts 0.15.5; after it, it restores the
  snapshot. While the job is alive it refuses (`running`).
- **A leftover bootstrap helper.** The one-shot recovery-mode container of the upgrade (and of a generation-1
  first start) is removed by the job; if one is left after a crash, `docker rm -f` it, or let the next
  Stalwart job remove it. It holds no secret at rest.
- **Rollback after the cutover** goes only through the restore of the pre-upgrade snapshot and loses the mail
  received on 1.x since the cutover. State `restore_needed` means the restore itself failed: run the rollback
  again, or restore the snapshot named in the job's verdict by hand (`cs backup restore <set> --app stalwart`). 0.15.5 is not started over a
  0.15 directory that changed while Stalwart was stopped.
- **The verdict shows counts only** (for example "1 account(s) missing"); the names are in the job log.

## Stalwart Exchange and role permissions

- **`cs doctor` says `apps.stalwart_exchange` warns.** Stalwart 1.2 runs with stale role permissions (the step never
  ran, failed, or last ran for an older 1.2.x release than the one now running): run `cs redeploy stalwart`; if it keeps failing, add the permissions by hand (see
  `docs/operator/mail-exchange.md`). The activity log row `hook.stalwart.role_migration_failed` has the attempt count
  and reason; a reconcile does not retry for an hour (up to a day after repeated failures).
- **`cs stalwart exchange enable` fails with the role text.** The roles are old and Stalwart refused the read: nothing
  was written. Fix the roles (above), then enable again.
- **Stalwart did not answer again after the role step.** Check `cs logs stalwart`, then `cs redeploy stalwart`.

## Daemon metrics

`GET /api/metrics` returns the daemon's own health as Prometheus text (format 0.0.4), admin only: a session
cookie, or the local token from 127.0.0.1. It is read-only; it never calls Docker and stores nothing.

```
curl -H "Authorization: Bearer $(cat <state_dir>/local-token)" http://127.0.0.1:<port>/api/metrics
```

| Metric | Meaning |
|---|---|
| `cs_build_info{version}` | Always 1; the installed version |
| `cs_process_open_fds` | Open file descriptors (Linux only; absent elsewhere) |
| `cs_process_threads` | Live threads |
| `cs_db_connections` | SQLite connections owned by a live thread; a number that only climbs is a leak |
| `cs_jobs{status}` | Jobs `queued` and `running` |
| `cs_jobs_oldest_queued_seconds` | Age of the oldest queued job, 0 when none |
| `cs_jobs_failed_24h` | Jobs that failed in the last 24 hours |
| `cs_scheduler_alive` | 1 when the scheduler loop runs |
| `cs_scheduler_lag_seconds` | How late the most overdue schedule is; small values are normal |
| `cs_sse_job_subscribers` | Open job event streams |
| `cs_log_streams` | Open container log streams |
| `cs_shell_sessions` | Open shell sessions |

## Scraping the daemon

With Prometheus installed, `scrape/cs-daemon.yml` and `scrape/cs-daemon.cred` appear in its files after the next
links sync (`cs links sync`, or the nightly one). Prometheus reads the daemon on the core network gateway at
`/api/metrics` with the secret `metrics_scrape_token`, valid only for that one GET.

- `cs doctor` line `metrics.scrape` warns "files missing or stale": run `cs links sync`; it rewrites both files and
  restarts Prometheus once.
- It warns that the gateway is unreachable from the observe network: a firewall rule is blocking that bridge from
  the core gateway. Any answer from `/api/metrics` (200, or 401 for a wrong token) counts as reachable.
- The daemon's metrics, which the API keeps admin-only, are readable by anything that can query Prometheus
  (`cs-observe` members, and SSO users when Prometheus or Grafana is exposed), including `cs_build_info` and
  `cs_shell_sessions`.
- No data in the daemon row: check that the `cs-daemon` target is up in Prometheus. A rotated secret means a 401 gap
  until the next links sync picks it up.

## What needs attention

`GET /api/system/attention` (admin, read-only) returns `generated_at`, a sorted `items` list and `counts` per
severity. Each item has `id` (stable across polls, for example `app.unhealthy:sonarr`), `kind`, `severity`
(`critical`, `warning`, `info`), `title`, `detail` (redacted, one sentence), `app_id`, `since` and `action`
(`{label, to}` with `to` an in-app path, or null). The order is severity, then kind, then id. The kinds are
`app.unhealthy`, `app.exited`, `vpn.namespace`, `vpn.tunnel` (the shared VPN tunnel runs but its health check
reads unhealthy), `docker.unreachable` (the Docker daemon cannot be reached; a warning that turns critical once
the loss has lasted three minutes), `job.failed`, `update.available`, `selfupdate.available`,
`selfupdate.failed`, `cert.expiring`, `backup.stale`, `disk.low`, `net.segment`, `exposure.rolled_back` (a manager
stop cut off a change to an app's exposure or sign-in, and the next start put the app back as it was rather than
leave it more exposed; shown for a week, or until a later change to that app succeeds), `jobs.stalled` (a queued
job has waited more than 30 minutes to start; the detail names it and how long the running job has
been going, so a legitimately long job is not mistaken for a fault), `jobs.overdue` (a running job past
the expected limit for its kind is a warning naming the job, the kind and how long it has worked; time it
spent waiting for a lock another job held does not count, and kinds whose runtime grows with data size or
link speed, such as backups, verifies, installs, redeploys and update applies, have no limit; StackHull
does not stop it, the item clears by itself once the job stops running, and a cancel takes effect at the
job's next step; a job run from the command line is cancelled there, not from the Jobs page), `update.interrupted` (an app update
stopped part way and was not restored since; `cs update <app> --rollback` or the app's Roll back action
clears it, as does a later update that applies, a redeploy of the app that succeeds, or the
stack being back on its recorded render; see [updates and backups](updates-and-backups.md)), `jobs.interrupted`
(a job a manager stop or restart cut off in the last 24 hours, grouped by kind and app; it says whether the job
had started and how to repeat it, and clears once the same kind succeeds for that app, or for an interrupted
update once a rollback of that app succeeds; a started update or
rollback of an app that `update.interrupted` already reports is left to that item, any other one is listed here) and
`source.error` (a check that
could not run; the cause is in the manager log, never in the response). The answer is cached for 15 seconds, so
polling it is cheap; it writes nothing and never asks the network.

**In the panel.** The panel asks that route once every 30 seconds (and when you return to its window) and shows the
answer in three places. The first block of the Dashboard is a "Needs attention" panel listing the critical and
warning items, six at most, with "Show all" when there are more; with nothing urgent it reads "Nothing needs
attention" and links to any informational notes. The sidebar's "Needs attention" entry (right after Dashboard) opens
the full page, which groups every item under Critical, Warning and Info, and carries a count badge for the critical
plus warning items (info never raises it; the link's name reads, for example, "Needs attention, 3 need attention").
Each row names the app, says how long ago it began, and links to the page that fixes it; nothing on these pages
changes anything. A refresh that fails keeps the last list and says so above it; a first load that fails shows the
error and its error id, never "nothing needs attention".

A later change adds a kind by calling `stackhull.lifecycle.attention.register(name, fn)` from its own module,
where `fn(ctx)` returns a list of `attention.Item` (`ctx.rt`, `ctx.now`). A source that raises becomes one
`source.error` item and the other sources still report.

## Common problems

- **The panel does not load:** `systemctl status stackhull` and
  `journalctl -u stackhull -n 100`. The panel listens on port 8800 by default (`--port` at
  install time).
- **Lost the admin password:** `cs setup --reset-admin`, then `cs setup --issue-token` and open the
  wizard again.
- **Lost the second-factor device:** use a recovery code, or `cs auth totp disable` on the host.
- **A certificate does not issue:** see [certificates.md](certificates.md).
- **Links look stale after a domain change:** `cs links sync`.
- **An update keeps failing:** the app is quarantined between attempts; read the job in Jobs,
  then `cs update <app>` once the cause is fixed (see [updates-and-backups.md](updates-and-backups.md)).
