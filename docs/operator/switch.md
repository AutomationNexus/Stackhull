# Switching apps

Some apps do the same job and cannot run side by side. StackHull groups them, and `cs switch` (or the panel) replaces
one with another and keeps the old one parked so you can go back.

## Groups

| Group | Members | Exclusive | Name |
|---|---|---|---|
| `remote-desktop` | betterdesk, cortendesk, rustdesk | yes | `desk.<zone>` |
| `cf-solver` | flaresolverr, byparr | no | none |

In an exclusive group a second member cannot be installed: the install is refused with `group_conflict` and
points here. A host that already holds two members (installed before this rule) is left alone; doctor
`apps.switch_group_dual` warns. `cf-solver` is not exclusive: you may install both by hand, and a consumer's
`prefer` order decides which one it uses. A `cf-solver` switch carries no data and relinks the consumers
(for example Prowlarr's proxy) to the new provider.

Every member of a group can switch to every other member, in both directions: in `remote-desktop` that is all six
of betterdesk, cortendesk and rustdesk to each other.

## Switching

```
cs switch betterdesk rustdesk --preview     # show what it does, change nothing
cs switch betterdesk rustdesk               # preview, ask, switch, follow the job
cs switch betterdesk rustdesk --yes --keep-days 14
```

The preview lists what carries and what does not, the ports released and bound, the DNS names added and
kept, the consumers that are relinked and the warnings. The confirm repeats the preview's hash: if anything
changed since, the switch is refused as stale and you preview again.

The job stops the old app, takes a pinned snapshot, removes it (config and secrets kept), installs the new one,
checks its health, relinks consumers and parks the old app. Forwards the new app needs start unverified.

### What carries

Within `remote-desktop` the server key pair carries in every direction, so clients need no re-keying and devices
register again on their own. The job puts the key where the new server reads it (BetterDesk `/opt/rustdesk`,
RustDesk Server `/root`, CortenDesk `/data/rustdesk`), including a config dir you moved with a mount override.
Peer and console databases (BetterDesk's and CortenDesk's users, API keys, address books and device tokens) do
not carry. Anything a recipe lists as "does not carry" in the preview is left behind in the parked config.

If the containers of one app mount the key's directory from different host dirs (a mount override on only one of
them), the switch is refused: make the overrides agree first.

## Rollback

`cs switch rollback <id>` stops the new app, snapshots it, removes it and restores the old app verbatim from its
parked config (or the pinned snapshot). **Data created on the new app after the switch is lost**; it stays only
in the new app's parked config and snapshot until you finalize. Rollback reinstalls at the currently bundled
version; the job reports the recorded old version when it differs. Rollback stays possible
after the window ends, until you finalize.

## Parked for 7 days, never auto-deleted

The old app stays parked for `--keep-days` days (default 7). Nothing is deleted when the window ends: doctor
`switch.parked_config` only reminds you. `cs switch ls` shows each switch's state and window end.

## Finalize

`cs switch finalize <id> --confirm "FINALIZE <app>"` deletes the parked app's whole config dir
(`<config_root>/<Name>`, every subdirectory), unpins its snapshot and retires its secrets. A directory you moved
elsewhere with a mount override is yours: finalize keeps it and names it in the job log, so remove it by hand. It cannot be undone. After a rollback the parked app is the new one. The
panel needs a recent password confirmation; the CLI needs the typed phrase.

## `desk.<zone>` and aliases

The `remote-desktop` group has one stable name, `desk.<zone>`, which always routes to the installed member and
has its own DNS record (same exposure rule as the app's own name). Point clients at it.

A member that had its own name (for example `betterdesk.<zone>`) leaves it behind as an alias after a switch,
so configured clients keep working. Remove it when no client uses it:

```
cs switch alias rm remote-desktop betterdesk
```

The route goes at once. StackHull deletes no DNS record by itself: the delete waits in the DNS review (Settings, DNS)
until you apply it (see [dns.md](dns.md)). With DNS off, delete the record at your DNS provider.
