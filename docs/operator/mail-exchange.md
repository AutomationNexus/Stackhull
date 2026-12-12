# Mail: Exchange (ActiveSync) on Stalwart

Stalwart 1.2 can serve Exchange ActiveSync, so a phone or Outlook can sync mail, contacts and calendar without IMAP. StackHull
only switches the service on or off; it does not publish anything new. A fresh Stalwart install turns it on. An
existing host keeps it **off** after an update until you turn it on.

## Turn it on or off

```
cs stalwart exchange status      # on / off / unknown, and whether the role permissions are current
cs stalwart exchange enable
cs stalwart exchange disable
```

`enable` first makes sure Stalwart's default roles carry the 1.2 permissions (one brief extra start of the image, the
same step the update runs), then sets the service and restarts Stalwart once so it takes effect. Running it again when
nothing needs to change writes nothing and restarts nothing. Below 1.2 the toggle refuses (`Stalwart 1.2 is needed for
Exchange: run 'cs update stalwart' first`). The API is `GET` and `POST /api/stalwart/exchange` (`{"enabled": true}`);
it needs no re-authentication, like the app options.

## Clients

- **Outlook (Windows, new and classic).** Add an account for `user@example.com`; Autodiscover finds
  `https://autodiscover.example.com/autodiscover/autodiscover.xml`; sign in with the full address and the account
  password (Basic over TLS). A prompt to confirm a redirect can appear when discovery falls back to the SRV step. If
  Outlook ends up on IMAP, Autodiscover failed: see `docs/troubleshooting.md`.
- **iOS / iPadOS.** Settings, Mail, Accounts, Add Account, Microsoft Exchange; email and password; "Configure
  Manually" if asked, server `mail.example.com`. Push uses ActiveSync's long-poll: a network that drops idle TCP
  early makes push fall back to polling.
- **Android.** Gmail's "Exchange and Office 365" or the Outlook app; server `mail.example.com`, username the full
  address, SSL/TLS, port 443.
- **2FA.** An account with TOTP needs a **Stalwart app password** for every Exchange client (Basic auth has no
  second-factor field). Create one per device and revoke it with the device.

## Not supported

NTLM and Kerberos (no single sign-on for a domain-joined Outlook), Outlook Anywhere over RPC/HTTP (only MAPI over HTTP
is served), Microsoft 365 hybrid and modern-auth tenant flows, public folders, and the Exchange Management Shell.

## Security note

Enabling Exchange makes Stalwart accept Windows-1252 and the `DOMAIN\user` login form on every HTTP endpoint (upstream
behaviour) and exposes `/autodiscover/`, `/EWS/`, `/mapi/`, `/Microsoft-Server-ActiveSync` and `/OAB/` on the public
mail host. Basic credentials go over TLS only. Keep Exchange off if you do not use these clients.

## DNS

With DNS management on, StackHull publishes the records Stalwart needs: an `autodiscover` CNAME to the mail host and the
`_autodiscover._tcp` SRV record. With it off, create those two by hand; point `autodiscover.example.com` at the mail
host and never black-hole it (an apex that refuses or answers 404 is the intent, so a wrong discovery fails loudly).

## Upgrade impact

An ordinary `cs update stalwart` moves 1.1.1 to 1.2.x with Exchange **off** and runs the role-permission step (one
brief extra restart) inside the update job. Check with `cs stalwart exchange status` and `cs doctor`. An update
snapshots the data first and restores it if its health check fails; a later manual `cs update stalwart --rollback`
restores that pre-update snapshot, and mail received after the update is lost.

## When the role step fails

If the migration of the default roles fails, `enable` stops and writes nothing; `cs stalwart exchange status` and
`cs doctor` (`apps.stalwart_exchange`) say the roles are not current, and a notification with the attempt count goes out
once a day. A reconcile of Stalwart does not retry it for an hour (then 2 h, 4 h, up to a day) so a broken step does
not pause the mail server on every run; `cs redeploy stalwart` retries it at once. The activity log has a
`hook.stalwart.role_migration_failed` row with the attempt count and the reason. The manual fix is in Stalwart's admin
UI, under Roles: add `sysMailRule*`, `sysBlockedSender*`, `sysSafeSender*` and `sysCalendarSettings*` to the User,
Group and Administrator roles, and `sysExchangeGet`, `sysExchangeUpdate`, `sysBrandingGet`, `sysBrandingUpdate` and
`sysMessagingGateway*` to Administrator.

The step runs once per release that adds permissions. A host whose marker names an older release has its step run
again by the next update of Stalwart, the next `cs redeploy stalwart` or `cs stalwart exchange enable`; the nightly
reconcile never reruns it over an existing marker, because the step pauses the mail server and nobody is watching then
(it still runs the step on a 1.2.x host that has no marker at all). Until it has run, `cs doctor` warns that the
permissions may be missing, naming the marker it found and the redeploy command. Older StackHull releases wrote the
marker `1.2` for every 1.2.x, so a host that already ran the step on 1.2.4 under such a release runs it once more on
that next update or redeploy: one more brief pause of the mail server. When the container reports no release label,
`cs doctor` says whether the permissions are current is unknown and asks for a `cs redeploy stalwart`.
