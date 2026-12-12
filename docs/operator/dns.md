# DNS management (Cloudflare)

StackHull can keep your Cloudflare zone in step with the host: the records for the panel, the apps you
publish, the mail server and a few extras. It is **off by default**. This page uses `example.com`, the
documentation prefix `2001:db8::/32` and RFC 1918 addresses such as `192.168.1.10` as examples.

## What StackHull manages, and what it never touches

StackHull manages only records it **owns**. Ownership is a tag in the record's Cloudflare comment
(`managed by Stackhull [<source>]`). A record without that tag is **foreign**:

- StackHull never edits, re-tags or deletes a foreign record on its own. A foreign record that blocks a wanted one
  (for example a different A at the same name) is listed, and *adopting* it is a review item you approve.
- StackHull never turns proxying on: it creates a record DNS-only (orange cloud off) and, when it updates a
  record you already proxied, it keeps the live proxying setting as it is rather than switching it off. It never
  touches NS, SOA or the zone's settings, and never deletes a record it does not own.
- A record StackHull owns that is no longer wanted is a **delete in review**, never automatic. A DKIM key is only
  listed (remove it by hand after checking).
- The sources: the panel and each published app (A/AAAA), manual rows, the mail set, CAA and TLSA.

Records are matched by `(type, name, source)`; a changed TTL or comment is an update in place.

The tag is read with the product name spelled either `Stackhull` or `StackHull` (`managed by StackHull [<source>]`), so a record carrying either spelling is owned and is not rewritten just to change the spelling. Backups written with either owner value restore the same way. An update rewrites the note in the current spelling; new writes use it too.

## Families: IPv6 and IPv4

- **AAAA** comes from the host's global IPv6 (for example `2001:db8::10`). Docker bridges are ignored.
- **A** is published only when the *inside forward check* proved that the NAT forwards the port to this host.
  The public IPv4 is learned from outside; it is cached and marked stale when the last fetch failed. With no
  proof, a live StackHull A is kept as it is and nothing is created or deleted. `cs dns status` and Settings, DNS show
  the proof per port: `ok`, `no` or `unknown`.
- A stale or wrong IPv4 is guarded: an A is never moved to an address the proof does not support
  (doctor `dns.v4_unproven`).

## Modes

| Mode | What StackHull does |
|---|---|
| `off` | No Cloudflare call at all: no scheduled or triggered run, no write and no read. `cs dns verify`, `cs dns plan --fresh` and `cs dns import` (and the page's token check, preview and import) answer "DNS management is off: switch it to review first"; the doctor's `dns.token_scope` says the token is not checked. `cs dns plan` still shows the last stored plan. |
| `review` | Plans on a schedule and queues every change for you. Writes nothing. |
| `auto` | Applies the automatic changes (create, update of its own records). Deletes, adopts and anything touching a foreign record still wait for review. |

Every apply is guarded: a write cap per run (`dns.write_cap`, default 20; a restore past the cap needs
`--force`), a backup of the StackHull records before each apply, and no apply while the plan is unsafe. Applying
queued review items takes a backup first, checks each item against the live record and skips it if the record
changed since review; nothing in the queue applies without an explicit approval.

## Changing the domain

The zone id is cached for the current `edge.domain`, so a new domain is looked up and managed in its own zone.
The records StackHull created in the previous zone stay there, still tagged with the owner comment. StackHull
remembers the zone you left (its name, id and the time of the change) and never writes to it. Review-queue rows
from the old zone may still be listed until the next run, but applying them cannot touch the old zone.

A stale A, AAAA or CNAME in the old zone can keep pointing at this host long after the move, so:

- `cs dns old-zone` (needs DNS in `review` or `auto`; while it is `off` nothing is read and the command only prints the zone id) lists the old zone's records that carry the owner comment (names masked like the other DNS
  output). It only reads: the stored token must still be able to read that zone. If it cannot, the command prints
  the zone id and says so; open that zone in Cloudflare.
- `cs dns old-zone --export <file>` writes the same records as JSON (mode 0600, no token). The file names the
  zone and the records, so keep it private.
- Remove what you no longer want in Cloudflare yourself; StackHull has no delete for the old zone. Then run
  `cs dns old-zone --forget` to clear the note.

Doctor `dns.old_zone` warns while the note exists. A host that changed its domain before this note was kept has
nothing remembered; clean that old zone up in Cloudflare by hand.

## The token

Create a Cloudflare API token with **Zone: Read** and **DNS: Edit** for the one zone. There is no separate
DNSSEC permission: the status read used by TLSA is covered by DNS Read/Edit. Store it under Networking → Domain &
certs or with `cs cert cloudflare-token` (reads stdin; the Cloudflare
token also used by the DNS-01 certificate challenge, secret `cloudflare.dns_token`), then check it with `cs dns verify`. It is never shown or logged. A token with
DNS write on the zone can change every record in it: scope it to this one zone and keep it out of other tools.
Doctor `dns.token_scope` verifies it and reports a 403 on a write (DNS:Edit missing).

## First enable: review, import, accept, approve, auto

1. Set the domain (Settings, Domain) and store the token.
2. Set the mode to **review** (while it is `off`, StackHull makes no Cloudflare call, so `cs dns verify` and the
   import refuse), check the token with `cs dns verify`, then `cs dns run`. Read the plan (`cs dns plan`, or Settings, DNS, Records;
   "Show records already in sync" lists what already matches).
3. **Import**: `cs dns import` reads the zone and suggests manual rows for records you already have (a NAS, a
   router, a CNAME). Accept the ones you want with `cs dns accept <id>`; the rest stay foreign and untouched.
4. **Approve** the review items you agree with: `cs dns pending`, then `cs dns apply <id...>` (needs a recent
   re-auth). Reject what you do not want with `cs dns reject <id...>`; a rejection is remembered.
5. When a run shows nothing you would reject, switch the mode to **auto**.

## Manual records

A manual row (`cs dns manual add`, or Settings, DNS, Manual) is named relative to the zone (`nas`, or `@` for
the apex):

- **host**: an IPv6 *suffix* such as `::20`. StackHull joins it to the host's current /64, so a prefix change moves
  the record with it. The A is `nat` (the public IPv4, only while proven), `none`, or a fixed IPv4. An optional
  **LAN address** (for example `192.168.1.20`) feeds the LAN rewrites below.
- **cname, txt, mx, srv, caa**: a fixed value (`srv`: `<weight> <port> <target>` plus a priority; `caa`:
  `<flags> <tag> "<value>"`).
- Disable a row to keep it and publish nothing; remove it and its records become a delete in review.

## The review queue

Everything StackHull will not do by itself waits in the queue (Settings, DNS, Review; `cs dns pending`): deletes,
adopts and changes that touch a foreign record. A queued item is tied to the exact live record, so an approval
never moves to a record that changed since. Approving in the panel needs a recent re-auth; the CLI on the host does not ask for one. Doctor `dns.pending_review`
counts the waiting items.

### Records a previous owner's note marks

A record that another tool tagged with a note in the same shape (`managed by <one word> [<source>]`, the word not
StackHull's own) is foreign. When it is an exact copy of a record StackHull wants (same type, name, content,
TTL and MX priority) and the note names the same source, its adopt is queued with the reason
"carries a previous owner's note (`<word>`)". It is still a review item; nothing re-stamps it by itself.

- `cs dns restamp` lists those queued adopts (count, totals per type, names masked). It writes nothing.
- `cs dns restamp --apply` prints the count, asks for confirmation (`--yes` skips the question; without a
  terminal `--yes` is required, exit 2; answering no also exits 2) and approves exactly the listed items. It
  approves them by their item key, which covers the action, the wanted record and the live record, not by
  queue id: a queue id can be reused by a different change queued while you read the list, and that change is
  never approved this way. A backup is taken first and each row is checked against the live record, then
  skipped if it changed since review. A row under an approved key that is not a re-stamp is refused unwritten.
- The write sends the new note alone (a comment-only PATCH), so content, TTL and the proxied state are never
  touched. Right before it, the fresh live record is checked once more; a record that is no longer an exact
  copy is skipped with the reason and stays queued.
- Every row that was not applied is printed with its reason (no longer queued, changed since review, refused,
  or the Cloudflare error). The command exits 0 only when every listed row was re-stamped, and 1 when any was
  skipped or failed (exit 3: no answer in time). Run `cs dns run`, then `cs dns restamp` again to see what is left.
- The write cap (`dns.write_cap`) does not limit an approval from the queue, so `--apply` writes every listed
  row. The CLI on the host does not ask for a re-auth; the API asks a panel session for one.
- `cs dns restore` cannot put a previous note back. The pre-apply backup (a database row, listed by
  `cs dns backups`) holds the records with their old notes, but a restore only writes records that carry
  StackHull's note in the backup: in that backup the re-stamped records were foreign, so they are not restored.
  **Restoring a backup taken before a re-stamp deletes the re-stamped records**: they now carry StackHull's
  note and the backup has no StackHull record of that identity, so the restore treats them as records to
  remove (a DKIM record, or a TLSA pin an approval could not delete either, is kept). The names stop resolving
  until a run creates them again (in `review` mode only after you approve the create). The deletes count toward
  the restore's write cap.
- While DNS is `off` the command approves nothing and Cloudflare is not called.

Run `--apply` only when you mean it: it writes your zone.

## Backups and restore

Before each apply StackHull stores a snapshot of its own records (the newest 20 are kept). List them with
`cs dns backups`; restore with `cs dns restore <id>` (re-auth; past the write cap it needs `--force`). A
restore puts back StackHull-owned records only, and it never deletes a DKIM record or a TLSA pin that an approval could
not delete either (those are skipped, with the reason in the log).

## Mail: DKIM, MTA-STS, PTR

With Stalwart installed, StackHull publishes the mail set on `mail.<zone>`: MX, SPF, DMARC, TLS-RPT, the MTA-STS TXT
and the DKIM selectors, plus the SRV and autoconfig CNAMEs.

- **DKIM** keys are read from Stalwart. While the read is unknown, DKIM records are neither created nor
  deleted. A selector Stalwart no longer serves is only listed.
  On Stalwart 1.x there is no `config.toml` to read: StackHull takes the DKIM TXT records from the domain's
  generated DNS zone file (JMAP `dnsZoneFile`), keeping the same selectors across the upgrade, so the
  published records stay valid.
- **MTA-STS** starts in `testing` (`dns.mta_sts_mode`); switch to `enforce` once the reports look clean.
- **While `mail.<zone>` has no address** in a run, the whole `mail` family is kept as it is.
- **PTR** (reverse DNS) is set at your hosting provider, not in Cloudflare. It must name `mail.<zone>`; doctor
  `dns.ptr` warns when it does not. StackHull cannot set it.

## CAA, DNSSEC and TLSA

- **CAA** (`dns.caa`, on by default) allows only Let's Encrypt to issue for the zone, with an `iodef` report
  address (`dns.report_address`).
- **DNSSEC** is turned on in Cloudflare (Zone, DNSSEC); you then add the DS record at your registrar. StackHull never
  changes it. The DNS page shows the state Cloudflare reports; doctor `dns.dnssec` validates it **live** by asking
  a public validating resolver to check the chain from your registrar's DS down to the zone's DNSKEY (the AD bit).
  A zone signed in Cloudflare whose DS is missing or stale at the registrar therefore fails even though Cloudflare
  shows it signed. When the probe cannot reach a resolver (no outbound UDP/TCP 53), doctor falls back to the cached
  Cloudflare fact.
- **TLSA / DANE** for SMTP (`dns.tlsa`, off by default) publishes `3 1 1` pins at `_25._tcp.mail.<zone>`. It
  is published only while DNSSEC is `active` and Stalwart serves a StackHull certificate. While the DNSSEC state is
  unknown, the live pins are kept as they are. Doctor `dns.tlsa` asks the public resolvers what the zone actually
  serves, independently of Cloudflare, and requires a pin for the served mail key **and** the published
  next-rotation pin; a pin set that only the manager believes in is not enough.
- **Key rollover**: the pin for the next key (`tlsa:next`) is published *before* a new certificate key is
  served, and an old pin is removed only after no served key needs it. A key change is **held** until its pin
  is live: doctor `dns.tlsa` warns `a mail key change is held until its TLSA pin is live`. A hold is normal for
  a short while after a renewal with a new key and ends by itself once the pin is published. If `dns.tlsa`
  fails (no pin matches the served key), DANE senders refuse mail: fix that first.
- Turning DNSSEC off while TLSA is on leaves the pins published (with a warning), so senders do not lose them.

## LAN rewrites

`dns.lan_rewrites` is **off by default** (Settings, DNS, "LAN rewrites"). With AdGuard Home installed and the
setting on, StackHull makes LAN clients reach a name at its LAN address (for example `192.168.1.10`) without a hairpin
through the router.

A plain AdGuard DNS rewrite answers every client, including remote DoT, DoQ and DoH users, who would be handed
a private address they cannot reach. So StackHull writes AdGuard **user rules** scoped to the host's LAN instead:

```
|app.example.com^$dnsrewrite=NOERROR;A;192.168.1.10,client=192.168.1.0/24
|app.example.com^$dnsrewrite=NOERROR;AAAA;2001:db8::10,client=192.168.1.0/24
```

The rule starts with a single `|` (exact match). The usual `||name^` form would also match every subdomain, so a
rule for the apex would answer the whole zone.

The `client` modifier lists the host's LAN IPv4 network (from its default-route interface) and, when the host
has one, its ULA IPv6 network, separated by `|`. A remote client keeps the public answer. The `AAAA` rule is
needed: a `$dnsrewrite` for `A` alone makes AdGuard answer `AAAA` empty for the name. If the host's LAN subnet is
unknown StackHull writes nothing (doctor `dns.lan_rewrites` warns).

StackHull keeps its rules between the comment lines `! Stackhull-BEGIN lan-rewrites ...` and `! Stackhull-END lan-rewrites`. It reads
your user rules, swaps only that block and writes the rest back unchanged; do not edit inside the markers and keep
both lines (a missing marker makes StackHull refuse to write). A plain rewrite of your own at the same name is a
conflict (AdGuard applies plain rewrites first) and is not changed. The wildcard `*.example.com` is never
rewritten.

Upgrading: a stored `dns.lan_rewrites: true` stays on (the settings store cannot tell a stored default from a
choice), but the first run deletes the plain rewrites older versions created (only those StackHull owns) and writes the
scoped rules instead. Turning the setting off, or the mode to `off`, removes the block on the next run. No
Cloudflare call is made for this.

## Troubleshooting by doctor check id

| Check | Meaning and fix |
|---|---|
| `dns.mode` | Which mode is on. `off` silences the other checks (`dns.token_scope` reports "DNS management is off" and makes no Cloudflare call). |
| `dns.token_scope` | No token, an invalid token, the zone not visible (Zone:Read), or a 403 on a write (DNS:Edit). Store a valid token and run `cs dns verify`. |
| `dns.drift` | The last run failed or left automatic changes unapplied. Run `cs dns run` and read `cs dns plan`. |
| `dns.pending_review` | Items wait for you: `cs dns pending`. |
| `dns.v4_unproven` | A name has no proven IPv4 forward (and no IPv6: it is unreachable). Fix the router's port forward; see [networking.md](../networking.md). |
| `dns.ptr` | The reverse DNS of the mail host is not `mail.<zone>`. Set it at your provider. |
| `dns.dnssec` | Live probe: the zone does not validate (no AD bit; usually the DS at the registrar is missing or stale), validation fails outright (fail), or the zone is unsigned while TLSA is on (warn; TLSA stays unpublished). Falls back to the cached Cloudflare fact when no resolver answers. |
| `dns.tlsa` | Live probe of `_25._tcp.mail.<zone>`: no served pin matches the served mail key (fail), the record is absent or invalid (fail), the next rotation pin is not published (warn), or a key change is held (warn). See the rollover above. |
| `dns.lan_rewrites` | Unscoped legacy rewrites from StackHull still exist (the next run removes them), the LAN subnet is unknown, the rules are not in sync, or a foreign rewrite conflicts. |
| `dns.mail` | A mail record does not follow Stalwart (a DKIM read failed, MTA-STS not served). |
| `dns.old_zone` | A domain change left a zone behind that may still hold StackHull records (warn; silent while DNS is `off`). List them with `cs dns old-zone`, remove what you no longer want in Cloudflare, then `cs dns old-zone --forget`. |

A check that says the DNS run is stale or has not run means the schedule has not fired yet: `cs dns run`.
