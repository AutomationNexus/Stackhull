# Launch announcement — drafts

Staged copy for the public launch. Nothing here is posted by the project; these are drafts for
the maintainers to edit and post. This page is excluded from the docs site (`exclude_docs`) and
never published to GitHub Pages.

Posting order, so every link in the copy already works:

1. Public repo created and CI green (`AutomationNexus/StackHull`).
2. PyPI 1.0.0 published and the clean-venv install verified.
3. Docs site deployed (GitHub Pages; the `stackhull.dev` URL is swapped in once the domain is
   bought and pointed at Pages).
4. Screenshots: done. They are in `docs/assets/screenshots/`, captured from the deterministic fake backend (see §5).
5. Then the README badge block, then Show HN, then r/selfhosted, then the Awesome Selfhosted PR.

---

## 1. README badge block

Insert directly under the `# StackHull` heading, above the existing blockquote.

```markdown
[![CI](https://github.com/AutomationNexus/StackHull/actions/workflows/ci.yml/badge.svg)](https://github.com/AutomationNexus/StackHull/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/stackhull)](https://pypi.org/project/stackhull/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776ab)](https://github.com/AutomationNexus/StackHull/blob/main/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-0e7490.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-automationnexus.github.io-157a8e)](https://automationnexus.github.io/StackHull/)
```

Once the domain exists, replace the docs badge and link with:

```markdown
[![Docs](https://img.shields.io/badge/docs-stackhull.dev-157a8e)](https://stackhull.dev/)
```

---

## 2. Show HN

**Title** (75 characters):

```
Show HN: StackHull – install and wire self-hosted apps on one Linux host
```

**URL:** `https://stackhull.dev/` (or `https://github.com/AutomationNexus/StackHull` until the domain
is live)

**Body:**

```
Hi HN — StackHull installs and manages self-hosted apps (the Arr media stack, Plex/Jellyfin,
downloads, mail, files, dashboards) on one Linux host with Docker, in the spirit of swizzin.

The part I always missed in other setups is the wiring. Every app ends up needing something from
another one — Sonarr needs an indexer, the Arr apps need a download client, the media server wants
the same library paths — and that glue is usually a wiki page and twenty minutes of copying API
keys. StackHull's app manifests declare what each app provides and consumes, and the manager
applies those links on install, on update and after a restore.

What else is in the box: a Traefik edge with Let's Encrypt (HTTP-01 or Cloudflare DNS-01
wildcards), one panel login in front of the apps, digest-pinned app updates inside a window you
choose with health-gated rollback, encrypted backups, per-app VPN and GPU access, and a `cs` CLI
that has the same reach as the panel.

It is opinionated on purpose: one host, rootful Docker, one admin. If you need many hosts or
Kubernetes, this is not that tool. The docs are honest about the trust model — the manager runs as
root and whoever holds the admin login controls the host.

If you already run the predecessor project (CognitiveSystems 1.x), `cs adopt` moves the host over
in place: same data, same containers, same port, with a snapshot and a byte-for-byte rollback.

MIT, no account, no telemetry. Docs and source:
https://github.com/AutomationNexus/StackHull

I'd especially like feedback on the app-wiring model and on what a "safe update" should mean for
apps that do not ship a health check.
```

**First-comment reply** (post immediately, before questions arrive):

```
Maintainer here. A few details people usually ask:

- Requirements: Linux with systemd, rootful Docker Engine 28+ with the Compose plugin 2.33+,
  amd64 or arm64. The installer checks all of it before changing anything and brings its own
  Python.
- It is not a distribution and not a container UI: it installs onto the host you already run and
  manages the whole app lifecycle. Portainer and Dockge are better if you want a generic Compose
  UI.
- App catalog: 49 apps in ten stacks today, plus "packs" for private apps you distribute
  yourself (hash-pinned, with a trust prompt).
- Why not compose files? Because a compose file cannot know that app A should be wired into app B
  after an update, or that an update should be rolled back when the app's own health check does
  not pass. That knowledge lives in the app manifests.
```

**House rules to remember:** no voting rings, do not ask for upvotes, answer every substantive
comment with a real answer, and do not re-post the same link to HN within a year.

---

## 3. r/selfhosted

**Title:**

```
StackHull: install and wire self-hosted apps on one Linux host (MIT, open source)
```

**Body:**

```
I've been building StackHull, an MIT-licensed manager that installs and runs self-hosted apps on
one Linux host with Docker. It grew out of the script-and-wiki experience of the classic media
stack (swizzin was the inspiration) and my frustration with the glue between apps.

What it does:

- App store with 49 bundled apps across ten stacks: Arr automation, media servers, downloads,
  mail, files, network, remote access, security, management, and Observe (Grafana, Loki, ntfy,
  Uptime Kuma, Prometheus, Alloy).
- Wires apps together automatically. Each app declares what it provides and consumes (torrent
  client, Arr, indexer manager, media server, mail server, webhook sink...). Install Prowlarr and
  Sonarr and the indexer link exists; install qBittorrent and it shows up in the Arr apps with
  auth already set.
- Traefik edge with Let's Encrypt (HTTP-01 or Cloudflare DNS-01 wildcards) and one panel login
  (SSO) in front of the apps you publish.
- Updates by image digest, inside a window you choose, gated on the app's own health check, with
  rollback. App-level "generations" (storage format changes) are a separate, manual, one-way
  upgrade with a 7-day rollback window.
- Encrypted backups by default, restore without the app working.
- Per-app VPN (one or shared), GPU access, static addressing, a Docker network per stack.
- Notifications to ntfy, Discord, Telegram or SMTP.
- A CLI (`cs`) with the same reach as the panel, plus host-direct verbs: `doctor`, `migrate`,
  `adopt`, `uninstall`.

Honest limits: single host, rootful Docker, one admin account, the manager runs as root (that is
what it takes to deploy containers and write app config). It is not multi-host, not rootless, and
not a PaaS for your own code.

Docs: https://stackhull.dev/ — Source: https://github.com/AutomationNexus/StackHull

If you run the earlier version of this project (CognitiveSystems 1.x), adoption is in place: same
data, same containers, same port, with a snapshot and a rollback.

Happy to answer anything about the wiring model, the update pipeline, or why it is one host by
design.
```

**Posting notes:** r/selfhosted expects the project to be genuinely self-hosted and the post to be
a discussion, not a drive-by link. Reply within the first hours; do not cross-post to several
subreddits on the same day; check the subreddit rules for self-promotion on the day of posting.

---

## 4. Awesome Selfhosted

The list takes a PR against `awesome-selfhosted/awesome-selfhosted`. The category is
**Self-hosting Solutions** (Software → Self-hosting Solutions). Entry, to be inserted
alphabetically:

```markdown
- [StackHull](https://stackhull.dev/) - Install and manage self-hosted apps on a single Linux host with Docker: app store with automatic app-to-app wiring, Let's Encrypt edge and single sign-on, digest-pinned updates with health-gated rollback, encrypted backups. ([Source Code](https://github.com/AutomationNexus/StackHull)) `MIT` `Python/Docker/Shell`
```

PR checklist for the maintainers:

- The PR must come from a maintainer account, and the repo must already be public with a licence
  file at the repository root.
- The list validates the URL and the licence; both must match what the entry says.
- One entry per PR, alphabetical position, no marketing language in the description — keep it to
  what the software does. The list's editors may shorten the description; accept their edit.
- The list requires the project to be stable and documented; post only after PyPI 1.0.0 and the
  docs site are live.

---

## 5. Screenshots (done: docs/assets/screenshots)

Captured at 1440 wide, PNG, in both themes, from the e2e fake backend with pinned data (no VM, no real
hostnames or IPs). Regenerate with the command in `docs/development/testing.md` ("Docs screenshots"):

| File | What it shows |
|---|---|
| `docs/assets/screenshots/store-dark.png` | The app store, one stack open, with an install plan |
| `docs/assets/screenshots/apps-light.png` | The installed-apps view with health and update state |
| `docs/assets/screenshots/update-diff-dark.png` | An update offer: current → target tag, bump class, ceiling, notes |
| `docs/assets/screenshots/doctor-light.png` | The panel Doctor page (System, Doctor), with a fix command in the hint of a warning |

The shots are embedded in `docs/index.md` (store) and `docs/comparison.md` (apps, update diff, doctor).
Re-run `mkdocs build --strict` after regenerating them.

---

## 6. Timing and do-not list

- Do not post before: public repo green, PyPI 1.0.0 installable, docs site live, screenshots in.
- Do not post on a Friday or a US holiday; a weekday morning (UTC) gives the best discussion.
- Do not link to the private predecessor repository, do not name internal hosts, and do not
  include any credential or token in a screenshot.
- The predecessor PyPI project has already been deleted (2026-12-08); the launch copy points
  existing 1.x users at the adoption guide instead.
