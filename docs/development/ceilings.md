# Tested ceilings (maintainer procedure)

Every `update:` block in a bundled `app.yml` carries exactly one of `ceiling` and `ceiling_exempt` (a catalog lint,
`tests/unit/test_catalog_pins.py`, enforces it).

- `ceiling: "13.3"` is a 1-4 part dotted number. A tag is validated when its first parts are at or below it
  (`13.3.9` is, `13.4.0` is not). A tag above it is offered as "not yet validated" and never applied automatically.
- `ceiling_exempt: "<reason>"` (1-160 characters) is for rolling browser builds and helper images. The exempt list is
  exactly `chrome/main`, `firefox/main` and `traefik/main`; adding to it needs a reason a reviewer accepts.
- The pin must sit inside its own ceiling, a follower container (a database or redis sidecar) shares its main
  container's ceiling where the lint says so.

## Raising a ceiling

1. Validate the new line: render, deploy on the gate host, run the app's own checks, read the upstream notes.
2. Raise `ceiling:` (and the pin, if it should move) in `app.yml`, one line per container, in a PR to `dev`.
3. Ship a patch release. Operators get it by updating StackHull; the next update check clears their
   "not yet validated" offer and the schedule takes it.

A ceiling that proves wrong is fixed the same way; the emergency off-switch for one app is a temporary
`ceiling_exempt` reason. Operators are never stuck: `--allow-untested` applies any tag short of a block.

## Wizarr (calendar versions)

Wizarr releases by month (`2026.12`), so its ceiling needs a raise about monthly. This is accepted as the cost of
the policy: put it on the monthly maintenance list rather than exempting it.
