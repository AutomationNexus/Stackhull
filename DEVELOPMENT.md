# Development

Developer notes for StackHull. User documentation is in `docs/` (start with
`docs/install.md`); this page is for working on the code.

## Orientation

```
pyproject.toml          # hatchling; console scripts `cs` and `stackhull`
hatch_build.py          # bundles frontend/dist into stackhull/web/static at build time
install.sh              # the host bootstrap, fetched by operators at a release tag
src/stackhull/          # the package
frontend/               # React + Vite + TS panel (built into the wheel)
tests/                  # pytest, runs on any OS; tests/golden/ holds the CLI help and page goldens
docs/                   # operator documentation
```

v1 (the old `cognitivesystems` 0.1.x package) is migration input only: `src/stackhull/migrate/` reads and
converts a v1 host, and its names stay v1's on purpose.

## QA commands

Run these before every PR:

```bash
python -m pip install -e ".[dev]"      # Python 3.12+

ruff check src tests
python -m pytest tests/unit tests/contract tests/golden -q --no-cov
git diff --check

cd frontend && npm ci && npm run lint && npm run typecheck && npm test && npm run build
```

Never commit `frontend/dist`, `src/stackhull/web/static/assets/` or `render-out/`, and never hand-edit
`frontend/src/api/types.ts` or `schema.json` (both generated).

When an API model changes, regenerate both files (`tests/unit/test_openapi_current.py` fails until
you do):

```bash
python -m stackhull.api.openapi --write && (cd frontend && npm run gen:api)
```

**End-to-end tests** (Playwright) run against a fake server (`tests/e2e/server.py`) that the
config starts after a build:

```bash
cd frontend && npx playwright install chromium && npm run e2e
```

CI runs the same suite on every PR. `CS_E2E_BASE_URL` points it at a real install instead (VM
mode); tests tagged `@fake-only` skip there. Never commit `frontend/e2e/.auth`, `test-results` or
`playwright-report`.

**Real-Docker tests** (`tests/realdocker/`) need a Linux daemon and are skipped in CI, where there is
none; `docs/development/testing.md` covers how to run them.

On Windows, use `python -I -X utf8` for helper scripts (`-I` ignores `PYTHONIOENCODING`).

## Branches and releases

`main` is the only long-lived branch. Work on a feature branch, open a PR, and let CI
(`.github/workflows/ci.yml`) run; a maintainer merges it. Never push directly to `main`.

A release is a signed-off `vX.Y.Z` tag on `main` with `pyproject.toml`'s `version` set to the same
`X.Y.Z` in the commit being tagged. The tag triggers `.github/workflows/release.yml`, which refuses
to build unless the tag (minus its leading `v`) equals that version. It also rejects a PEP 440
local version (for example `1.0.2+gate10`) because neither PyPI nor TestPyPI accepts local
versions; a gate build carrying one installs the wheel file directly and is never published. After those checks it runs
the test suite, builds the wheel and sdist, checks that the wheel contains the built dashboard,
publishes to PyPI through Trusted Publishing (OIDC — no token secret), and attaches the archives
to a GitHub release titled `StackHull <tag>`.

## Writing app hooks

A bundled app may ship `src/stackhull/apps/<id>/hooks.py`. The manager loads it lazily the
first time one of its hooks runs and calls plain functions with a scoped `ctx`.
Custom apps never get hooks.

**Functions** (a misspelled name or a wrong signature fails the load, and the registry test in CI):

| Function | Runs | Timeout |
|---|---|---|
| `harvest(ctx)` (`ctx.stage` is `preseed`, `readback` or `rotate`) | install step 4 and step 9 | 120 s |
| `pre_install(ctx)` | step 5, before pull and up | 120 s |
| `health(ctx)` | step 8, after the manifest probe | 30 s |
| `post_install(ctx)`, `configure(ctx)` | step 9; `configure` also after every redeploy | 300 s |
| `link_<cap>(ctx, provider)`, `unlink_<cap>(ctx, provider)` | link reconciler | 60 s |
| `on_cert_renew(ctx, cert)`, `adopt(ctx, v1)`, `login_check(ctx)` | cert fan-out, migration, auth checks | 300 / 300 / 30 s |
| `verify_credentials(ctx)` (check mode, returns `{name: Verdict}`) | credentials check: after deploys and rotations, daily, on demand | 45 s |
| `rotate(ctx, name)` (`ctx.secrets.get(name)` is the new value) | a rotation of `name`, after the health gate and before the store | 120 s |

A module constant `TIMEOUTS = {"configure": 600}` overrides a default (capped at 900 s). A failed
`pre_install`, preseed `harvest` or `health` hook aborts the install; a failed `post_install`,
readback or `configure` fails the job and leaves the app running (re-run it with redeploy).
A failed `rotate` hook fails the rotation: the old value is rendered and started again and a hook that had
returned `True` runs once more with it (see `docs/app-packs.md`).

**Rules**

- **Idempotent.** A hook may run any number of times, including after a crash halfway. Read first,
  compare, write only the difference; a second run with nothing changed makes zero writes.
  `ctx.files.write` returns `False` and touches nothing when the bytes are equal.
- **All I/O goes through `ctx`**, so deadlines, scoping, redaction and dry-run apply. The lint test
  allows only `json`, `re`, `base64`, `hashlib`, `hmac`, `secrets`, `xml.etree.ElementTree`,
  `configparser`, `dataclasses`, `typing`, `datetime`, `stackhull.lifecycle.hooks` and
  `stackhull.links.*`. No `os`, `subprocess`, `socket`, `pathlib`, `urllib`, `sqlite3` or `docker`.
- **No module state.** The module is cached across runs.
- **Raise typed exceptions** (`LinkFailed`, `ExistsUnmanaged`, `SlotConflict`), not error strings.
- **Deadlines.** Every `ctx` call checks the deadline; past it (plus 5 s) the context is revoked and every
  accessor raises `HookRevoked`. Python cannot kill a thread, so a hook stuck in pure computation
  cannot be stopped.

**Accessors**

- `ctx.app`, `ctx.settings`, `ctx.paths` (`stack_files`, `config_dir`): read-only views. `config_dir`
  is the host side of the main container's config mount, so a `rel` equals the path below `/config`.
- `ctx.secrets.get(name)` is the app's own secret; `get(name, app=<provider>)` only for a linked provider.
  `put(name, value)` only for names in the manifest `secrets:`. Values hide themselves in `repr`.
- `ctx.docker`: the app's own containers only (`containers`, `inspect`, `stop`, `start`, `restart`).
  `restart` is a real restart and raises if `StartedAt` did not move.
- `ctx.files`: roots `"stack"` and `"config"`; `read`, `exists`, `write`, `render` (the app's own
  `files/*.j2`, sandboxed), `sqlite_query` (one `SELECT` on a private copy). Absolute paths, `..`, NUL and
  symlinks are refused. A stack file a hook writes is listed in `stacks/<id>/.hook-files`, so the next
  render keeps it; render output the app no longer lists is still pruned.
- `ctx.http`: paths only, on the app's own bridge address; no redirects; a per-run cookie jar and
  `ctx.http.headers`. Pass `auth=True` for a login that changes no app state. Under `ctx.dry_run` a
  mutating request is recorded, not sent, and returns a `DryRunResponse` echoing the body.
- `ctx.provider` (link hooks): `id`, `name`, `alias`, `port`, `url`, `secret(name)`, and a GET-only `http`.
- `ctx.activity.log(action, detail)` writes an activity row; `ctx.progress(msg)` writes a job log line.
  Secret values the context handed out are replaced by `<redacted>` in both and in failure messages.

**Modes.** `ctx.mode` is `install`, `redeploy`, `reconcile`, `renew`, `adopt` or `check`. `adopt` and
`check` are read-only: any file write, docker stop/start/restart or mutating `ctx.http` request raises
`ScopeError` (an `auth=True` request and `sqlite_query` still work). `login_check` always runs in `check`.
