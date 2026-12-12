# Contributing

Thanks for helping. StackHull is MIT-licensed and contributions are welcome.

## Development

Requirements: Python 3.12+, Node 22+, Docker Engine with Compose v2 (Linux for
install/deploy paths; rendering works on any OS).

```sh
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

cd frontend && npm ci && cd ..
```

Run the checks before opening a pull request:

```sh
ruff check src tests
python -m pytest tests/unit tests/contract tests/golden -q --no-cov
cd frontend && npm run lint && npm run typecheck && npm test && npm run build
```

End-to-end tests need Playwright's Chromium: `cd frontend && npx playwright install --with-deps chromium && npm run e2e`.

## Pull requests

- Branch from `main`; never push to `main` directly.
- Keep a pull request focused and describe the user-visible change.
- Add or update tests for behavior changes.
- Do not commit build output, rendered stacks, credentials, or operator state.
- CI must be green. Security-sensitive changes (workflows, auth, secret handling,
  app manifests that run hooks) need a maintainer review before merge.

## App definitions

Bundled apps live in `src/stackhull/apps/<id>/app.yml`. A manifest declares
containers, settings, secrets, capabilities, routes, and optional hooks. Private or
third-party apps are installed as **app packs** instead of being added to the bundle;
see `docs/` for the pack format once a pack changes a shared contract.

## Community

Be respectful and constructive. Harassment and discrimination are not tolerated;
see `CODE_OF_CONDUCT.md`.
