# Testing

## The normal gate

```
PYTHONPATH=./src python -m pytest tests/unit tests/contract tests/golden -q --no-cov -n auto -p no:cacheprovider
python -m ruff check src tests
git diff --check
```

CI runs `tests/unit tests/contract tests/golden` on Python 3.12 and 3.13, with coverage and the floor from
`[tool.coverage.report] fail_under` in `pyproject.toml`; a separate `integration (docker)` job runs the light
`tests/integration` set against the runner's Docker daemon (20-minute timeout), and a `bandit -ll -r src` job is
the security-lint gate (`ruff check` is the other). `tests/realdocker` (see below) and the heavy integration
tests are not run there, so running `tests/` locally collects more than CI does; for the CI unit set, name the
three directories. `tests/unit/test_gate_m5.py` can be slow under a parallel full run; rerun that file alone if
it times out.

## Integration tests (`tests/integration/`)

These exercise the Docker network, lifecycle and update paths against a real daemon. Every
test is marked `linux` and/or `docker`; without `CS_TEST_DOCKER=1`, or when no daemon answers
a ping, they skip. CI sets `CS_TEST_DOCKER=1` in the `integration (docker)` job, which runs
only the light set: tests also marked `docker_heavy` skip with a reason there, because they
need root, iptables, long image pulls or a test host that reaches the container bridge
(`test_qbittorrent_ipv6_announce_capture.py`, `test_migrate_adopted_network_probe.py`, `test_probe_v6_real.py`,
`test_vpn_killswitch.py`, `test_shared_vpn_real.py` and `test_link_network_real.py`). The
link-network test is also marked as an expected failure: its fixture builds a runtime without a
database, and the network allocator now records its pick there. To run the heavy set too,
set `CS_TEST_DOCKER_HEAVY=1`. To run everything locally on Linux with a daemon:

```
CS_TEST_DOCKER=1 CS_TEST_DOCKER_HEAVY=1 PYTHONPATH=./src python -m pytest tests/integration -q --no-cov
```

## Real-Docker network tests (`tests/realdocker/`)

The network guarantees of the per-stack segmentation (Docker network isolation, live joins and their loss on
recreate, default routes, per-net DNS aliases, the gluetun port filter) cannot be asserted against fake Docker.
`tests/realdocker/` asserts them against a live daemon; CI has none, so the normal gate collects those tests
and skips them.

They run on Linux only (WSL Ubuntu is the reference host: Docker Engine ≥ 28, Compose ≥ 2.40), against the
local default daemon only (`DOCKER_HOST` unset or exactly `unix:///var/run/docker.sock`, `docker context show`
= `default`), and serially:

```
DOCKER_REAL=1 PYTHONPATH=./src python -m pytest tests/realdocker -q --no-cov -p no:cacheprovider
```

Never add `-n`: under pytest-xdist the tests skip themselves, because each lab's teardown sweeps every `hullrd-`
object on the daemon and would remove another worker's lab mid-test. For the same reason, never run two copies of
the suite against one daemon at once.

Without `DOCKER_REAL=1` the suite skips itself (a plain skip; `-rs` shows why). With `DOCKER_REAL=1` set, a host
the guard refuses (not Linux, no daemon, a remote `DOCKER_HOST`, too old an engine, xdist) is a **failure**, not an
all-skipped green run.

Or `tools/real-docker-tests.sh`: on Linux it runs in place, from Windows Git Bash it hands over to WSL (set
`HULLRD_PYTHON` to a Linux Python with the project's dev dependencies, default `~/hullrd-venv/bin/python`; extra
arguments go to pytest). It passes `-rs`, lists any `hullrd-` leftovers, and exits non-zero when pytest failed, when
no test passed at all, or when anything was left behind.

`test_core_with_more_ports_than_one_multiport_rule` skips when the daemon reports more published ports than one multiport rule can carry (`port_filter.MULTIPORT_MAX`).

Every object the suite creates is prefixed `hullrd-`, labelled `io.hullrd.test=1`, and lives on the
`10.220.0.0/16` / `fd00:220::/48` pool, outside this app's own subnets; the session preflight refuses to start
while any `hullrd-` object is left over and asserts none is left at the end. It never touches another network, container or volume on the daemon. The VPN
test starts the same gluetun image the catalog pins, with a tunnel that can never handshake: the firewall is
built before the connect, which is the state the filter is asserted in.

What it exercises from the product: `lifecycle/stack_net.py`'s live joins (`reapply` with its `connect` /
`disconnect`, through the real `docker.controller.Docker`; only its ledger and link lookups are stubbed), and
`render/port_filter.py` (the rendered post-rules file run by the pinned gluetun, and `live_rules`, the doctor's
parser, fed the real `iptables -S` output). The rest (isolation, default routes, per-net DNS aliases, edge reach)
asserts Docker's own behaviour that the design relies on. It does not exercise `render/compose.py` or the doctor's
checks end to end. Run it after any change to `lifecycle/stack_net.py` or `render/port_filter.py`, and after a
gluetun or Docker Engine upgrade.

## Docs screenshots

The four public images in `docs/assets/screenshots/` (`store-dark`, `apps-light`, `update-diff-dark`,
`doctor-light`) come from the e2e fake backend, never from a real host:

```
cd frontend && CS_DOCS_SHOTS=1 npx playwright test --project docs-shots
```

The `docs-shots` project exists only with `CS_DOCS_SHOTS=1`; the default projects and CI never run
`frontend/e2e/docs-screenshots.spec.ts`. It uses the visual instance (domain `example.com`, no host addresses),
pins the lists through `page.route`, and refuses to write a shot whose page text names the private app,
shows an IPv4 outside the documented ranges or an IPv6 outside `2001:db8::/32`, or contains this machine's
host name. `frontend/e2e/png-strip.ts` then keeps only the IHDR, PLTE, IDAT and IEND chunks, and
`tests/unit/test_docs_screenshots.py` checks that, the 1440 px width, the size cap and that every image the docs
reference exists. Look at each PNG after a run: the hygiene test skips binaries.
