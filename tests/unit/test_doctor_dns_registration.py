"""``stackhull doctor`` must carry every check the product ships, the ``dns.*`` ones included.

The checks register themselves when their module is imported. The DNS checks live in
``stackhull.dns.doctor``, which nothing else imports, so unless the runtime pulls it in the module
is dead in every real process and the doctor's DNS subjects never appear. A fresh interpreter is
the only honest probe: any other test may already have imported the module, which would hide the
omission.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"

IDS = (
    "dns.mode",
    "dns.token_scope",
    "dns.drift",
    "dns.pending_review",
    "dns.v4_unproven",
    "dns.ptr",
    "dns.dnssec",
    "dns.tlsa",
    "dns.lan_rewrites",
    "dns.mail",
    "dns.old_zone",
)


def test_importing_the_runtime_registers_the_dns_doctor_checks():
    probe = (
        "import stackhull.core.runtime\n"
        "from stackhull.core import checks\n"
        f"print(*(cid in checks._REGISTRY for cid in {IDS!r}))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        cwd=str(SRC.parent),
        env={**os.environ, "PYTHONPATH": str(SRC)},
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["True"] * len(IDS), done.stderr


def test_the_pinned_list_names_every_check_the_dns_module_registers():
    """A check added to ``dns/doctor.py`` must join ``IDS``, or the probe above would never look for it."""
    import stackhull.dns.doctor as dns_doctor
    from stackhull.core import checks

    registered = {c.id for c in checks._REGISTRY.values() if c.fn.__module__ == dns_doctor.__name__}
    assert registered == set(IDS)
    assert len(IDS) == len(set(IDS))
