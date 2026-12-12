"""The rendered ``ext_webhooks.sh`` run under ``sh`` with a recording ``curl`` on PATH (no network).

A sink declares its own form fields and required tokens in its manifest; the script skips a sink when a required
token is empty and never skips any other sink.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest

POSIX_SH = pytest.mark.skipif(sys.platform != "linux" or not shutil.which("sh"), reason="POSIX sh")

TEMPLATE = Path(__file__).parents[2] / "src/stackhull/apps/qbittorrent/files"
SINKS = [
    {"id": "crossseed", "alias": "crossseed", "port": 2468, "path": "/api/webhook", "header": "X-Api-Key", "scheme": None,
     "fields": {"infoHash": "$5"}, "require": []},
    {"id": "sinkbox", "alias": "sinkbox", "port": 2469, "path": "/api/webhook", "header": "Authorization",
     "scheme": "Bearer",
     "fields": {"source_path": "$1", "category": "$2", "hooked_torrent_name": "$3",
                "active_tracker_url": "$4", "torrent_size_bytes": "$6", "forced": "false", "ignore_dupe": "false"},
     "require": ["$2"]},
]
ARGS = ["/data/torrents/tv/x", "tv", "My Show", "https://tracker.example.com/announce", "abc123", "1000"]
SKIP_LINE = "cs-webhook: sinkbox skipped (missing required field)"
# The crossseed-only render of the template, byte for byte (no required-field guard around it).
CROSSSEED_ONLY = (
    "#!/bin/sh\n"
    "# Managed by Stackhull: qBittorrent's \"run on torrent finished\" program. Rendered from the linked"
    " webhook\n"
    "# sinks; edits are overwritten. Always exits 0, and never prints a key.\n"
    "set -u\n"
    'if [ "$#" -ne 6 ]; then\n'
    '  echo "usage: ext_webhooks.sh <F> <L> <N> <T> <I> <Z>" >&2\n'
    "  exit 0\n"
    "fi\n"
    "[ -r /scripts/webhooks.env ] && . /scripts/webhooks.env\n"
    '# a failed delivery leaves "<epoch> <exit code>" in <sink>.failed (read by the doctor); a success removes it\n'
    "DELIVERY_DIR=/config/webhook-delivery\n"
    "delivered() {\n"
    '  if [ "$2" -eq 0 ]; then\n'
    '    rm -f "$DELIVERY_DIR/$1.failed" 2>/dev/null\n'
    "  else\n"
    '    echo "cs-webhook: $1 failed" >&2\n'
    '    { mkdir -p "$DELIVERY_DIR" && printf \'%s %s\\n\' "$(date +%s)" "$2" > "$DELIVERY_DIR/$1.failed"; }'
    " 2>/dev/null\n"
    "  fi\n"
    "  return 0\n"
    "}\n"
    "\n"
    "curl --silent --show-error --fail --max-time 30 \\\n"
    '  --header "X-Api-Key: ${CS_SINK_CROSSSEED_KEY:-}" \\\n'
    '  --data-urlencode "infoHash=$5" \\\n'
    '  "http://crossseed:2468/api/webhook" >/dev/null\n'
    'delivered "crossseed" "$?"\n'
    "\n"
    "exit 0\n"
)


def render(sinks):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATE), keep_trailing_newline=True,
                             undefined=jinja2.StrictUndefined)  # fmt: skip
    return env.get_template("ext_webhooks.sh.j2").render(sinks=sinks)


def run(tmp_path, sinks, args, fail=()):
    """Run the script with ``/scripts/webhooks.env`` sourced from a patched path and a fake curl."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    (bin_dir / "curl").write_text(
        '#!/bin/sh\nprintf "%s\n" "$*" >> "$CALLS"\nfor a in "$@"; do case "$a" in *"' + "|".join(fail) +
        '"*) [ -n "' + "|".join(fail) + '" ] && exit 22;; esac; done\nexit 0\n', encoding="utf-8")
    (bin_dir / "curl").chmod(0o755)
    env_file = tmp_path / "webhooks.env"
    env_file.write_text("CS_SINK_CROSSSEED_KEY='cs-secret-1'\nCS_SINK_SINKBOX_KEY='ua-secret-2'\n", encoding="utf-8")
    script = tmp_path / "ext.sh"
    text = render(sinks).replace("/scripts/webhooks.env", str(env_file))
    script.write_text(text.replace("/config/webhook-delivery", str(tmp_path / "delivery")), encoding="utf-8",
                      newline="\n")  # fmt: skip
    res = subprocess.run(["sh", str(script), *args], capture_output=True, text=True, check=False,
                         env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CALLS": str(log)})  # noqa: S603
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return res, calls


@POSIX_SH
def test_each_sink_gets_one_call_with_its_header_and_fields(tmp_path):
    res, calls = run(tmp_path, SINKS, ARGS)
    assert res.returncode == 0 and len(calls) == 2
    assert "X-Api-Key: cs-secret-1" in calls[0] and "infoHash=abc123" in calls[0]
    assert "http://crossseed:2468/api/webhook" in calls[0]
    assert "Authorization: Bearer ua-secret-2" in calls[1] and "source_path=/data/torrents/tv/x" in calls[1]
    assert "category=tv" in calls[1] and "torrent_size_bytes=1000" in calls[1] and "forced=false" in calls[1]
    assert "cs-secret-1" not in res.stderr and "ua-secret-2" not in res.stderr


@POSIX_SH
def test_the_second_sink_still_runs_when_the_first_curl_fails(tmp_path):
    res, calls = run(tmp_path, SINKS, ARGS, fail=("crossseed:2468",))
    assert res.returncode == 0 and len(calls) == 2
    assert "cs-webhook: crossseed failed" in res.stderr and "secret" not in res.stderr


@POSIX_SH
def test_five_arguments_exit_zero_and_call_nothing(tmp_path):
    res, calls = run(tmp_path, SINKS, ARGS[:5])
    assert res.returncode == 0 and calls == [] and "usage" in res.stderr


@POSIX_SH
def test_no_sinks_exit_zero(tmp_path):
    res, calls = run(tmp_path, [], ARGS)
    assert res.returncode == 0 and calls == []


@POSIX_SH
def test_an_empty_required_token_skips_its_sink_and_still_calls_crossseed(tmp_path):
    res, calls = run(tmp_path, SINKS, [ARGS[0], "", *ARGS[2:]])
    assert res.returncode == 0 and len(calls) == 1
    assert "http://crossseed:2468/api/webhook" in calls[0] and "infoHash=abc123" in calls[0]
    assert "X-Api-Key: cs-secret-1" in calls[0] and "sinkbox" not in calls[0]
    assert res.stderr.splitlines() == [SKIP_LINE]  # one line, no "failed" line and no key


@POSIX_SH
def test_a_present_required_token_calls_both_sinks_and_skips_nothing(tmp_path):
    res, calls = run(tmp_path, SINKS, ARGS)
    assert res.returncode == 0 and len(calls) == 2 and res.stderr == ""
    assert "http://crossseed:2468/api/webhook" in calls[0] and "infoHash=abc123" in calls[0]
    assert "http://sinkbox:2469/api/webhook" in calls[1] and "category=tv" in calls[1]
    failing = tmp_path / "failing"
    failing.mkdir()
    res, calls = run(failing, SINKS, ARGS, fail=("sinkbox:2469",))
    assert res.returncode == 0 and len(calls) == 2
    assert res.stderr.splitlines() == ["cs-webhook: sinkbox failed"]


@POSIX_SH
def test_a_failed_call_leaves_one_failure_file_and_a_later_success_removes_it(tmp_path):
    failed = tmp_path / "delivery" / "sinkbox.failed"
    res, _ = run(tmp_path, SINKS, ARGS, fail=("sinkbox:2469",))
    assert res.returncode == 0 and failed.is_file()
    assert re.fullmatch(r"\d+ 22\n", failed.read_text(encoding="utf-8"))  # epoch, curl's exit code; no key, no URL
    assert sorted(p.name for p in failed.parent.iterdir()) == ["sinkbox.failed"]
    res, _ = run(tmp_path, SINKS, ARGS)
    assert res.returncode == 0 and not failed.exists()


@POSIX_SH
def test_a_skipped_sink_writes_no_failure_file(tmp_path):
    run(tmp_path, SINKS, [ARGS[0], "", *ARGS[2:]], fail=("sinkbox:2469",))
    assert not (tmp_path / "delivery" / "sinkbox.failed").exists()


def test_the_script_and_the_doctor_check_agree_on_the_failure_directory():
    from stackhull.apps import webhook_delivery_check as check
    from stackhull.apps.registry import Registry

    mounts = Registry.load().get("qbittorrent").containers.main.mounts
    target = next(m.target for m in mounts if m.kind == "config")
    assert f"DELIVERY_DIR={target}/{check.DELIVERY_DIR}\n" in render(SINKS)


def test_a_row_without_fields_cannot_render_a_bodyless_request():
    row = {k: v for k, v in SINKS[0].items() if k not in ("fields", "require")}
    with pytest.raises(jinja2.UndefinedError):
        render([row])


def test_the_crossseed_only_render_is_unchanged_by_the_required_field_guard():
    assert render(SINKS[:1]) == CROSSSEED_ONLY
    both = render(SINKS)
    assert CROSSSEED_ONLY.split("\n\n")[1] + "\n" in both  # crossseed's call, byte for byte, next to sinkbox
    assert both.count('if [ -n "$2" ]; then') == 1 and both.count(SKIP_LINE) == 1


@POSIX_SH
@pytest.mark.parametrize("ids", [(), ("crossseed",), ("sinkbox",), ("crossseed", "sinkbox")])
def test_every_render_passes_the_shell_syntax_check(tmp_path, ids):
    script = tmp_path / "ext.sh"
    script.write_text(render([s for s in SINKS if s["id"] in ids]), encoding="utf-8", newline="\n")
    for shell in ("sh", "bash"):
        if shutil.which(shell):
            res = subprocess.run([shell, "-n", str(script)], capture_output=True, text=True, check=False)  # noqa: S603
            assert res.returncode == 0 and res.stderr == "", (shell, res.stderr)
