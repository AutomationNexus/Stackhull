"""install.sh cannot import Python, so it keeps its own literals; they must match the package's names."""

from __future__ import annotations

import re
from pathlib import Path

from stackhull.core import cli_link, naming

INSTALL_SH = Path(__file__).resolve().parents[2] / "install.sh"


def test_installer_uses_the_names_the_package_uses():
    text = INSTALL_SH.read_text(encoding="utf-8")

    target = re.search(r'(?m)^TARGET="([^"]+)"$', text)
    assert target and target.group(1) == naming.INSTALL_TARGET
    old = re.search(r'(?m)^OLD_TARGET="([^"]+)"', text)
    assert old and old.group(1) in cli_link.TARGETS and old.group(1) != naming.INSTALL_TARGET

    root_env = re.search(r'(?m)^ROOT="\$\{([A-Z_]+):-\}"$', text)
    assert root_env and root_env.group(1) == naming.env("INSTALL_ROOT")

    markers = set(re.findall(r'/(\.[a-z]+-root)"', text))
    assert markers == {naming.ROOT_MARKER}

    configs = set(re.findall(r'\$ETC/([a-z]+\.toml)"', text))
    assert configs == {naming.CONFIG_FILE}

    links = set(re.findall(r'(?m)^\s*swap_link "\$TARGET" "\$BIN_DIR/([a-z]+)"$', text))
    assert links == {naming.CLI, naming.LONG_CLI}
