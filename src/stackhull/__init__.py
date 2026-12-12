"""StackHull: Docker app deployer and web panel ("swizzin for Docker").

Notes
-----
``__version__`` is read from the installed package metadata so the version has a
single source of truth (``pyproject.toml``, written by the promote workflow).
"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("stackhull")
except PackageNotFoundError:  # pragma: no cover - source tree without an install
    __version__ = "0+unknown"

__all__ = ["__version__"]
