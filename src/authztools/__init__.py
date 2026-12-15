"""authztools: author authorization policy once in Cedar, verify it
formally, and translate it to the enforcement targets."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("authz-aidlc-tools")  # PyPI name; source: pyproject.toml (release-please)
except PackageNotFoundError:  # pragma: no cover - running from a tree that is not installed
    __version__ = "0.0.0+unknown"
