"""Pinned external tool versions (ADR-0003).

Keep in sync with tools/install-toolchain. Upgrading a pin means
regenerating tests/golden (tests/golden/regenerate.py) and reviewing the
diff: a changed output format must fail CI, not be misread.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pin:
    name: str  # binary name and env-var stem (CEDAR, CVC5, DOGWOOD)
    version: str
    version_re: re.Pattern[str]  # applied to the first line of `<bin> <version_args>`
    # Subcommands whose presence proves the build features (`<bin> <sub> --help` exits 0).
    feature_probes: tuple[tuple[str, tuple[str, ...]], ...] = ()
    version_args: tuple[str, ...] = ("--version",)
    any_line: bool = False  # match version_re on any output line (cosign prints a banner first)


CEDAR = Pin(
    name="cedar",
    version="4.15.0",
    version_re=re.compile(r"^cedar-policy-cli (\S+)$"),
    feature_probes=(("analyze", ("symcc", "--help")), ("experimental", ("tpe", "--help"))),
)
CVC5 = Pin(
    name="cvc5",
    version="1.3.1",
    version_re=re.compile(r"^This is cvc5 version (\S+)(?: |$)"),
)
DOGWOOD = Pin(
    name="dogwood",
    version="1.2.1",
    version_re=re.compile(r"^dogwood (\S+)$"),
)

KETO = Pin(
    name="keto",
    version="26.2.0",
    version_re=re.compile(r"^Version:\s+v(\S+)$"),
    version_args=("version",),
)

COSIGN = Pin(
    name="cosign",
    version="3.1.6",
    version_re=re.compile(r"^GitVersion:\s+v(\S+)$"),
    version_args=("version",),
    any_line=True,
)

PINS: dict[str, Pin] = {p.name: p for p in (CEDAR, CVC5, DOGWOOD, KETO, COSIGN)}
# Needed by every command; Keto only by the Keto live checks; cosign only to sign
# (release profile) or verify an audit report attestation.
CORE: tuple[str, ...] = ("cedar", "cvc5", "dogwood")
