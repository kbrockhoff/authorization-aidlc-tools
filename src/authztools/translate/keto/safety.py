"""Keto deployment safety (authztools-75t; spike findings Q3 items 4-6).

Keto v26.2.0, observed in the ReBAC spike:

- it reports ready even when the OPL fails to parse; every check then
  answers 404 "Unknown namespace";
- without `namespaces.experimental_strict_mode`, tuples written directly
  against a permit name are honoured, bypassing the permit logic;
- the write API has no authorization: whoever reaches it can grant
  anything.

`check_config` flags a deployed `keto.yml`; `preflight` checks a running
Keto before tuples are applied.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, cast

import yaml

from authztools.toolchain import KetoClient

DEFAULT_MAX_READ_DEPTH = 5
# Findings an operator may accept, only with a network control the tool cannot see.
ACCEPTABLE = frozenset({"KETO-WRITE-EXPOSED"})


@dataclass(frozen=True)
class SafetyFinding:
    code: str
    message: str


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _loopback(host: str) -> bool:
    if not host:
        return False  # Keto's default: all interfaces
    if host == "localhost" or host.startswith("unix:"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_config(config_yml: str, required_read_depth: int) -> list[SafetyFinding]:
    """Findings for a Keto config file as it is (or will be) deployed."""
    try:
        cfg = _o(yaml.safe_load(config_yml))
    except yaml.YAMLError as e:
        return [SafetyFinding("KETO-CONFIG-INVALID", f"keto.yml does not parse: {e}")]
    out: list[SafetyFinding] = []
    if _o(cfg.get("namespaces")).get("experimental_strict_mode") is not True:
        out.append(
            SafetyFinding(
                "KETO-STRICT-OFF",
                "namespaces.experimental_strict_mode is not true: tuples written against a permit "
                "name are honoured and bypass the permit logic",
            )
        )
    configured = _o(cfg.get("limit")).get("max_read_depth", DEFAULT_MAX_READ_DEPTH)
    if not isinstance(configured, int) or configured < required_read_depth:
        out.append(
            SafetyFinding(
                "KETO-DEPTH",
                f"limit.max_read_depth {configured} < {required_read_depth} needed by the data: "
                "deeper grants are silently denied",
            )
        )
    write = _o(_o(cfg.get("serve")).get("write"))
    host = str(write.get("host", ""))
    if not _loopback(host):
        where = f"host {host!r}" if host else "all interfaces (no serve.write.host)"
        out.append(
            SafetyFinding(
                "KETO-WRITE-EXPOSED",
                f"the write API listens on {where}; it has no authorization, so anyone who reaches "
                "it can grant any access. Bind it to loopback, or accept this finding only if a "
                "network control restricts it to the apply pipeline",
            )
        )
    return out


def preflight(
    keto: KetoClient, namespaces: Iterable[str], exposed_urls: Iterable[str] = ()
) -> list[SafetyFinding]:
    """Checks on a running Keto before applying tuples.

    `exposed_urls` are addresses clients use (for example the read URL
    published to applications); the write API must not answer there.
    """
    out: list[SafetyFinding] = []
    missing = set(namespaces) - keto.namespaces()
    if missing:
        out.append(
            SafetyFinding(
                "KETO-NAMESPACES-MISSING",
                f"Keto has not loaded namespaces {sorted(missing)}: the OPL failed to parse or is "
                "stale, and every check on them fails",
            )
        )
    for url in exposed_urls:
        if KetoClient(url, url).write_api_reachable():
            out.append(
                SafetyFinding(
                    "KETO-WRITE-EXPOSED",
                    f"the unauthenticated write API answers at client-facing URL {url}",
                )
            )
    return out
