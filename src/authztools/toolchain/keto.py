"""Ory Keto (v26.2.0): a local server for live checks, and an HTTP client
for a local or deployed Keto.

Fail closed: any response the client does not recognise is `ERROR`, never
an allow or a deny. A server whose OPL did not load (Keto still reports
ready and then answers 404 for everything) is refused at start.
"""

from __future__ import annotations

import json
import socket
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Generator, Iterable
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.toolchain._json import as_object
from authztools.toolchain.errors import ToolchainError, ToolOutputError
from authztools.toolchain.runner import start_process

READY_TIMEOUT = 20.0
HTTP_TIMEOUT = 10.0
BATCH = 500


class KetoCheck(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    MISSING_RELATION = "missing-relation"  # the namespace has no such relation or permit
    ERROR = "error"


@dataclass(frozen=True)
class CheckResult:
    outcome: KetoCheck
    detail: str = ""


def _parse_check(status: int, body: bytes, relation: str) -> CheckResult:
    try:
        d = as_object(json.loads(body or b"null"))
    except json.JSONDecodeError:
        d = None
    if status == 200 and d is not None and isinstance(d.get("allowed"), bool) and set(d) == {"allowed"}:
        return CheckResult(KetoCheck.ALLOW if d["allowed"] else KetoCheck.DENY)
    reason = as_object((d or {}).get("error"))
    if (
        status == 400
        and reason is not None
        and reason.get("reason") == f'relation "{relation}" does not exist'
    ):
        return CheckResult(KetoCheck.MISSING_RELATION)
    return CheckResult(KetoCheck.ERROR, f"HTTP {status}: {body[:300]!r}")


class KetoClient:
    """Keto read and write APIs. Tuples are Keto JSON relation tuples."""

    def __init__(self, read_url: str, write_url: str | None = None) -> None:
        self.read_url = read_url.rstrip("/")
        self.write_url = write_url.rstrip("/") if write_url else None

    def _request(self, method: str, url: str, body: object = None) -> tuple[int, bytes]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(  # noqa: S310 - URLs are http(s) endpoints the caller configured
            url, data=data, method=method, headers={"content-type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:  # noqa: S310
                return int(r.status), r.read()
        except urllib.error.HTTPError as e:
            return int(e.code), e.read()
        except (urllib.error.URLError, OSError) as e:
            raise ToolchainError(f"Keto unreachable at {url}: {e}") from e

    def _write(self) -> str:
        if self.write_url is None:
            raise ToolchainError("no Keto write URL configured")
        return self.write_url

    def ready(self) -> bool:
        try:
            status, _ = self._request("GET", f"{self.read_url}/health/ready")
        except ToolchainError:
            return False
        return status == 200

    def write_api_reachable(self) -> bool:
        """Whether the admin write API answers here (an empty, no-op batch)."""
        try:
            status, _ = self._request("PATCH", f"{self._write()}/admin/relation-tuples", [])
        except ToolchainError:
            return False
        return status == 204

    def namespaces(self) -> set[str]:
        status, body = self._request("GET", f"{self.read_url}/namespaces")
        d = as_object(json.loads(body or b"null")) if status == 200 else None
        items = None if d is None else d.get("namespaces", [])  # Keto omits empty lists
        if not isinstance(items, list):
            raise ToolOutputError(f"Keto /namespaces: unexpected response HTTP {status}: {body[:300]!r}")
        return {str((as_object(n) or {}).get("name")) for n in cast("list[object]", items)}

    def check(self, namespace: str, obj: str, relation: str, subject_id: str) -> CheckResult:
        status, body = self._request(
            "POST",
            f"{self.read_url}/relation-tuples/check/openapi",
            {"namespace": namespace, "object": obj, "relation": relation, "subject_id": subject_id},
        )
        return _parse_check(status, body, relation)

    def write(self, tuples: Iterable[dict[str, Any]]) -> None:
        self._patch("insert", tuples)

    def delete(self, tuples: Iterable[dict[str, Any]]) -> None:
        self._patch("delete", tuples)

    def _patch(self, action: str, tuples: Iterable[dict[str, Any]]) -> None:
        batch = [{"action": action, "relation_tuple": t} for t in tuples]
        for i in range(0, len(batch), BATCH):
            status, body = self._request(
                "PATCH", f"{self._write()}/admin/relation-tuples", batch[i : i + BATCH]
            )
            if status not in (200, 201, 204):
                raise ToolOutputError(f"Keto rejected tuple {action}: HTTP {status}: {body[:300]!r}")

    def list_tuples(self, namespace: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        token = ""
        while True:
            q = urllib.parse.urlencode({"namespace": namespace, "page_size": 1000, "page_token": token})
            status, body = self._request("GET", f"{self.read_url}/relation-tuples?{q}")
            d = as_object(json.loads(body or b"null")) if status == 200 else None
            items = None if d is None else d.get("relation_tuples", [])  # Keto omits empty lists
            if d is None or not isinstance(items, list):
                raise ToolOutputError(
                    f"Keto list {namespace}: unexpected response HTTP {status}: {body[:300]!r}"
                )
            out.extend(o for o in (as_object(x) for x in cast("list[object]", items)) if o is not None)
            token = str(d.get("next_page_token") or "")
            if not token:
                return out


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def serve(keto: Path, config_yml: str, opl: str, namespaces: Iterable[str]) -> Generator[KetoClient]:
    """Run `keto serve` on loopback ports with the given config and OPL.

    The config's `serve` section is replaced. Refuses (ToolchainError) if
    the server is not ready, or if any expected namespace did not load.
    """
    with tempfile.TemporaryDirectory(prefix="authztools-keto-") as d:
        rp, wp = _free_port(), _free_port()
        (Path(d) / "namespaces.keto.ts").write_text(opl)
        cfg = yaml.safe_load(config_yml)
        if not isinstance(cfg, dict):
            raise ToolchainError("keto config is not a YAML mapping")
        cfg = cast("dict[str, Any]", cfg)
        cfg["serve"] = {"read": {"host": "127.0.0.1", "port": rp}, "write": {"host": "127.0.0.1", "port": wp}}
        (Path(d) / "keto.yml").write_text(yaml.safe_dump(cfg, sort_keys=False))
        log = Path(d) / "serve.log"
        proc = start_process(
            [str(keto), "serve", "-c", "keto.yml", "--sqa-opt-out"], cwd=d, log_path=str(log)
        )
        client = KetoClient(f"http://127.0.0.1:{rp}", f"http://127.0.0.1:{wp}")
        try:
            deadline = time.monotonic() + READY_TIMEOUT
            while not client.ready():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise ToolchainError("keto serve did not become ready:\n" + log.read_text()[-2000:])
                time.sleep(0.1)
            missing = set(namespaces) - client.namespaces()
            if missing:
                raise ToolchainError(
                    f"Keto did not load namespaces {sorted(missing)} (OPL parse error?):\n"
                    + log.read_text()[-2000:]
                )
            yield client
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
                proc.wait()
