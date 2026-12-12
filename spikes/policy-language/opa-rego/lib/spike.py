"""Shared helpers for the OPA/Rego spike: paths, input building, OPA server."""
from __future__ import annotations

import contextlib
import json
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT.parent / "inputs"
OPA = ROOT / ".tools" / "bin" / "opa"
REGAL = ROOT / ".tools" / "bin" / "regal"
POLICY = ROOT / "policy"
CATALOG_FILE = ROOT / "data" / "catalog.json"
OUT = ROOT / "out"

CATALOG = json.loads(CATALOG_FILE.read_text())
AGENT_ID = "sales_assistant"


def expected_cases() -> dict:
    return yaml.safe_load((INPUTS / "expected-decisions.yaml").read_text())


def resource_attrs(name: str) -> dict:
    """`db.table` -> table attrs; `db.table.column` -> column attrs (inherits
    domain and classification from its table, pii from the column)."""
    tables = CATALOG["catalog"]["tables"]
    if name in tables:
        return dict(tables[name])
    tname, col = name.rsplit(".", 1)
    t = tables[tname]
    c = next(c for c in t["columns"] if c["name"] == col)
    return {"kind": "column", "database": t["database"], "domain": t["domain"],
            "classification": t["classification"], "pii": c.get("pii", False),
            "table": tname, "name": col}


def tool_attrs(name: str) -> dict:
    t = CATALOG["tools"].get(name)
    if t is not None:
        return dict(t)
    # Tool added to the server later: the gateway still reports its name and
    # server; annotations are whatever the server declares (here: none).
    return {"server": name.split(".", 1)[0], "name": name, "annotations": {}}


def data_input(case: dict) -> dict:
    return {"principal": CATALOG["principals"][case["principal"]],
            "action": case["action"], "resource": resource_attrs(case["resource"])}


def agent_input(case: dict) -> dict:
    return {"agent": {"id": AGENT_ID}, "user": CATALOG["principals"][case["on_behalf_of"]],
            "tool": tool_attrs(case["tool"]), "args": case.get("input", {})}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Opa:
    """A local `opa run -s` over a policy directory + the catalog."""

    def __init__(self, port: int):
        self.base = f"http://127.0.0.1:{port}"

    def _post(self, path: str, body: dict, accept: str = "application/json") -> dict:
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Accept": accept})
        try:
            with urllib.request.urlopen(req) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:  # surface OPA errors to callers
            return {"error": json.loads(e.read())}

    def data(self, path: str, inp: dict) -> dict:
        return self._post(f"/v1/data/{path}", {"input": inp}).get("result", {})

    def sql_filter(self, rule_path: str, inp: dict, unknowns: list[str]) -> dict:
        return self._post(f"/v1/compile/{rule_path}", {"input": inp, "unknowns": unknowns},
                          accept="application/vnd.opa.sql.postgresql+json")

    def partial(self, query: str, inp: dict, unknowns: list[str]) -> dict:
        return self._post("/v1/compile", {"query": query, "input": inp, "unknowns": unknowns})


@contextlib.contextmanager
def opa_server(policy_dir: Path = POLICY, catalog: Path = CATALOG_FILE):
    port = _free_port()
    args = [str(OPA), "run", "-s", "-a", f"127.0.0.1:{port}", "--log-level", "error",
            str(policy_dir), str(catalog)]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health")
                break
            except Exception:
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read().decode())
                time.sleep(0.05)
        yield Opa(port)
    finally:
        proc.terminate()
        proc.wait()


def normalize_sql(where: str) -> str | None:
    """OPA SQL target -> the expected-decisions notation.
    '' (no condition) -> None; 'WHERE row.region IN (E'US')' -> "region IN ('US')"."""
    if where == "":
        return None
    s = where.removeprefix("WHERE ").replace("row.", "").replace("E'", "'")
    return s
