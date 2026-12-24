#!/usr/bin/env python3
"""Live regression probe: how AgentCore Policy converts JSON number and
integer tool arguments for Cedar (authztools-c52; first run: authztools-hl5,
spikes/platform-probes/agentcore-decimal/README.md).

The translator's rounding-safe bounds (authztools.translate.agentcore.bounds)
rely on the measured behaviour: a JSON number is parsed as a double and
rounded half to even to 4 places for the policy, the tool gets the
unrounded value, and out-of-range values fail closed. This probe re-measures
it on a live gateway and fails on any decision change.

    python tools/probes/agentcore_numbers.py run       # setup, probe, check, teardown (always)
    python tools/probes/agentcore_numbers.py setup | probe | check | teardown
    python tools/probes/agentcore_numbers.py record    # accept the last results as expected

AWS credentials come from the default chain (CI: OIDC role from the
environment secret AWS_ROLE_ARN in `development`, or `development-pr` for
pull requests). Region: $AWS_REGION, default
us-east-1. Every resource is named with $PROBE_RUN_ID (default: a timestamp)
and tagged ephemeral; state is kept in $PROBE_STATE (default
.probe-state/agentcore-numbers.json) so teardown removes exactly what setup made.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile
from functools import cache
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
EXPECTED = HERE / "agentcore_numbers.expected.json"
RESULTS = Path(os.environ.get("PROBE_RESULTS", REPO / ".probe-state" / "agentcore-numbers.results.json"))
STATE = Path(os.environ.get("PROBE_STATE", REPO / ".probe-state" / "agentcore-numbers.json"))
REGION = os.environ.get("AWS_REGION", "us-east-1")
RUN_ID = re.sub(r"[^a-z0-9]", "", os.environ.get("PROBE_RUN_ID", time.strftime("%Y%m%d%H%M%S")).lower())[:20]
PREFIX = f"azt-probe-{RUN_ID}"
# Permissions boundary for every role the probe creates (CI: azt-probe-boundary, see iam/README.md).
BOUNDARY = os.environ.get("PROBE_PERMISSIONS_BOUNDARY", "")
TAGS = {
    "project": "authorization-aidlc-tools",
    "purpose": "agentcore number-conversion probe",
    "ephemeral": "true",
}

# (policy name, tool, parameter JSON type, Cedar condition). A tool is allowed when any of its permits matches.
POLICIES = [
    ("upper", "upper", "number", 'context.input.v.lessThanOrEqual(decimal("10000.0"))'),
    ("lower", "lower", "number", 'context.input.v.greaterThan(decimal("0.0"))'),
    ("neg", "neg", "number", 'context.input.v.lessThan(decimal("0.0"))'),
    ("eqlo", "eqlo", "number", 'context.input.v == decimal("1.2345")'),
    ("eqhi", "eqhi", "number", 'context.input.v == decimal("1.2346")'),
    ("tie_up", "tieup", "number", 'context.input.v == decimal("0.0313")'),
    ("tie_up_neg", "tieup", "number", 'context.input.v == decimal("-0.0313")'),
    ("tie_even_lo", "tieeven", "number", 'context.input.v == decimal("0.0312")'),
    ("tie_even_hi", "tieeven", "number", 'context.input.v == decimal("0.0938")'),
    ("tie_even_neg", "tieeven", "number", 'context.input.v == decimal("-0.0312")'),
    # JSON integer -> Cedar Long
    ("int_upper", "intupper", "integer", "context.input.v <= 10"),
    ("int_big", "intbig", "integer", "context.input.v == 9007199254740992"),
]
TOOLS = {t: ty for _, t, ty, _ in POLICIES}

# (tool, raw JSON literal sent verbatim, what the case tells us)
CASES = [
    ("upper", "10000", "bound, integer literal"),
    ("upper", "10000.0", "bound"),
    ("upper", "10000.0001", "one unit over the 4th place"),
    ("upper", "10000.00009", "truncation would allow; rounding denies"),
    ("upper", "10000.00005", "near-tie above bound"),
    ("upper", "10000.00001", "rounds down to the bound"),
    ("upper", "10000.00004999", "largest-ish value that still rounds to the bound"),
    ("upper", "10000.000000001", "far below the 4th place"),
    ("upper", "1e4", "exponent notation"),
    ("upper", "1.00000001e4", "exponent notation, above bound"),
    ("upper", "10000.0000499999999999", "text below the tie, nearest double above it"),
    ("upper", "10000.0000500000001", "text above the tie"),
    ("upper", "922337203685477.5807", "decimal max"),
    ("upper", "922337203685478", "above decimal range"),
    ("upper", "1e300", "far above decimal range"),
    ("upper", '"5"', "string for a number parameter"),
    ("upper", "null", "null for a required number parameter"),
    ("upper", "true", "boolean for a number parameter"),
    ("lower", "0.0001", "smallest positive decimal"),
    ("lower", "0.00009", "rounds up to 0.0001"),
    ("lower", "0.00005", "near-tie"),
    ("lower", "0.0000499999999999999999", "text below the tie, nearest double above it"),
    ("lower", "0.00001", "rounds to 0"),
    ("lower", "0", "zero"),
    ("lower", "1e-5", "exponent notation"),
    ("lower", "1e-300", "underflow"),
    ("neg", "-0.0001", "smallest negative decimal"),
    ("neg", "-0.00009", "rounds to -0.0001"),
    ("neg", "-0.0000499999999999999999", "text below the tie, nearest double above it"),
    ("neg", "-0.00001", "rounds to 0"),
    ("neg", "-1e-5", "exponent notation"),
    ("eqlo", "1.2345", "exact"),
    ("eqlo", "1.23450", "trailing zero"),
    ("eqlo", "1.23454", "rounds down"),
    ("eqlo", "1.23455", "near-tie (double above): rounds up"),
    ("eqlo", "1.234549999999999999999", "text below the tie, nearest double above it"),
    ("eqlo", "1.23456", "rounds up"),
    ("eqhi", "1.2346", "exact"),
    ("eqhi", "1.23455", "near-tie (double above): rounds up"),
    ("eqhi", "1.234549999999999999999", "text below the tie, nearest double above it"),
    ("eqhi", "1.23456", "rounds up"),
    ("tieup", "0.03125", "exact binary tie (1/32): allow => half-up"),
    ("tieup", "-0.03125", "exact binary tie: allow => half away from zero"),
    ("tieup", "0.0313", "control: exact"),
    ("tieeven", "0.03125", "exact binary tie: allow => 0.0312 (half-even or toward zero)"),
    ("tieeven", "0.09375", "exact binary tie (3/32): allow => 0.0938 (half-even); deny => toward zero"),
    ("tieeven", "-0.03125", "exact binary tie: allow => -0.0312"),
    ("tieeven", "0.0938", "control: exact"),
    # JSON integer -> Long
    ("intupper", "10", "bound"),
    ("intupper", "11", "over bound"),
    ("intupper", "-9223372036854775808", "Long min"),
    ("intupper", "9223372036854775808", "above Long max"),
    ("intupper", "10.0", "integral number literal for an integer parameter"),
    ("intupper", "10.5", "fraction for an integer parameter"),
    ("intupper", "1e1", "exponent notation for an integer parameter"),
    ("intupper", '"10"', "string for an integer parameter"),
    ("intbig", "9007199254740992", "2^53, exact as a double"),
    ("intbig", "9007199254740993", "2^53 + 1: allow => parsed through a double"),
]

ECHO = """import json
def handler(event, context):
    return {"received": event, "repr": {k: repr(v) for k, v in event.items()} if isinstance(event, dict) else repr(event)}
"""
POLICY_DENIAL = "Tool Execution Denied"


def classify(code: int, res: dict[str, Any], err: dict[str, Any] | None) -> str:
    """allow: the tool ran. deny: a recognised policy denial. inconclusive:
    anything else, which is never counted as a decision."""
    if code == 200 and res and not res.get("isError"):
        return "allow"
    if (
        code == 200
        and err
        and err.get("code") == -32002
        and str(err.get("message", "")).startswith(POLICY_DENIAL)
    ):
        return "deny"
    return "inconclusive"


def compare(results: list[dict[str, Any]], expected: dict[str, str]) -> list[str]:
    """Every difference from the recorded decisions (any one fails the probe)."""
    problems: list[str] = []
    seen: set[str] = set()
    for r in results:
        key = f"{r['tool']} {r['literal']}"
        seen.add(key)
        want = expected.get(key)
        if r["outcome"] == "inconclusive":
            problems.append(f"{key}: inconclusive response (HTTP {r['http']})")
        elif want is None:
            problems.append(f"{key}: no recorded expectation (got {r['outcome']}); review and run `record`")
        elif r["outcome"] != want:
            problems.append(f"{key}: DECISION CHANGED: expected {want}, got {r['outcome']} ({r['note']})")
    problems += [f"{k}: expected case was not probed" for k in sorted(set(expected) - seen)]
    return problems


# --------------------------------------------------------------------------- AWS


@cache
def aws() -> Any:
    import boto3  # noqa: PLC0415 - only the live subcommands need AWS

    return boto3.session.Session(region_name=REGION)


def client(name: str) -> Any:
    return aws().client(name)


@cache
def account() -> str:
    return str(client("sts").get_caller_identity()["Account"])


def state() -> dict[str, Any]:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(st: dict[str, Any]) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, indent=1))


def wait(fn: Any, ok: tuple[str, ...], what: str) -> dict[str, Any]:
    for _ in range(90):
        r = fn()
        st = r.get("status")
        if st in ok:
            return r
        if st in ("FAILED", "CREATE_FAILED", "UPDATE_FAILED"):
            raise SystemExit(f"{what} -> {st}: {r.get('statusReasons')}")
        time.sleep(4)
    raise SystemExit(f"timeout waiting for {what}")


def setup() -> None:
    iam, lam, ac = client("iam"), client("lambda"), client("bedrock-agentcore-control")
    st = state() or {"run_id": RUN_ID, "prefix": PREFIX, "account": account()}
    save(st)
    prefix = st["prefix"]
    tags = [{"Key": k, "Value": v} for k, v in TAGS.items()]
    trust_lambda = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}  # fmt: skip
    trust_gw = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": st["account"]}}}]}  # fmt: skip
    boundary = {"PermissionsBoundary": f"arn:aws:iam::{st['account']}:policy/{BOUNDARY}"} if BOUNDARY else {}
    if "lambda_role" not in st:
        r = iam.create_role(
            RoleName=f"{prefix}-fn", AssumeRolePolicyDocument=json.dumps(trust_lambda), Tags=tags, **boundary
        )
        st["lambda_role"] = r["Role"]["Arn"]
        save(st)
        iam.attach_role_policy(RoleName=f"{prefix}-fn",
            PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")  # fmt: skip
    if "gw_role" not in st:
        r = iam.create_role(
            RoleName=f"{prefix}-gw", AssumeRolePolicyDocument=json.dumps(trust_gw), Tags=tags, **boundary
        )
        st["gw_role"] = r["Role"]["Arn"]
        save(st)
    time.sleep(12)  # IAM propagation
    if "fn" not in st:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("index.py", ECHO)
        r = lam.create_function(FunctionName=f"{prefix}-echo", Runtime="python3.13", Role=st["lambda_role"],
            Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags=TAGS)  # fmt: skip
        st["fn"] = r["FunctionArn"]
        save(st)
    iam.put_role_policy(RoleName=f"{prefix}-gw", PolicyName="probe", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": st["fn"]},
            {"Effect": "Allow", "Action": ["bedrock-agentcore:AuthorizeAction",
                "bedrock-agentcore:PartiallyAuthorizeActions", "bedrock-agentcore:GetPolicyEngine"],
             "Resource": "*"}]}))  # fmt: skip
    if "engine_id" not in st:
        r = ac.create_policy_engine(
            name=f"azt_probe_{st['run_id']}", description="ephemeral probe", tags=TAGS
        )
        st["engine"], st["engine_id"] = r["policyEngineArn"], r["policyEngineId"]
        save(st)
        wait(lambda: ac.get_policy_engine(policyEngineId=st["engine_id"]), ("ACTIVE",), "policy engine")
    time.sleep(8)
    if "gw_id" not in st:
        r = ac.create_gateway(name=f"{prefix}-gw", roleArn=st["gw_role"], protocolType="MCP",
            authorizerType="AWS_IAM", policyEngineConfiguration={"arn": st["engine"], "mode": "ENFORCE"},
            exceptionLevel="DEBUG", tags=TAGS)  # fmt: skip
        st["gw_id"], st["gw_arn"] = r["gatewayId"], r["gatewayArn"]
        save(st)
    g = wait(lambda: ac.get_gateway(gatewayIdentifier=st["gw_id"]), ("READY",), "gateway")
    st["gw_url"] = g["gatewayUrl"]
    save(st)
    if "target_id" not in st:
        tools = [{"name": t, "description": f"probe {t}", "inputSchema": {"type": "object",
                  "properties": {"v": {"type": ty}}, "required": ["v"]}} for t, ty in sorted(TOOLS.items())]  # fmt: skip
        r = ac.create_gateway_target(gatewayIdentifier=st["gw_id"], name="crm",
            targetConfiguration={"mcp": {"lambda": {"lambdaArn": st["fn"], "toolSchema": {"inlinePayload": tools}}}},
            credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}])  # fmt: skip
        st["target_id"] = r["targetId"]
        save(st)
    wait(
        lambda: ac.get_gateway_target(gatewayIdentifier=st["gw_id"], targetId=st["target_id"]),
        ("READY",),
        "target",
    )
    st.setdefault("policies", {})
    for name, tool, _, cond in POLICIES:
        if name in st["policies"]:
            continue
        stmt = (f'permit (principal, action == AgentCore::Action::"crm___{tool}", '
                f'resource == AgentCore::Gateway::"{st["gw_arn"]}") when {{ {cond} }};')  # fmt: skip
        r = ac.create_policy(policyEngineId=st["engine_id"], name=f"probe_{name}",
            definition={"cedar": {"statement": stmt}}, enforcementMode="ACTIVE",
            validationMode="FAIL_ON_ANY_FINDINGS")  # fmt: skip
        st["policies"][name] = r["policyId"]
        save(st)
        pid = r["policyId"]
        wait(
            lambda pid=pid: ac.get_policy(policyEngineId=st["engine_id"], policyId=pid),
            ("ACTIVE",),
            f"policy {name}",
        )
    print("setup complete; state in", STATE)


def mcp_raw(st: dict[str, Any], body: str) -> tuple[int, str]:
    from botocore.auth import SigV4Auth  # noqa: PLC0415
    from botocore.awsrequest import AWSRequest  # noqa: PLC0415

    req = AWSRequest(method="POST", url=st["gw_url"], data=body.encode(),
                     headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})  # fmt: skip
    SigV4Auth(aws().get_credentials().get_frozen_credentials(), "bedrock-agentcore", REGION).add_auth(req)
    r = urllib.request.Request(st["gw_url"], data=body.encode(), headers=dict(req.headers), method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:  # noqa: S310
            return int(resp.status), resp.read().decode()
    except urllib.error.HTTPError as e:
        return int(e.code), e.read().decode()


def probe() -> None:
    st = state()
    init = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
            "capabilities": {}, "clientInfo": {"name": "authztools-probe", "version": "0"}}}  # fmt: skip
    print("initialize:", mcp_raw(st, json.dumps(init))[0])
    results: list[dict[str, Any]] = []
    for rid, (tool, lit, note) in enumerate(CASES, start=10):
        body = ('{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"crm___%s","arguments":{"v":%s}}}'
                % (rid, tool, lit))  # fmt: skip
        code, txt = mcp_raw(st, body)
        try:
            j = json.loads(txt)
        except ValueError:
            j = {"raw": txt}
        res, err = j.get("result") or {}, j.get("error")
        outcome = classify(code, res, err)
        content = res.get("content", [{}])[0].get("text") if res.get("content") else None
        results.append({"tool": tool, "literal": lit, "note": note, "http": code, "outcome": outcome,
                        "error": err, "tool_received": content,
                        **({"raw_response": txt[:2000]} if outcome == "inconclusive" else {})})  # fmt: skip
        print(f"{tool:9} {lit:28} {outcome.upper():12} {note}")
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text(json.dumps({"run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                   "region": REGION, "results": results}, indent=1) + "\n")  # fmt: skip


def check() -> int:
    results = json.loads(RESULTS.read_text())["results"]
    expected = json.loads(EXPECTED.read_text())["decisions"]
    problems = compare(results, expected)
    for p in problems:
        print("PROBE:", p)
    print(f"{len(results)} cases, {len(problems)} problems")
    return 1 if problems else 0


def record() -> None:
    results = json.loads(RESULTS.read_text())["results"]
    if any(r["outcome"] == "inconclusive" for r in results):
        raise SystemExit("refusing to record inconclusive results")
    EXPECTED.write_text(json.dumps({
        "source": "tools/probes/agentcore_numbers.py record (review the diff before committing)",
        "region": REGION,
        "decisions": {f"{r['tool']} {r['literal']}": r["outcome"] for r in results}}, indent=1) + "\n")  # fmt: skip
    print("recorded", EXPECTED)


def wait_policies_gone(
    ac: Any,
    engine_id: str,
    policies: dict[str, str],
    timeout: float = 300.0,
    interval: float = 5.0,
    clock: Any = time.monotonic,
    sleep: Any = time.sleep,
) -> dict[str, str]:
    """Poll GetPolicy until each policy is gone. Returns {name: why} for those still present."""
    pending = dict(policies)
    deadline = clock() + timeout
    why: dict[str, str] = {}
    while pending:
        for name, pid in list(pending.items()):
            try:
                status = ac.get_policy(policyEngineId=engine_id, policyId=pid).get("status")
            except Exception as e:
                if "ResourceNotFound" in type(e).__name__ or "ResourceNotFound" in str(e):
                    del pending[name]
                    why.pop(name, None)
                    continue
                why[name] = f"GetPolicy failed: {e}"
                continue
            if status in ("DELETE_FAILED", "FAILED"):
                why[name] = f"status {status}"
                del pending[name]
                continue
            why[name] = f"status {status} after {timeout:.0f}s"
        if not pending or clock() >= deadline:
            break
        sleep(interval)
    return {n: why.get(n, "still present") for n in policies if n in pending or n in why}


def teardown() -> int:
    """Delete what the state file records. Returns 1 (state kept) if anything is left."""
    st = state()
    if not st:
        print("nothing to tear down")
        return 0
    iam, lam, ac = client("iam"), client("lambda"), client("bedrock-agentcore-control")
    failed: list[str] = []

    def attempt(what: str, fn: Any, retries: int = 1) -> bool:
        for n in range(retries):
            try:
                fn()
                print("deleted", what)
                return True
            except Exception as e:
                if any(k in str(e) for k in ("ResourceNotFound", "NoSuchEntity", "NotFoundException")):
                    print("already gone:", what)
                    return True
                print(what, e)
                if n + 1 < retries:
                    time.sleep(10)
        failed.append(what)
        return False

    policies = dict(st.get("policies") or {})
    requested = {
        name: pid
        for name, pid in policies.items()
        if attempt(
            f"policy {name}", lambda pid=pid: ac.delete_policy(policyEngineId=st["engine_id"], policyId=pid)
        )
    }
    # DeletePolicy is asynchronous: the engine can be deleted only once every policy is gone.
    left = wait_policies_gone(ac, st["engine_id"], requested) if requested else {}
    for name in requested:
        if name not in left:
            del st["policies"][name]
            save(st)
    for name, why in left.items():
        print(f"policy {name} still present: {why}")
        failed.append(f"policy {name}")
    if "target_id" in st and attempt(
        "target", lambda: ac.delete_gateway_target(gatewayIdentifier=st["gw_id"], targetId=st["target_id"])
    ):
        del st["target_id"]
        save(st)
        time.sleep(10)
    if (
        "gw_id" in st
        and "target_id" not in st
        and attempt("gateway", lambda: ac.delete_gateway(gatewayIdentifier=st["gw_id"]), 10)
    ):
        for k in ("gw_id", "gw_arn", "gw_url"):
            st.pop(k, None)
        save(st)
    if (
        "engine_id" in st
        and not st.get("policies")
        and "gw_id" not in st
        and attempt("engine", lambda: ac.delete_policy_engine(policyEngineId=st["engine_id"]), 10)
    ):
        st.pop("engine_id")
        st.pop("engine", None)
        save(st)
    if "fn" in st and attempt("function", lambda: lam.delete_function(FunctionName=st["fn"])):
        st.pop("fn")
        save(st)
        attempt(
            "log group",
            lambda: client("logs").delete_log_group(logGroupName=f"/aws/lambda/{st['prefix']}-echo"),
        )
    for key in ("gw_role", "lambda_role"):
        arn = st.get(key)
        if not arn:
            continue
        if arn.split(":")[4] != account():
            print(f"refusing to delete {arn}: not in account {account()}")
            failed.append(key)
            continue
        role = arn.rsplit("/", 1)[1]

        def drop(role: str = role) -> None:
            for p in iam.list_role_policies(RoleName=role)["PolicyNames"]:
                iam.delete_role_policy(RoleName=role, PolicyName=p)
            for p in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=role, PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=role)

        if attempt(f"role {role}", drop):
            st.pop(key)
            save(st)
    if failed:
        print(f"teardown incomplete ({', '.join(failed)}); state kept in {STATE}, re-run teardown")
        return 1
    STATE.unlink()
    return 0


def run() -> int:
    try:
        setup()
        probe()
        status = check()
    finally:
        torn = teardown()
    return status or torn


def main(argv: list[str]) -> int:
    cmds = {
        "setup": setup,
        "probe": probe,
        "check": check,
        "record": record,
        "teardown": teardown,
        "run": run,
    }
    if len(argv) != 2 or argv[1] not in cmds:
        print(__doc__)
        return 2
    rc = cmds[argv[1]]()
    return rc if isinstance(rc, int) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
