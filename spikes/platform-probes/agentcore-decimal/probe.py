#!/usr/bin/env python3
"""authztools-hl5: how does AgentCore Policy convert JSON numbers in
context.input to Cedar decimal (max 4 places)? Truncate, round, or reject?

Creates an echo Lambda, an AWS_IAM MCP gateway with one Lambda target
("crm", one tool per probe), and a policy engine attached in ENFORCE mode
with one permit per probe condition. Each case sends a raw JSON number
literal (verbatim, never via a Python float) and records whether the call
was allowed and what the Lambda received.

Usage:  AWS_PROFILE=<profile> python3 probe.py setup | probe | teardown
        (needs boto3; e.g. `uv run --with boto3 python3 probe.py setup`)
State (ids/ARNs of everything created) is kept in state.json next to this
file (git-ignored) so teardown removes exactly what setup made.
Results: results.json. See README.md.
"""
import os
import io
import json
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

PROFILE, REGION = os.environ.get("AWS_PROFILE"), os.environ.get("AWS_REGION", "us-east-1")
PREFIX = "authztools-hl5"
HERE = Path(__file__).resolve().parent
STATE = HERE / "state.json"
TAGS = {"project": "authorization-aidlc-tools", "purpose": "authztools-hl5 probe", "ephemeral": "true"}

S = boto3.session.Session(profile_name=PROFILE, region_name=REGION)
iam, lam, ac = S.client("iam"), S.client("lambda"), S.client("bedrock-agentcore-control")
ACCOUNT = S.client("sts").get_caller_identity()["Account"]

# (policy name, tool, Cedar condition on context.input.amount). A tool is
# allowed when any of its permits matches.
POLICIES = [
    ("upper", "upper", 'context.input.amount.lessThanOrEqual(decimal("10000.0"))'),
    ("lower", "lower", 'context.input.amount.greaterThan(decimal("0.0"))'),
    ("neg", "neg", 'context.input.amount.lessThan(decimal("0.0"))'),
    ("eqlo", "eqlo", 'context.input.amount == decimal("1.2345")'),
    ("eqhi", "eqhi", 'context.input.amount == decimal("1.2346")'),
    ("tie_up", "tieup", 'context.input.amount == decimal("0.0313")'),
    ("tie_up_neg", "tieup", 'context.input.amount == decimal("-0.0313")'),
    ("tie_even_lo", "tieeven", 'context.input.amount == decimal("0.0312")'),
    ("tie_even_hi", "tieeven", 'context.input.amount == decimal("0.0938")'),
    ("tie_even_neg", "tieeven", 'context.input.amount == decimal("-0.0312")'),
]
TOOLS = sorted({t for _, t, _ in POLICIES})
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
]

ECHO = '''import json
def handler(event, context):
    return {"received": event, "repr": {k: repr(v) for k, v in event.items()} if isinstance(event, dict) else repr(event)}
'''


def state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(st):
    STATE.write_text(json.dumps(st, indent=1))


def wait(fn, ok, bad=("FAILED", "CREATE_FAILED", "UPDATE_FAILED"), what=""):
    for _ in range(90):
        r = fn()
        st = r.get("status")
        if st in ok:
            return r
        if st in bad:
            raise SystemExit(f"{what} -> {st}: {r.get('statusReasons')}")
        time.sleep(4)
    raise SystemExit(f"timeout waiting for {what}")


def setup():
    st = state()
    trust_lambda = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    trust_gw = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"}, "Action": "sts:AssumeRole",
                                                         "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}}}]}
    if "lambda_role" not in st:
        r = iam.create_role(RoleName=f"{PREFIX}-echo-fn", AssumeRolePolicyDocument=json.dumps(trust_lambda),
                            Tags=[{"Key": k, "Value": v} for k, v in TAGS.items()])
        st["lambda_role"] = r["Role"]["Arn"]; save(st)  # record before anything that can fail
        iam.attach_role_policy(RoleName=f"{PREFIX}-echo-fn", PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    if "gw_role" not in st:
        r = iam.create_role(RoleName=f"{PREFIX}-gateway", AssumeRolePolicyDocument=json.dumps(trust_gw),
                            Tags=[{"Key": k, "Value": v} for k, v in TAGS.items()])
        st["gw_role"] = r["Role"]["Arn"]; save(st)
    time.sleep(12)  # IAM propagation
    if "fn" not in st:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("index.py", ECHO)
        r = lam.create_function(FunctionName=f"{PREFIX}-echo", Runtime="python3.13", Role=st["lambda_role"],
                                Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags=TAGS)
        st["fn"] = r["FunctionArn"]; save(st)
    iam.put_role_policy(RoleName=f"{PREFIX}-gateway", PolicyName="probe", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": st["fn"]},
            {"Effect": "Allow", "Action": ["bedrock-agentcore:AuthorizeAction", "bedrock-agentcore:PartiallyAuthorizeActions",
                                           "bedrock-agentcore:GetPolicyEngine"], "Resource": "*"}]}))
    if "engine" not in st:
        r = ac.create_policy_engine(name="authztools_hl5_probe", description="hl5 number-handling probe (ephemeral)", tags=TAGS)
        st["engine"] = r["policyEngineArn"]; st["engine_id"] = r["policyEngineId"]; save(st)
        wait(lambda: ac.get_policy_engine(policyEngineId=st["engine_id"]), ("ACTIVE",), what="policy engine")
    time.sleep(8)
    if "gw_id" not in st:
        r = ac.create_gateway(name=f"{PREFIX}-gw", roleArn=st["gw_role"], protocolType="MCP", authorizerType="AWS_IAM",
                              policyEngineConfiguration={"arn": st["engine"], "mode": "ENFORCE"},
                              exceptionLevel="DEBUG", tags=TAGS)
        st["gw_id"] = r["gatewayId"]; st["gw_arn"] = r["gatewayArn"]; save(st)
    g = wait(lambda: ac.get_gateway(gatewayIdentifier=st["gw_id"]), ("READY",), what="gateway")
    st["gw_url"] = g["gatewayUrl"]; save(st)
    if "target_id" not in st:
        tools = [{"name": t, "description": f"probe {t}",
                  "inputSchema": {"type": "object", "properties": {"amount": {"type": "number"}}, "required": ["amount"]}}
                 for t in TOOLS]
        r = ac.create_gateway_target(gatewayIdentifier=st["gw_id"], name="crm",
                                     targetConfiguration={"mcp": {"lambda": {"lambdaArn": st["fn"], "toolSchema": {"inlinePayload": tools}}}},
                                     credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}])
        st["target_id"] = r["targetId"]; save(st)
    wait(lambda: ac.get_gateway_target(gatewayIdentifier=st["gw_id"], targetId=st["target_id"]), ("READY",), what="target")
    st.setdefault("policies", {})
    for name, t, cond in POLICIES:
        if name in st["policies"]:
            continue
        stmt = (f'permit (principal, action == AgentCore::Action::"crm___{t}", '
                f'resource == AgentCore::Gateway::"{st["gw_arn"]}") when {{ {cond} }};')
        r = ac.create_policy(policyEngineId=st["engine_id"], name=f"probe_{name}", definition={"cedar": {"statement": stmt}},
                             enforcementMode="ACTIVE", validationMode="FAIL_ON_ANY_FINDINGS")
        st["policies"][name] = r["policyId"]; save(st)
        p = wait(lambda: ac.get_policy(policyEngineId=st["engine_id"], policyId=r["policyId"]), ("ACTIVE",), what=f"policy {name}")
        print("policy", name, p["status"], p.get("statusReasons"))
    print("setup complete; resources recorded in", STATE.name)


def mcp(st, method, params, rid):
    body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
    return mcp_raw(st, body)


def mcp_raw(st, body):
    req = AWSRequest(method="POST", url=st["gw_url"], data=body.encode(),
                     headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    SigV4Auth(S.get_credentials().get_frozen_credentials(), "bedrock-agentcore", REGION).add_auth(req)
    r = urllib.request.Request(st["gw_url"], data=body.encode(), headers=dict(req.headers), method="POST")
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


POLICY_DENIAL = "Tool Execution Denied"


def classify(code, res, err):
    """allow: the tool ran. deny: a recognised policy denial. inconclusive:
    anything else (HTTP or protocol failure, tool error), which is never
    counted as a decision."""
    if code == 200 and res and not res.get("isError"):
        return "allow"
    if code == 200 and err and err.get("code") == -32002 and str(err.get("message", "")).startswith(POLICY_DENIAL):
        return "deny"
    return "inconclusive"


def probe():
    st = state()
    print("initialize:", mcp(st, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                               "clientInfo": {"name": "hl5-probe", "version": "0"}}, 0))
    code, tl = mcp(st, "tools/list", {}, 1)
    print("tools/list:", code, [t["name"] for t in json.loads(tl).get("result", {}).get("tools", [])] if code == 200 else tl)
    results = []
    for rid, (tool, lit, note) in enumerate(CASES, start=10):
        body = ('{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"crm___%s","arguments":{"amount":%s}}}'
                % (rid, tool, lit))
        code, txt = mcp_raw(st, body)
        try:
            j = json.loads(txt)
        except ValueError:
            j = {"raw": txt}
        res = j.get("result") or {}
        err = j.get("error")
        content = res.get("content", [{}])[0].get("text") if res.get("content") else None
        outcome = classify(code, res, err)
        results.append({"tool": tool, "literal": lit, "note": note, "http": code, "outcome": outcome,
                        "allowed": outcome == "allow",
                        "policy_conditions": [c for _, t, c in POLICIES if t == tool],
                        "error": err, "isError": res.get("isError"), "lambda_received": content,
                        **({"raw_response": txt[:2000]} if outcome == "inconclusive" else {})})
        print(f"{tool:7} {lit:28} {outcome.upper():12} {note}")
    inconclusive = [r for r in results if r["outcome"] == "inconclusive"]
    (HERE / "results.json").write_text(json.dumps(
        {"run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "region": REGION, "results": results}, indent=1) + "\n")
    if inconclusive:
        raise SystemExit(f"{len(inconclusive)} inconclusive responses (not policy decisions); see results.json")


def teardown():
    """Delete what state.json records, dropping each entry once it is gone.
    If anything is left, state.json is kept and the exit status is 1, so
    teardown can be re-run."""
    st = state()
    failed = []

    def attempt(what, fn, retries=1):
        for n in range(retries):
            try:
                fn(); print("deleted", what); return True
            except Exception as e:  # noqa: BLE001 - report and keep going
                if any(k in str(e) for k in ("ResourceNotFound", "NoSuchEntity", "NotFoundException")):
                    print("already gone:", what); return True
                print(what, e)
                if n + 1 < retries:
                    time.sleep(10)
        failed.append(what)
        return False

    for t, pid in list((st.get("policies") or {}).items()):
        if attempt(f"policy {t}", lambda: ac.delete_policy(policyEngineId=st["engine_id"], policyId=pid)):
            del st["policies"][t]; save(st)
    time.sleep(5)
    if "target_id" in st and attempt("target", lambda: ac.delete_gateway_target(gatewayIdentifier=st["gw_id"], targetId=st["target_id"])):
        del st["target_id"]; save(st); time.sleep(10)
    if "gw_id" in st and "target_id" not in st and attempt("gateway", lambda: ac.delete_gateway(gatewayIdentifier=st["gw_id"]), 10):
        for k in ("gw_id", "gw_arn", "gw_url"):
            st.pop(k, None)
        save(st)
    if "engine_id" in st and not st.get("policies") and "gw_id" not in st and \
            attempt("engine", lambda: ac.delete_policy_engine(policyEngineId=st["engine_id"]), 10):
        st.pop("engine_id"); st.pop("engine", None); save(st)
    if "fn" in st and attempt("function", lambda: lam.delete_function(FunctionName=st["fn"])):
        st.pop("fn"); save(st)
        attempt("log group", lambda: S.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{PREFIX}-echo"))
    # Only roles this checkout recorded, and only in the current account.
    for key in ("gw_role", "lambda_role"):
        arn = st.get(key)
        if not arn:
            continue
        if arn.split(":")[4] != ACCOUNT:
            print(f"refusing to delete {arn}: not in account {ACCOUNT}"); failed.append(key); continue
        role = arn.rsplit("/", 1)[1]

        def drop_role(role=role):
            for p in iam.list_role_policies(RoleName=role)["PolicyNames"]:
                iam.delete_role_policy(RoleName=role, PolicyName=p)
            for p in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=role, PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=role)
        if attempt(f"role {role}", drop_role):
            st.pop(key); save(st)
    if failed:
        raise SystemExit(f"teardown incomplete ({', '.join(failed)}); state.json kept, re-run teardown")
    STATE.rename(STATE.with_suffix(".torn-down.json"))


if __name__ == "__main__":
    {"setup": setup, "probe": probe, "teardown": teardown}[sys.argv[1]]()
