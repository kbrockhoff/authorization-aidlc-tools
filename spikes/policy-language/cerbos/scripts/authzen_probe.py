"""W9: run all 36 cases' top-level decisions through the PDP's AuthZEN 1.0
endpoint (/access/v1/evaluation) and compare with the native API."""
import json, os, sys, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pdp import PDP, URL
from scenario_model import load_cases, principal, resolve_data_resource, tool_res


def authzen(p, r, action):
    body = {"subject": {"type": "user", "id": p["id"], "properties": {**p["attr"], "cerbos": {"roles": p["roles"]}}},
            "resource": {"type": r["kind"], "id": r["id"], "properties": r["attr"]}, "action": {"name": action}}
    req = urllib.request.Request(URL + "/access/v1/evaluation", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req).read())["decision"]


def run(policy_dir, label):
    dp, ap = load_cases()
    ok, n = 0, 0
    with PDP(policy_dir=policy_dir) as pdp:
        reqs = [(principal(c["principal"]), resolve_data_resource(c["resource"]), c["action"], c["decision"]) for c in dp]
        reqs += [(principal(c["on_behalf_of"]), tool_res(c["tool"], c.get("input") or {}), "invoke", c["decision"]) for c in ap]
        for p, r, a, exp in reqs:
            ok += authzen(p, r, a) == (exp == "allow")
            n += 1
    print(f"AuthZEN /access/v1/evaluation [{label}]: {ok}/{n} cases match expected decisions")


if __name__ == "__main__":
    import shutil
    from scenario_model import POLICIES, SPIKE
    run(None, "reference schemas (principal additionalProperties: false)")
    # The reserved subject.properties.cerbos{roles} is ALSO copied into principal.attr,
    # so a strict principal schema rejects every AuthZEN request. Relaxed copy:
    d = os.path.join(SPIKE, "out", "authzen_relaxed")
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(POLICIES, d)
    sp = os.path.join(d, "_schemas", "principal.json")
    sch = json.load(open(sp))
    sch["properties"]["cerbos"] = {"type": "object"}
    json.dump(sch, open(sp, "w"))
    run(d, "principal schema also allows a `cerbos` attribute")
