"""X5: table hr.compensation_bands (grade, salary_min, salary_max) added with
NO classification. Cerbos policies do not hold the catalog, so the check is
a catalog-coverage check: every catalog object must produce a schema-valid
resource. Exhaustive over the (finite) catalog. Then: who reaches it?
 (a) the PDP as configured (schema enforcement=reject),
 (b) the Z3 model with the `required` constraint relaxed (what happens if
     schema enforcement were `warn`/`none`): prove no principal can read it,
     and show which deny rules silently stop applying."""
import json, os, sys
import z3
HERE = os.path.dirname(os.path.abspath(__file__)); SPIKE = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SPIKE, "verify"), os.path.join(SPIKE, "scripts")]
from scenario_model import CATALOG, PRINCIPALS, POLICIES, principal, table_res
from pdp import PDP
from cerbos_z3 import Model
from invariants import solve

cat = dict(CATALOG)
cat["hr.compensation_bands"] = ("hr", None, ["grade", "salary_min", "salary_max"], [], None)
out = {"coverage_gaps": [], "pdp": {}, "model_relaxed": {}}
with PDP() as pdp:
    for t, (d, c, cols, pii, rrc) in cat.items():
        attr = {"domain": d, "row_filtered": rrc is not None}
        if c is not None:
            attr["classification"] = c
        res = {"kind": "table", "id": t, "attr": attr}
        _, meta = pdp.check(principal("hr_partner"), res, ["read"])
        if meta.get("validationErrors"):
            out["coverage_gaps"].append({"resource": t, "errors": meta["validationErrors"]})
            out["pdp"][t] = {r: pdp.check(principal(r), res, ["read", "describe", "write"])[0] for r in PRINCIPALS}

m = Model(POLICIES)
m.ps.schemas["table.json"]["required"] = ["domain", "row_filtered"]  # relax: classification optional
req = m.request("table", "x5")
absent = z3.Not(req.R.attr(["classification"]).present)
r = solve(m, req, m.decide(req), [absent])
out["model_relaxed"]["any_action_allowed_when_unclassified"] = r
_, terms = m.decide(req, trace=True)
for name in ("table.yaml#P6_contractor_deny", "table.yaml#P2_public_read", "table.yaml#P1_domain_read"):
    s = z3.Solver(); s.add(*req.constraints(), absent, terms[name])
    out["model_relaxed"][f"{name} can match"] = str(s.check())
os.makedirs(os.path.join(SPIKE, "out"), exist_ok=True)
json.dump(out, open(os.path.join(SPIKE, "out", "x5_coverage.json"), "w"), indent=1, default=str)
print(json.dumps(out["coverage_gaps"], indent=1))
print("PDP decisions on gap resource:", {k: set(v2 for v2 in v.values()) for k, v in out["pdp"]["hr.compensation_bands"].items()})
print("relaxed model:", json.dumps(out["model_relaxed"], default=str))
