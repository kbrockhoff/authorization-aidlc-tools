"""Empirical probe of Cerbos semantics the encoding relies on.
strict_order: with engine.strictEvaluation=true the decision depends on
the ORDER of the principal's roles (an erroring rule for an earlier role
aborts with DENY before a later role's clean ALLOW is reached)."""
import os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
from pdp import PDP

d = os.path.join(HERE, "probes", "strict_order")
out = []
for strict in (True, False):
    with PDP(policy_dir=d, strict=strict) as pdp:
        for roles in (["a", "b"], ["b", "a"]):
            e, _ = pdp.check({"id": "u", "roles": roles, "attr": {}}, {"kind": "doc", "id": "d", "attr": {"x": "str"}}, ["view"])
            out.append({"strictEvaluation": strict, "roles": roles, "effect": e["view"]})
            print(out[-1])
