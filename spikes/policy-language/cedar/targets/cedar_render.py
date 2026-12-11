"""Minimal renderer: Cedar JSON policy AST (cedar translate-policy) -> Cedar
text, for the node kinds this spike's policies use, plus three synthetic
node kinds used by the translators: {"getTag": name}, {"hasTag": name},
{"like": [expr, pattern]}.
"""
import json

BIN = {"&&": "&&", "||": "||", "==": "==", "!=": "!=", "<": "<", "<=": "<=", ">": ">", ">=": ">="}


def lit(v, ns=""):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, dict) and "__entity" in v:
        return f'{ns}{v["__entity"]["type"]}::{json.dumps(v["__entity"]["id"])}'
    raise ValueError(f"literal {v!r}")


def expr(n, ns=""):
    if not isinstance(n, dict) or len(n) != 1:
        raise ValueError(f"node {n!r}")
    (k, v), = n.items()
    if k == "Value":
        return lit(v, ns)
    if k == "Var":
        return v
    if k == "getTag":
        return f'principal.getTag({json.dumps(v)})'
    if k == "hasTag":
        return f'principal.hasTag({json.dumps(v)})'
    if k == "like":
        return f'({expr(v[0], ns)} like {json.dumps(v[1])})'
    if k == "ite":
        return f"(if {expr(v[0], ns)} then {expr(v[1], ns)} else {expr(v[2], ns)})"
    if k == "raw":
        return v
    if k in BIN:
        return f"({expr(v['left'], ns)} {BIN[k]} {expr(v['right'], ns)})"
    if k == "!":
        return f"!({expr(v['arg'], ns)})"
    if k == ".":
        return f"{expr(v['left'], ns)}.{v['attr']}"
    if k == "has":
        return f"({expr(v['left'], ns)} has {v['attr']})"
    if k == "contains":
        return f"{expr(v['left'], ns)}.contains({expr(v['right'], ns)})"
    if k == "Set":
        return "[" + ", ".join(expr(x, ns) for x in v) + "]"
    if k == "isEmpty":
        return f"{expr(v['arg'], ns)}.isEmpty()"
    if k == "decimal":
        return f"decimal({expr(v[0], ns)})"
    if k in ("lessThan", "lessThanOrEqual", "greaterThan", "greaterThanOrEqual"):
        return f"{expr(v[0], ns)}.{k}({expr(v[1], ns)})"
    raise ValueError(f"unsupported node kind {k}")


def scope(var, s, ns=""):
    op = s["op"]
    if op == "All":
        return var
    if op == "==":
        return f"{var} == {lit({'__entity': s['entity']}, ns)}"
    if op == "is":
        return f"{var} is {ns}{s['entity_type']}"
    if op == "in":
        if "entities" in s:
            return f"{var} in [" + ", ".join(lit({'__entity': e}, ns) for e in s["entities"]) + "]"
        return f"{var} in {lit({'__entity': s['entity']}, ns)}"
    raise ValueError(f"scope {s!r}")


def policy(p, ns="", principal=None, action=None, resource=None):
    ann = "".join(f'@{k}({json.dumps(v)})\n' for k, v in p.get("annotations", {}).items())
    conds = []
    for c in p.get("conditions", []):
        conds.append(f"{c['kind']} {{ {expr(c['body'], ns)} }}")
    head = ", ".join([principal or scope("principal", p["principal"], ns),
                      action or scope("action", p["action"], ns),
                      resource or scope("resource", p["resource"], ns)])
    return f"{ann}{p['effect']} ({head})" + ("\n" + "\n".join(conds) if conds else "") + ";\n"
