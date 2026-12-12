"""Translate a Cerbos PlanResources filter AST into a SQL row-filter
expression (the Lake Formation data cells filter RowFilter.FilterExpression).
Only the fragment the scenario needs is accepted; anything else raises
Untranslatable so the caller fails closed."""


class Untranslatable(Exception):
    pass


def _col(e):
    v = e.get("variable")
    if v and v.startswith("request.resource.attr."):
        return v[len("request.resource.attr."):]
    raise Untranslatable(f"not a column reference: {e}")


def _lit(e):
    if "value" not in e:
        raise Untranslatable(f"not a literal: {e}")
    return e["value"]


def _sql_lit(v):
    if isinstance(v, str):
        return "'" + v.replace("'", "''") + "'"
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, (int, float)):
        return repr(v)
    raise Untranslatable(f"literal type {type(v)}")


def to_sql(e):
    if "expression" not in e:
        raise Untranslatable(f"bare operand: {e}")
    op, args = e["expression"]["operator"], e["expression"].get("operands", [])
    if op == "in":
        vals = _lit(args[1])
        if not isinstance(vals, list) or not vals:
            raise Untranslatable("in: non-list or empty")
        return f"{_col(args[0])} IN ({', '.join(_sql_lit(v) for v in vals)})"
    if op in ("eq", "ne", "lt", "le", "gt", "ge"):
        sym = {"eq": "=", "ne": "<>", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}[op]
        return f"{_col(args[0])} {sym} {_sql_lit(_lit(args[1]))}"
    if op in ("and", "or"):
        return "(" + f" {op.upper()} ".join(to_sql(a) for a in args) + ")"
    if op == "not":
        return f"NOT ({to_sql(args[0])})"
    raise Untranslatable(f"operator {op}")


def plan_to_filter(plan):
    """Returns (kind, sql) with kind in ALWAYS_ALLOWED | ALWAYS_DENIED | CONDITIONAL."""
    f = plan["filter"]
    k = f["kind"].replace("KIND_", "")
    if k == "CONDITIONAL":
        return k, to_sql(f["condition"])
    return k, None


def canonical(sql):
    """Canonical (column, frozenset(values)) for `col IN (...)` / `col = 'v'`
    filters, used to compare row filters semantically. None stays None."""
    if sql is None:
        return None
    s = sql.strip()
    if " IN (" in s:
        col, rest = s.split(" IN (", 1)
        vals = [v.strip().strip("'") for v in rest.rstrip(")").split(",")]
        return (col.strip(), frozenset(vals))
    if " = " in s:
        col, v = s.split(" = ", 1)
        return (col.strip(), frozenset([v.strip().strip("'")]))
    return ("<raw>", s)
