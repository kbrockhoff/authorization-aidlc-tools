"""rego2smt: a minimal Rego -> Z3 encoder for the spike's analyzable subset.

Input: the JSON AST from `opa parse --format json` for each policy file, plus
the JSON data document. Output: Z3 formulas for the success of rules and
functions over a *symbolic* `input` (every field is a free variable).

Semantics modelled (Rego v1, as documented and as observed on OPA 1.23.2):
  * Dynamic JSON values: every value carries a definedness flag and a type tag
    (null < boolean < number < string < array < object, Rego's sort order) and
    one payload per type (Bool, Real, String, string-set).
  * Undefined propagates through refs and builtins; a body expression succeeds
    iff its value is defined and not `false`; `not e` succeeds iff e fails.
  * Boolean rules: OR of clause bodies; `default r := false` makes r defined.
  * Functions: inlined per call (Rego forbids recursion); `_` args ignored.
  * Builtins: ==, !=, <, <=, >, >= (with cross-type ordering), `in`
    (internal.member_2), is_number, object.get (scalar default only).
  * Constant rules (rank, refund_cap, read_actions) and `data` refs become
    concrete values; constant-object lookup with a symbolic key becomes an
    if-then-else chain (undefined when the key is absent).
  * `some x in <input array>` binds x to ONE arbitrary symbolic element. That
    is sound for "for every element, the body is false" properties only.

Not modelled (rejected with Unsupported): `with`, `else`, comprehensions,
`every`, local assignment, iteration in decision rules, dynamic-key lookup into
input objects (input.row[col]), ordering of symbolic strings, aggregates of
symbolic arrays/objects, any other builtin. Symbolic arrays are modelled as
sets of strings (order and non-string elements are not modelled).
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import z3

NULL, BOOL, NUM, STR, ARR, OBJ = range(6)
TYPE_NAMES = ["null", "boolean", "number", "string", "array", "object"]


def is_bool(t, v) -> bool:
    return isinstance(t, dict) and t.get("type") == "boolean" and t.get("value") is v


class Unsupported(Exception):
    """A construct outside the encodable subset."""


@dataclass
class V:
    """A symbolic Rego value."""
    d: Any                     # defined (z3 Bool)
    ty: Any                    # type tag (z3 Int)
    b: Any = None              # boolean payload
    n: Any = None              # number payload (Real)
    s: Any = None              # string payload
    member: Callable | None = None   # string -> z3 Bool (array payload)
    fields: Callable | None = None   # key(str) -> V (object payload)
    const: Any = None          # python value when fully concrete
    const_items: list | None = None  # constant collection elements (V)
    node: Any = None           # SymNode when symbolic

    def ok(self):
        """Success of using this value as a body expression."""
        if self.b is None:
            return z3.And(self.d, self.ty != BOOL) if self.ty is not None else self.d
        return z3.And(self.d, z3.Not(z3.And(self.ty == BOOL, z3.Not(self.b))))


TRUE, FALSE = z3.BoolVal(True), z3.BoolVal(False)
UNDEF = V(d=FALSE, ty=z3.IntVal(NULL), b=FALSE, n=z3.RealVal(0), s=z3.StringVal(""))


def bool_v(cond, defined=TRUE) -> V:
    return V(d=defined, ty=z3.IntVal(BOOL), b=cond, n=z3.RealVal(0), s=z3.StringVal(""))


def const(x) -> V:
    """Python JSON value -> concrete V."""
    base = dict(d=TRUE, b=FALSE, n=z3.RealVal(0), s=z3.StringVal(""), const=x)
    if x is None:
        return V(ty=z3.IntVal(NULL), **base)
    if isinstance(x, bool):
        base["b"] = z3.BoolVal(x)
        return V(ty=z3.IntVal(BOOL), **base)
    if isinstance(x, (int, float)):
        base["n"] = z3.RealVal(str(x))
        return V(ty=z3.IntVal(NUM), **base)
    if isinstance(x, str):
        base["s"] = z3.StringVal(x)
        return V(ty=z3.IntVal(STR), **base)
    if isinstance(x, (list, set, frozenset)):
        items = [const(e) for e in x]
        return V(ty=z3.IntVal(ARR), const_items=items, **base)
    if isinstance(x, dict):
        vals = {k: const(v) for k, v in x.items()}
        return V(ty=z3.IntVal(OBJ), fields=lambda k, vals=vals: vals.get(k, UNDEF),
                 const_items=list(vals.values()), **base)
    raise Unsupported(f"constant {x!r}")


def obj_v(fields: dict[str, V]) -> V:
    """An object literal whose field values may be symbolic."""
    return V(d=z3.And(*[f.d for f in fields.values()]) if fields else TRUE, ty=z3.IntVal(OBJ),
             b=FALSE, n=z3.RealVal(0), s=z3.StringVal(""),
             fields=lambda k: fields.get(k, UNDEF), const_items=list(fields.values()))


def ite_v(c, a: V, b: V) -> V:
    """Merge two values. Only scalar payloads are kept: if the result is an
    array/object, later indexing of it is undefined (approximation; the
    subset uses ite only for scalar lookups such as rank[...] and object.get
    of `pii`)."""
    return V(d=z3.If(c, a.d, b.d), ty=z3.If(c, a.ty, b.ty), b=z3.If(c, a.b, b.b),
             n=z3.If(c, a.n, b.n), s=z3.If(c, a.s, b.s))


class SymNode:
    """A symbolic JSON value at `path` (fields are created lazily)."""

    def __init__(self, ctx: "Context", path: str, parent: "SymNode | None"):
        self.ctx, self.path, self.parent = ctx, path, parent
        z = ctx.prefix + path
        self.dv = z3.Bool(f"{z}#def")
        self.tyv = z3.Int(f"{z}#ty")
        self.bv = z3.Bool(f"{z}#b")
        self.nv = z3.Real(f"{z}#n")
        self.sv = z3.String(f"{z}#s")
        self.setv = z3.Array(f"{z}#set", z3.StringSort(), z3.BoolSort())
        self.children: dict[str, SymNode] = {}
        ctx.constraints.append(z3.And(self.tyv >= 0, self.tyv <= OBJ))
        if parent is not None:  # a defined field implies a defined object parent
            ctx.constraints.append(z3.Implies(self.dv, z3.And(parent.dv, parent.tyv == OBJ)))
        ctx.nodes[path] = self
        ctx.apply_schema(self)

    def child(self, key: str) -> "SymNode":
        if key not in self.children:
            self.children[key] = SymNode(self.ctx, f"{self.path}.{key}", self)
        return self.children[key]

    def value(self) -> V:
        return V(d=self.dv, ty=self.tyv, b=self.bv, n=self.nv, s=self.sv,
                 member=lambda x: z3.Select(self.setv, x),
                 fields=lambda k: self.child(k).value(), node=self)


@dataclass
class Rule:
    package: str
    name: str
    clauses: list = field(default_factory=list)
    default: Any = None
    is_function: bool = False
    imports: dict = field(default_factory=dict)


class Program:
    """All parsed modules plus the data document."""

    def __init__(self, policy_dir: Path, data: dict, opa: Path):
        self.rules: dict[tuple[str, str], Rule] = {}
        self.data = data
        for f in sorted(Path(policy_dir).glob("*.rego")):
            if f.name.endswith("_test.rego"):
                continue
            ast = json.loads(subprocess.run([str(opa), "parse", "--format", "json", "--json-include", "locations", str(f)],
                                            check=True, capture_output=True, text=True).stdout)
            pkg = ".".join(t["value"] for t in ast["package"]["path"][1:])
            imports = {}
            for imp in ast.get("imports", []):
                path = [t["value"] for t in imp["path"]["value"]]
                alias = imp.get("alias") or path[-1]
                imports[alias] = ".".join(path[1:])
            for r in ast.get("rules", []):
                head = r["head"]
                name = ".".join(str(t["value"]) for t in head["ref"])
                rule = self.rules.setdefault((pkg, name), Rule(pkg, name, imports=imports))
                if r.get("else"):
                    raise Unsupported(f"{f.name}: else in {name}")
                if r.get("default"):
                    rule.default = head["value"]
                    continue
                if "args" in head:
                    rule.is_function = True
                rule.clauses.append(r)


class Context:
    """One encoding session. `mode` = 'schema' (inputs satisfy the JSON
    schema: required fields defined, types/enums fixed) or 'untyped' (any JSON)."""

    def __init__(self, prog: Program, mode: str = "schema", schema: dict | None = None, prefix: str = ""):
        """`prefix` namespaces the Z3 variables. Two contexts with the same
        prefix share their input variables (used for policy diffs)."""
        self.prog, self.mode, self.schema, self.prefix = prog, mode, schema or {}, prefix
        self.constraints: list = []
        self.nodes: dict[str, SymNode] = {}
        self.input = SymNode(self, "input", None)
        self.constraints.append(z3.And(self.input.dv, self.input.tyv == OBJ))
        self.cache: dict = {}
        self.fresh = 0

    # ----------------------------------------------------------- schema
    def apply_schema(self, node: SymNode):
        if self.mode != "schema":
            return
        spec = self.schema.get(node.path) or self.schema.get(_star(node.path))
        if not spec:
            return
        c = []
        if spec.get("required"):
            c.append(node.dv)
        t = spec.get("type")
        if t:
            c.append(z3.Implies(node.dv, node.tyv == {"null": NULL, "boolean": BOOL, "number": NUM,
                                                       "string": STR, "array": ARR, "object": OBJ}[t]))
        if spec.get("enum"):
            c.append(z3.Implies(node.dv, z3.Or(*[node.sv == z3.StringVal(e) for e in spec["enum"]])))
        if spec.get("items_enum") and self.schema.get("_use_quantifiers"):  # off: keeps queries quantifier-free
            x = z3.String(f"{self.prefix}{node.path}#q")
            c.append(z3.ForAll([x], z3.Implies(z3.Select(node.setv, x),
                                               z3.Or(*[x == z3.StringVal(e) for e in spec["items_enum"]]))))
        self.constraints.extend(c)

    def sym(self, name: str) -> SymNode:
        """A fresh symbolic root value (e.g. an arbitrary column record)."""
        return SymNode(self, name, None)

    # ----------------------------------------------------------- rules
    def rule_value(self, pkg: str, name: str) -> V:
        key = (pkg, name)
        if key in self.cache:
            return self.cache[key]
        rule = self.prog.rules.get(key)
        if rule is None:
            raise Unsupported(f"unknown rule {pkg}.{name}")
        if rule.is_function:
            raise Unsupported(f"{name} is a function")
        heads = [c["head"] for c in rule.clauses]
        # constant rule: `x := <term>` with an empty (generated) body
        if len(rule.clauses) == 1 and rule.clauses[0]["body"][0].get("generated") \
                and heads[0]["value"]["type"] != "boolean":
            v = self.term(heads[0]["value"], {}, rule)
            self.cache[key] = v
            return v
        if any(h.get("key") for h in heads):
            raise Unsupported(f"partial set rule {name} (use partial_set_condition)")
        if any(not is_bool(h["value"], True) for h in heads):
            raise Unsupported(f"non-boolean complete rule {name}")
        succ = z3.Or(*[self.body(c["body"], {}, rule) for c in rule.clauses]) if rule.clauses else FALSE
        if rule.default is not None:
            if not is_bool(rule.default, False):
                raise Unsupported(f"default {name} is not false")
            v = bool_v(succ)
        else:
            v = bool_v(TRUE, defined=succ)
        self.cache[key] = v
        return v

    def call(self, pkg: str, name: str, args: list[V]) -> V:
        rule = self.prog.rules.get((pkg, name))
        if rule is None or not rule.is_function:
            raise Unsupported(f"unknown function {pkg}.{name}")
        heads = [c["head"] for c in rule.clauses]
        if all(is_bool(h["value"], True) for h in heads):
            succs = []
            for c in rule.clauses:
                env = {}
                for p, a in zip(c["head"]["args"], args):
                    if p["type"] != "var":
                        raise Unsupported("non-variable function parameter")
                    if not p["value"].startswith("$"):
                        env[p["value"]] = a
                succs.append(self.body(c["body"], env, rule))
            # Rego: a call with an undefined argument is itself undefined
            return bool_v(TRUE, defined=z3.And(*[a.d for a in args], z3.Or(*succs)))
        if len(rule.clauses) == 1:  # single-clause value function, e.g. column_resource
            c = rule.clauses[0]
            env = {p["value"]: a for p, a in zip(c["head"]["args"], args)}
            if not c["body"][0].get("generated"):
                raise Unsupported(f"value function {name} with a body")
            return self.term(c["head"]["value"], env, rule)
        raise Unsupported(f"multi-clause value function {name}")

    def clause_conditions(self, pkg: str, name: str, args: list | None = None):
        """[(line, success)] for each clause of a boolean rule/function."""
        rule = self.prog.rules[(pkg, name)]
        out = []
        for c in rule.clauses:
            env = {}
            for p, a in zip(c["head"].get("args", []), args or []):
                if not p["value"].startswith("$"):
                    env[p["value"]] = a
            succ = self.body(c["body"], env, rule)
            if args:
                succ = z3.And(*[a.d for a in args], succ)
            out.append((f"{Path(c['location']['file']).name}:{c['location']['row']}", succ))
        return out

    def partial_set_condition(self, pkg: str, name: str):
        """For `name contains <key> if { some x in <input array>; ... }`:
        returns (element node, key V, success) for ONE arbitrary element."""
        rule = self.prog.rules[(pkg, name)]
        if len(rule.clauses) != 1:
            raise Unsupported("multi-clause partial set")
        c = rule.clauses[0]
        env: dict = {}
        succ = self.body(c["body"], env, rule, allow_some=True)
        return env, self.term(c["head"]["key"], env, rule), succ

    # ----------------------------------------------------------- bodies
    def body(self, exprs: list, env: dict, rule: Rule, allow_some: bool = False):
        parts = []
        for e in exprs:
            if e.get("with"):
                raise Unsupported("with")
            t = e["terms"]
            if isinstance(t, dict) and t.get("type") == "boolean" and t["value"] is True:
                parts.append(TRUE)
                continue
            if isinstance(t, dict) and "symbols" in t or "symbols" in e:
                if not allow_some:
                    raise Unsupported("iteration (some) in a decision rule")
                parts.append(self.some_decl(e, env, rule))
                continue
            if isinstance(t, list):
                succ = self.call_expr(t, env, rule).ok()
            else:
                succ = self.term(t, env, rule).ok()
            parts.append(z3.Not(succ) if e.get("negated") else succ)
        return z3.And(*parts) if parts else TRUE

    def some_decl(self, e: dict, env: dict, rule: Rule):
        # `some c in coll` parses as symbols: [call(internal.member_2, var, coll)]
        syms = e["terms"]["symbols"] if isinstance(e["terms"], dict) else e["symbols"]
        if len(syms) != 1 or syms[0]["type"] != "call":
            raise Unsupported("some form")
        _, var, coll = syms[0]["value"]
        cv = self.term(coll, env, rule)
        if cv.node is None:
            raise Unsupported("some over a non-input collection")
        elem = SymNode(self, f"{cv.node.path}[e{self.fresh}]", None)
        self.fresh += 1
        env[var["value"]] = elem.value()
        # the arbitrary element exists only when the collection is a defined array
        return z3.And(cv.d, cv.ty == ARR, elem.dv)

    def call_expr(self, terms: list, env: dict, rule: Rule) -> V:
        op = terms[0]
        name = ".".join(str(x["value"]) for x in op["value"])
        args = terms[1:]
        builtins = {"equal", "neq", "lt", "lte", "gt", "gte", "internal.member_2", "is_number", "object.get"}
        if name in builtins:
            vals = [self.term(a, env, rule) for a in args]
            return self.builtin(name, vals)
        pkg, fname = self.resolve_name(op["value"], rule)
        return self.call(pkg, fname, [self.term(a, env, rule) for a in args])

    def resolve_name(self, ref: list, rule: Rule) -> tuple[str, str]:
        parts = [str(x["value"]) for x in ref]
        if parts[0] == "data":
            return ".".join(parts[1:-1]), parts[-1]
        if parts[0] in rule.imports and len(parts) == 2:
            return rule.imports[parts[0]], parts[1]
        if len(parts) == 1:
            return rule.package, parts[0]
        raise Unsupported(f"cannot resolve {'.'.join(parts)}")

    # ----------------------------------------------------------- terms
    def term(self, t: dict, env: dict, rule: Rule) -> V:
        ty = t["type"]
        if ty in ("string", "number", "boolean", "null"):
            return const(t["value"])
        if ty == "set" or ty == "array":
            items = [self.term(x, env, rule) for x in t["value"]]
            if all(i.const is not None for i in items):
                return const([i.const for i in items])
            raise Unsupported("non-constant collection literal")
        if ty == "object":
            fields = {k["value"]: self.term(v, env, rule) for k, v in t["value"]}
            if all(f.const is not None for f in fields.values()):
                return const({k: f.const for k, f in fields.items()})
            return obj_v(fields)
        if ty == "var":
            return self.ref([t], env, rule)
        if ty == "ref":
            return self.ref(t["value"], env, rule)
        if ty == "call":
            return self.call_expr(t["value"], env, rule)
        raise Unsupported(f"term type {ty}")

    def ref(self, parts: list, env: dict, rule: Rule) -> V:
        head = parts[0]["value"]
        rest = parts[1:]
        if head in env:
            v = env[head]
        elif head == "input":
            v = self.input.value()
        elif head == "data":
            # rule in another package, or the data document
            names = [p["value"] for p in rest if p["type"] == "string"]
            for i in range(len(names), 0, -1):
                pkg, nm = ".".join(names[:i - 1]), names[i - 1]
                if (pkg, nm) in self.prog.rules:
                    v, rest = self.rule_value(pkg, nm), rest[i:]
                    break
            else:
                v = const(self.prog.data)
        elif head in rule.imports:
            pkg = rule.imports[head]
            if not rest or rest[0]["type"] != "string":
                raise Unsupported("bare import ref")
            v, rest = self.rule_value(pkg, rest[0]["value"]), rest[1:]
        elif (rule.package, head) in self.prog.rules:
            v = self.rule_value(rule.package, head)
        else:
            raise Unsupported(f"unbound var {head}")
        for p in rest:
            v = self.index(v, self.term(p, env, rule) if p["type"] != "string" else const(p["value"]))
        return v

    def index(self, v: V, key: V) -> V:
        if v.fields is None:
            # indexing a scalar / array is undefined in our subset
            return UNDEF
        if key.const is not None:
            if not isinstance(key.const, str):
                raise Unsupported("non-string key")
            child = v.fields(key.const)
            if v.node is not None:  # symbolic object: field defined only if parent is an object
                return child
            return V(d=z3.And(v.d, child.d), ty=child.ty, b=child.b, n=child.n, s=child.s,
                     member=child.member, fields=child.fields, const=child.const,
                     const_items=child.const_items, node=child.node)
        if v.const is not None and isinstance(v.const, dict):  # constant object, symbolic key
            out = UNDEF
            for k in v.const:
                out = ite_v(z3.And(key.d, key.ty == STR, key.s == z3.StringVal(k)), v.fields(k), out)
            return out
        raise Unsupported("symbolic-key lookup into a symbolic object")

    # ----------------------------------------------------------- builtins
    def builtin(self, name: str, a: list[V]) -> V:
        if name == "is_number":
            return bool_v(a[0].ty == NUM, defined=a[0].d)
        if name == "object.get":
            obj, key, dflt = a
            if key.const is None:
                raise Unsupported("object.get with symbolic key")
            fv = self.index(obj, key)
            return ite_v(fv.d, fv, dflt)
        if name == "internal.member_2":
            x, coll = a
            return bool_v(self.member(x, coll), defined=z3.And(x.d, coll.d))
        if name in ("equal", "neq"):
            eq = self.eq(a[0], a[1])
            return bool_v(eq if name == "equal" else z3.Not(eq), defined=z3.And(a[0].d, a[1].d))
        if name in ("lt", "lte", "gt", "gte"):
            x, y = (a[0], a[1]) if name in ("lt", "lte") else (a[1], a[0])
            strict = name in ("lt", "gt")
            return bool_v(self.cmp(x, y, strict), defined=z3.And(x.d, y.d))
        raise Unsupported(f"builtin {name}")

    def eq(self, x: V, y: V):
        if x.const is not None and y.const is not None:
            return z3.BoolVal(x.const == y.const and type(x.const) is type(y.const))
        for p, q in ((x, y), (y, x)):
            if q.const is not None and isinstance(q.const, (list, dict)):
                raise Unsupported("equality with an aggregate")
        # The encoding below is exact for scalars only. If both operands can be
        # aggregates of the same type (e.g. input.a == input.a with array-typed
        # a), refuse rather than encode them as unequal: that silent
        # under-approximation could drop a permit and yield a false proof.
        s = z3.Solver()
        s.add(*self.constraints, x.d, y.d, x.ty == y.ty, x.ty >= ARR)
        if s.check() != z3.unsat:
            raise Unsupported("equality between symbolic aggregates")
        same = {BOOL: x.b == y.b, NUM: x.n == y.n, STR: x.s == y.s, NULL: TRUE}
        return z3.And(x.ty == y.ty, z3.Or(*[z3.And(x.ty == k, c) for k, c in same.items()]),
                      x.ty <= STR)  # same-type aggregates excluded by the check above

    def cmp(self, x: V, y: V, strict: bool):
        lt = {BOOL: z3.And(z3.Not(x.b), y.b), NUM: x.n < y.n, STR: z3.StrLT(x.s, y.s) if hasattr(z3, "StrLT") else x.s < y.s}
        le = {BOOL: z3.Or(z3.Not(x.b), y.b), NUM: x.n <= y.n, STR: x.s <= y.s, NULL: TRUE}
        table = lt if strict else le
        same = z3.Or(*[z3.And(x.ty == k, c) for k, c in table.items()])
        if not strict:
            same = z3.Or(same, z3.And(x.ty == NULL))
        aggregate = z3.Or(x.ty >= ARR, y.ty >= ARR)
        # cross-type comparison follows Rego's sort order; same-type aggregates are
        # out of the subset and treated as unknown (fresh variable = over-approx)
        self.fresh += 1
        unknown = z3.Bool(f"{self.prefix}cmp_aggregate#{self.fresh}")
        return z3.If(x.ty != y.ty, x.ty < y.ty, z3.If(aggregate, unknown, same))

    def member(self, x: V, coll: V):
        if coll.const_items is not None and coll.node is None:
            if coll.ty is not None and coll.const is not None and isinstance(coll.const, dict):
                items = coll.const_items  # `in` over an object checks values
            else:
                items = coll.const_items
            return z3.Or(*[self.eq(x, i) for i in items]) if items else FALSE
        if coll.node is not None:
            # The set payload holds the string elements of an array, or the
            # string VALUES of an object (`in` over an object checks values).
            # Non-string elements are not modelled (approximation).
            return z3.And(z3.Or(coll.ty == ARR, coll.ty == OBJ), x.ty == STR, coll.member(x.s))
        raise Unsupported("membership in this collection")

    # ----------------------------------------------------------- models
    def model_to_json(self, m: z3.ModelRef, root: str = "input", hints: dict | None = None):
        """Rebuild a concrete JSON document for `root` from a model."""
        node = self.nodes[root]
        return _node_json(node, m, hints or {})


def _star(path: str) -> str:
    import re
    return re.sub(r"\[e\d+\]", "[*]", path)


def _node_json(node: SymNode, m, hints):
    if not z3.is_true(m.eval(node.dv, model_completion=True)):
        return _MISSING
    ty = m.eval(node.tyv, model_completion=True).as_long()
    if ty == OBJ:
        out = {}
        for k, ch in node.children.items():
            v = _node_json(ch, m, hints)
            if v is not _MISSING:
                out[k] = v
        return out
    if ty == NULL:
        return None
    if ty == BOOL:
        return z3.is_true(m.eval(node.bv, model_completion=True))
    if ty == NUM:
        r = m.eval(node.nv, model_completion=True)
        f = r.numerator_as_long() / r.denominator_as_long()
        return int(f) if f == int(f) else f
    if ty == STR:
        return m.eval(node.sv, model_completion=True).as_string()
    if ty == ARR:
        # members: every string the model makes true among the strings the
        # policy compares against (hints) plus explicit array entries
        cands = set(hints.get("strings", []))
        arr = m.eval(node.setv, model_completion=True)
        try:
            for k, v in _array_entries(arr):
                cands.add(k)
        except Exception:
            pass
        return sorted(c for c in cands if z3.is_true(m.eval(z3.Select(node.setv, z3.StringVal(c)), model_completion=True)))
    return _MISSING


def _array_entries(arr):
    out = []
    while z3.is_store(arr):
        out.append((arr.arg(1).as_string(), z3.is_true(arr.arg(2))))
        arr = arr.arg(0)
    return out


class _Missing:
    def __repr__(self):
        return "<missing>"


_MISSING = _Missing()


def schema_paths(schema: dict, root: str = "input") -> dict:
    """Flatten a JSON schema into {path: {required, type, enum, items_enum}}."""
    out: dict[str, dict] = {}
    defs = schema.get("definitions", {})

    def walk(s, path, required):
        if "$ref" in s:
            s = defs[s["$ref"].split("/")[-1]]
        spec = {"required": required, "type": s.get("type"), "enum": s.get("enum")}
        if s.get("type") == "array" and isinstance(s.get("items"), dict):
            spec["items_enum"] = s["items"].get("enum")
            if s["items"].get("type") == "object":
                walk(s["items"], path + "[*]", True)
        out[path] = spec
        for k, sub in s.get("properties", {}).items():
            walk(sub, f"{path}.{k}", k in s.get("required", []))
    walk(schema, root, True)
    return out
