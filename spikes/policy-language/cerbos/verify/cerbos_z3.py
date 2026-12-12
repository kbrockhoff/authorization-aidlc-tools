"""Z3 encoding of Cerbos policy semantics (analyzable fragment).

Reads a Cerbos policy directory (the same files the PDP loads) and builds a
symbolic decision function  allow(principal, resource, action)  in Z3.

Modelled (from docs/evaluation.adoc and internal/ruletable/check.go @v0.58.0):
  * principal policies first; an explicit ALLOW/DENY there is final per
    action; deny-overrides within the principal policy
  * resource policy looked up by kind (version "default", no scopes);
    no policy for the kind -> DENY
  * per role: any matching DENY -> role DENY; else any ALLOW -> role ALLOW
  * across roles: ALLOW if any role is ALLOW (role order irrelevant)
  * rule roles ["*"] / named roles; derivedRoles (parentRoles incl. "*")
  * CEL: commutative &&/|| error absorption, missing attribute = error,
    map lookup of a missing key = error, cross-type == is false,
    numeric ordering on non-numbers = error
  * a rule whose condition errors does not match (non-strict default).
    Strict mode only turns more decisions into DENY, so every deny-shaped
    property proved here also holds under strict evaluation.
  * resource attributes conform to the JSON Schemas (schema enforcement
    `reject` makes non-conforming requests DENY)

NOT modelled (lint rejects them, see LINT_ERRORS): scopes/scope permissions,
role policies, outputs, CEL macros/comprehensions, Cerbos extension
functions, timestamps, string functions, ternaries, arithmetic.
"""
import glob
import json
import os
import re
import yaml
import z3

# ----------------------------------------------------------------- CEL parser
TOK = re.compile(r"""\s*(?:(?P<num>\d+\.\d+|\d+)|(?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|
    (?P<op>&&|\|\||==|!=|<=|>=|<|>|!|\(|\)|\[|\]|,|\.)|(?P<id>[A-Za-z_][A-Za-z0-9_]*))""", re.X)


class LintError(Exception):
    pass


def tokenize(s):
    pos, out = 0, []
    s = s.strip()
    while pos < len(s):
        m = TOK.match(s, pos)
        if not m or m.end() == pos:
            raise LintError(f"unsupported syntax at {s[pos:pos+20]!r}")
        pos = m.end()
        k = m.lastgroup
        v = m.group(k)
        out.append((k, v))
    return out


class Parser:
    """Recursive descent for the analyzable CEL subset:
    expr := or ; or := and ('||' and)* ; and := rel ('&&' rel)*
    rel := unary (relop unary)? ; unary := '!' unary | postfix
    postfix := primary ('.' id | '[' expr ']')* ; primary := lit | list | id | has(path) | '(' expr ')'"""

    def __init__(self, s):
        self.t = tokenize(s)
        self.i = 0
        self.src = s

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def eat(self, v=None):
        k, val = self.peek()
        if v is not None and val != v:
            raise LintError(f"expected {v!r} got {val!r} in {self.src!r}")
        self.i += 1
        return k, val

    def parse(self):
        e = self.orx()
        if self.i != len(self.t):
            raise LintError(f"trailing tokens in {self.src!r}")
        return e

    def orx(self):
        e = self.andx()
        while self.peek()[1] == "||":
            self.eat()
            e = ("or", e, self.andx())
        return e

    def andx(self):
        e = self.rel()
        while self.peek()[1] == "&&":
            self.eat()
            e = ("and", e, self.rel())
        return e

    def rel(self):
        e = self.unary()
        k, v = self.peek()
        if v in ("==", "!=", "<", "<=", ">", ">=") or (k == "id" and v == "in"):
            self.eat()
            e = (v, e, self.unary())
        return e

    def unary(self):
        if self.peek()[1] == "!":
            self.eat()
            return ("not", self.unary())
        return self.postfix()

    def postfix(self):
        e = self.primary()
        while True:
            v = self.peek()[1]
            if v == ".":
                self.eat()
                k, name = self.eat()
                if k != "id":
                    raise LintError("bad member")
                if self.peek()[1] == "(":
                    raise LintError(f"method call .{name}() outside analyzable subset")
                e = ("sel", e, name)
            elif v == "[":
                self.eat()
                idx = self.orx()
                self.eat("]")
                e = ("idx", e, idx)
            else:
                return e

    def primary(self):
        k, v = self.peek()
        if k == "num":
            self.eat()
            return ("lit", float(v))
        if k == "str":
            self.eat()
            return ("lit", bytes(v[1:-1], "utf-8").decode("unicode_escape"))
        if v == "(":
            self.eat()
            e = self.orx()
            self.eat(")")
            return e
        if v == "[":
            self.eat()
            items = []
            while self.peek()[1] != "]":
                items.append(self.orx())
                if self.peek()[1] == ",":
                    self.eat()
            self.eat("]")
            return ("list", items)
        if k == "id":
            self.eat()
            if v in ("true", "false"):
                return ("lit", v == "true")
            if self.peek()[1] == "(":
                if v != "has":
                    raise LintError(f"function {v}() outside analyzable subset")
                self.eat("(")
                arg = self.postfix()
                self.eat(")")
                if arg[0] != "sel":
                    raise LintError("has() needs a field selection")
                return ("has", arg)
            alias = {"P": "principal", "R": "resource", "V": "variables", "C": "constants",
                     "request": "request"}
            return ("id", alias.get(v, v))
        raise LintError(f"unexpected token {v!r} in {self.src!r}")


def cel_src(x):
    """YAML may type an unquoted `true`/`1` as a scalar; Cerbos reads it as CEL text."""
    if isinstance(x, bool):
        return "true" if x else "false"
    return str(x)


def parse_cel(s):
    return Parser(s).parse()


# --------------------------------------------------------------- policy load
class PolicySet:
    def __init__(self, d):
        self.dir = d
        self.resource = {}      # kind -> policy dict
        self.principal = {}     # principal id -> policy dict
        self.derived = {}       # name -> derived roles set
        self.consts = {}        # export name -> dict
        self.vars = {}          # export name -> dict
        self.schemas = {}
        self.lint = []
        for f in sorted(glob.glob(os.path.join(d, "**", "*.y*ml"), recursive=True)):
            if "/testdata/" in f or f.endswith("_test.yaml"):
                continue
            with open(f) as fh:
                for doc in yaml.safe_load_all(fh):
                    if doc:
                        self._add(doc, os.path.relpath(f, d))
        for f in glob.glob(os.path.join(d, "_schemas", "*.json")):
            with open(f) as fh:
                self.schemas[os.path.basename(f)] = json.load(fh)

    def _add(self, doc, fname):
        if "resourcePolicy" in doc:
            p = doc["resourcePolicy"]
            if p.get("scope"):
                self.lint.append(f"{fname}: scoped policies not in analyzable subset")
            p["_file"] = fname
            self.resource[p["resource"]] = p
        elif "principalPolicy" in doc:
            p = doc["principalPolicy"]
            p["_file"] = fname
            self.principal[p["principal"]] = p
        elif "derivedRoles" in doc:
            dr = doc["derivedRoles"]
            for d in dr["definitions"]:
                d["_set"] = dr["name"]
                d["_file"] = fname
                d["_vars"] = (dr.get("variables") or {})
                d["_consts"] = (dr.get("constants") or {})
                self.derived[d["name"]] = d
        elif "exportConstants" in doc:
            self.consts[doc["exportConstants"]["name"]] = doc["exportConstants"]["definitions"]
        elif "exportVariables" in doc:
            self.vars[doc["exportVariables"]["name"]] = doc["exportVariables"]["definitions"]
        elif "rolePolicy" in doc:
            self.lint.append(f"{fname}: role policies not in analyzable subset")

    def named_roles(self):
        roles = set()
        for p in self.resource.values():
            for r in p.get("rules", []):
                roles |= set(x for x in r.get("roles", []) if x != "*")
        for d in self.derived.values():
            roles |= set(x for x in d.get("parentRoles", []) if x != "*")
        return sorted(roles)


# ------------------------------------------------------------ symbolic values
class V:
    """Symbolic CEL value. t in BOOL STR NUM SET DYN CONST.
    err: z3 Bool (true -> evaluation error)."""

    def __init__(self, t, v, err=z3.BoolVal(False), **kw):
        self.t, self.v, self.err = t, v, err
        self.__dict__.update(kw)


F = z3.BoolVal(False)
T = z3.BoolVal(True)


def lit(x):
    if isinstance(x, bool):
        return V("BOOL", z3.BoolVal(x))
    if isinstance(x, (int, float)):
        return V("NUM", z3.RealVal(str(x)))
    if isinstance(x, str):
        return V("STR", z3.StringVal(x))
    if isinstance(x, (list, dict)):
        return V("CONST", x)
    raise LintError(f"literal {x!r}")


class Entity:
    """Symbolic principal or resource. Attributes are created lazily, typed
    by the JSON Schema; `fixed` pins concrete values (cross-check)."""

    def __init__(self, name, schema, fixed=None):
        self.name, self.schema, self.fixed = name, schema or {}, fixed
        self.cache = {}
        self.constraints = []
        self.id = z3.String(f"{name}.id") if fixed is None else z3.StringVal(fixed["id"])

    def _schema_for(self, path):
        s = self.schema
        for p in path:
            if s is None:
                return None, False
            props = s.get("properties")
            if props is None:
                return None, False  # untyped object (e.g. tool input)
            req = p in s.get("required", [])
            s = props.get(p)
            if s is None:
                return "ABSENT", False
        return s, req

    def attr(self, path):
        key = tuple(path)
        if key in self.cache:
            return self.cache[key]
        s, req = self._schema_for(path)
        nm = f"{self.name}.attr.{'.'.join(path)}"
        present = z3.Bool(nm + "?")
        if self.fixed is not None:
            cur, ok = self.fixed["attr"], True
            for p in path:
                if isinstance(cur, dict) and p in cur:
                    cur = cur[p]
                else:
                    ok = False
                    break
            val = self._concrete(s, cur if ok else None, nm, ok)
            self.cache[key] = val
            return val
        if s == "ABSENT":
            val = V("DYN", None, T, present=F)  # additionalProperties:false
        elif s is None:  # untyped: dynamic tagged value
            tag = z3.Int(nm + ".tag")  # 0 num 1 str 2 bool 3 other(object/list/null)
            self.constraints.append(z3.And(tag >= 0, tag <= 3))
            val = V("DYN", None, z3.Not(present), present=present, tag=tag,
                    num=z3.Real(nm + ".num"), str=z3.String(nm + ".str"), bool=z3.Bool(nm + ".bool"))
        else:
            val = self._typed(s, nm, present)
        if req:
            self.constraints.append(present)
        if len(path) > 1:  # child present -> parent present
            self.constraints.append(z3.Implies(present, self.attr(path[:-1]).present))
        self.cache[key] = val
        return val

    def _typed(self, s, nm, present):
        err = z3.Not(present)
        if "enum" in s:
            x = z3.String(nm)
            self.constraints.append(z3.Implies(present, z3.Or([x == z3.StringVal(e) for e in s["enum"]])))
            return V("STR", x, err, present=present)
        t = s.get("type")
        if t == "boolean":
            return V("BOOL", z3.Bool(nm), err, present=present)
        if t == "string":
            return V("STR", z3.String(nm), err, present=present)
        if t in ("number", "integer"):
            return V("NUM", z3.Real(nm), err, present=present)
        if t == "array" and "enum" in s.get("items", {}):
            mem = {e: z3.Bool(f"{nm}[{e}]") for e in s["items"]["enum"]}
            if s.get("minItems"):
                self.constraints.append(z3.Implies(present, z3.Or(list(mem.values()))))
            return V("SET", mem, err, present=present)
        if t == "object":
            return V("OBJ", None, err, present=present)
        raise LintError(f"schema type {s} not supported")

    def _concrete(self, s, cur, nm, ok):
        if not ok:
            return V("DYN", None, T, present=F)
        present = T
        if isinstance(cur, bool):
            return V("BOOL", z3.BoolVal(cur), F, present=T, tag=z3.IntVal(2), bool=z3.BoolVal(cur))
        if isinstance(cur, (int, float)):
            return V("NUM", z3.RealVal(str(cur)), F, present=T, tag=z3.IntVal(0), num=z3.RealVal(str(cur)))
        if isinstance(cur, str):
            return V("STR", z3.StringVal(cur), F, present=T, tag=z3.IntVal(1), str=z3.StringVal(cur))
        if isinstance(cur, list):
            enum = (s or {}).get("items", {}).get("enum") or sorted(set(cur))
            return V("SET", {e: z3.BoolVal(e in cur) for e in set(enum) | set(cur)}, F, present=T)
        if isinstance(cur, dict):
            return V("OBJ", None, F, present=present)
        if cur is None:  # JSON null: present, neither number/string/bool
            return V("DYN", None, F, present=T, tag=z3.IntVal(3), num=z3.RealVal(0), str=z3.StringVal(""), bool=F)
        raise LintError(f"fixture value {cur!r}")


class Request:
    def __init__(self, ps, roles_universe, principal_schema, resource_schema, name="", fixed_p=None,
                 fixed_r=None, kind=None, action=None, principal_entity=None, role_vars=None):
        self.ps = ps
        self.P = principal_entity or Entity(f"P{name}", principal_schema, fixed_p)
        self.R = Entity(f"R{name}", resource_schema, fixed_r)
        self.kind = kind
        self.action = z3.StringVal(action) if isinstance(action, str) else (action or z3.String(f"action{name}"))
        if role_vars is not None:
            self.roles = role_vars
        elif fixed_p is not None:
            self.roles = {r: z3.BoolVal(r in fixed_p["roles"]) for r in roles_universe}
            self.roles["__other__"] = z3.BoolVal(any(r not in roles_universe for r in fixed_p["roles"]))
        else:
            self.roles = {r: z3.Bool(f"role{name}:{r}") for r in roles_universe + ["__other__"]}

    def constraints(self):
        return self.P.constraints + self.R.constraints + [z3.Or(list(self.roles.values()))]


# --------------------------------------------------------------- translation
class Translator:
    def __init__(self, ps, req, consts, var_defs):
        self.ps, self.req, self.consts, self.var_defs = ps, req, consts, var_defs
        self.var_cache = {}

    def path(self, e):
        """Flatten sel chains into ('principal'|'resource'|..., [fields])."""
        fields = []
        while e[0] == "sel":
            fields.append(e[2])
            e = e[1]
        if e[0] != "id":
            return None, None
        root = e[1]
        fields.reverse()
        if root == "request" and fields and fields[0] in ("principal", "resource"):
            root, fields = fields[0], fields[1:]
        return root, fields

    def ev(self, e):
        op = e[0]
        if op == "lit":
            return lit(e[1])
        if op == "list":
            return V("LIST", [self.ev(x) for x in e[1]])
        if op in ("sel", "id"):
            root, f = self.path(e)
            if root in ("principal", "resource"):
                ent = self.req.P if root == "principal" else self.req.R
                if f == ["id"]:
                    return V("STR", ent.id)
                if f and f[0] == "attr" and len(f) > 1:
                    a = ent.attr(f[1:])
                    # error if any ancestor missing
                    err = z3.Or([z3.Not(ent.attr(f[1:k]).present) for k in range(2, len(f))] + [a.err]) if len(f) > 2 else a.err
                    return V(a.t, a.v, err, **{k: v for k, v in a.__dict__.items() if k not in ("t", "v", "err")})
                raise LintError(f"unsupported attribute path {root}.{'.'.join(f)}")
            if root == "variables" and len(f) == 1:
                return self.var(f[0])
            if root == "constants" and f:
                cur = self.consts
                for x in f:
                    if not isinstance(cur, dict) or x not in cur:
                        raise LintError(f"unknown constant C.{'.'.join(f)}")
                    cur = cur[x]
                return lit(cur)
            raise LintError(f"unsupported identifier {e}")
        if op == "idx":
            base, key = self.ev(e[1]), self.ev(e[2])
            if base.t != "CONST" or not isinstance(base.v, dict):
                raise LintError("indexing only on constant maps")
            if key.t != "STR":
                raise LintError("map key must be string")
            hit = z3.Or([key.v == z3.StringVal(k) for k in base.v]) if base.v else F
            vals = list(base.v.items())
            if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for _, v in vals):
                raise LintError("constant map values must be numbers")
            res = z3.RealVal(0)
            for k, v in vals:
                res = z3.If(key.v == z3.StringVal(k), z3.RealVal(str(v)), res)
            return V("NUM", res, z3.Or(key.err, z3.Not(hit)))
        if op == "has":
            root, f = self.path(e[1])
            ent = self.req.P if root == "principal" else self.req.R if root == "resource" else None
            if ent is None or not f or f[0] != "attr" or len(f) < 2:
                raise LintError("has() only on P.attr / R.attr paths")
            leaf = ent.attr(f[1:])
            parent_err = z3.Or([z3.Not(ent.attr(f[1:k]).present) for k in range(2, len(f))]) if len(f) > 2 else F
            return V("BOOL", leaf.present, parent_err)
        if op == "not":
            a = self.boolv(self.ev(e[1]))
            return V("BOOL", z3.Not(a.v), a.err)
        if op in ("and", "or"):
            a, b = self.boolv(self.ev(e[1])), self.boolv(self.ev(e[2]))
            if op == "and":
                aF, bF = z3.And(z3.Not(a.err), z3.Not(a.v)), z3.And(z3.Not(b.err), z3.Not(b.v))
                return V("BOOL", z3.And(z3.Not(aF), z3.Not(bF)), z3.And(z3.Not(aF), z3.Not(bF), z3.Or(a.err, b.err)))
            aT, bT = z3.And(z3.Not(a.err), a.v), z3.And(z3.Not(b.err), b.v)
            return V("BOOL", z3.Or(aT, bT), z3.And(z3.Not(aT), z3.Not(bT), z3.Or(a.err, b.err)))
        if op in ("==", "!="):
            a, b = self.ev(e[1]), self.ev(e[2])
            v, err = self.eq(a, b)
            return V("BOOL", v if op == "==" else z3.Not(v), err)
        if op in ("<", "<=", ">", ">="):
            a, b = self.num(self.ev(e[1])), self.num(self.ev(e[2]))
            f = {"<": lambda x, y: x < y, "<=": lambda x, y: x <= y, ">": lambda x, y: x > y, ">=": lambda x, y: x >= y}[op]
            return V("BOOL", f(a.v, b.v), z3.Or(a.err, b.err))
        if op == "in":
            x, coll = self.ev(e[1]), self.ev(e[2])
            if coll.t == "SET":
                if x.t == "DYN":  # absent (error) or dynamically typed
                    x = V("STR", x.str, z3.Or(x.err, x.tag != 1)) if hasattr(x, "tag") else V("STR", z3.StringVal(""), T)
                if x.t != "STR":
                    raise LintError("set membership needs a string")
                v = z3.Or([z3.And(x.v == z3.StringVal(k), m) for k, m in coll.v.items()]) if coll.v else F
                return V("BOOL", v, z3.Or(x.err, coll.err))
            if coll.t == "LIST":
                parts = [self.eq(x, it) for it in coll.v]
                return V("BOOL", z3.Or([p[0] for p in parts]) if parts else F, z3.Or([x.err] + [p[1] for p in parts]))
            if coll.t == "CONST" and isinstance(coll.v, list):
                return self.ev(("in", e[1], ("list", [("lit", c) for c in coll.v])))
            raise LintError("`in` only over lists/sets")
        raise LintError(f"op {op}")

    def eq(self, a, b):
        if a.t == "CONST":
            a = lit(a.v) if not isinstance(a.v, (list, dict)) else a
        if b.t == "CONST":
            b = lit(b.v) if not isinstance(b.v, (list, dict)) else b
        err = z3.Or(a.err, b.err)
        if a.t == "DYN" or b.t == "DYN":
            d, o = (a, b) if a.t == "DYN" else (b, a)
            if not hasattr(d, "tag"):
                return F, err
            if o.t == "NUM":
                return z3.And(d.tag == 0, d.num == o.v), err
            if o.t == "STR":
                return z3.And(d.tag == 1, d.str == o.v), err
            if o.t == "BOOL":
                return z3.And(d.tag == 2, d.bool == o.v), err
            raise LintError("unsupported dyn equality")
        if a.t != b.t:
            return F, err  # heterogeneous equality is false
        if a.t in ("BOOL", "STR", "NUM"):
            return a.v == b.v, err
        raise LintError(f"equality on {a.t}")

    def num(self, a):
        if a.t == "NUM":
            return a
        if a.t == "CONST" and isinstance(a.v, (int, float)):
            return lit(a.v)
        if a.t == "DYN" and hasattr(a, "tag"):
            return V("NUM", a.num, z3.Or(a.err, a.tag != 0))
        if a.t == "DYN":
            return V("NUM", z3.RealVal(0), T)
        return V("NUM", z3.RealVal(0), T)  # ordering on non-number -> no_such_overload

    def boolv(self, a):
        if a.t == "BOOL":
            return a
        if a.t == "DYN" and hasattr(a, "tag"):
            return V("BOOL", a.bool, z3.Or(a.err, a.tag != 2))
        return V("BOOL", F, T)

    def var(self, name):
        if name in self.var_cache:
            return self.var_cache[name]
        if name not in self.var_defs:
            raise LintError(f"unknown variable V.{name}")
        self.var_cache[name] = self.boolv_or_any(self.ev(parse_cel(cel_src(self.var_defs[name]))))
        return self.var_cache[name]

    def boolv_or_any(self, v):
        return v

    def condition(self, c):
        """Returns (satisfied, err) for a Cerbos condition block."""
        if c is None:
            return T, F
        m = c.get("match", c)
        return self.match(m)

    def match(self, m):
        if "expr" in m:
            v = self.boolv(self.ev(parse_cel(cel_src(m["expr"]))))
            return z3.And(v.v, z3.Not(v.err)), v.err
        for k in ("all", "any", "none"):
            if k in m:
                parts = [self.match(x) for x in m[k]["of"]]
                # sequential short-circuit (check.go SatisfiesCondition)
                sat, err = (T, F) if k == "all" else (F, F)
                stop = F
                for s, er in parts:
                    if k == "all":
                        err = z3.Or(err, z3.And(z3.Not(stop), er))
                        stop = z3.Or(stop, er, z3.Not(s))
                    else:
                        err = z3.Or(err, z3.And(z3.Not(stop), er))
                        stop = z3.Or(stop, er, s)
                if k == "all":
                    sat = z3.And(z3.Not(stop))
                elif k == "any":
                    sat = z3.And(z3.Or([s for s, _ in parts]), z3.Not(err))
                    # any is true iff some s before any error
                    acc, ok = F, F
                    for s, er in parts:
                        ok = z3.Or(ok, z3.And(z3.Not(acc), s))
                        acc = z3.Or(acc, er, s)
                    sat = ok
                else:
                    acc, hit = F, F
                    for s, er in parts:
                        hit = z3.Or(hit, z3.And(z3.Not(acc), s))
                        acc = z3.Or(acc, er, s)
                    sat = z3.And(z3.Not(hit), z3.Not(err))
                return sat, err
        raise LintError(f"condition form {list(m)} not supported")


# ----------------------------------------------------------- policy semantics
def action_match(actions, action):
    if "*" in actions:
        return T
    for a in actions:
        if "*" in a:
            raise LintError(f"action glob {a!r} outside analyzable subset")
    return z3.Or([action == z3.StringVal(a) for a in actions])


class Model:
    def __init__(self, policy_dir):
        self.ps = PolicySet(policy_dir)
        if self.ps.lint:
            raise LintError("; ".join(self.ps.lint))
        self.roles = self.ps.named_roles()
        self.principal_schema = self.ps.schemas.get("principal.json")

    def schema_for(self, kind):
        p = self.ps.resource.get(kind)
        if not p or "schemas" not in p:
            return None
        ref = p["schemas"]["resourceSchema"]["ref"].replace("cerbos:///", "")
        return self.ps.schemas.get(ref)

    def request(self, kind, name="", fixed_p=None, fixed_r=None, action=None, principal_entity=None, role_vars=None):
        return Request(self.ps, self.roles, self.principal_schema, self.schema_for(kind), name,
                       fixed_p, fixed_r, kind, action, principal_entity, role_vars)

    def _ctx(self, pol, req):
        consts = {}
        for n in (pol.get("constants") or {}).get("import", []):
            consts.update(self.ps.consts[n])
        consts.update((pol.get("constants") or {}).get("local", {}))
        vdefs = {}
        for n in (pol.get("variables") or {}).get("import", []):
            vdefs.update(self.ps.vars[n])
        vdefs.update((pol.get("variables") or {}).get("local", {}))
        return Translator(self.ps, req, consts, vdefs)

    def decide(self, req, trace=False):
        """Returns z3 Bool: action allowed. With trace, also per-rule match terms."""
        terms = {}
        # 1. principal policies (by principal id)
        p_allow, p_deny = [], []
        for pid, pol in self.ps.principal.items():
            tr = self._ctx(pol, req)
            idm = req.P.id == z3.StringVal(pid)
            for rr in pol.get("rules", []):
                if rr["resource"] not in ("*", req.kind):
                    if "*" in rr["resource"]:
                        raise LintError("principal resource globs other than * unsupported")
                    continue
                for a in rr["actions"]:
                    sat, _ = tr.condition(a.get("condition"))
                    m = z3.And(idm, action_match([a["action"]], req.action), sat)
                    terms[f"{pol['_file']}#{a.get('name', a['action'])}"] = m
                    (p_allow if a["effect"] == "EFFECT_ALLOW" else p_deny).append(m)
        pdeny, pallow = z3.Or(p_deny) if p_deny else F, z3.Or(p_allow) if p_allow else F
        p_decided = z3.Or(pdeny, pallow)
        # 2. resource policy for the kind
        pol = self.ps.resource.get(req.kind)
        if pol is None:
            res_allow = F
        else:
            tr = self._ctx(pol, req)
            imported = set()
            for n in pol.get("importDerivedRoles", []):
                imported |= {d for d, v in self.ps.derived.items() if v["_set"] == n}
            # derived role activation per parent role
            dr_active = {}
            for d in imported:
                dd = self.ps.derived[d]
                dtr = Translator(self.ps, req, {}, {k: v for k, v in (dd["_vars"].get("local") or {}).items()})
                sat, _ = dtr.condition(dd.get("condition"))
                dr_active[d] = (dd["parentRoles"], sat)
            role_dec = []
            for role in self.roles + ["__other__"]:
                allows, denies = [], []
                for r in pol.get("rules", []):
                    applies = []
                    if "*" in r.get("roles", []) or role in r.get("roles", []):
                        applies.append(T)
                    for d in r.get("derivedRoles", []):
                        if d not in dr_active:
                            raise LintError(f"derived role {d} not imported")
                        parents, dsat = dr_active[d]
                        if "*" in parents or role in parents:
                            applies.append(dsat)
                    if not applies:
                        continue
                    sat, _ = tr.condition(r.get("condition"))
                    m = z3.And(z3.Or(applies), action_match(r["actions"], req.action), sat)
                    terms.setdefault(f"{pol['_file']}#{r.get('name', '?')}", []).append(z3.And(req.roles[role], m))
                    (allows if r["effect"] == "EFFECT_ALLOW" else denies).append(m)
                role_allow = z3.And(z3.Or(allows) if allows else F, z3.Not(z3.Or(denies) if denies else F))
                role_dec.append(z3.And(req.roles[role], role_allow))
            res_allow = z3.Or(role_dec)
        allow = z3.Or(pallow, z3.And(z3.Not(p_decided), res_allow))
        if trace:
            return allow, {k: (z3.Or(v) if isinstance(v, list) else v) for k, v in terms.items()}
        return allow


# ------------------------------------------------------------------- helpers
def _num(z):
    f = z.as_fraction()
    v = f.numerator / f.denominator
    return int(v) if v == int(v) else v


def describe_model(m, req, extra_entities=()):
    """Readable counterexample from a z3 model."""
    def ev(x):
        return m.eval(x, model_completion=True)

    out = {"principal": {"id": str(ev(req.P.id)).strip('"'),
                         "roles": sorted(r for r, b in req.roles.items() if z3.is_true(ev(b))),
                         "attr": {}},
           "action": str(ev(req.action)).strip('"')}
    ents = [("principal", req.P, out["principal"]["attr"])]
    out["resource"] = {"kind": req.kind, "id": str(ev(req.R.id)).strip('"'), "attr": {}}
    ents.append(("resource", req.R, out["resource"]["attr"]))
    for label, ent, dst in ents:
        for path, val in sorted(ent.cache.items()):
            pres = getattr(val, "present", T)
            if not z3.is_true(ev(pres)):
                continue
            if val.t == "SET":
                x = sorted(k for k, b in val.v.items() if z3.is_true(ev(b)))
            elif val.t == "OBJ":
                continue
            elif val.t == "DYN":
                if not hasattr(val, "tag"):
                    continue
                tag = ev(val.tag).as_long()
                x = {0: lambda: _num(ev(val.num)), 1: lambda: str(ev(val.str)), 2: lambda: str(ev(val.bool)), 3: lambda: "<object/list/null>"}[tag]()
            elif val.t == "NUM":
                x = _num(ev(val.v))
            else:
                x = ev(val.v)
                x = z3.is_true(x) if val.t == "BOOL" else str(x).strip('"')
            d = dst
            for p in path[:-1]:
                d = d.setdefault(p, {})
            d[path[-1]] = x
    return out
