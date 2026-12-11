"""Minimal SMT (Z3) encoder for a restricted XACML 3.0 fragment.

Reads the XACML XML produced by a2x (the same files AuthzForce evaluates) and
builds a symbolic decision over symbolic request attributes.

Fragment (anything else raises Unsupported, which doubles as the lint):
  * PolicySet / Policy / Rule, PolicyIdReference / PolicySetIdReference
  * combining: deny-overrides, permit-overrides, deny-unless-permit,
    permit-unless-deny, first-applicable (rule and policy variants)
  * Target AnyOf/AllOf/Match with string/integer/double/boolean -equal,
    integer/double -less/greater(-or-equal)
  * Condition functions: and, or, not, <T>-equal, integer/double comparisons,
    <T>-one-and-only, <T>-bag-size, <T>-is-in, string-at-least-one-member-of
  * AttributeDesignator (MustBePresent true/false), AttributeValue
  * No AttributeSelector/XPath, VariableReference, obligations/advice are ignored
    (they cannot change the decision), no Issuer matching.

Semantics modelled:
  * Full XACML 3.0 extended Indeterminate (Indeterminate{D,P,DP}) per §7.11-7.14
    and Appendix C combining algorithms.
  * Bags: attributes declared single-valued in scenario.ATTRS are modelled as
    "absent or exactly one value" (trust-base assumption: the PEP/PIP never sends
    two values); multi-valued ones as arbitrary (possibly infinite) sets.
  * `and`/`or`: two selectable semantics, "ltr" (spec text: evaluate left to
    right, stop at first False/True, an earlier Indeterminate wins) and
    "anyfalse" (False if any argument is False, else Indeterminate if any is,
    as some PDPs implement). Differential testing against AuthzForce decides.
  * integer -> Int (unbounded; AuthzForce caps at maxIntegerValue=2^31-1),
    double -> Real (IEEE rounding/NaN not modelled), string -> String.
"""
from __future__ import annotations

import os
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass

import z3

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import scenario as S  # noqa: E402

NS = "{urn:oasis:names:tc:xacml:3.0:core:schema:wd-17}"
F1 = "urn:oasis:names:tc:xacml:1.0:function:"
F3 = "urn:oasis:names:tc:xacml:3.0:function:"


class Unsupported(Exception):
    pass


# ---------------------------------------------------------------- decisions
@dataclass
class Dec:
    P: z3.BoolRef
    D: z3.BoolRef
    IP: z3.BoolRef
    ID: z3.BoolRef
    IDP: z3.BoolRef
    NA: z3.BoolRef


T, F = z3.BoolVal(True), z3.BoolVal(False)


def dec_const(kind):
    v = {k: F for k in ("P", "D", "IP", "ID", "IDP", "NA")}
    v[kind] = T
    return Dec(**v)


def dec_ite(c, a: Dec, b: Dec) -> Dec:
    return Dec(*(z3.If(c, getattr(a, k), getattr(b, k)) for k in ("P", "D", "IP", "ID", "IDP", "NA")))


def Or(xs):
    xs = list(xs)
    return z3.Or(xs) if xs else F


def deny_overrides(cs):
    anyD, anyIDP, anyID, anyIP, anyP = (Or(getattr(c, k) for c in cs) for k in ("D", "IDP", "ID", "IP", "P"))
    D = anyD
    IDP = z3.And(z3.Not(anyD), z3.Or(anyIDP, z3.And(anyID, z3.Or(anyIP, anyP))))
    ID = z3.And(z3.Not(anyD), z3.Not(anyIDP), anyID, z3.Not(anyIP), z3.Not(anyP))
    P = z3.And(z3.Not(anyD), z3.Not(anyIDP), z3.Not(anyID), anyP)
    IP = z3.And(z3.Not(anyD), z3.Not(anyIDP), z3.Not(anyID), z3.Not(anyP), anyIP)
    NA = z3.Not(z3.Or(D, IDP, ID, P, IP))
    return Dec(P, D, IP, ID, IDP, NA)


def permit_overrides(cs):
    anyD, anyIDP, anyID, anyIP, anyP = (Or(getattr(c, k) for c in cs) for k in ("D", "IDP", "ID", "IP", "P"))
    P = anyP
    IDP = z3.And(z3.Not(anyP), z3.Or(anyIDP, z3.And(anyIP, z3.Or(anyID, anyD))))
    IP = z3.And(z3.Not(anyP), z3.Not(anyIDP), anyIP, z3.Not(anyID), z3.Not(anyD))
    D = z3.And(z3.Not(anyP), z3.Not(anyIDP), z3.Not(anyIP), anyD)
    ID = z3.And(z3.Not(anyP), z3.Not(anyIDP), z3.Not(anyIP), z3.Not(anyD), anyID)
    NA = z3.Not(z3.Or(D, IDP, ID, P, IP))
    return Dec(P, D, IP, ID, IDP, NA)


def deny_unless_permit(cs):
    P = Or(c.P for c in cs)
    return Dec(P, z3.Not(P), F, F, F, F)


def permit_unless_deny(cs):
    D = Or(c.D for c in cs)
    return Dec(z3.Not(D), D, F, F, F, F)


def first_applicable(cs):
    out = dec_const("NA")
    for c in reversed(cs):
        out = dec_ite(c.NA, out, c)
    return out


COMBINERS = {
    "deny-overrides": deny_overrides,
    "ordered-deny-overrides": deny_overrides,
    "permit-overrides": permit_overrides,
    "ordered-permit-overrides": permit_overrides,
    "deny-unless-permit": deny_unless_permit,
    "permit-unless-deny": permit_unless_deny,
    "first-applicable": first_applicable,
}


# ---------------------------------------------------------------- attributes
@dataclass
class Bag:
    dtype: str
    multi: bool
    present: z3.BoolRef | None = None  # single-valued
    val: z3.ExprRef | None = None  # single-valued
    set: z3.ArrayRef | None = None  # multi-valued


def sort_of(dtype):
    return {S.STR: z3.StringSort(), S.INT: z3.IntSort(), S.BOOL: z3.BoolSort(), S.DBL: z3.RealSort()}[dtype]


def lit(dtype, text):
    text = (text or "").strip() if dtype != S.STR else (text or "")
    if dtype == S.STR:
        return z3.StringVal(text)
    if dtype == S.INT:
        return z3.IntVal(int(text))
    if dtype == S.BOOL:
        return z3.BoolVal(text.lower() == "true")
    if dtype == S.DBL:
        return z3.RealVal(text)
    raise Unsupported(f"datatype {dtype}")


class Env:
    """Symbolic request. `shared` lets two requests share e.g. the subject."""

    def __init__(self, prefix="r", shared: "Env | None" = None, shared_cats=()):
        self.prefix, self.bags = prefix, {}
        self.shared, self.shared_cats = shared, set(shared_cats)

    def bag(self, cat, aid, dtype) -> Bag:
        if self.shared is not None and cat in self.shared_cats:
            return self.shared.bag(cat, aid, dtype)
        key = (cat, aid)
        if key not in self.bags:
            name = S.BY_KEY.get(key)
            if name is None:
                raise Unsupported(f"attribute not in schema: {aid}")
            _c, _i, sdt, multi = S.ATTRS[name]
            if sdt != dtype:
                raise Unsupported(f"datatype mismatch for {aid}: {dtype} vs schema {sdt}")
            n = f"{self.prefix}.{name}"
            if multi:
                self.bags[key] = Bag(dtype, True, set=z3.Array(n, sort_of(dtype), z3.BoolSort()))
            else:
                self.bags[key] = Bag(dtype, False, present=z3.Bool(n + "?"), val=z3.Const(n, sort_of(dtype)))
        return self.bags[key]

    def by_name(self, name) -> Bag:
        c, i, dt, _m = S.ATTRS[name]
        return self.bag(c, i, dt)

    # concrete request -> constraints
    def fix(self, attrs: dict) -> z3.BoolRef:
        cs = []
        for name, (c, i, dt, multi) in S.ATTRS.items():
            b = self.bag(c, i, dt)
            vals = attrs.get(name, [])
            if multi:
                arr = z3.K(sort_of(dt), z3.BoolVal(False))
                for v in vals:
                    arr = z3.Store(arr, lit(dt, str(v).lower() if dt == S.BOOL else str(v)), True)
                cs.append(b.set == arr)
            else:
                if len(vals) > 1:
                    raise Unsupported(f"single-valued attribute {name} given {len(vals)} values")
                cs.append(b.present == (len(vals) == 1))
                if vals:
                    cs.append(b.val == lit(dt, str(vals[0]).lower() if dt == S.BOOL else str(vals[0])))
        return z3.And(cs)


# ---------------------------------------------------------------- expressions
@dataclass
class V:  # an evaluated expression: error flag + value (atomic term or Bag)
    err: z3.BoolRef
    val: object


def tname(fid):
    return fid.rsplit(":", 1)[1]


class Encoder:
    def __init__(self, policy_dir, logic="anyfalse", skip=()):
        self.logic, self.skip = logic, set(skip)
        self.elems = {}
        for fn in sorted(os.listdir(policy_dir)):
            if fn.endswith(".xml"):
                root = ET.parse(os.path.join(policy_dir, fn)).getroot()
                pid = root.get("PolicySetId") or root.get("PolicyId")
                self.elems[pid] = root
        self.rule_index = {}  # rule id -> (Dec, env prefix) filled during encoding (traceability)

    # ---- expressions
    def expr(self, e, env) -> V:
        tag = e.tag.replace(NS, "")
        if tag == "AttributeValue":
            return V(F, lit(e.get("DataType"), e.text))
        if tag == "AttributeDesignator":
            b = env.bag(e.get("Category"), e.get("AttributeId"), e.get("DataType"))
            if e.get("Issuer"):
                raise Unsupported("Issuer on designator")
            err = F
            if e.get("MustBePresent", "false") == "true":
                if b.multi:
                    raise Unsupported("MustBePresent on multi-valued attribute")
                err = z3.Not(b.present)
            return V(err, b)
        if tag == "Apply":
            return self.apply(e.get("FunctionId"), [self.expr(c, env) for c in e if c.tag != NS + "Description"])
        raise Unsupported(f"expression element {tag}")

    def apply(self, fid, args) -> V:
        name = tname(fid)
        if name in ("and", "or"):
            return self.logic_op(name, args)
        if name == "not":
            (a,) = args
            return V(a.err, z3.Not(a.val))
        errs = Or(a.err for a in args)
        if name.endswith("-one-and-only"):
            (a,) = args
            b = a.val
            if not isinstance(b, Bag) or b.multi:
                raise Unsupported("one-and-only on multi-valued attribute")
            return V(z3.Or(errs, z3.Not(b.present)), b.val)
        if name.endswith("-bag-size"):
            (a,) = args
            b = a.val
            if b.multi:
                raise Unsupported("bag-size on multi-valued attribute")
            return V(errs, z3.If(b.present, 1, 0))
        if name.endswith("-is-in"):
            x, b = args[0].val, args[1].val
            return V(errs, self.member(x, b))
        if name == "string-starts-with":  # (prefix, string)
            x, y = args[0].val, args[1].val
            return V(errs, z3.PrefixOf(x, y))
        if name == "string-at-least-one-member-of":
            a, b = args[0].val, args[1].val
            if a.multi:
                raise Unsupported("at-least-one-member-of with multi-valued first bag")
            return V(errs, z3.And(a.present, self.member(a.val, b)))
        x, y = (a.val for a in args)
        if isinstance(x, Bag) or isinstance(y, Bag):
            raise Unsupported(f"{name} applied to a bag")
        ops = {
            "-equal": lambda: x == y,
            "-less-than-or-equal": lambda: x <= y,
            "-greater-than-or-equal": lambda: x >= y,
            "-less-than": lambda: x < y,
            "-greater-than": lambda: x > y,
        }
        for suf in sorted(ops, key=len, reverse=True):
            if name.endswith(suf) and name.split("-")[0] in ("string", "integer", "double", "boolean"):
                if name.startswith("string") and suf != "-equal":
                    raise Unsupported("string ordering")
                return V(errs, ops[suf]())
        raise Unsupported(f"function {fid}")

    @staticmethod
    def member(x, b: Bag):
        if b.multi:
            return z3.Select(b.set, x)
        return z3.And(b.present, b.val == x)

    def logic_op(self, name, args):
        stop = z3.Not if name == "and" else (lambda v: v)  # value that stops evaluation
        if self.logic == "ltr":
            # fold from the right: result = if a.err: Indet elif stop(a): stopval else rest
            err, val = F, z3.BoolVal(name == "and")
            for a in reversed(args):
                stops = stop(a.val)
                err = z3.If(a.err, T, z3.If(stops, F, err))
                val = z3.If(stops, a.val, val)
            return V(err, val)
        # anyfalse: any non-error stopping argument decides; otherwise any error -> Indet
        decided = Or(z3.And(z3.Not(a.err), stop(a.val)) for a in args)
        err = z3.And(z3.Not(decided), Or(a.err for a in args))
        val = z3.BoolVal(name == "or") if name == "or" else z3.Not(decided)
        if name == "or":
            val = decided
        return V(err, val)

    # ---- targets: returns (match, indet)
    def target(self, t, env):
        if t is None:
            return T, F
        anyofs = t.findall(NS + "AnyOf")
        if not anyofs:
            return T, F
        res = []
        for ao in anyofs:
            alls = []
            for al in ao.findall(NS + "AllOf"):
                ms = []
                for m in al.findall(NS + "Match"):
                    ms.append(self.match(m, env))
                anyF = Or(z3.And(z3.Not(e), z3.Not(v)) for v, e in ms)
                anyI = Or(e for _v, e in ms)
                alls.append((z3.Not(z3.Or(anyF, anyI)), z3.And(z3.Not(anyF), anyI)))
            anyT = Or(v for v, _e in alls)
            anyI = Or(e for _v, e in alls)
            res.append((anyT, z3.And(z3.Not(anyT), anyI)))
        anyNo = Or(z3.And(z3.Not(v), z3.Not(e)) for v, e in res)
        anyI = Or(e for _v, e in res)
        return z3.Not(z3.Or(anyNo, anyI)), z3.And(z3.Not(anyNo), anyI)

    def match(self, m, env):
        fid = m.get("MatchId")
        lv = m.find(NS + "AttributeValue")
        des = m.find(NS + "AttributeDesignator")
        if des is None:
            raise Unsupported("Match without AttributeDesignator (AttributeSelector?)")
        x = lit(lv.get("DataType"), lv.text)
        d = self.expr(des, env)
        b = d.val
        name = tname(fid)
        if b.multi:
            if not name.endswith("-equal"):
                raise Unsupported("ordering Match on multi-valued attribute")
            return z3.Select(b.set, x), d.err
        op = self.apply(fid, [V(F, x), V(F, b.val)])
        return z3.And(b.present, op.val), d.err

    # ---- rules / policies
    def rule(self, r, env, path):
        eff = r.get("Effect")
        if r.get("RuleId").rsplit("/", 1)[-1] in self.skip:
            return dec_const("NA")
        tm, ti = self.target(r.find(NS + "Target"), env)
        c = r.find(NS + "Condition")
        if c is not None:
            (ce,) = [x for x in c]
            cv = self.expr(ce, env)
            cerr, cval = cv.err, cv.val
        else:
            cerr, cval = F, T
        applies = z3.And(tm, z3.Not(cerr), cval)
        indet = z3.Or(ti, z3.And(tm, cerr))
        k = "P" if eff == "Permit" else "D"
        ik = "IP" if eff == "Permit" else "ID"
        d = {x: F for x in ("P", "D", "IP", "ID", "IDP")}
        d[k], d[ik] = applies, indet
        dec = Dec(**d, NA=z3.Not(z3.Or(applies, indet)))
        self.rule_index[(env.prefix, path + "/" + r.get("RuleId").rsplit("/", 1)[-1])] = dec
        return dec

    def policy(self, p, env, path=""):
        tag = p.tag.replace(NS, "")
        pid = p.get("PolicySetId") or p.get("PolicyId")
        alg = (p.get("PolicyCombiningAlgId") or p.get("RuleCombiningAlgId")).rsplit(":", 1)[1]
        if alg not in COMBINERS:
            raise Unsupported(f"combining algorithm {alg}")
        path = path + "/" + pid.rsplit(":", 1)[-1]
        children = []
        for c in p:
            ct = c.tag.replace(NS, "")
            if ct in ("Description", "Target", "ObligationExpressions", "AdviceExpressions", "PolicyIssuer", "PolicyDefaults", "PolicySetDefaults"):
                continue
            if ct == "Rule":
                children.append(self.rule(c, env, path))
            elif ct in ("Policy", "PolicySet"):
                children.append(self.policy(c, env, path))
            elif ct in ("PolicyIdReference", "PolicySetIdReference"):
                ref = c.text.strip()
                if ref not in self.elems:
                    raise Unsupported(f"unresolved reference {ref}")
                children.append(self.policy(self.elems[ref], env, path))
            else:
                raise Unsupported(f"element {ct} in {tag}")
        comb = COMBINERS[alg](children)
        tm, ti = self.target(p.find(NS + "Target"), env)
        # §7.13 / 7.14: Indeterminate target -> Indet{effect of combined result}, NA stays NA
        ind = Dec(
            P=F, D=F,
            IP=z3.Or(comb.P, comb.IP), ID=z3.Or(comb.D, comb.ID), IDP=comb.IDP, NA=comb.NA,
        )
        return dec_ite(tm, comb, dec_ite(ti, ind, dec_const("NA")))

    def decision(self, root_id, env) -> Dec:
        return self.policy(self.elems[root_id], env)


ROOT = "urn:example:scn:policy:root"


def concrete_decision(enc: Encoder, attrs: dict, root=ROOT):
    """Return 'Permit'/'Deny'/'NotApplicable'/'Indeterminate{..}' for a concrete request,
    checking the symbolic model is fully determined (exactly one outcome is SAT)."""
    env = Env("c")
    d = enc.decision(root, env)
    fix = env.fix(attrs)
    s = z3.Solver()
    s.add(fix)
    outs = []
    for k, label in (("P", "Permit"), ("D", "Deny"), ("NA", "NotApplicable"), ("IP", "Indeterminate{P}"), ("ID", "Indeterminate{D}"), ("IDP", "Indeterminate{DP}")):
        s.push()
        s.add(getattr(d, k))
        if s.check() == z3.sat:
            outs.append(label)
        s.pop()
    if len(outs) != 1:
        raise RuntimeError(f"model not determined by request: {outs}")
    return outs[0]
