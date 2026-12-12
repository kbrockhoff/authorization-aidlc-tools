#!/usr/bin/env python3
"""Prototype translator: Cedar ReBAC policy + entity snapshot -> Ory Keto
(OPL namespaces + relation tuples + keto.yml), plus a Cedar model of the
generated Keto configuration and the I6 soundness proof with SymCC.

Pipeline
  1. Read the source policies as Cedar JSON (EST) via `cedar translate-policy`.
  2. Classify every condition leaf:
       REL(r)        principal in resource.r            -> this.related.r.includes(ctx.subject)
       TTU(a, r)     principal in resource.a.r          -> this.related.a.traverse(x => x.related.r.includes(ctx.subject))
       MAT(expr)     entity-attribute test (principal/resource attrs, no context)
                     -> materialised into a relation m_<rule> for this snapshot
       CTX(expr)     anything reading `context`         -> untranslatable
  3. Untranslatable leaves are replaced by the constant that makes the
     target STRICTER (fail closed): false where the leaf occurs positively in a permit
     (or negatively in a forbid), true otherwise. Each replacement is reported.
  4. Per (namespace, action): permits[action] = (OR permit bodies) && !(OR forbid bodies).
  5. Tuples come from the Cedar entity hierarchy. Relations used under
     negation are FLATTENED to direct user tuples, so Keto's depth limit
     cannot hide a ban (Keto v26.2.0 was observed to fail OPEN under `!`
     when depth runs out; see findings.md).
  6. keto.yml sets strict mode and a max_read_depth computed from the
     longest subject-set chain in the snapshot.
  7. I6 proof: the same IR is rendered back into Cedar ("Keto model");
     SymCC proves  model AND materialisation-assumptions  =>  source
     for every request environment, over all entity stores.
     The assumptions themselves are checked exhaustively on the snapshot.

Seeded translator defects (--mutate):
  K1  drop the forbid bodies (exclusion lost)
  K2  treat the attribute forbid as untranslatable with the UNSOUND polarity (drop it)
  K3  replace the context leaf with true (unsound polarity)
  K4  do not flatten negated relations (+ run Keto at the default depth 5)
  K5  correct translation, but Keto left at default max_read_depth 5

Usage: translate.py [--mutate K1..K5] [--out DIR] [--no-proof]
"""
import argparse
import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cedarlib  # noqa: E402

NAMESPACES = ["Folder", "Document"]


# ---------------------------------------------------------------- EST -> IR
def est_policies(path):
    r = subprocess.run([cedarlib.CEDAR, "translate-policy", "--direction", "cedar-to-json", "-p", str(path)],
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)["staticPolicies"]


def reads_var(e, var):
    return json.dumps(e).find(f'"Var": "{var}"') >= 0


def to_cedar(e):
    """Render an EST expression back to Cedar text (subset used here)."""
    if "Var" in e:
        return e["Var"]
    if "Value" in e:
        return json.dumps(e["Value"])
    if "." in e:
        return f"{to_cedar(e['.']['left'])}.{e['.']['attr']}"
    for op, sym in (("&&", "&&"), ("||", "||"), ("==", "=="), ("!=", "!="), ("in", "in")):
        if op in e:
            return f"({to_cedar(e[op]['left'])} {sym} {to_cedar(e[op]['right'])})"
    if "!" in e:
        return f"!({to_cedar(e['!']['arg'])})"
    raise ValueError(f"unsupported EST node {list(e)}")


def leaf_kind(e):
    if "in" in e and e["in"]["left"] == {"Var": "principal"}:
        r = e["in"]["right"]
        if "." in r and r["."]["left"] == {"Var": "resource"}:
            return ("REL", r["."]["attr"])
        if "." in r and "." in r["."]["left"] and r["."]["left"]["."]["left"] == {"Var": "resource"}:
            return ("TTU", r["."]["left"]["."]["attr"], r["."]["attr"])
    if reads_var(e, "context"):
        return ("CTX", to_cedar(e))
    return ("MAT", to_cedar(e))


def to_ir(e, rule, mats):
    """IR: ('or'|'and', a, b) | ('not', a) | ('const', bool) | leaf tuple.
    A MAT/CTX subtree is kept whole (largest boolean subtree without REL/TTU)."""
    for op, tag in (("||", "or"), ("&&", "and")):
        if op in e and contains_rel(e):
            return (tag, to_ir(e[op]["left"], rule, mats), to_ir(e[op]["right"], rule, mats))
    if "!" in e and contains_rel(e):
        return ("not", to_ir(e["!"]["arg"], rule, mats))
    k = leaf_kind(e)
    if k[0] == "MAT":
        name = f"m_{rule.replace('.', '_').lower()}_{len([m for m in mats if m['rule'] == rule])}"
        mats.append({"rule": rule, "name": name, "expr": k[1]})
        return ("MAT", name, k[1])
    return k


def contains_rel(e):
    if "in" in e and leaf_kind(e)[0] in ("REL", "TTU"):
        return True
    for op in ("||", "&&"):
        if op in e:
            return contains_rel(e[op]["left"]) or contains_rel(e[op]["right"])
    if "!" in e:
        return contains_rel(e["!"]["arg"])
    return False


def replace_untranslatable(ir, polarity, effect, report, rule, mutate):
    """Fail-closed constant folding of CTX leaves (and of MAT leaves when
    the mutation K2 asks to treat them as untranslatable)."""
    t = ir[0]
    if t in ("or", "and"):
        return (t, replace_untranslatable(ir[1], polarity, effect, report, rule, mutate),
                replace_untranslatable(ir[2], polarity, effect, report, rule, mutate))
    if t == "not":
        return ("not", replace_untranslatable(ir[1], not polarity, effect, report, rule, mutate))
    untrans = t == "CTX" or (t == "MAT" and mutate == "K2" and effect == "forbid")
    if not untrans:
        return ir
    # positive leaf in a permit -> false; positive leaf in a forbid -> true
    safe = (effect == "forbid") == polarity
    value = safe
    if mutate == "K3" and t == "CTX":
        value = not safe
    if mutate == "K2" and t == "MAT":
        value = not safe
    report.append({"rule": rule, "leaf": ir[-1], "kind": t, "replaced_with": value,
                   "fail_closed": value == safe})
    return ("const", value)


def simplify(ir):
    t = ir[0]
    if t in ("or", "and"):
        a, b = simplify(ir[1]), simplify(ir[2])
        for x, y in ((a, b), (b, a)):
            if x[0] == "const":
                if t == "and":
                    return y if x[1] else ("const", False)
                return ("const", True) if x[1] else y
        return (t, a, b)
    if t == "not":
        a = simplify(ir[1])
        return ("const", not a[1]) if a[0] == "const" else ("not", a)
    return ir


def ir_relations(ir, neg=False, acc=None):
    acc = acc if acc is not None else defaultdict(set)
    t = ir[0]
    if t in ("or", "and"):
        ir_relations(ir[1], neg, acc), ir_relations(ir[2], neg, acc)
    elif t == "not":
        ir_relations(ir[1], not neg, acc)
    elif t in ("REL", "MAT"):
        acc[ir[1]].add(neg)
    elif t == "TTU":
        acc[(ir[1], ir[2])].add(neg)
    return acc


# ------------------------------------------------------------- renderers
def opl(ir):
    t = ir[0]
    if t == "or":
        return f"({opl(ir[1])} || {opl(ir[2])})"
    if t == "and":
        return f"({opl(ir[1])} && {opl(ir[2])})"
    if t == "not":
        return f"!{opl(ir[1])}"
    if t in ("REL", "MAT"):
        return f"this.related.{ir[1]}.includes(ctx.subject)"
    if t == "TTU":
        return f"this.related.{ir[1]}.traverse((x) => x.related.{ir[2]}.includes(ctx.subject))"
    if t == "const":
        return "true" if ir[1] else "false"
    raise ValueError(t)


def cedar_model(ir):
    t = ir[0]
    if t == "or":
        return f"({cedar_model(ir[1])} || {cedar_model(ir[2])})"
    if t == "and":
        return f"({cedar_model(ir[1])} && {cedar_model(ir[2])})"
    if t == "not":
        return f"!{cedar_model(ir[1])}"
    if t in ("REL", "MAT"):
        return f"(principal in resource.{ir[1]})"
    if t == "TTU":
        return f"(principal in resource.{ir[1]}.{ir[2]})"
    if t == "const":
        return "true" if ir[1] else "false"
    raise ValueError(t)


# --------------------------------------------------------------- tuples
def load_entities():
    return json.loads(cedarlib.ENTITIES.read_text())


def closure_users(ents):
    """users_in[uid] = set of user ids transitively in uid (Cedar `in`)."""
    parents = {(e["uid"]["type"], e["uid"]["id"]): [(p["type"], p["id"]) for p in e["parents"]] for e in ents}
    users_in = defaultdict(set)
    for (t, i) in parents:
        if t != "User":
            continue
        stack, seen = [(t, i)], set()
        while stack:
            n = stack.pop()
            for p in parents.get(n, []):
                if p not in seen:
                    seen.add(p)
                    users_in[p].add(i)
                    stack.append(p)
    return users_in


def keto_obj(userset_id):
    ns, rest = userset_id.split(":", 1)
    obj, rel = rest.split("#", 1)
    return ns, obj, rel


def build_tuples(ents, negated_rels, flatten):
    tuples = []
    users_in = closure_users(ents)

    def tup(ns, obj, rel, sub):
        t = {"namespace": ns, "object": obj, "relation": rel}
        if isinstance(sub, str):
            t["subject_id"] = sub
        else:
            t["subject_set"] = dict(zip(("namespace", "object", "relation"), sub))
        tuples.append(t)

    for e in ents:
        typ, eid = e["uid"]["type"], e["uid"]["id"]
        for p in e["parents"]:
            if p["type"] == "Group":
                tup("Group", p["id"], "members", eid if typ == "User" else ("Group", eid, "members"))
            elif p["type"] == "Userset":
                ns, obj, rel = keto_obj(p["id"])
                if flatten and rel in negated_rels:
                    continue  # emitted flattened below
                if typ == "User":
                    tup(ns, obj, rel, eid)
                elif typ == "Group":
                    tup(ns, obj, rel, ("Group", eid, "members"))
                elif typ == "Userset":
                    tup(ns, obj, rel, keto_obj(eid))
        if typ == "Document":
            tup("Document", eid, "folder", ("Folder", e["attrs"]["folder"]["__entity"]["id"], ""))
    if flatten:
        for e in ents:
            if e["uid"]["type"] == "Userset":
                ns, obj, rel = keto_obj(e["uid"]["id"])
                if rel in negated_rels:
                    for u in sorted(users_in.get(("Userset", e["uid"]["id"]), ())):
                        tup(ns, obj, rel, u)
    return tuples


def longest_chain(tuples):
    """Longest subject-set chain (edges node -> subject set) in the tuple graph."""
    g = defaultdict(list)
    for t in tuples:
        if "subject_set" in t:
            s = t["subject_set"]
            g[(t["namespace"], t["object"], t["relation"])].append((s["namespace"], s["object"], s["relation"]))
    memo = {}

    def depth(n, stack=()):
        if n in memo:
            return memo[n]
        if n in stack:
            raise SystemExit(f"cycle in tuple graph at {n}: refuse to translate")
        d = 1 + max((depth(c, stack + (n,)) for c in g.get(n, [])), default=0)
        memo[n] = d
        return d
    return max((depth(n) for n in list(g)), default=0)


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutate", choices=["K1", "K2", "K3", "K4", "K5"])
    ap.add_argument("--out", default=None)
    ap.add_argument("--no-proof", action="store_true")
    a = ap.parse_args()
    out = Path(a.out) if a.out else HERE / ("out" if not a.mutate else f"out-{a.mutate}")
    out.mkdir(parents=True, exist_ok=True)

    est = est_policies(cedarlib.POLICIES)
    mats, report = [], []
    rules = []  # (id, effect, actions or None, resource types or None, ir)
    for pid, p in est.items():
        rid = p["annotations"].get("id", pid)
        acts = None if p["action"]["op"] == "All" else [p["action"]["entity"]["id"]]
        rtypes = None if p["resource"]["op"] == "All" else [p["resource"]["entity_type"]]
        conds = [c for c in p["conditions"]]
        ir = ("const", True)
        for c in conds:
            ci = to_ir(c["body"], rid, mats)
            if c["kind"] == "unless":
                ci = ("not", ci)
            ir = ("and", ir, ci) if ir != ("const", True) else ci
        ir = simplify(replace_untranslatable(ir, True, p["effect"], report, rid, a.mutate))
        rules.append((rid, p["effect"], acts, rtypes, ir))
    if a.mutate == "K1":
        rules = [r for r in rules if not (r[1] == "forbid" and any(x[0] == "REL" for x in [r[4]]))]

    actions = {"Folder": ["view", "edit", "share"], "Document": ["view", "edit", "share", "delete", "purge"]}
    permits = {}
    for ns in NAMESPACES:
        for act in actions[ns]:
            app = [r for r in rules if (r[2] is None or act in r[2]) and (r[3] is None or ns in r[3])]
            pos = [r[4] for r in app if r[1] == "permit"]
            neg = [r[4] for r in app if r[1] == "forbid"]
            body = ("const", False)
            for x in pos:
                body = ("or", body, x)
            fb = ("const", False)
            for x in neg:
                fb = ("or", fb, x)
            permits[(ns, act)] = {"ir": simplify(("and", body, ("not", fb))),
                                  "sources": [r[0] for r in app]}

    # relations and their polarity
    pol = defaultdict(set)
    for v in permits.values():
        for k, s in ir_relations(v["ir"]).items():
            pol[k] |= s
    negated = {k for k, s in pol.items() if True in s and isinstance(k, str)}
    flatten = a.mutate != "K4"

    ents = load_entities()
    tuples = build_tuples(ents, negated, flatten)
    # materialised relations: evaluate each MAT expression with the real Cedar evaluator
    users = [e["uid"]["id"] for e in ents if e["uid"]["type"] == "User"]
    objs = [(e["uid"]["type"], e["uid"]["id"]) for e in ents if e["uid"]["type"] in NAMESPACES]
    mat_used = {m["name"]: m for m in mats if m["name"] in pol}
    mat_truth = {}
    for name, m in mat_used.items():
        pf = out / f"{name}.cedar"
        pf.write_text(f"permit (principal, action, resource) when {{ {m['expr']} }};\n")
        for u in users:
            for t, o in objs:
                dec, _, _ = cedarlib.authorize(f'User::"{u}"', 'Action::"view"', f'{t}::"{o}"', {}, policies=pf)
                mat_truth[(name, u, t, o)] = dec == "allow"
                if dec == "allow":
                    tuples.append({"namespace": t, "object": o, "relation": name, "subject_id": u})

    chain = longest_chain(tuples)
    max_depth = 5 if a.mutate in ("K4", "K5") else 2 * chain + 6

    # ------------------------------------------------------------- OPL
    rel_types = defaultdict(set)
    for t in tuples:
        key = (t["namespace"], t["relation"])
        if "subject_id" in t:
            rel_types[key].add("User")
        else:
            s = t["subject_set"]
            rel_types[key].add(s["namespace"] if s["relation"] == "" else f'SubjectSet<{s["namespace"]}, "{s["relation"]}">')
    for ns in NAMESPACES:
        for rel in ("viewer", "editor", "owner", "banned", *mat_used):
            rel_types[(ns, rel)] |= {"User"}
    lines = ['// GENERATED from policy/policies.cedar + policy/entities.json. Do not edit.',
             'import { Namespace, SubjectSet, Context } from "@ory/keto-namespace-types"', '',
             'class User implements Namespace {}', '',
             'class Group implements Namespace {',
             f'  related: {{ members: ({" | ".join(sorted(rel_types[("Group", "members")]))})[] }}', '}', '']
    omitted = []
    for ns in NAMESPACES:
        lines.append(f"class {ns} implements Namespace {{")
        lines.append("  related: {")
        for (n2, rel), ts in sorted(rel_types.items()):
            if n2 == ns:
                lines.append(f"    {rel}: ({' | '.join(sorted(ts))})[]")
        lines.append("  }")
        lines.append("  permits = {")
        for act in actions[ns]:
            v = permits[(ns, act)]
            if v["ir"] == ("const", False):
                # OPL has no boolean literals: an always-false permit is omitted (check -> deny)
                lines.append(f"    // {act}: omitted (always false after fail-closed folding; from {', '.join(v['sources'])})")
                omitted.append(f"{ns}.{act}")
                continue
            if v["ir"] == ("const", True):
                raise SystemExit(f"{ns}.{act} folds to true: refuse to emit an unconditional permit")
            lines.append(f"    // from: {', '.join(v['sources'])}")
            lines.append(f"    {act}: (ctx: Context): boolean => {opl(v['ir'])},")
        lines += ["  }", "}", ""]
    (out / "namespaces.keto.ts").write_text("\n".join(lines))
    (out / "tuples.json").write_text(json.dumps(tuples, indent=1) + "\n")
    (out / "keto.yml").write_text(
        "# GENERATED. Serve with: keto serve -c keto.yml\n"
        "version: v0.11.0\ndsn: memory\n"
        "namespaces:\n  location: file://./namespaces.keto.ts\n"
        "  experimental_strict_mode: true\n"
        f"limit:\n  max_read_depth: {max_depth}\n"
        "log:\n  level: warn\n")

    # -------------------------------------------------- Cedar model + proof
    schema_txt = cedarlib.SCHEMA.read_text()
    ext = "".join(f"  {n}: Userset,\n" for n in mat_used)
    ext_schema = re.sub(r"(  banned: Userset,\n)", lambda m: m.group(1) + ext, schema_txt)
    (out / "model.cedarschema").write_text(ext_schema)
    model = ["// Cedar model of the generated Keto configuration (trust base: OPL includes == Cedar `in`)."]
    for (ns, act), v in permits.items():
        model.append(f'@id("keto.{ns}.{act}")\npermit (principal, action == Action::"{act}", resource is {ns})\n'
                     f"when {{ {cedar_model(v['ir'])} }};")
    (out / "keto_model.cedar").write_text("\n".join(model) + "\n")
    assume = ["// Materialisation assumptions (checked exhaustively on the snapshot)."]
    for name, m in mat_used.items():
        if True in pol[name]:   # used under negation (forbid): expr => member
            assume.append(f'@id("assume.{name}")\nforbid (principal, action, resource) when {{ ({m["expr"]}) && !(principal in resource.{name}) }};')
        if False in pol[name]:  # used positively (permit): member => expr
            assume.append(f'@id("assume.{name}.pos")\nforbid (principal, action, resource) when {{ principal in resource.{name} && !({m["expr"]}) }};')
    (out / "keto_model_plus_assumptions.cedar").write_text("\n".join(model + assume) + "\n")

    # assumptions hold on the snapshot? (exhaustive, against real Cedar evaluation)
    tupleset = {(t["namespace"], t["object"], t["relation"], t.get("subject_id")) for t in tuples}
    assume_ok = all(((t, o, name, u) in tupleset) == truth for (name, u, t, o), truth in mat_truth.items())

    untrans = [r for r in report]
    summary = {"mutation": a.mutate, "out": str(out.relative_to(ROOT)), "tuples": len(tuples),
               "longest_subject_set_chain": chain, "max_read_depth": max_depth,
               "negated_relations": sorted(negated), "flattened": flatten,
               "materialised": [{"name": n, "rule": m["rule"], "expr": m["expr"]} for n, m in mat_used.items()],
               "untranslatable": untrans, "omitted_permits": omitted,
               "materialisation_assumptions_hold_on_snapshot": assume_ok}
    if not a.no_proof:
        proof = []
        for env in cedarlib.envs():
            r = cedarlib.symcc(env, "implies", "--policies1", out / "keto_model_plus_assumptions.cedar",
                               "--policies2", cedarlib.POLICIES, schema=out / "model.cedarschema")
            proof.append(r)
        summary["I6_proof"] = "proved" if all(r["status"] == "proved" for r in proof) else \
            "refuted" if any(r["status"] == "refuted" for r in proof) else "error"
        summary["I6_proof_runs"] = proof
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")

    print(f"Keto translation{' [' + a.mutate + ']' if a.mutate else ''}: {len(tuples)} tuples, "
          f"chain {chain}, max_read_depth {max_depth}, negated {sorted(negated)} "
          f"{'flattened' if flatten else 'NOT flattened'}")
    for r in untrans:
        print(f"  untranslatable: {r['rule']} {r['kind']} `{r['leaf']}` -> {r['replaced_with']} "
              f"({'fail-closed' if r['fail_closed'] else 'FAIL-OPEN'})")
    for n, m in mat_used.items():
        print(f"  materialised: {m['rule']} `{m['expr']}` -> relation {n}")
    print(f"  materialisation assumptions hold on snapshot: {assume_ok}")
    if not a.no_proof:
        print(f"  I6 (Keto model + assumptions => source), SymCC over all entity stores: {summary['I6_proof']}")
        for r in summary["I6_proof_runs"]:
            if r["status"] != "proved":
                print(f"    {r['env']}: {r['status']}")
                print("\n".join("      " + l for l in (r["counterexample"] or r["raw"]).split("\n")[:14]))
                break


if __name__ == "__main__":
    main()
