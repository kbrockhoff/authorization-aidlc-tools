#!/usr/bin/env python3
"""Prototype: Cedar source -> AWS Lake Formation plan (LF-Tags,
tag-expression grants, data cells filters), plus the I6 check.

Method ("semantic compilation over the finite tag lattice"):
  1. Tag keys are the finite resource attributes: domain, classification,
     pii (column), row_filtered (table has a row-region column).
  2. For every IAM role (principal) and LF permission, the Cedar evaluator
     decides every point of the tag lattice (synthetic tables/columns/rows
     carrying each tag combination). Deny rules (P3, P6) are therefore
     compiled by *narrowing*: the forbidden points never appear in a grant.
  3. Allowed points are packed into tag expressions (AND across keys, OR
     within a key). Row-restricted access to row_filtered tables becomes a
     data cells filter per (role, table); its row filter is the residual
     of Cedar partial evaluation (scripts/run_cases.py).
  4. The plan is re-expressed as Cedar ("LF semantics model",
     out/lf_model.cedar) and SymCC proves  LF-model + bindings  =>  source
     in every request environment (I6 soundness). Bindings pin the
     attributes of named roles/tables to the directory/catalog - they are
     the trust base. Completeness (source allow => LF allow) is checked
     exhaustively over the real catalog x roles.

Usage: lf_translate.py [--policies FILE] [--mutate Y1|Y2]
"""
import argparse
import itertools
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import gen_entities as G  # noqa: E402
import run_cases  # noqa: E402
import symcc  # noqa: E402

DOMS = ["sales", "finance", "hr"]
CLS = ["public", "internal", "confidential"]
RANK = G.RANK
REGIONS = G.ROW_REGIONS
OUT = ROOT / "out"
RESULTS = ROOT / "results"
LF_PERMS = {"read": ["SELECT"], "describe": ["DESCRIBE"], "write": ["INSERT", "DELETE"]}


def ref(t, i):
    return {"__entity": {"type": t, "id": i}}


def synthetic():
    ents = [{"uid": {"type": "Database", "id": f"syn_{d}"}, "attrs": {"domain": ref("Domain", d)}, "parents": []} for d in DOMS]
    for d, c, rf in itertools.product(DOMS, CLS, [False, True]):
        t = f"syn_{d}.{c}.{'rf' if rf else 'norf'}"
        a = {"database": ref("Database", f"syn_{d}"), "classification": RANK[c]}
        if rf:
            a["row_region_column"] = "region"
        ents.append({"uid": {"type": "Table", "id": t}, "attrs": a, "parents": [{"type": "Database", "id": f"syn_{d}"}]})
        for p in (False, True):
            ents.append({"uid": {"type": "Column", "id": f"{t}.pii_{str(p).lower()}"},
                         "attrs": {"table": ref("Table", t), "pii": p}, "parents": [{"type": "Table", "id": t}]})
        if rf:
            for r in REGIONS:
                ents.append({"uid": {"type": "Row", "id": f"{t}#{r}"},
                             "attrs": {"table": ref("Table", t), "region": ref("Region", r)},
                             "parents": [{"type": "Table", "id": t}]})
    users = [e for e in G.build() if e["uid"]["type"] in ("User", "Gateway")]
    return ents + users


def decide(policies, ef, role, action, rtype, rid):
    d, pols, _ = run_cases.cedar_authorize(policies, ef, f'User::"{role}"', f'Action::"{action}"', f'{rtype}::"{rid}"')
    return d == "allow", pols


def pack(points, keys):
    """Exact cover of a set of tag points by boxes (dict key->sorted values).
    Greedy: group by first key, product-check the rest, then merge equal
    remainders across first-key values."""
    if not points:
        return []
    rest_by_first = {}
    for p in points:
        rest_by_first.setdefault(p[0], set()).add(p[1:])
    boxes = []
    for v, rest in rest_by_first.items():
        cols = [sorted({r[i] for r in rest}, key=str) for i in range(len(keys) - 1)]
        if len(rest) == len(list(itertools.product(*cols))):
            boxes.append(([v], cols))
        else:  # split on the next key
            for sub in pack(sorted(rest), keys[1:]):
                boxes.append(([v], [sub[k] for k in keys[1:]]))
    merged = {}
    for firsts, cols in boxes:
        merged.setdefault(json.dumps(cols), []).extend(firsts)
    return [{keys[0]: sorted(f), **{k: c for k, c in zip(keys[1:], json.loads(cj))}} for cj, f in merged.items()]


def compile_plan(policies):
    syn = synthetic()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(syn, f)
        ef = f.name
    real = G.build()
    roles = list(G.PRINCIPALS)
    grants, filters, trace = [], [], {}
    for role in roles:
        for action in ("read", "describe", "write"):
            col_pts, tbl_pts, rowfull = set(), set(), {}
            for d, c, rf in itertools.product(DOMS, CLS, [False, True]):
                t = f"syn_{d}.{c}.{'rf' if rf else 'norf'}"
                ok, pols = decide(policies, ef, role, action, "Table", t)
                if not ok:
                    continue
                if rf and action == "read":
                    full = all(decide(policies, ef, role, "read", "Row", f"{t}#{r}")[0] for r in REGIONS)
                    if not full:
                        continue  # becomes a data cells filter (below)
                tbl_pts.add((d, c, rf))
                trace.setdefault((role, action), set()).update(pols)
                if action in ("read", "describe"):
                    for p in (False, True):
                        okc, polc = decide(policies, ef, role, action, "Column", f"{t}.pii_{str(p).lower()}")
                        if okc:
                            col_pts.add((d, c, rf, p))
            if not tbl_pts:
                continue
            if action == "write":
                pts = {(d, c, rf, False) for d, c, rf in tbl_pts}
            else:
                pts = col_pts
                # consistency: a table is granted iff its non-PII columns are
                assert {(d, c, rf) for d, c, rf, p in pts if not p} == tbl_pts, (role, action)
            for box in pack(sorted(pts), ["domain", "classification", "row_filtered", "pii"]):
                expr = {"domain": box["domain"], "classification": box["classification"],
                        "row_filtered": [str(v).lower() for v in box["row_filtered"]],
                        "pii": [str(v).lower() for v in box["pii"]]}
                if set(expr["row_filtered"]) == {"false", "true"}:
                    del expr["row_filtered"]
                if set(expr["pii"]) == {"false", "true"}:
                    del expr["pii"]
                grants.append({"principal": f"role/{role}", "permissions": LF_PERMS[action],
                               "resource": {"LFTagPolicy": {"ResourceType": "TABLE", "Expression": expr}},
                               "grantable": False,
                               "source_rules": sorted(trace.get((role, action), []))})
        # data cells filters for row-restricted reads on real row-filtered tables
        rents = real
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f2:
            json.dump(rents, f2)
            ef2 = f2.name
        for e in rents:
            if e["uid"]["type"] != "Table" or "row_region_column" not in e["attrs"]:
                continue
            t = e["uid"]["id"]
            ok, pols = decide(policies, ef2, role, "read", "Table", t)
            if not ok:
                continue
            if all(decide(policies, ef2, role, "read", "Row", f"{t}#{r}")[0] for r in REGIONS):
                continue  # full-table tag grant covers it
            rowcol = e["attrs"]["row_region_column"]
            resid = run_cases.row_filter_residual(policies, rents, f'User::"{role}"', t, rowcol)
            sql = run_cases.residual_to_sql(resid, rowcol)
            cols = [c["uid"]["id"].split(".")[-1] for c in rents if c["uid"]["type"] == "Column"
                    and c["attrs"]["table"]["__entity"]["id"] == t
                    and decide(policies, ef2, role, "read", "Column", c["uid"]["id"])[0]]
            db, tbl = t.split(".")
            name = f"{tbl}__{role}"
            filters.append({"Name": name, "DatabaseName": db, "TableName": tbl,
                            "RowFilter": {"FilterExpression": sql}, "ColumnNames": cols,
                            "grant": {"principal": f"role/{role}", "permissions": ["SELECT"]},
                            "cedar_residual": resid, "source_rules": sorted(set(pols) | {"P4", "P3"})})
        os.unlink(ef2)
    os.unlink(ef)
    # tag assignments for the real catalog
    assigns = []
    for e in real:
        t, i, a = e["uid"]["type"], e["uid"]["id"], e["attrs"]
        if t == "Database":
            assigns.append({"resource": {"Database": i}, "tags": {"domain": a["domain"]["__entity"]["id"], "pii": "false", "row_filtered": "false"}})
        elif t == "Table":
            inv = {v: k for k, v in RANK.items()}
            tags = {"classification": inv[a["classification"]]}
            if "row_region_column" in a:
                tags["row_filtered"] = "true"
            assigns.append({"resource": {"Table": i}, "tags": tags})
        elif t == "Column" and a["pii"]:
            assigns.append({"resource": {"TableWithColumns": i}, "tags": {"pii": "true"}})
    plan = {
        "format": "lf-plan/0.1 (spike prototype)",
        "lf_tags": {"domain": DOMS, "classification": CLS, "pii": ["true", "false"], "row_filtered": ["true", "false"]},
        "tag_assignments": assigns,
        "grants": grants,
        "data_cells_filters": filters,
        "admin": {"data_lake_admins": ["role/policy_deployer"],
                  "revoke_IAMAllowedPrincipals": ["sales", "finance", "hr"],
                  "lf_tag_permissions": {"role/policy_deployer": ["ASSOCIATE", "ALTER", "DROP"]},
                  "source_rules": ["P7"]},
        "iam": {"note": "Data roles get lakeformation:GetDataAccess + read-only glue:Get*; no s3:* on registered locations (hole class 8a.3)."},
        "untranslatable": [
            {"rule": "A0-A4", "reason": "agent-plane rules are not data-plane grants; emitted to AgentCore/Google instead"},
            {"rule": "P7 (forbid)", "reason": "LF has no deny; enforced by absence of grants + admin config (data lake admins, no GRANTABLE, LF-Tag permissions) - checked by the target verifier, not expressible as a grant"},
            {"rule": "P6/P3 (forbid)", "reason": "translated exactly by narrowing (no residual gap)", "gap": False},
        ],
        "assumptions": [
            "LF grants combine as a union across tag-expression grants and data cells filters",
            "LF-Tags inherit database -> table -> column; a value assigned at a lower level overrides the inherited value for that key",
            "a principal with a full-table tag grant sees all rows (so row-filtered tables are excluded by the row_filtered tag for region-restricted roles)",
            "IAM role attributes (domains, clearance, ...) are fixed per role as in the directory (bindings)",
        ],
    }
    return plan


def lf_model_cedar(plan, mutate=None):
    """Re-express the plan as Cedar policies (LF semantics model)."""
    inv = {"public": 0, "internal": 1, "confidential": 2}
    out = ["// GENERATED: Lake Formation plan semantics as Cedar (trust base: LF model)"]
    actmap = {"SELECT": "read", "DESCRIBE": "describe", "INSERT": "write"}
    n = 0
    for g in plan["grants"]:
        act = actmap.get(g["permissions"][0])
        role = g["principal"].split("/")[1]
        e = g["resource"]["LFTagPolicy"]["Expression"]

        def conds(tbl):
            c = [f'[{", ".join(f"Domain::{chr(34)}{d}{chr(34)}" for d in e["domain"])}].contains({tbl}.database.domain)',
                 f'[{", ".join(str(inv[x]) for x in e["classification"])}].contains({tbl}.classification)']
            if "row_filtered" in e:
                rf = e["row_filtered"]
                c.append(f"({tbl} has row_region_column)" if rf == ["true"] else f"!({tbl} has row_region_column)")
            return c
        n += 1
        out.append(f'@id("lf.grant.{n}.table")\npermit (principal == User::"{role}", action == Action::"{act}", resource is Table)\n  when {{ {" && ".join(conds("resource"))} }};')
        if act in ("read", "describe"):
            pc = conds("resource.table")
            if "pii" in e:
                pc.append("resource.pii" if e["pii"] == ["true"] else "!resource.pii")
            out.append(f'@id("lf.grant.{n}.column")\npermit (principal == User::"{role}", action == Action::"{act}", resource is Column)\n  when {{ {" && ".join(pc)} }};')
        if act == "read":
            out.append(f'@id("lf.grant.{n}.row")\npermit (principal == User::"{role}", action == Action::"read", resource is Row)\n  when {{ {" && ".join(conds("resource.table"))} }};')
    for fl in plan["data_cells_filters"]:
        role = fl["grant"]["principal"].split("/")[1]
        t = f'{fl["DatabaseName"]}.{fl["TableName"]}'
        regs = fl["RowFilter"]["FilterExpression"].split("IN (")[1].rstrip(")").replace("'", "").split(", ")
        out.append(f'@id("lf.dcf.{fl["Name"]}.table")\npermit (principal == User::"{role}", action == Action::"read", resource == Table::"{t}");')
        cl = ", ".join(f'Column::"{t}.{c}"' for c in fl["ColumnNames"])
        out.append(f'@id("lf.dcf.{fl["Name"]}.columns")\npermit (principal == User::"{role}", action == Action::"read", resource is Column)\n  when {{ [{cl}].contains(resource) }};')
        rl = ", ".join(f'Region::"{r}"' for r in regs)
        out.append(f'@id("lf.dcf.{fl["Name"]}.rows")\npermit (principal == User::"{role}", action == Action::"read", resource is Row)\n  when {{ resource.table == Table::"{t}" && [{rl}].contains(resource.region) }};')
    if mutate == "Y1":
        out.append('@id("Y1.IAMAllowedPrincipals")\n// IAMAllowedPrincipals keeps ALL on database sales: every IAM principal with Glue/S3 access\n'
                   'permit (principal, action == Action::"read", resource is Column) when { resource.table.database == Database::"sales" };')
    if mutate == "Y2":
        out.append('@id("Y2.s3_bypass")\n// data_engineer has s3:GetObject on the hr/ prefix: whole files, all columns\n'
                   'permit (principal == User::"data_engineer", action == Action::"read", resource is Column) when { resource.table.database == Database::"hr" };')
    return "\n".join(out) + "\n"


def bindings_cedar():
    """Directory/catalog binding assumptions, as forbids added to the LF side."""
    real = G.build()
    out = ["// GENERATED: binding assumptions (trust base). Named roles/tables/columns",
           "// have exactly the attributes of the directory and catalog."]
    for e in real:
        t, i, a = e["uid"]["type"], e["uid"]["id"], e["attrs"]
        if t == "User":
            doms = ", ".join(f'Domain::"{d["__entity"]["id"]}"' for d in a["domains"])
            regs = ", ".join(f'Region::"{r["__entity"]["id"]}"' for r in a["regions"])
            out.append(f'forbid (principal == User::"{i}", action, resource) unless {{ principal.role == "{a["role"]}" && ' +
                       (f'principal.domains == [{doms}]' if doms else 'principal.domains.isEmpty()') + f' && principal.clearance == {a["clearance"]} && principal.regions == [{regs}] && ' +
                       f'principal.pii_access == {str(a["pii_access"]).lower()} && principal.employment == Employment::"{a["employment"]["__entity"]["id"]}" && ' +
                       f'principal.can_write == {str(a["can_write"]).lower()} }};')
        elif t == "Database":
            out.append(f'forbid (principal, action, resource is Table) when {{ resource.database == Database::"{i}" && resource.database.domain != Domain::"{a["domain"]["__entity"]["id"]}" }};')
            out.append(f'forbid (principal, action, resource is Column) when {{ resource.table.database == Database::"{i}" && resource.table.database.domain != Domain::"{a["domain"]["__entity"]["id"]}" }};')
            out.append(f'forbid (principal, action, resource is Row) when {{ resource.table.database == Database::"{i}" && resource.table.database.domain != Domain::"{a["domain"]["__entity"]["id"]}" }};')
        elif t == "Table":
            db = a["database"]["__entity"]["id"]
            ex = f'resource.database == Database::"{db}" && resource.classification == {a["classification"]} && resource.database.domain == Domain::"{db}"'
            # binding must also pin row filtering (found by SymCC: an unpinned
            # row_region_column let a Row of sales.orders match a tag grant)
            ex += " && (resource has row_region_column)" if "row_region_column" in a else " && !(resource has row_region_column)"
            out.append(f'forbid (principal, action, resource == Table::"{i}") unless {{ {ex} }};')
            exr = ex.replace("resource.", "resource.table.")
            out.append(f'forbid (principal, action, resource is Row) when {{ resource.table == Table::"{i}" && !({exr}) }};')
            out.append(f'forbid (principal, action, resource is Column) when {{ resource.table == Table::"{i}" && !({exr}) }};')
        elif t == "Column":
            tbl = a["table"]["__entity"]["id"]
            out.append(f'forbid (principal, action, resource == Column::"{i}") unless {{ resource.table == Table::"{tbl}" && resource.pii == {str(a["pii"]).lower()} }};')
    return "\n".join(out) + "\n"


def soundness_proof(model_file, bind_file, policies):
    both = OUT / (Path(model_file).stem + "+bindings.cedar")
    both.write_text(Path(model_file).read_text() + Path(bind_file).read_text())
    res = []
    for env in symcc.envs(actions={"read", "describe", "write"}):
        res.append(symcc.run(env, "implies", "--policies1", str(both), "--policies2", str(policies)))
    return res


def completeness(plan_model, policies):
    """Exhaustive over the real catalog x roles: source allow => LF allow."""
    real = G.build()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(real, f)
        ef = f.name
    gaps, extra, n = [], [], 0
    for role in G.PRINCIPALS:
        for e in real:
            t = e["uid"]["type"]
            for act in {"Table": ["read", "describe", "write"], "Column": ["read", "describe"], "Row": ["read"]}.get(t, []):
                n += 1
                s = decide(policies, ef, role, act, t, e["uid"]["id"])[0]
                l = decide(plan_model, ef, role, act, t, e["uid"]["id"])[0]
                if s and not l:
                    gaps.append(f"{role} {act} {t}::{e['uid']['id']}")
                if l and not s:
                    extra.append(f"{role} {act} {t}::{e['uid']['id']}")
    os.unlink(ef)
    return {"requests_checked": n, "source_allows_lf_denies": gaps, "lf_allows_source_denies": extra}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", default=str(ROOT / "policy" / "policies.cedar"))
    ap.add_argument("--mutate", choices=["Y1", "Y2"])
    a = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    RESULTS.mkdir(exist_ok=True)
    plan = compile_plan(a.policies)
    (HERE / "lf-plan.json").write_text(json.dumps(plan, indent=1) + "\n")
    tag = f"_{a.mutate}" if a.mutate else ""
    model = OUT / f"lf_model{tag}.cedar"
    model.write_text(lf_model_cedar(plan, a.mutate))
    bind = OUT / "lf_bindings.cedar"
    bind.write_text(bindings_cedar())
    v = subprocess.run([symcc.CEDAR, "validate", "-s", str(symcc.SCHEMA), "-p", str(model)], capture_output=True, text=True)
    print("lf model validates:", v.returncode == 0, v.stdout.strip()[:300])
    proof = soundness_proof(model, bind, a.policies)
    st = "proved" if all(r["status"] == "proved" for r in proof) else (
        "refuted" if any(r["status"] == "refuted" for r in proof) else "error")
    print(f"I6(LF) soundness: {st.upper()} ({len(proof)} envs, {round(sum(r['seconds'] for r in proof), 3)}s)")
    for r in proof:
        if r["status"] != "proved":
            print("  env", r["env"], r["status"])
            print("  " + (symcc.compact_cex(r["counterexample"]) or r["raw"]).replace("\n", "\n  "))
            break
    comp = completeness(model, a.policies)
    print(f"completeness: {comp['requests_checked']} requests, gaps={comp['source_allows_lf_denies']}, extra={comp['lf_allows_source_denies']}")
    print(f"grants={len(plan['grants'])} data_cells_filters={len(plan['data_cells_filters'])}")
    (RESULTS / f"i6_lakeformation{tag}.json").write_text(json.dumps(
        {"soundness": st, "queries": proof, "completeness": comp,
         "plan_file": "targets/lakeformation/lf-plan.json", "model_file": str(model.relative_to(ROOT))}, indent=1) + "\n")
    sys.exit(0 if st == "proved" and not comp["source_allows_lf_denies"] else 1)
