# Vendored for the differential test in tests/test_lakehouse_reconciler.py (authztools-1tm):
# terraform-aws-lakehouse v0.6.0 (tag v0.6.0, commit 09e690c), modules/abac-reconciler/src/reconciler.py.
# Do not edit: replace it with the released file when the module changes.
"""Lake Formation ABAC reconciler for one tenant (spec 004, native_grant method).

The tenant module renders desired.json next to this file. Each run lists the tenant's tables,
reads their effective LF-tags, computes the conditioned grants every native mapping needs, lists
the grants the reconciler owns on the tenant's resources, and revokes and grants the difference.

Design notes (plan Compute; sandbox-results.md):
- Grants go to <account>:IAMPrincipals. Lake Formation rejects conditions on role principals and
  conditions cannot name the caller, so every condition starts with the tenant's eligibility tag
  term (spec FR-007, sandbox S1).
- Ownership is carried in the grant: every condition ends with a tautology marker. Only marked
  grants are ever revoked, so static personas, attribute roles, and hand-made conditioned grants
  are never touched (plan R5).
- Tables get SELECT on the matching columns only. Lake Formation rejects a conditioned DESCRIBE on
  a named table, and column SELECT plus database DESCRIBE is enough to query (sandbox S3, S4).
- Row filters are RLS policies with dynamic attributes, attached through an LF-tag expression to
  each eligible principal (sandbox S8, plan step 4a).
- Any configuration problem fails closed: no grant or revoke call is made.
"""

import json
import os
import time

PERMISSIONS = ("SELECT",)
DB_PERMISSIONS = ("DESCRIBE",)
LABELS = ("domain", "sensitivity", "regulation")


class ConfigError(Exception):
    """desired.json is missing, malformed, or inconsistent."""


# ----
# Configuration
# ----

_REQUIRED = {
    "version": int,
    "tenant": str,
    "account_id": str,
    "name_prefix": str,
    "tenant_tag": dict,
    "zone_key": str,
    "zones": dict,
    "lf_keys": dict,
    "eligibility_tag": str,
    "mappings": dict,
}
_MAPPING_REQUIRED = {
    "session_tag_key": str,
    "label": str,
    "values": dict,
    "zones": list,
    "eligible_principals": list,
    "regulations": list,
    "require_session_tags": dict,
}


def load_desired(path):
    """Read and validate desired.json. Raises ConfigError on any problem."""
    try:
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    validate_desired(state)
    return state


def validate_desired(state):
    if not isinstance(state, dict):
        raise ConfigError("desired state must be an object")
    for key, kind in _REQUIRED.items():
        if not isinstance(state.get(key), kind):
            raise ConfigError(f"desired state field {key} is missing or not {kind.__name__}")
    if state["version"] != 1:
        raise ConfigError(f"unsupported desired state version {state['version']}")
    for key in ("sensitivity", "domain", "regulations"):
        if key not in state["lf_keys"]:
            raise ConfigError(f"lf_keys.{key} is missing")
    for z, zone in state["zones"].items():
        if not isinstance(zone, dict) or not zone.get("catalog_id") or not zone.get("database"):
            raise ConfigError(f"zone {z} needs catalog_id and database")
    for name, m in state["mappings"].items():
        for key, kind in _MAPPING_REQUIRED.items():
            if not isinstance(m.get(key), kind):
                raise ConfigError(f"mapping {name} field {key} is missing or not {kind.__name__}")
        if m["label"] not in LABELS:
            raise ConfigError(f"mapping {name} label {m['label']} is not drivable")
        if not m["values"] or not m["eligible_principals"]:
            raise ConfigError(f"mapping {name} needs values and eligible_principals")
        if m["label"] != "sensitivity" and not isinstance(m.get("sensitivity_values"), list):
            raise ConfigError(f"mapping {name} needs sensitivity_values")
        for z in m["zones"]:
            if z not in state["zones"]:
                raise ConfigError(f"mapping {name} zone {z} is not a tenant zone")
        rf = m.get("row_filter")
        if rf is not None and (not rf.get("expression") or not rf.get("columns")):
            raise ConfigError(f"mapping {name} row_filter needs expression and columns")


# ----
# Conditions
# ----


def _quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def marker(tenant):
    return f"{_quote('lakehouse-abac:' + tenant)} == {_quote('lakehouse-abac:' + tenant)}"


def _tag_term(key, values):
    vals = ", ".join(_quote(v) for v in sorted(set(values)))
    return (f"context.iam.principalTags.hasTag({_quote(key)}) && "
            f"[{vals}].contains(context.iam.principalTags.getTag({_quote(key)}))")


def cedar_condition(tenant, eligibility_tag, tag_key, tag_values, required=None):
    """Eligibility term first, then the mapped tag, then each required tag, then the marker."""
    terms = [_tag_term(eligibility_tag, ["true"]), _tag_term(tag_key, tag_values)]
    for key in sorted(required or {}):
        terms.append(_tag_term(key, required[key]))
    terms.append(marker(tenant))
    return " && ".join(terms)


def is_owned(grant, tenant):
    expr = ((grant or {}).get("Condition") or {}).get("Expression") or ""
    return expr.endswith(marker(tenant))


# ----
# Labels and matching
# ----


def _tags(entries):
    return {t["TagKey"]: t["TagValues"][0] for t in entries or [] if t.get("TagValues")}


def effective_labels(table_tags, column_tags, database_tags):
    """001 inheritance: tables inherit database tags, columns inherit table tags.

    column_tags is {column: [LFTag, ...]}. Returns (table_labels, {column: labels}).
    """
    table = {**_tags(database_tags), **_tags(table_tags)}
    columns = {c: {**table, **_tags(tags)} for c, tags in column_tags.items()}
    return table, columns


def _regulation_ok(state, mapping, labels, driven=None):
    for reg, key in state["lf_keys"]["regulations"].items():
        value = labels.get(key)
        if reg == driven:
            if value not in ("no", "yes"):
                return False
        elif value not in (("no", "yes") if reg in mapping["regulations"] else ("no",)):
            return False
    return True


def matches(state, mapping, label_value, labels, zone):
    """True when a resource with these labels falls inside the mapping for this label value."""
    keys = state["lf_keys"]
    tt = state["tenant_tag"]
    if labels.get(tt["key"]) != tt["value"] or zone not in mapping["zones"]:
        return False
    label = mapping["label"]
    if label == "sensitivity":
        if labels.get(keys["sensitivity"]) != label_value:
            return False
    elif labels.get(keys["sensitivity"]) not in mapping["sensitivity_values"]:
        return False
    if label == "domain":
        if labels.get(keys["domain"]) != label_value:
            return False
    elif mapping.get("domains") is not None and labels.get(keys["domain"]) not in mapping["domains"]:
        return False
    # A driven regulation reaches data with or without that regulation, like the attribute-role
    # expression (driven key ["no","yes"]); every other regulation key must be allowed
    if label == "regulation" and label_value not in keys["regulations"]:
        return False
    return _regulation_ok(state, mapping, labels, driven=label_value if label == "regulation" else None)


# ----
# Desired grants
# ----


def _resource_key(resource_type, catalog_id, database, table=None, columns=None):
    return (resource_type, catalog_id, database, table, tuple(sorted(columns)) if columns else None)


def desired_grants(state, tables):
    """tables: list of dicts with zone, catalog_id, database, name, table_labels, column_labels.

    Returns a set of (resource_key, permissions, condition).
    """
    tenant, elig = state["tenant"], state["eligibility_tag"]
    out = set()
    for m in state["mappings"].values():
        required = m.get("require_session_tags") or {}
        all_values = list(m["values"])
        for z in m["zones"]:
            zone = state["zones"][z]
            out.add((_resource_key("DATABASE", zone["catalog_id"], zone["database"]), DB_PERMISSIONS,
                     cedar_condition(tenant, elig, m["session_tag_key"], all_values, required)))
        for t in tables:
            if t["zone"] not in m["zones"]:
                continue
            # Columns each tag value sees: the union over the label values it translates to
            by_columns = {}
            for tv, label_values in m["values"].items():
                cols = frozenset(
                    c for c, labels in t["column_labels"].items()
                    if any(matches(state, m, lv, labels, t["zone"]) for lv in label_values)
                )
                if cols:
                    by_columns.setdefault(cols, []).append(tv)
            for cols, tvs in by_columns.items():
                out.add((_resource_key("TABLE", t["catalog_id"], t["database"], t["name"], cols), PERMISSIONS,
                         cedar_condition(tenant, elig, m["session_tag_key"], tvs, required)))
    return out


# ----
# AWS reads
# ----


def list_tables(lf, glue, state):
    """Every table in every tenant zone, with effective labels."""
    tables = []
    for z, zone in sorted(state["zones"].items()):
        token = None
        while True:
            kw = {"CatalogId": zone["catalog_id"], "DatabaseName": zone["database"]}
            if token:
                kw["NextToken"] = token
            try:
                resp = glue.get_tables(**kw)
            except glue.exceptions.EntityNotFoundException:
                break
            for t in resp.get("TableList", []):
                tags = lf.get_resource_lf_tags(
                    Resource={"Table": {"CatalogId": zone["catalog_id"], "DatabaseName": zone["database"], "Name": t["Name"]}},
                    ShowAssignedLFTags=False,
                )
                columns = {c["Name"]: [] for c in t.get("StorageDescriptor", {}).get("Columns", [])}
                for c in tags.get("LFTagsOnColumns", []):
                    columns[c["Name"]] = c.get("LFTags", [])
                table_labels, column_labels = effective_labels(tags.get("LFTagsOnTable"), columns, tags.get("LFTagOnDatabase"))
                tables.append({"zone": z, "catalog_id": zone["catalog_id"], "database": zone["database"],
                               "name": t["Name"], "table_labels": table_labels, "column_labels": column_labels})
            token = resp.get("NextToken")
            if not token:
                break
    return tables


def _grant_key(entry):
    r = entry["Resource"]
    if "Database" in r:
        key = _resource_key("DATABASE", r["Database"]["CatalogId"], r["Database"]["Name"])
    elif "TableWithColumns" in r:
        t = r["TableWithColumns"]
        key = _resource_key("TABLE", t["CatalogId"], t["DatabaseName"], t["Name"], t.get("ColumnNames") or ["*"])
    elif "Table" in r:
        t = r["Table"]
        key = _resource_key("TABLE", t["CatalogId"], t["DatabaseName"], t.get("Name"), ["*"])
    else:
        key = ("OTHER", json.dumps(r, sort_keys=True), None, None, None)
    return (key, tuple(sorted(entry.get("Permissions", []))), entry["Condition"]["Expression"])


def actual_grants(lf, state, tables):
    """Owned grants on the tenant's databases and tables, listed by resource for all principals.

    Every tenant zone is listed, not only current mapping zones, so grants left in a zone a mapping
    dropped are still found (analysis G3). Returns {grant_key: raw entry}.
    """
    resources = [{"Database": {"CatalogId": z["catalog_id"], "Name": z["database"]}} for _, z in sorted(state["zones"].items())]
    resources += [{"Table": {"CatalogId": t["catalog_id"], "DatabaseName": t["database"], "Name": t["name"]}} for t in tables]
    owned = {}
    for resource in resources:
        token = None
        while True:
            kw = {"Resource": resource}
            if token:
                kw["NextToken"] = token
            resp = lf.list_permissions(**kw)
            for entry in resp.get("PrincipalResourcePermissions", []):
                if is_owned(entry, state["tenant"]):
                    owned[_grant_key(entry)] = entry
            token = resp.get("NextToken")
            if not token:
                break
    return owned


def _grant_resource(key):
    rtype, catalog_id, database, table, columns = key
    if rtype == "DATABASE":
        return {"Database": {"CatalogId": catalog_id, "Name": database}}
    return {"TableWithColumns": {"CatalogId": catalog_id, "DatabaseName": database, "Name": table, "ColumnNames": list(columns)}}


# ----
# Row filters (RLS)
# ----


def rls_policy_name(state, mapping):
    return f"{state['name_prefix']}-{state['tenant']}-abac-{mapping}"


def native_eligible(state):
    """Every eligible principal of the tenant's native mappings. Native grants accept any principal
    carrying the tenant's eligibility tag (FR-007), so a row filter must bind all of them, not only
    the principals its own mapping names."""
    return sorted({p for m in state["mappings"].values() for p in m["eligible_principals"]})


def desired_rls(state):
    """{policy name: {mapping, expression, columns, attachments: {principal: resource}}}"""
    out = {}
    tt = state["tenant_tag"]
    principals = native_eligible(state)
    for name, m in sorted(state["mappings"].items()):
        rf = m.get("row_filter")
        if not rf:
            continue
        resource = {"LFTagPolicy": {"CatalogId": state["account_id"], "ResourceType": "TABLE", "Expression": [
            {"TagKey": tt["key"], "TagValues": [tt["value"]]},
            {"TagKey": state["zone_key"], "TagValues": sorted(m["zones"])},
        ]}}
        out[rls_policy_name(state, name)] = {
            "mapping": name,
            "expression": rf["expression"],
            "columns": dict(sorted(rf["columns"].items())),
            "attachments": {p: resource for p in principals},
        }
    return out


def _same_resource(a, b):
    """Compare LF-tag policy resources regardless of expression order and empty fields."""
    def norm(r):
        p = (r or {}).get("LFTagPolicy")
        if p is None:
            return json.dumps(r, sort_keys=True)
        expr = sorted((e["TagKey"], tuple(sorted(e["TagValues"]))) for e in p.get("Expression") or [])
        return (p.get("CatalogId"), p.get("ResourceType"), tuple(expr))
    return norm(a) == norm(b)


def _paged(call, key, **kw):
    items, token = [], None
    while True:
        if token:
            kw["NextToken"] = token
        resp = call(**kw)
        items += resp.get(key, [])
        token = resp.get("NextToken")
        if not token:
            return items


def reconcile_rls(lf, state, revoke_all=False, before_unfiltered=None):
    """Ensure policies and attachments owned by the tenant's name prefix.

    before_unfiltered(mapping) runs before a step that leaves a filtered mapping without its filter
    (replacing the policy), so the caller can revoke that mapping's grants first. A failure on one
    policy does not stop the others. Returns (counts, mappings whose filter is not in place).
    """
    prefix = f"{state['name_prefix']}-{state['tenant']}-abac-"
    want = {} if revoke_all else desired_rls(state)
    have = {p["Name"]: p for p in _paged(lf.list_rls_policies, "RLSPolicies") if p["Name"].startswith(prefix)}
    counts = {"rls_created": 0, "rls_updated": 0, "rls_deleted": 0, "rls_attached": 0, "rls_detached": 0}

    def sync_attachments(name, wanted):
        """Detach every attachment not in wanted ({principal: resource}); return the missing ones."""
        missing = dict(wanted)
        for a in _paged(lf.list_rls_policy_attachments, "RLSPolicyAttachments", PolicyName=name):
            if a.get("DefaultRLSPolicy"):
                # Never ours: a default policy applies to every principal (sandbox S8)
                continue
            principal = a["Principal"]["DataLakePrincipalIdentifier"]
            if principal in missing and _same_resource(missing[principal], a["Resource"]):
                del missing[principal]
                continue
            lf.detach_rls_policy(Name=name, Principal=a["Principal"], Resource=a["Resource"])
            counts["rls_detached"] += 1
        return missing

    for name in sorted(set(have) - set(want)):
        sync_attachments(name, {})
        lf.delete_rls_policy(Name=name)
        counts["rls_deleted"] += 1
    failed = set()
    for name, spec in want.items():
        try:
            ensure_policy(lf, name, spec, have.get(name), counts, sync_attachments, before_unfiltered)
        except Exception as e:  # noqa: BLE001 - isolate each policy; the caller withholds its grants and raises
            print(json.dumps({"rls_error": name, "error": str(e)}))
            failed.add(spec["mapping"])
    return counts, failed


def ensure_policy(lf, name, spec, current, counts, sync_attachments, before_unfiltered):
    columns = [{"Name": c, "Type": t} for c, t in spec["columns"].items()]
    if current is not None:
        current_columns = {c["Name"]: c["Type"] for c in current.get("AttachmentColumns", [])}
        if current_columns != spec["columns"]:
            # Columns cannot be updated in place: detach, delete, and recreate. The mapping's grants
            # go first, so no session reads its tables while the filter is gone.
            if before_unfiltered:
                before_unfiltered(spec["mapping"])
            sync_attachments(name, {})
            lf.delete_rls_policy(Name=name)
            counts["rls_deleted"] += 1
            current = None
        elif current.get("FilterExpression") != spec["expression"]:
            lf.update_rls_policy(Name=name, FilterExpression=spec["expression"])
            counts["rls_updated"] += 1
    if current is None:
        lf.create_rls_policy(Name=name, AttachmentColumns=columns, FilterExpression=spec["expression"])
        counts["rls_created"] += 1
        missing = dict(spec["attachments"])
    else:
        missing = sync_attachments(name, spec["attachments"])
    for principal, resource in missing.items():
        # No condition and never SetDefault: conditions are rejected on role and LF-tag
        # attachments, and the dynamic attribute already fails closed (sandbox S8)
        lf.attach_rls_policy(Name=name, Principal={"DataLakePrincipalIdentifier": principal}, Resource=resource)
        counts["rls_attached"] += 1


# ----
# Reconcile
# ----


class RowFilterError(Exception):
    """A row filter could not be put in place; its mapping's grants were withheld."""


def reconcile(lf, glue, state, revoke_all=False):
    """Revoke unwanted grants, put row filters in place, then grant.

    A filtered mapping's grants are made only once its filter is attached, and are revoked while
    it is not, so no session reads a filtered mapping's tables without the filter.
    """
    tables = list_tables(lf, glue, state)
    by_mapping = {} if revoke_all else {
        name: desired_grants({**state, "mappings": {name: m}}, tables) for name, m in state["mappings"].items()
    }
    have = actual_grants(lf, state, tables)
    present = set(have)
    principal = {"DataLakePrincipalIdentifier": f"{state['account_id']}:IAMPrincipals"}
    counts = {"revoked": 0, "granted": 0}

    def wanted(excluded=()):
        return set().union(set(), *(g for name, g in by_mapping.items() if name not in excluded))

    def revoke(keys):
        for key in sorted(keys & present, key=repr):
            entry = have[key]
            lf.revoke_permissions(Principal=entry["Principal"], Resource=entry["Resource"],
                                  Permissions=entry["Permissions"], Condition={"Expression": entry["Condition"]["Expression"]})
            present.discard(key)
            counts["revoked"] += 1

    # Revoke before grant, so a replaced condition never leaves both in place
    revoke(present - wanted())
    unfiltered = set()

    def before_unfiltered(mapping):
        unfiltered.add(mapping)
        revoke(present - wanted(unfiltered))

    rls_counts, failed = reconcile_rls(lf, state, revoke_all=revoke_all, before_unfiltered=before_unfiltered)
    # A filter that failed withholds its mapping's grants (revoking any that exist); a filter that
    # was replaced successfully gets its grants back below
    want = wanted(failed)
    revoke(present - want)
    for key in sorted(want - present, key=repr):
        resource_key, permissions, condition = key
        # Never grantable (FR-008)
        lf.grant_permissions(Principal=principal, Resource=_grant_resource(resource_key),
                             Permissions=list(permissions), Condition={"Expression": condition})
        present.add(key)
        counts["granted"] += 1
    result = {**counts, "tables": len(tables), **rls_counts}
    if failed:
        raise RowFilterError(f"row filters not in place for mappings {sorted(failed)}; their grants are withheld: {result}")
    return result


# ----
# Handler
# ----


def _metric(tenant, name):
    print(json.dumps({
        "_aws": {"Timestamp": int(time.time() * 1000), "CloudWatchMetrics": [
            {"Namespace": "Lakehouse/ABAC", "Dimensions": [["Tenant"]], "Metrics": [{"Name": name, "Unit": "Count"}]}]},
        "Tenant": tenant, name: 1,
    }))


def route(event):
    """'revoke_all' for Terraform destroy, otherwise 'reconcile' (schedule, Terraform, CloudTrail)."""
    event = event or {}
    if (event.get("tf") or {}).get("action") == "delete" or event.get("action") == "revoke_all":
        return "revoke_all"
    return "reconcile"


def handler(event, context, lf=None, glue=None):
    start = time.time()
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.environ.get("CONFIG_PATH", "desired.json"))
    try:
        state = load_desired(path)
    except ConfigError:
        # Fail closed: no grant or revoke call is made, and the alarm fires
        _metric(os.environ.get("TENANT", "unknown"), "ReconcileErrors")
        raise
    action = route(event)
    if lf is None or glue is None:
        import boto3  # imported here so unit tests run without credentials

        lf = lf or boto3.client("lakeformation")
        glue = glue or boto3.client("glue")
    try:
        result = reconcile(lf, glue, state, revoke_all=(action == "revoke_all"))
    except Exception:
        _metric(state["tenant"], "ReconcileErrors")
        raise
    result.update({"action": action, "tenant": state["tenant"], "duration_ms": int((time.time() - start) * 1000)})
    print(json.dumps(result))
    _metric(state["tenant"], "ReconcileSuccess")
    return result
