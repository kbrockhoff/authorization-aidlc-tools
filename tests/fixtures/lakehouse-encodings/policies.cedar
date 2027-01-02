// Ranks: public=0, internal=1, confidential=2.

// A user reads tables in their domains up to their clearance: a set and a
// rank together (one mapping per combination, authztools-ngl.5/6).
@id("DOMAIN.table")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Table)
when {
  principal.domains.contains(resource.database.domain) &&
  resource.classification <= principal.clearance
};

@id("DOMAIN.column")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Column)
when {
  principal.domains.contains(resource.table.database.domain) &&
  resource.table.classification <= principal.clearance
};

// Nobody reads or describes PII columns.
@id("PII")
forbid (principal, action, resource is Column)
when { resource.pii };
