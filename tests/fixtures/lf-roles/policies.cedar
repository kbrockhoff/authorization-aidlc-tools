// Ranks: public=0, internal=1, confidential=2.

// Every user reads and describes public data.
@id("PUB.table")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Table)
when { resource.classification == 0 };

@id("PUB.column")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Column)
when { resource.table.classification == 0 };

// Finance analysts read finance data up to internal: no attribute needed.
@id("FIN.table")
permit (principal in Role::"finance_analyst", action in [Action::"read", Action::"describe"], resource is Table)
when { resource.database.domain == Domain::"finance" && resource.classification <= 1 };

@id("FIN.column")
permit (principal in Role::"finance_analyst", action in [Action::"read", Action::"describe"], resource is Column)
when { resource.table.database.domain == Domain::"finance" && resource.table.classification <= 1 };

// Sales analysts read sales data up to their clearance (a session tag).
@id("SALES.table")
permit (principal in Role::"sales_analyst", action == Action::"read", resource is Table)
when {
  resource.database.domain == Domain::"sales" &&
  principal.department == Department::"sales" &&
  resource.classification <= principal.clearance
};

@id("SALES.column")
permit (principal in Role::"sales_analyst", action == Action::"read", resource is Column)
when {
  resource.table.database.domain == Domain::"sales" &&
  principal.department == Department::"sales" &&
  resource.table.classification <= principal.clearance
};

// PII columns need pii_access (a session tag).
@id("PII")
forbid (principal, action == Action::"read", resource is Column)
when { resource.pii && !principal.pii_access };
