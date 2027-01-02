// Ranks: public=0, internal=1, confidential=2.

// Everyone reads public data.
@id("PUB.table")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Table)
when { resource.classification == 0 };

@id("PUB.column")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Column)
when { resource.table.classification == 0 };

// A department reads its own domain up to internal; marketing also reads sales.
@id("DEPT.table")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Table)
when {
  resource.classification <= 1 &&
  ((principal.department == Department::"sales" && resource.database.domain == Domain::"sales") ||
   (principal.department == Department::"finance" && resource.database.domain == Domain::"finance") ||
   (principal.department == Department::"marketing" &&
    [Domain::"sales", Domain::"marketing"].contains(resource.database.domain)))
};

@id("DEPT.column")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Column)
when {
  resource.table.classification <= 1 &&
  ((principal.department == Department::"sales" && resource.table.database.domain == Domain::"sales") ||
   (principal.department == Department::"finance" && resource.table.database.domain == Domain::"finance") ||
   (principal.department == Department::"marketing" &&
    [Domain::"sales", Domain::"marketing"].contains(resource.table.database.domain)))
};

// Senior sales staff read confidential sales data: two session tags together.
// One conditional mapping (Department drives domain, Level ANDed in): two
// single-label mappings would add up and over-grant (authztools-ngl.5).
@id("SENIOR.table")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Table)
when {
  principal.department == Department::"sales" && principal.level == "senior" &&
  resource.database.domain == Domain::"sales"
};

@id("SENIOR.column")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Column)
when {
  principal.department == Department::"sales" && principal.level == "senior" &&
  resource.table.database.domain == Domain::"sales"
};

// Nobody reads PII columns.
@id("PII")
forbid (principal, action == Action::"read", resource is Column)
when { resource.pii };

// Finance writes finance tables (lakehouse mappings are read-only).
@id("WRITE")
permit (principal is User, action == Action::"write", resource is Table)
when { principal.department == Department::"finance" && resource.database.domain == Domain::"finance" };
