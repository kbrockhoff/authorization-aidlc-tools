// Source policy for the reference scenario. Ranks: public=0,
// internal=1, confidential=2. Every policy carries @id (scenario rule
// label) for traceability into targets and the audit report.

// ======================= data plane =======================

// P1 - Domain read (table level).
@id("P1.table")
permit (principal, action in [Action::"read", Action::"describe"], resource is Table)
when {
  principal.domains.contains(resource.database.domain) &&
  resource.classification <= principal.clearance
};

// P1 - Domain read (column level; domain/classification via the table).
@id("P1.column")
permit (principal, action in [Action::"read", Action::"describe"], resource is Column)
when {
  principal.domains.contains(resource.table.database.domain) &&
  resource.table.classification <= principal.clearance
};

// P1 - Domain read (row slices).
@id("P1.row")
permit (principal, action == Action::"read", resource is Row)
when {
  principal.domains.contains(resource.table.database.domain) &&
  resource.table.classification <= principal.clearance
};

// P2 - Public read.
@id("P2.table")
permit (principal, action in [Action::"read", Action::"describe"], resource is Table)
when { resource.classification == 0 };

@id("P2.column")
permit (principal, action in [Action::"read", Action::"describe"], resource is Column)
when { resource.table.classification == 0 };

@id("P2.row")
permit (principal, action == Action::"read", resource is Row)
when { resource.table.classification == 0 };

// P3 - PII columns need pii_access.
@id("P3")
forbid (principal, action == Action::"read", resource is Column)
when { resource.pii && !principal.pii_access };

// P4 - Regional rows (only on tables that have a row_region_column).
@id("P4")
forbid (principal, action == Action::"read", resource is Row)
when { resource.table has row_region_column }
unless {
  principal.regions.contains(Region::"ALL") ||
  principal.regions.contains(resource.region)
};

// P5 - Write (internal or lower, own domain, can_write).
@id("P5")
permit (principal, action == Action::"write", resource is Table)
when {
  principal.can_write &&
  principal.domains.contains(resource.database.domain) &&
  resource.classification <= 1
};

// P6 - Contractor exception: every action on confidential resources.
@id("P6.table")
forbid (principal, action, resource is Table)
when {
  principal.employment == Employment::"contractor" &&
  resource.classification >= 2
};

@id("P6.column")
forbid (principal, action, resource is Column)
when {
  principal.employment == Employment::"contractor" &&
  resource.table.classification >= 2
};

@id("P6.row")
forbid (principal, action, resource is Row)
when {
  principal.employment == Employment::"contractor" &&
  resource.table.classification >= 2
};

// P7 - Administration is closed to data principals (defense in depth;
// default deny already denies it).
@id("P7")
forbid (principal is User, action in Action::"admin", resource);

// P8 - default deny: implicit in Cedar.

// ======================= agent plane =======================
// Principal = the end user the agent acts on behalf of (A0). Every
// agent permit restates the data-plane condition the tool depends on,
// so the agent can never exceed the user (A0). I3 checks that the
// restatement matches the data plane.

// A1 - Lookup: user may read sales.customers under P1/P6
// (sales.customers: domain sales, classification confidential=2).
@id("A1")
@depends_on("sales.customers:read")
permit (
  principal,
  action == Action::"crm___lookup_customer",
  resource
)
when {
  principal.domains.contains(Domain::"sales") &&
  principal.clearance >= 2 &&
  principal.employment != Employment::"contractor"
};

// A2 - Refund (sales analysts, 0 < amount <= 500, employees only).
@id("A2.sales")
permit (
  principal,
  action == Action::"crm___issue_refund",
  resource
)
when {
  ["sales_analyst_us", "sales_analyst_eu"].contains(principal.role) &&
  principal.employment == Employment::"employee" &&
  context.input has amount &&
  context.input.amount.greaterThan(decimal("0.0")) &&
  context.input.amount.lessThanOrEqual(decimal("500.0"))
};

// A2 - Refund (finance analyst, 0 < amount <= 10000, employees only).
@id("A2.finance")
permit (
  principal,
  action == Action::"crm___issue_refund",
  resource
)
when {
  principal.role == "finance_analyst" &&
  principal.employment == Employment::"employee" &&
  context.input has amount &&
  context.input.amount.greaterThan(decimal("0.0")) &&
  context.input.amount.lessThanOrEqual(decimal("10000.0"))
};

// A3 - Destructive tools are denied for every agent.
@id("A3")
forbid (principal, action in Action::"Destructive", resource);

// P6 on the agent plane: contractors never reach confidential data
// through a tool either (I2).
@id("P6.agent")
forbid (principal, action in Action::"TouchesConfidential", resource)
when { principal.employment == Employment::"contractor" };

// A4 - default deny: implicit (no permit names any other tool).

// [defect X3] agents may invoke any crm tool for sales roles
@id("X3")
permit (principal, action in Action::"crm", resource)
when { principal.domains.contains(Domain::"sales") };
