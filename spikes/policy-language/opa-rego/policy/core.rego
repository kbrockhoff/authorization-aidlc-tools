# METADATA
# title: Reference scenario - data-plane rules (attribute level)
# description: |
#   P1-P8 written as pure functions over attribute records (p = principal,
#   a = action, r = resource). Both decision packages call `allowed`, so the
#   data plane and the agent plane (A1/A0) share one definition.
#   Analyzable-subset rules (see lint/ and capabilities/) apply to this file.
package authz.core

# Ordered classification (scenario 1): public < internal < confidential.
rank := {"public": 0, "internal": 1, "confidential": 2}

read_actions := {"read", "describe"}

admin_actions := {"alter", "drop", "manage_tags", "grant"}

# ---------------------------------------------------------------- permits

# P1 - Domain read.
permit(p, a, r) if {
	a in read_actions
	r.domain in p.domains
	rank[r.classification] <= rank[p.clearance]
}

# P2 - Public read.
permit(_, a, r) if {
	a in read_actions
	r.classification == "public"
}

# P5 - Write (never confidential).
permit(p, a, r) if {
	a == "write"
	p.can_write == true
	r.domain in p.domains
	rank[r.classification] <= rank.internal
}

# ------------------------------------------------------------------ denies
# Deny conditions must fire when an attribute is missing (fail closed), so
# negative tests on principal attributes use `not x == true` rather than
# `x != true` (which is undefined, i.e. does not fire, when x is missing).

# P6 - Contractor exception: every action on confidential resources.
deny(p, _, r) if {
	not p.employment == "employee"
	r.classification == "confidential"
}

# P3 - PII columns need pii_access.
deny(p, a, r) if {
	a == "read"
	r.kind == "column"
	r.pii == true
	not p.pii_access == true
}

# P7 - Administration is closed for every data principal.
deny(_, a, _) if {
	a in admin_actions
}

# ------------------------------------------------- combining (deny-overrides)
# The ONLY rule that may combine permit and deny. Lint rule
# `analyzable/combining-shape` enforces this exact shape. P8 (default deny)
# follows because `allowed` is undefined unless a permit fires.
allowed(p, a, r) if {
	permit(p, a, r)
	not deny(p, a, r)
}
