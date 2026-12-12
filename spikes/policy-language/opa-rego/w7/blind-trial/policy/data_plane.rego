package authz.data_plane

# Classification / clearance ordering: public < internal < confidential.
rank := {"public": 0, "internal": 1, "confidential": 2}

read_actions := {"read", "describe"}

default allow := false

default row_ok := false

p := input.principal

r := input.resource

classification_le(c, limit) if rank[c] <= rank[limit]

# P1 - domain read.
grant if {
	input.action in read_actions
	r.domain in p.domains
	classification_le(r.classification, p.clearance)
}

# P2 - public read.
grant if {
	input.action in read_actions
	r.classification == "public"
}

# P5 - write.
grant if {
	input.action == "write"
	p.can_write == true
	r.domain in p.domains
	classification_le(r.classification, "internal")
}

# P6 - contractor exception (overrides P1-P5).
deny if {
	p.employment == "contractor"
	r.classification == "confidential"
}

# P3 - reading a PII column requires pii_access.
deny if {
	input.action == "read"
	r.kind == "column"
	object.get(r, "pii", false) == true
	not p.pii_access == true
}

# P7 is implicit: alter/drop/manage_tags/grant never match a grant rule.
# P8 - default deny.
allow if {
	grant
	not deny
}

# P3 - readable columns for an allowed table read.
columns contains col.name if {
	allow
	input.action == "read"
	r.kind == "table"
	some col in r.columns
	column_readable(col)
}

column_readable(col) if not object.get(col, "pii", false) == true

column_readable(_) if p.pii_access == true

# P4 - regional rows.
row_ok if {
	allow
	not r.row_region_column
}

row_ok if {
	allow
	"ALL" in p.regions
}

row_ok if {
	allow
	not "ALL" in p.regions
	input.row[r.row_region_column] in p.regions
}
