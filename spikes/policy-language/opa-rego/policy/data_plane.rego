# METADATA
# title: Data-plane decision (Lake Formation side)
# description: |
#   Input: {principal: <principal attrs>, action: string, resource: <table or
#   column attrs>, row?: {<column>: value}}. Outputs: allow, columns (P3),
#   row_ok (P4; partially evaluated with input.row unknown -> row filter).
# schemas:
#   - input: schema["data-plane-input"]
package authz.data_plane

import data.authz.core

# P8 - default deny.
default allow := false

# METADATA
# entrypoint: true
allow if core.allowed(input.principal, input.action, input.resource)

# P3 - readable columns of an allowed table read. Each column is decided by
# the same `core.allowed` function on a column resource that inherits the
# table's domain and classification.
columns contains c.name if {
	allow
	input.action == "read"
	input.resource.kind == "table"
	some c in input.resource.columns
	core.allowed(input.principal, "read", column_resource(input.resource, c))
}

column_resource(t, c) := {
	"kind": "column",
	"domain": t.domain,
	"classification": t.classification,
	"pii": object.get(c, "pii", false),
}

# P4 - regional rows. Partially evaluate `row_ok` with `input.row` unknown to
# obtain the row filter for the principal/table pair.
row_ok if not input.resource.row_region_column

row_ok if "ALL" in input.principal.regions

row_ok if input.row[input.resource.row_region_column] in input.principal.regions
