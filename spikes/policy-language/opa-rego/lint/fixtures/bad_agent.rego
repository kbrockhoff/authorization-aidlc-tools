# Negative fixture: every analyzable-subset rule must fire on this file.
package authz.agent

default allow := true

allow if permit

allow if {
	permit
	not deny
	input.x == 1
}

shortcut if permit

deny if input.tool.annotations.destructive_hint != false

permit if {
	input.tool.server == "crm"
	input.user.role in {"sales_analyst_us"}
}

permit if {
	some t in input.tools
	t == input.tool.name
}

permit if {
	input.tool.name == "crm.lookup_customer"
} else := false

x := [y | some y in input.a]

z if {
	allow with input as {}
}
