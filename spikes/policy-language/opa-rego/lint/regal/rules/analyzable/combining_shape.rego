# METADATA
# description: |
#   Deny-overrides must be structural. Every non-default `allow`/`allowed`
#   rule body is exactly `permit[(args)]; not deny[(args)]` with identical
#   arguments, or a single call to `core.allowed(...)`.
package custom.regal.rules.analyzable["combining-shape"]

import data.custom.regal.rules.analyzable.common
import data.regal.result

report contains violation if {
	common.decision_package
	some rule in input.rules
	not rule["default"]
	common.rule_name(rule) in common.combiner_names
	not valid_shape(rule)
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}

valid_shape(rule) if {
	count(rule.body) == 2
	not rule.body[0].negated
	common.called(rule.body[0]) == "permit"
	rule.body[1].negated == true
	common.called(rule.body[1]) == "deny"
	same_args(rule.body[0], rule.body[1])
}

valid_shape(rule) if {
	count(rule.body) == 1
	not rule.body[0].negated
	common.called(rule.body[0]) == "allowed"
}

same_args(a, b) if {
	not is_array(a.terms)
	not is_array(b.terms)
}

same_args(a, b) if {
	is_array(a.terms)
	is_array(b.terms)
	strip(array.slice(a.terms, 1, count(a.terms))) == strip(array.slice(b.terms, 1, count(b.terms)))
}

strip(ts) := [t.value | some t in ts]
