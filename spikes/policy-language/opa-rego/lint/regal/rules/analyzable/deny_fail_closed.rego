# METADATA
# description: |
#   `!=` inside a deny rule is undefined (does not fire) when the attribute is
#   missing, so the deny fails OPEN. Use `not x == v` instead.
package custom.regal.rules.analyzable["deny-fail-closed"]

import data.custom.regal.rules.analyzable.common
import data.regal.result

report contains violation if {
	common.decision_package
	some rule in input.rules
	common.rule_name(rule) == "deny"
	some expr in rule.body
	is_array(expr.terms)
	common.last(expr.terms[0].value) == "neq"
	violation := result.fail(rego.metadata.chain(), result.location(expr))
}
