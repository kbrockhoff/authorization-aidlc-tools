# METADATA
# description: |
#   `permit` may only be referenced from a combining rule, so no decision can
#   use a permit without also checking deny.
package custom.regal.rules.analyzable["no-bypass"]

import data.custom.regal.rules.analyzable.common
import data.regal.result

report contains violation if {
	common.decision_package
	some rule in input.rules
	not common.rule_name(rule) in common.combiner_names
	some expr in rule.body
	common.called(expr) == "permit"
	violation := result.fail(rego.metadata.chain(), result.location(expr))
}
