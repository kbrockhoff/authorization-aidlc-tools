# METADATA
# description: |
#   Constructs outside the SMT-encodable subset: else, with, every,
#   comprehensions, and iteration (`some`) inside permit/deny/allow rules.
package custom.regal.rules.analyzable["restricted-constructs"]

import data.custom.regal.rules.analyzable.common
import data.regal.result

decision_rule_names := {"permit", "deny", "allow", "allowed"}

report contains violation if {
	common.decision_package
	some rule in input.rules
	rule["else"]
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}

report contains violation if {
	common.decision_package
	some rule in input.rules
	some expr in rule.body
	expr["with"]
	violation := result.fail(rego.metadata.chain(), result.location(expr))
}

report contains violation if {
	common.decision_package
	some rule in input.rules
	walk(rule, [_, node])
	node.type in {"arraycomprehension", "setcomprehension", "objectcomprehension", "every"}
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}

report contains violation if {
	common.decision_package
	some rule in input.rules
	common.rule_name(rule) in decision_rule_names
	walk(rule.body, [_, node])
	node.symbols
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}
