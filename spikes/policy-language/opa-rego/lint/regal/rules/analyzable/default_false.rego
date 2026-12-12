# METADATA
# description: A package that defines `allow` must declare `default allow := false` (P8/A4), and no other default may be true
package custom.regal.rules.analyzable["default-false"]

import data.custom.regal.rules.analyzable.common
import data.regal.result

report contains violation if {
	common.decision_package
	some rule in input.rules
	common.rule_name(rule) == "allow"
	not has_default_false
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}

report contains violation if {
	common.decision_package
	some rule in input.rules
	rule["default"] == true
	rule.head.value.value != false
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}

has_default_false if {
	some rule in input.rules
	rule["default"] == true
	common.rule_name(rule) == "allow"
	rule.head.value.value == false
}
