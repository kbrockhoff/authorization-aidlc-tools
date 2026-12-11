# METADATA
# description: |
#   Every agent-plane permit must pin `input.tool.name` to a string literal,
#   so no permit can match a tool added later (I4, hole classes 8b.2 / 8c.4).
package custom.regal.rules.analyzable["tool-name-pinned"]

import data.custom.regal.rules.analyzable.common
import data.regal.result

report contains violation if {
	input["package"].path[2].value == "agent"
	some rule in input.rules
	common.rule_name(rule) == "permit"
	not pins_tool(rule)
	violation := result.fail(rego.metadata.chain(), result.location(rule))
}

pins_tool(rule) if {
	some expr in rule.body
	not expr.negated
	is_array(expr.terms)
	common.last(expr.terms[0].value) == "equal"
	some i in [1, 2]
	[x | some t in expr.terms[i].value; x := t.value] == ["input", "tool", "name"]
	expr.terms[3 - i].type == "string"
}
