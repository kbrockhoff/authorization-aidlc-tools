# METADATA
# description: Shared helpers for the analyzable-subset rules (not a rule itself)
package custom.regal.rules.analyzable.common

# rule_name returns the last segment of a rule head ref ("allow", "permit", ...)
rule_name(rule) := name if {
	ref := rule.head.ref
	name := ref[count(ref) - 1].value
}

# called returns the name of the rule/function an expression references or calls.
called(expr) := expr.terms.value if expr.terms.type == "var"

called(expr) := last(expr.terms.value) if expr.terms.type == "ref"

called(expr) := last(expr.terms[0].value) if is_array(expr.terms)

last(ref) := ref[count(ref) - 1].value

combiner_names := {"allow", "allowed"}

decision_package if input["package"].path[1].value == "authz"
