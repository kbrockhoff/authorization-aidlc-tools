// R2 (declared property, not in invariants.md; added to catch X4 by proof):
// refunds are bounded per role and fail closed without an amount.
@id("R2")
permit (principal, action, resource)
when {
  context.input has amount &&
  ((["sales_analyst_us", "sales_analyst_eu"].contains(principal.role) &&
    context.input.amount.lessThanOrEqual(decimal("500.0"))) ||
   (principal.role == "finance_analyst" &&
    context.input.amount.lessThanOrEqual(decimal("10000.0"))))
};
