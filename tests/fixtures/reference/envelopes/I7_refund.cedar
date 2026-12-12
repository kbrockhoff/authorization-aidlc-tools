// I7 (inputs/invariants.md): refund authority. Every allowed issue_refund
// call is made for an employee in a refund role, with 0 < amount <= the
// role's limit; a missing amount fails closed. Promoted from the spike's
// declared property R2, which lacked the positivity and employment clauses.
@id("I7")
permit (principal, action, resource)
when {
  principal.employment == Employment::"employee" &&
  context.input has amount &&
  context.input.amount.greaterThan(decimal("0.0")) &&
  ((["sales_analyst_us", "sales_analyst_eu"].contains(principal.role) &&
    context.input.amount.lessThanOrEqual(decimal("500.0"))) ||
   (principal.role == "finance_analyst" &&
    context.input.amount.lessThanOrEqual(decimal("10000.0"))))
};
