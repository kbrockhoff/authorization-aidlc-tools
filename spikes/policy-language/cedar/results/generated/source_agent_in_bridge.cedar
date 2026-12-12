@depends_on("sales.customers:read")
@id("A1")
permit (principal, action == AgentCore::Action::"crm___lookup_customer", resource)
when { ((principal.domains.contains(AgentCore::Domain::"sales") && (principal.clearance >= 2)) && (principal.employment != AgentCore::Employment::"contractor")) };

@id("A2.sales")
permit (principal, action == AgentCore::Action::"crm___issue_refund", resource)
when { ((((["sales_analyst_us", "sales_analyst_eu"].contains(principal.role) && (principal.employment == AgentCore::Employment::"employee")) && (context.input has amount)) && context.input.amount.greaterThan(decimal("0.0"))) && context.input.amount.lessThanOrEqual(decimal("500.0"))) };

@id("A2.finance")
permit (principal, action == AgentCore::Action::"crm___issue_refund", resource)
when { (((((principal.role == "finance_analyst") && (principal.employment == AgentCore::Employment::"employee")) && (context.input has amount)) && context.input.amount.greaterThan(decimal("0.0"))) && context.input.amount.lessThanOrEqual(decimal("10000.0"))) };

@id("A3")
forbid (principal, action in AgentCore::Action::"Destructive", resource);

@id("P6.agent")
forbid (principal, action in AgentCore::Action::"TouchesConfidential", resource)
when { (principal.employment == AgentCore::Employment::"contractor") };
