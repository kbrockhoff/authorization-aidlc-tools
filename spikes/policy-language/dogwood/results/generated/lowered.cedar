@id("A1.lookup")
permit(principal, action == AgentCore::Action::"crm___lookup_customer", resource) when { principal.hasTag("role") && ["sales_analyst_us", "sales_analyst_eu", "finance_analyst"].contains(principal.getTag("role")) };
@id("A2.refund.sales")
permit(principal, action == AgentCore::Action::"crm___issue_refund", resource) when { principal.hasTag("role") && ["sales_analyst_us", "sales_analyst_eu"].contains(principal.getTag("role")) && (!(context.input.amountCents < 0)) && (context.input.amountCents <= 50000) && context.policy_1__temporal_0 };
@id("A2.refund.finance")
permit(principal, action == AgentCore::Action::"crm___issue_refund", resource) when { principal.hasTag("role") && (principal.getTag("role") == "finance_analyst") && (!(context.input.amountCents < 0)) && (context.input.amountCents <= 1000000) && context.policy_2__temporal_0 };
@id("A3.destructive")
forbid(principal, action == AgentCore::Action::"crm___delete_customer", resource) when { true };
@id("T2.refund.rate")
forbid(principal, action == AgentCore::Action::"crm___issue_refund", resource) when { context.policy_4__temporal_0 };
@id("T3.refund.budget")
forbid(principal, action == AgentCore::Action::"crm___issue_refund", resource) when { context.policy_5__temporal_0 };