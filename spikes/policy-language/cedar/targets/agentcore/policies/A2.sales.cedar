@id("ac.A2.sales")
@source_rule("A2.sales")
permit (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___issue_refund", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { ((principal.hasTag("employment") && principal.hasTag("role")) && ((((["sales_analyst_us", "sales_analyst_eu"].contains(principal.getTag("role")) && (principal.getTag("employment") == "employee")) && (context.input has amount)) && context.input.amount.greaterThan(decimal("0.0"))) && context.input.amount.lessThanOrEqual(decimal("500.0")))) };
