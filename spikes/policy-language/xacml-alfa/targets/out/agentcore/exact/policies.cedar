@id("A3__delete_customer")
@source("alfa/policy.alfa#A3")
forbid(
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"crm___delete_customer",
  resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw"
);

@id("A1__lookup_customer")
@source("alfa/policy.alfa#A1")
permit(
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"crm___lookup_customer",
  resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw"
)
when { ((principal.hasTag("clearance") && principal.hasTag("employment")) && ((principal.hasTag("client_id") && principal.getTag("client_id") == "sales_assistant") && ((principal.hasTag("domains") && principal.getTag("domains") like "*\"sales\"*") && (principal.getTag("clearance") == "confidential" && !((principal.hasTag("employment") && principal.getTag("employment") == "contractor")))))) };

@id("A2sales__issue_refund")
@source("alfa/policy.alfa#A2sales")
permit(
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"crm___issue_refund",
  resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw"
)
when { (context.input has amount && (((principal.hasTag("client_id") && principal.getTag("client_id") == "sales_assistant") && ((principal.hasTag("role") && principal.getTag("role") == "sales_analyst_us") || (principal.hasTag("role") && principal.getTag("role") == "sales_analyst_eu"))) && context.input.amount.lessThanOrEqual(decimal("500.0000")))) };

@id("A2finance__issue_refund")
@source("alfa/policy.alfa#A2finance")
permit(
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"crm___issue_refund",
  resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw"
)
when { (context.input has amount && (((principal.hasTag("client_id") && principal.getTag("client_id") == "sales_assistant") && (principal.hasTag("role") && principal.getTag("role") == "finance_analyst")) && context.input.amount.lessThanOrEqual(decimal("10000.0000")))) };
