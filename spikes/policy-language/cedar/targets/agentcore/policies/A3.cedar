@id("ac.A3")
@source_rule("A3")
forbid (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___delete_customer", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { true };
