@id("ac.P6.agent")
@source_rule("P6.agent")
forbid (principal is AgentCore::OAuthUser, action in [AgentCore::Action::"crm___delete_customer", AgentCore::Action::"crm___lookup_customer"], resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { (if principal.hasTag("employment") then (principal.getTag("employment") == "contractor") else true) };
