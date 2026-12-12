@id("ac.A1")
@source_rule("A1")
permit (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___lookup_customer", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { (((principal.hasTag("clearance") && principal.hasTag("domains")) && principal.hasTag("employment")) && (((principal.getTag("domains") like "*\"sales\"*") && (principal.getTag("clearance") == "2")) && (principal.getTag("employment") != "contractor"))) };
