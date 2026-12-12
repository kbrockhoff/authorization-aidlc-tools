@id("ac.A2.finance")
@source_rule("A2.finance")
permit (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___issue_refund", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { (principal.hasTag("role") && (((principal.getTag("role") == "finance_analyst") && (context.input has amount)) && context.input.amount.lessThanOrEqual(decimal("10000.0")))) };
