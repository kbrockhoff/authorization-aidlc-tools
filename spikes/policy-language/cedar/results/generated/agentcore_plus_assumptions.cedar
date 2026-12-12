@id("ac.A1")
@source_rule("A1")
permit (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___lookup_customer", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { (((principal.hasTag("clearance") && principal.hasTag("domains")) && principal.hasTag("employment")) && (((principal.getTag("domains") like "*\"sales\"*") && (principal.getTag("clearance") == "2")) && (principal.getTag("employment") != "contractor"))) };

@id("ac.A2.sales")
@source_rule("A2.sales")
permit (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___issue_refund", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { ((principal.hasTag("employment") && principal.hasTag("role")) && ((((["sales_analyst_us", "sales_analyst_eu"].contains(principal.getTag("role")) && (principal.getTag("employment") == "employee")) && (context.input has amount)) && context.input.amount.greaterThan(decimal("0.0"))) && context.input.amount.lessThanOrEqual(decimal("500.0")))) };

@id("ac.A2.finance")
@source_rule("A2.finance")
permit (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___issue_refund", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { ((principal.hasTag("employment") && principal.hasTag("role")) && (((((principal.getTag("role") == "finance_analyst") && (principal.getTag("employment") == "employee")) && (context.input has amount)) && context.input.amount.greaterThan(decimal("0.0"))) && context.input.amount.lessThanOrEqual(decimal("10000.0")))) };

@id("ac.A3")
@source_rule("A3")
forbid (principal is AgentCore::OAuthUser, action == AgentCore::Action::"crm___delete_customer", resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { true };

@id("ac.P6.agent")
@source_rule("P6.agent")
forbid (principal is AgentCore::OAuthUser, action in [AgentCore::Action::"crm___delete_customer", AgentCore::Action::"crm___lookup_customer"], resource == AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw")
when { (if principal.hasTag("employment") then (principal.getTag("employment") == "contractor") else true) };

// ASSUMPTION (trust base): IdP claim encoding of directory attributes
forbid (principal, action, resource) when { principal.hasTag("role") && principal.getTag("role") != principal.role };
forbid (principal, action, resource) when { principal.hasTag("domains") && ((principal.getTag("domains") like "*\"sales\"*") != principal.domains.contains(AgentCore::Domain::"sales")) };
forbid (principal, action, resource) when { principal.hasTag("domains") && ((principal.getTag("domains") like "*\"finance\"*") != principal.domains.contains(AgentCore::Domain::"finance")) };
forbid (principal, action, resource) when { principal.hasTag("domains") && ((principal.getTag("domains") like "*\"hr\"*") != principal.domains.contains(AgentCore::Domain::"hr")) };
forbid (principal, action, resource) when { principal.hasTag("regions") && ((principal.getTag("regions") like "*\"US\"*") != principal.regions.contains(AgentCore::Region::"US")) };
forbid (principal, action, resource) when { principal.hasTag("regions") && ((principal.getTag("regions") like "*\"EU\"*") != principal.regions.contains(AgentCore::Region::"EU")) };
forbid (principal, action, resource) when { principal.hasTag("regions") && ((principal.getTag("regions") like "*\"ALL\"*") != principal.regions.contains(AgentCore::Region::"ALL")) };
forbid (principal, action, resource) when { principal.hasTag("clearance") && ((principal.getTag("clearance") == "0") != (principal.clearance == 0)) };
forbid (principal, action, resource) when { principal.hasTag("clearance") && ((principal.getTag("clearance") == "1") != (principal.clearance == 1)) };
forbid (principal, action, resource) when { principal.hasTag("clearance") && ((principal.getTag("clearance") == "2") != (principal.clearance == 2)) };
forbid (principal, action, resource) when { principal.hasTag("clearance") && (principal.clearance < 0 || principal.clearance > 2) };
forbid (principal, action, resource) when { principal.hasTag("employment") && ((principal.getTag("employment") == "employee") != (principal.employment == AgentCore::Employment::"employee")) };
forbid (principal, action, resource) when { principal.hasTag("employment") && ((principal.getTag("employment") == "contractor") != (principal.employment == AgentCore::Employment::"contractor")) };
forbid (principal, action, resource) when { principal.hasTag("pii_access") && ((principal.getTag("pii_access") == "true") != principal.pii_access) };
forbid (principal, action, resource) when { principal.hasTag("can_write") && ((principal.getTag("can_write") == "true") != principal.can_write) };
