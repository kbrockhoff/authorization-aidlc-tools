// I2 envelope (env: User, <any crm tool>, Gateway): contractors never
// reach confidential data through a tool.
@id("I2.agent")
permit (principal, action, resource)
when { !(principal.employment == Employment::"contractor" && action in Action::"TouchesConfidential") };
