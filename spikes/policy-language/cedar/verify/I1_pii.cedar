// I1 envelope (env: User, read, Column): a PII column is readable only
// by a principal with pii_access.
@id("I1")
permit (principal, action, resource)
when { !resource.pii || principal.pii_access };
