// I1 envelope (env: User, read, Column): a PII column is readable only
// by a user whose pii_access session tag is true.
@id("I1")
permit (principal, action, resource)
when { !resource.pii || principal.pii_access };
