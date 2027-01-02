// Lint L10: tenant taken from a principal attribute (a session tag).
@id("SAME-TENANT")
permit (principal is User, action == Action::"read", resource is Table)
when { principal has tenant && principal.tenant == resource.database.tenant };
