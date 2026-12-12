// RB4 Purge needs MFA in the request context and ownership.
permit (principal, action, resource is Document) when { context.mfa && principal in resource.owner };
