// Envelope (env: User, read, Column): a PII column is never read.
@id("PII-INV")
permit (principal, action, resource)
when { !resource.pii };
