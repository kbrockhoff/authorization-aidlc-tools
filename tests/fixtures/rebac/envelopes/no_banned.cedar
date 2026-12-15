// Envelope: a principal banned on an object can do nothing on it (R7).
@id("K1")
permit (principal, action, resource)
when { !(principal in resource.banned) };
