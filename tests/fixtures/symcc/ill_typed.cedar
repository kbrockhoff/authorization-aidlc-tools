@id("ill_typed")
permit (principal is User, action == Action::"read", resource) when { principal.nope };
