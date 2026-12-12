// RB6 Only owners can share (no privilege escalation through share).
permit (principal, action, resource) when { principal in resource.owner };
