// RB1 Exclusion: a principal in resource.banned is never allowed any action.
permit (principal, action, resource) unless { principal in resource.banned };
