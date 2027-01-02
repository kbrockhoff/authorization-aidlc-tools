// Ranks: public=0, internal=1.

// A department reads its own domain, in any tenant and zone: the source has
// no tenant concept. The acme mappings grant only acme's consumption zone.
@id("DEPT.table")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Table)
when { principal.department == resource.database.domain };

@id("DEPT.column")
permit (principal is User, action in [Action::"read", Action::"describe"], resource is Column)
when { principal.department == resource.table.database.domain };
