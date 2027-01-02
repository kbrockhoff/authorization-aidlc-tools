// Ranks: public=0, internal=1.

// US analysts read every table, but only the US rows of regional tables:
// a role-level row constraint, so a data cells filter per role and table.
@id("US.read")
permit (principal in Role::"us_analyst", action == Action::"read", resource);

@id("US.rows")
forbid (principal in Role::"us_analyst", action == Action::"read", resource is Row)
when { resource.table has row_region_column }
unless { resource.region == Region::"US" };

// Global analysts read everything, every row.
@id("GLOBAL.read")
permit (principal in Role::"global_analyst", action == Action::"read", resource);

// Partners read public data; on regional tables only the rows of their own
// regions, a session tag: no static filter can express it (fails closed).
@id("PARTNER.table")
permit (principal in Role::"partner", action == Action::"read", resource is Table)
when { resource.classification == 0 };

@id("PARTNER.column")
permit (principal in Role::"partner", action == Action::"read", resource is Column)
when { resource.table.classification == 0 };

@id("PARTNER.row")
permit (principal in Role::"partner", action == Action::"read", resource is Row)
when { resource.table.classification == 0 };

@id("PARTNER.rows")
forbid (principal in Role::"partner", action == Action::"read", resource is Row)
when { resource.table has row_region_column }
unless { principal.regions.contains(resource.region) };
