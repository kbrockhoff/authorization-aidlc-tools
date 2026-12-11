@id("R1.child")
permit (principal, action, resource)
when { resource.table.classification <= principal.clearance || resource.table.classification == 0 };
