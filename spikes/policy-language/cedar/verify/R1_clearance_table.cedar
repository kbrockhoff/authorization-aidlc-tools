// R1 (declared property, not in invariants.md; added to catch X2 by proof):
// a table is readable/describable only if classification <= clearance
// or it is public.
@id("R1.table")
permit (principal, action, resource)
when { resource.classification <= principal.clearance || resource.classification == 0 };
