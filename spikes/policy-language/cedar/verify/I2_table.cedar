// I2 envelope (env: User, <any data action>, Table): contractors never
// act on confidential (rank 2) tables.
@id("I2.table")
permit (principal, action, resource)
when { !(principal.employment == Employment::"contractor" && resource.classification == 2) };
