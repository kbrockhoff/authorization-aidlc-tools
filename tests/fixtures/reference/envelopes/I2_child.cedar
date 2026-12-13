// I2 envelope (env: User, <any data action>, Column|Row): confidential
// is the classification of the owning table.
@id("I2.child")
permit (principal, action, resource)
when { !(principal.employment == Employment::"contractor" && resource.table.classification == 2) };
