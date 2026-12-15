// GENERATED: Lake Formation plan semantics as Cedar (trust base: LF model)

@id("lf.grant.1.column")
permit (principal == User::"data_engineer", action == Action::"read", resource is Column)
  when { [0, 1].contains(resource.table.classification) && !resource.pii };

@id("lf.grant.1.row")
permit (principal == User::"data_engineer", action == Action::"read", resource is Row)
  when { [0, 1].contains(resource.table.classification) };

@id("lf.grant.1.table")
permit (principal == User::"data_engineer", action == Action::"read", resource is Table)
  when { [0, 1].contains(resource.classification) };

@id("lf.grant.2.column")
permit (principal == User::"data_engineer", action == Action::"describe", resource is Column)
  when { [0, 1].contains(resource.table.classification) };

@id("lf.grant.2.table")
permit (principal == User::"data_engineer", action == Action::"describe", resource is Table)
  when { [0, 1].contains(resource.classification) };

@id("lf.grant.3.table")
permit (principal == User::"data_engineer", action == Action::"write", resource is Table)
  when { [0, 1].contains(resource.classification) };

@id("lf.grant.4.column")
permit (principal == User::"employee_viewer", action == Action::"read", resource is Column)
  when { [0].contains(resource.table.classification) && !resource.pii };

@id("lf.grant.4.row")
permit (principal == User::"employee_viewer", action == Action::"read", resource is Row)
  when { [0].contains(resource.table.classification) };

@id("lf.grant.4.table")
permit (principal == User::"employee_viewer", action == Action::"read", resource is Table)
  when { [0].contains(resource.classification) };

@id("lf.grant.5.column")
permit (principal == User::"employee_viewer", action == Action::"describe", resource is Column)
  when { [0].contains(resource.table.classification) };

@id("lf.grant.5.table")
permit (principal == User::"employee_viewer", action == Action::"describe", resource is Table)
  when { [0].contains(resource.classification) };

@id("lf.grant.6.column")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Column)
  when { [Domain::"finance"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) && !resource.pii };

@id("lf.grant.6.row")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Row)
  when { [Domain::"finance"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) };

@id("lf.grant.6.table")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Table)
  when { [Domain::"finance"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) };

@id("lf.grant.7.column")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Column)
  when { [Domain::"sales", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !resource.pii };

@id("lf.grant.7.row")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Row)
  when { [Domain::"sales", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.7.table")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Table)
  when { [Domain::"sales", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };

@id("lf.grant.8.column")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Column)
  when { [Domain::"finance"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) };

@id("lf.grant.8.table")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Table)
  when { [Domain::"finance"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) };

@id("lf.grant.9.column")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Column)
  when { [Domain::"sales", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.9.table")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Table)
  when { [Domain::"sales", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };

@id("lf.grant.10.column")
permit (principal == User::"hr_partner", action == Action::"read", resource is Column)
  when { [Domain::"sales", Domain::"finance"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.10.row")
permit (principal == User::"hr_partner", action == Action::"read", resource is Row)
  when { [Domain::"sales", Domain::"finance"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.10.table")
permit (principal == User::"hr_partner", action == Action::"read", resource is Table)
  when { [Domain::"sales", Domain::"finance"].contains(resource.database.domain) && [0].contains(resource.classification) };

@id("lf.grant.11.column")
permit (principal == User::"hr_partner", action == Action::"read", resource is Column)
  when { [Domain::"hr"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) };

@id("lf.grant.11.row")
permit (principal == User::"hr_partner", action == Action::"read", resource is Row)
  when { [Domain::"hr"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) };

@id("lf.grant.11.table")
permit (principal == User::"hr_partner", action == Action::"read", resource is Table)
  when { [Domain::"hr"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) };

@id("lf.grant.12.column")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Column)
  when { [Domain::"sales", Domain::"finance"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.12.table")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Table)
  when { [Domain::"sales", Domain::"finance"].contains(resource.database.domain) && [0].contains(resource.classification) };

@id("lf.grant.13.column")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Column)
  when { [Domain::"hr"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) };

@id("lf.grant.13.table")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Table)
  when { [Domain::"hr"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) };

@id("lf.grant.14.column")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };

@id("lf.grant.14.row")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) };

@id("lf.grant.14.table")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) && !(resource has row_region_column) };

@id("lf.grant.15.column")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };

@id("lf.grant.15.row")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Row)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) && !(resource.table has row_region_column) };

@id("lf.grant.15.table")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) && !(resource has row_region_column) };

@id("lf.grant.16.column")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.16.table")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };

@id("lf.grant.17.column")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) };

@id("lf.grant.17.table")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) };

@id("lf.grant.18.column")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };

@id("lf.grant.18.row")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) };

@id("lf.grant.18.table")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) && !(resource has row_region_column) };

@id("lf.grant.19.column")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };

@id("lf.grant.19.row")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Row)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) && !(resource.table has row_region_column) };

@id("lf.grant.19.table")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) && !(resource has row_region_column) };

@id("lf.grant.20.column")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.20.table")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };

@id("lf.grant.21.column")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1, 2].contains(resource.table.classification) };

@id("lf.grant.21.table")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [0, 1, 2].contains(resource.classification) };

@id("lf.grant.22.column")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };

@id("lf.grant.22.row")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) };

@id("lf.grant.22.table")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) && !(resource has row_region_column) };

@id("lf.grant.23.column")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };

@id("lf.grant.23.row")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Row)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1].contains(resource.table.classification) && !(resource.table has row_region_column) };

@id("lf.grant.23.table")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [0, 1].contains(resource.classification) && !(resource has row_region_column) };

@id("lf.grant.24.column")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };

@id("lf.grant.24.table")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };

@id("lf.grant.25.column")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [0, 1].contains(resource.table.classification) };

@id("lf.grant.25.table")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [0, 1].contains(resource.classification) };

@id("lf.dcf.orders__sales_analyst_eu.table")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource == Table::"sales.orders");

@id("lf.dcf.orders__sales_analyst_eu.columns")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Column)
  when { [Column::"sales.orders.order_id", Column::"sales.orders.customer_id", Column::"sales.orders.amount", Column::"sales.orders.region", Column::"sales.orders.order_date"].contains(resource) };

@id("lf.dcf.orders__sales_analyst_eu.rows")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Row)
  when { resource.table == Table::"sales.orders" && [Region::"EU"].contains(resource.region) };

@id("lf.dcf.customers__sales_analyst_eu.table")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource == Table::"sales.customers");

@id("lf.dcf.customers__sales_analyst_eu.columns")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Column)
  when { [Column::"sales.customers.customer_id", Column::"sales.customers.region", Column::"sales.customers.segment"].contains(resource) };

@id("lf.dcf.customers__sales_analyst_eu.rows")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Row)
  when { resource.table == Table::"sales.customers" && [Region::"EU"].contains(resource.region) };

@id("lf.dcf.orders__sales_analyst_us.table")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource == Table::"sales.orders");

@id("lf.dcf.orders__sales_analyst_us.columns")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Column)
  when { [Column::"sales.orders.order_id", Column::"sales.orders.customer_id", Column::"sales.orders.amount", Column::"sales.orders.region", Column::"sales.orders.order_date"].contains(resource) };

@id("lf.dcf.orders__sales_analyst_us.rows")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Row)
  when { resource.table == Table::"sales.orders" && [Region::"US"].contains(resource.region) };

@id("lf.dcf.customers__sales_analyst_us.table")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource == Table::"sales.customers");

@id("lf.dcf.customers__sales_analyst_us.columns")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Column)
  when { [Column::"sales.customers.customer_id", Column::"sales.customers.region", Column::"sales.customers.segment"].contains(resource) };

@id("lf.dcf.customers__sales_analyst_us.rows")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Row)
  when { resource.table == Table::"sales.customers" && [Region::"US"].contains(resource.region) };

@id("lf.dcf.orders__sales_contractor.table")
permit (principal == User::"sales_contractor", action == Action::"read", resource == Table::"sales.orders");

@id("lf.dcf.orders__sales_contractor.columns")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Column)
  when { [Column::"sales.orders.order_id", Column::"sales.orders.customer_id", Column::"sales.orders.amount", Column::"sales.orders.region", Column::"sales.orders.order_date"].contains(resource) };

@id("lf.dcf.orders__sales_contractor.rows")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Row)
  when { resource.table == Table::"sales.orders" && [Region::"US"].contains(resource.region) };

// GENERATED: binding assumptions (trust base). Named roles and catalog resources
// have exactly the attributes of the snapshot.
forbid (principal == User::"sales_analyst_us", action, resource)
  unless { principal.can_write == false && principal.clearance == 2 && principal.domains == [Domain::"sales"] && principal.employment == Employment::"employee" && principal.pii_access == false && principal.regions == [Region::"US"] && principal.role == "sales_analyst_us" };
forbid (principal == User::"sales_analyst_eu", action, resource)
  unless { principal.can_write == false && principal.clearance == 2 && principal.domains == [Domain::"sales"] && principal.employment == Employment::"employee" && principal.pii_access == false && principal.regions == [Region::"EU"] && principal.role == "sales_analyst_eu" };
forbid (principal == User::"sales_contractor", action, resource)
  unless { principal.can_write == false && principal.clearance == 2 && principal.domains == [Domain::"sales"] && principal.employment == Employment::"contractor" && principal.pii_access == false && principal.regions == [Region::"US"] && principal.role == "sales_contractor" };
forbid (principal == User::"finance_analyst", action, resource)
  unless { principal.can_write == false && principal.clearance == 2 && principal.domains == [Domain::"finance"] && principal.employment == Employment::"employee" && principal.pii_access == false && principal.regions == [Region::"ALL"] && principal.role == "finance_analyst" };
forbid (principal == User::"hr_partner", action, resource)
  unless { principal.can_write == false && principal.clearance == 2 && principal.domains == [Domain::"hr"] && principal.employment == Employment::"employee" && principal.pii_access == true && principal.regions == [Region::"ALL"] && principal.role == "hr_partner" };
forbid (principal == User::"data_engineer", action, resource)
  unless { principal.can_write == true && principal.clearance == 1 && principal.domains == [Domain::"sales", Domain::"finance", Domain::"hr"] && principal.employment == Employment::"employee" && principal.pii_access == false && principal.regions == [Region::"ALL"] && principal.role == "data_engineer" };
forbid (principal == User::"employee_viewer", action, resource)
  unless { principal.can_write == false && principal.clearance == 0 && principal.domains.isEmpty() && principal.employment == Employment::"employee" && principal.pii_access == false && principal.regions == [Region::"ALL"] && principal.role == "employee_viewer" };
forbid (principal, action, resource is Table)
  when { resource.database == Database::"finance" && !(resource.database.domain == Domain::"finance") };
forbid (principal, action, resource is Column)
  when { resource.table.database == Database::"finance" && !(resource.table.database.domain == Domain::"finance") };
forbid (principal, action, resource is Row)
  when { resource.table.database == Database::"finance" && !(resource.table.database.domain == Domain::"finance") };
forbid (principal, action, resource is Table)
  when { resource.database == Database::"hr" && !(resource.database.domain == Domain::"hr") };
forbid (principal, action, resource is Column)
  when { resource.table.database == Database::"hr" && !(resource.table.database.domain == Domain::"hr") };
forbid (principal, action, resource is Row)
  when { resource.table.database == Database::"hr" && !(resource.table.database.domain == Domain::"hr") };
forbid (principal, action, resource is Table)
  when { resource.database == Database::"sales" && !(resource.database.domain == Domain::"sales") };
forbid (principal, action, resource is Column)
  when { resource.table.database == Database::"sales" && !(resource.table.database.domain == Domain::"sales") };
forbid (principal, action, resource is Row)
  when { resource.table.database == Database::"sales" && !(resource.table.database.domain == Domain::"sales") };
forbid (principal, action, resource is Table)
  when { resource == Table::"sales.orders" && !(resource.classification == 1 && resource.database == Database::"sales" && (resource has row_region_column && resource.row_region_column == "region")) };
forbid (principal, action, resource is Column)
  when { resource.table == Table::"sales.orders" && !(resource.table.classification == 1 && resource.table.database == Database::"sales" && (resource.table has row_region_column && resource.table.row_region_column == "region")) };
forbid (principal, action, resource is Row)
  when { resource.table == Table::"sales.orders" && !(resource.table.classification == 1 && resource.table.database == Database::"sales" && (resource.table has row_region_column && resource.table.row_region_column == "region")) };
forbid (principal, action, resource is Table)
  when { resource == Table::"sales.customers" && !(resource.classification == 2 && resource.database == Database::"sales" && (resource has row_region_column && resource.row_region_column == "region")) };
forbid (principal, action, resource is Column)
  when { resource.table == Table::"sales.customers" && !(resource.table.classification == 2 && resource.table.database == Database::"sales" && (resource.table has row_region_column && resource.table.row_region_column == "region")) };
forbid (principal, action, resource is Row)
  when { resource.table == Table::"sales.customers" && !(resource.table.classification == 2 && resource.table.database == Database::"sales" && (resource.table has row_region_column && resource.table.row_region_column == "region")) };
forbid (principal, action, resource is Table)
  when { resource == Table::"finance.revenue_summary" && !(resource.classification == 1 && resource.database == Database::"finance" && !(resource has row_region_column)) };
forbid (principal, action, resource is Column)
  when { resource.table == Table::"finance.revenue_summary" && !(resource.table.classification == 1 && resource.table.database == Database::"finance" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Row)
  when { resource.table == Table::"finance.revenue_summary" && !(resource.table.classification == 1 && resource.table.database == Database::"finance" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Table)
  when { resource == Table::"finance.ledger" && !(resource.classification == 2 && resource.database == Database::"finance" && !(resource has row_region_column)) };
forbid (principal, action, resource is Column)
  when { resource.table == Table::"finance.ledger" && !(resource.table.classification == 2 && resource.table.database == Database::"finance" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Row)
  when { resource.table == Table::"finance.ledger" && !(resource.table.classification == 2 && resource.table.database == Database::"finance" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Table)
  when { resource == Table::"hr.org_chart" && !(resource.classification == 0 && resource.database == Database::"hr" && !(resource has row_region_column)) };
forbid (principal, action, resource is Column)
  when { resource.table == Table::"hr.org_chart" && !(resource.table.classification == 0 && resource.table.database == Database::"hr" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Row)
  when { resource.table == Table::"hr.org_chart" && !(resource.table.classification == 0 && resource.table.database == Database::"hr" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Table)
  when { resource == Table::"hr.employees" && !(resource.classification == 2 && resource.database == Database::"hr" && !(resource has row_region_column)) };
forbid (principal, action, resource is Column)
  when { resource.table == Table::"hr.employees" && !(resource.table.classification == 2 && resource.table.database == Database::"hr" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Row)
  when { resource.table == Table::"hr.employees" && !(resource.table.classification == 2 && resource.table.database == Database::"hr" && !(resource.table has row_region_column)) };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.orders.order_id" && !(resource.pii == false && resource.table == Table::"sales.orders") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.orders.customer_id" && !(resource.pii == false && resource.table == Table::"sales.orders") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.orders.amount" && !(resource.pii == false && resource.table == Table::"sales.orders") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.orders.region" && !(resource.pii == false && resource.table == Table::"sales.orders") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.orders.order_date" && !(resource.pii == false && resource.table == Table::"sales.orders") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.customers.customer_id" && !(resource.pii == false && resource.table == Table::"sales.customers") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.customers.full_name" && !(resource.pii == true && resource.table == Table::"sales.customers") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.customers.email" && !(resource.pii == true && resource.table == Table::"sales.customers") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.customers.region" && !(resource.pii == false && resource.table == Table::"sales.customers") };
forbid (principal, action, resource is Column)
  when { resource == Column::"sales.customers.segment" && !(resource.pii == false && resource.table == Table::"sales.customers") };
forbid (principal, action, resource is Column)
  when { resource == Column::"finance.revenue_summary.period" && !(resource.pii == false && resource.table == Table::"finance.revenue_summary") };
forbid (principal, action, resource is Column)
  when { resource == Column::"finance.revenue_summary.region" && !(resource.pii == false && resource.table == Table::"finance.revenue_summary") };
forbid (principal, action, resource is Column)
  when { resource == Column::"finance.revenue_summary.revenue" && !(resource.pii == false && resource.table == Table::"finance.revenue_summary") };
forbid (principal, action, resource is Column)
  when { resource == Column::"finance.ledger.entry_id" && !(resource.pii == false && resource.table == Table::"finance.ledger") };
forbid (principal, action, resource is Column)
  when { resource == Column::"finance.ledger.account" && !(resource.pii == false && resource.table == Table::"finance.ledger") };
forbid (principal, action, resource is Column)
  when { resource == Column::"finance.ledger.amount" && !(resource.pii == false && resource.table == Table::"finance.ledger") };
forbid (principal, action, resource is Column)
  when { resource == Column::"finance.ledger.memo" && !(resource.pii == false && resource.table == Table::"finance.ledger") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.org_chart.emp_id" && !(resource.pii == false && resource.table == Table::"hr.org_chart") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.org_chart.manager_id" && !(resource.pii == false && resource.table == Table::"hr.org_chart") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.org_chart.department" && !(resource.pii == false && resource.table == Table::"hr.org_chart") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.org_chart.title" && !(resource.pii == false && resource.table == Table::"hr.org_chart") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.employees.emp_id" && !(resource.pii == false && resource.table == Table::"hr.employees") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.employees.full_name" && !(resource.pii == true && resource.table == Table::"hr.employees") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.employees.national_id" && !(resource.pii == true && resource.table == Table::"hr.employees") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.employees.department" && !(resource.pii == false && resource.table == Table::"hr.employees") };
forbid (principal, action, resource is Column)
  when { resource == Column::"hr.employees.salary" && !(resource.pii == true && resource.table == Table::"hr.employees") };
