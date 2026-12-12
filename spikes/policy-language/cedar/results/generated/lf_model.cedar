// GENERATED: Lake Formation plan semantics as Cedar (trust base: LF model)
@id("lf.grant.1.table")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) && !(resource has row_region_column) };
@id("lf.grant.1.column")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };
@id("lf.grant.1.row")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) };
@id("lf.grant.2.table")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) && !(resource has row_region_column) };
@id("lf.grant.2.column")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };
@id("lf.grant.2.row")
permit (principal == User::"sales_analyst_us", action == Action::"read", resource is Row)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) && !(resource.table has row_region_column) };
@id("lf.grant.3.table")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.3.column")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.4.table")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) };
@id("lf.grant.4.column")
permit (principal == User::"sales_analyst_us", action == Action::"describe", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) };
@id("lf.grant.5.table")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) && !(resource has row_region_column) };
@id("lf.grant.5.column")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };
@id("lf.grant.5.row")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) };
@id("lf.grant.6.table")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) && !(resource has row_region_column) };
@id("lf.grant.6.column")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };
@id("lf.grant.6.row")
permit (principal == User::"sales_analyst_eu", action == Action::"read", resource is Row)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) && !(resource.table has row_region_column) };
@id("lf.grant.7.table")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.7.column")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.8.table")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) };
@id("lf.grant.8.column")
permit (principal == User::"sales_analyst_eu", action == Action::"describe", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) };
@id("lf.grant.9.table")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) && !(resource has row_region_column) };
@id("lf.grant.9.column")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };
@id("lf.grant.9.row")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !(resource.table has row_region_column) };
@id("lf.grant.10.table")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [1, 0].contains(resource.classification) && !(resource has row_region_column) };
@id("lf.grant.10.column")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [1, 0].contains(resource.table.classification) && !(resource.table has row_region_column) && !resource.pii };
@id("lf.grant.10.row")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Row)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [1, 0].contains(resource.table.classification) && !(resource.table has row_region_column) };
@id("lf.grant.11.table")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.11.column")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.12.table")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Table)
  when { [Domain::"sales"].contains(resource.database.domain) && [1, 0].contains(resource.classification) };
@id("lf.grant.12.column")
permit (principal == User::"sales_contractor", action == Action::"describe", resource is Column)
  when { [Domain::"sales"].contains(resource.table.database.domain) && [1, 0].contains(resource.table.classification) };
@id("lf.grant.13.table")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Table)
  when { [Domain::"finance"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) };
@id("lf.grant.13.column")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Column)
  when { [Domain::"finance"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) && !resource.pii };
@id("lf.grant.13.row")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Row)
  when { [Domain::"finance"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) };
@id("lf.grant.14.table")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Table)
  when { [Domain::"hr", Domain::"sales"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.14.column")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Column)
  when { [Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !resource.pii };
@id("lf.grant.14.row")
permit (principal == User::"finance_analyst", action == Action::"read", resource is Row)
  when { [Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.15.table")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Table)
  when { [Domain::"finance"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) };
@id("lf.grant.15.column")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Column)
  when { [Domain::"finance"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) };
@id("lf.grant.16.table")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Table)
  when { [Domain::"hr", Domain::"sales"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.16.column")
permit (principal == User::"finance_analyst", action == Action::"describe", resource is Column)
  when { [Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.17.table")
permit (principal == User::"hr_partner", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"sales"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.17.column")
permit (principal == User::"hr_partner", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.17.row")
permit (principal == User::"hr_partner", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.18.table")
permit (principal == User::"hr_partner", action == Action::"read", resource is Table)
  when { [Domain::"hr"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) };
@id("lf.grant.18.column")
permit (principal == User::"hr_partner", action == Action::"read", resource is Column)
  when { [Domain::"hr"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) };
@id("lf.grant.18.row")
permit (principal == User::"hr_partner", action == Action::"read", resource is Row)
  when { [Domain::"hr"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) };
@id("lf.grant.19.table")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"sales"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.19.column")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.20.table")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Table)
  when { [Domain::"hr"].contains(resource.database.domain) && [2, 1, 0].contains(resource.classification) };
@id("lf.grant.20.column")
permit (principal == User::"hr_partner", action == Action::"describe", resource is Column)
  when { [Domain::"hr"].contains(resource.table.database.domain) && [2, 1, 0].contains(resource.table.classification) };
@id("lf.grant.21.table")
permit (principal == User::"data_engineer", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.database.domain) && [1, 0].contains(resource.classification) };
@id("lf.grant.21.column")
permit (principal == User::"data_engineer", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [1, 0].contains(resource.table.classification) && !resource.pii };
@id("lf.grant.21.row")
permit (principal == User::"data_engineer", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [1, 0].contains(resource.table.classification) };
@id("lf.grant.22.table")
permit (principal == User::"data_engineer", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.database.domain) && [1, 0].contains(resource.classification) };
@id("lf.grant.22.column")
permit (principal == User::"data_engineer", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [1, 0].contains(resource.table.classification) };
@id("lf.grant.23.table")
permit (principal == User::"data_engineer", action == Action::"write", resource is Table)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.database.domain) && [1, 0].contains(resource.classification) };
@id("lf.grant.24.table")
permit (principal == User::"employee_viewer", action == Action::"read", resource is Table)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.24.column")
permit (principal == User::"employee_viewer", action == Action::"read", resource is Column)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) && !resource.pii };
@id("lf.grant.24.row")
permit (principal == User::"employee_viewer", action == Action::"read", resource is Row)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
@id("lf.grant.25.table")
permit (principal == User::"employee_viewer", action == Action::"describe", resource is Table)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.database.domain) && [0].contains(resource.classification) };
@id("lf.grant.25.column")
permit (principal == User::"employee_viewer", action == Action::"describe", resource is Column)
  when { [Domain::"finance", Domain::"hr", Domain::"sales"].contains(resource.table.database.domain) && [0].contains(resource.table.classification) };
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
@id("lf.dcf.orders__sales_contractor.table")
permit (principal == User::"sales_contractor", action == Action::"read", resource == Table::"sales.orders");
@id("lf.dcf.orders__sales_contractor.columns")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Column)
  when { [Column::"sales.orders.order_id", Column::"sales.orders.customer_id", Column::"sales.orders.amount", Column::"sales.orders.region", Column::"sales.orders.order_date"].contains(resource) };
@id("lf.dcf.orders__sales_contractor.rows")
permit (principal == User::"sales_contractor", action == Action::"read", resource is Row)
  when { resource.table == Table::"sales.orders" && [Region::"US"].contains(resource.region) };
