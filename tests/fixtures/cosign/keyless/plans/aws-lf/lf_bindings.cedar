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
