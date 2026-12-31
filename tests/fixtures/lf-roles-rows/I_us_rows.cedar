// Envelope (env: User, read, Row): a US analyst reads only the US rows of a
// regional table, whatever its users' session tags say.
@id("I_US_ROWS")
permit (principal, action, resource)
unless {
  principal in Role::"us_analyst" && resource.table has row_region_column &&
  resource.region != Region::"US"
};
