// RB2 Contractors never act on confidential objects, whatever relationships they hold.
permit (principal, action, resource)
unless { principal.employment == "contractor" && resource.classification == "confidential" };
