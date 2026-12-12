// Zanzibar-style rewrite rules, written as Cedar policies.

// Computed usersets: owner => editor => viewer (union).
@id("R1.view")
permit (principal, action == Action::"view", resource)
when {
  principal in resource.viewer ||
  principal in resource.editor ||
  principal in resource.owner
};

@id("R2.edit")
permit (principal, action == Action::"edit", resource)
when { principal in resource.editor || principal in resource.owner };

@id("R3.share")
permit (principal, action == Action::"share", resource)
when { principal in resource.owner };

// Intersection + one-hop tuple-to-userset: delete a document only if you
// own it AND you can edit the folder it is in.
@id("R4.delete")
permit (principal, action == Action::"delete", resource is Document)
when { principal in resource.owner || principal in resource.folder.editor };

// Request-context condition (not expressible in Zanzibar / Keto).
@id("R5.purge")
permit (principal, action == Action::"purge", resource is Document)
when { principal in resource.owner && context.mfa };

// Public objects: Zanzibar `user:*` wildcard, expressed as an attribute.
@id("R6.public")
permit (principal, action == Action::"view", resource)
when { resource.classification == "public" };

// Exclusion: banned users lose every action on that object.
@id("R7.banned")
forbid (principal, action, resource)
when { principal in resource.banned };

// ABAC exception mixed into ReBAC: contractors never touch confidential objects.
@id("R8.contractor")
forbid (principal, action, resource)
when { principal.employment == "contractor" && resource.classification == "confidential" };
