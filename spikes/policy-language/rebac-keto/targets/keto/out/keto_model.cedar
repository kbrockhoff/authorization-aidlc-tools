// Cedar model of the generated Keto configuration (trust base: OPL includes == Cedar `in`).
@id("keto.Folder.view")
permit (principal, action == Action::"view", resource is Folder)
when { (((((principal in resource.viewer) || (principal in resource.editor)) || (principal in resource.owner)) || (principal in resource.m_r6_public_0)) && !((principal in resource.banned) || (principal in resource.m_r8_contractor_0))) };
@id("keto.Folder.edit")
permit (principal, action == Action::"edit", resource is Folder)
when { (((principal in resource.editor) || (principal in resource.owner)) && !((principal in resource.banned) || (principal in resource.m_r8_contractor_0))) };
@id("keto.Folder.share")
permit (principal, action == Action::"share", resource is Folder)
when { ((principal in resource.owner) && !((principal in resource.banned) || (principal in resource.m_r8_contractor_0))) };
@id("keto.Document.view")
permit (principal, action == Action::"view", resource is Document)
when { (((((principal in resource.viewer) || (principal in resource.editor)) || (principal in resource.owner)) || (principal in resource.m_r6_public_0)) && !((principal in resource.banned) || (principal in resource.m_r8_contractor_0))) };
@id("keto.Document.edit")
permit (principal, action == Action::"edit", resource is Document)
when { (((principal in resource.editor) || (principal in resource.owner)) && !((principal in resource.banned) || (principal in resource.m_r8_contractor_0))) };
@id("keto.Document.share")
permit (principal, action == Action::"share", resource is Document)
when { ((principal in resource.owner) && !((principal in resource.banned) || (principal in resource.m_r8_contractor_0))) };
@id("keto.Document.delete")
permit (principal, action == Action::"delete", resource is Document)
when { (((principal in resource.owner) && (principal in resource.folder.editor)) && !((principal in resource.banned) || (principal in resource.m_r8_contractor_0))) };
@id("keto.Document.purge")
permit (principal, action == Action::"purge", resource is Document)
when { false };
