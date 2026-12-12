// RB3 Intersection + one-hop TTU: delete only by an owner who is also an editor of the folder.
permit (principal, action, resource is Document)
when { principal in resource.owner && principal in resource.folder.editor };
