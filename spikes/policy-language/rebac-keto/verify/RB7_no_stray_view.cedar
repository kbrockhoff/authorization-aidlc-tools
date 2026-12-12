// RB7 No stray access: view needs a relationship, or a public object.
permit (principal, action, resource)
when { principal in resource.viewer || principal in resource.editor || principal in resource.owner
       || resource.classification == "public" };
