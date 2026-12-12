# ReBAC fixture with derived inheritance

The ReBAC spike snapshot (`../rebac/`) with the inheritance made declarative:

- `schema.cedarschema` adds `parent?: Folder` to `Folder`;
- `entities.json` has the folder tree in `parent` attributes and **no**
  `Userset`-in-`Userset` edges;
- `rebac.yaml` declares the rewrites (`viewer: viewer | parent.viewer`, …).

`authztools lint rebac --materialise` generates exactly the 21 edges the
spike wrote by hand.
