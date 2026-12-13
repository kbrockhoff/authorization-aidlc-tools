// GENERATED from policy/policies.cedar + policy/entities.json. Do not edit.
import { Namespace, SubjectSet, Context } from "@ory/keto-namespace-types"

class User implements Namespace {}

class Group implements Namespace {
  related: { members: (SubjectSet<Group, "members"> | User)[] }
}

class Folder implements Namespace {
  related: {
    banned: (User)[]
    editor: (SubjectSet<Folder, "editor"> | SubjectSet<Group, "members"> | User)[]
    m_r6_public_0: (User)[]
    m_r8_contractor_0: (User)[]
    owner: (SubjectSet<Folder, "owner"> | User)[]
    viewer: (SubjectSet<Folder, "viewer"> | SubjectSet<Group, "members"> | User)[]
  }
  permits = {
    // from: R1.view, R6.public, R7.banned, R8.contractor
    view: (ctx: Context): boolean => ((((this.related.viewer.includes(ctx.subject) || this.related.editor.includes(ctx.subject)) || this.related.owner.includes(ctx.subject)) || this.related.m_r6_public_0.includes(ctx.subject)) && !(this.related.banned.includes(ctx.subject) || this.related.m_r8_contractor_0.includes(ctx.subject))),
    // from: R2.edit, R7.banned, R8.contractor
    edit: (ctx: Context): boolean => ((this.related.editor.includes(ctx.subject) || this.related.owner.includes(ctx.subject)) && !(this.related.banned.includes(ctx.subject) || this.related.m_r8_contractor_0.includes(ctx.subject))),
    // from: R3.share, R7.banned, R8.contractor
    share: (ctx: Context): boolean => (this.related.owner.includes(ctx.subject) && !(this.related.banned.includes(ctx.subject) || this.related.m_r8_contractor_0.includes(ctx.subject))),
  }
}

class Document implements Namespace {
  related: {
    banned: (User)[]
    editor: (SubjectSet<Folder, "editor"> | SubjectSet<Group, "members"> | User)[]
    folder: (Folder)[]
    m_r6_public_0: (User)[]
    m_r8_contractor_0: (User)[]
    owner: (SubjectSet<Folder, "owner"> | User)[]
    viewer: (SubjectSet<Folder, "viewer"> | User)[]
  }
  permits = {
    // from: R1.view, R6.public, R7.banned, R8.contractor
    view: (ctx: Context): boolean => ((((this.related.viewer.includes(ctx.subject) || this.related.editor.includes(ctx.subject)) || this.related.owner.includes(ctx.subject)) || this.related.m_r6_public_0.includes(ctx.subject)) && !(this.related.banned.includes(ctx.subject) || this.related.m_r8_contractor_0.includes(ctx.subject))),
    // from: R2.edit, R7.banned, R8.contractor
    edit: (ctx: Context): boolean => ((this.related.editor.includes(ctx.subject) || this.related.owner.includes(ctx.subject)) && !(this.related.banned.includes(ctx.subject) || this.related.m_r8_contractor_0.includes(ctx.subject))),
    // from: R3.share, R7.banned, R8.contractor
    share: (ctx: Context): boolean => (this.related.owner.includes(ctx.subject) && !(this.related.banned.includes(ctx.subject) || this.related.m_r8_contractor_0.includes(ctx.subject))),
    // from: R4.delete, R7.banned, R8.contractor
    delete: (ctx: Context): boolean => ((this.related.owner.includes(ctx.subject) && this.related.folder.traverse((x) => x.related.editor.includes(ctx.subject))) && !(this.related.banned.includes(ctx.subject) || this.related.m_r8_contractor_0.includes(ctx.subject))),
    // purge: omitted (always false after fail-closed folding; from R5.purge, R7.banned, R8.contractor)
  }
}
