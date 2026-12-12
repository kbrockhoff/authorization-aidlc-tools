#!/usr/bin/env python3
"""Generate policy/entities.json: the relationship snapshot (Zanzibar
"tuples") for the ReBAC spike, encoded as a Cedar entity store.

Relationships are written as Zanzibar tuples below. The generator turns
them into Cedar hierarchy edges:

  obj#rel@user            -> User::"user" in Userset::"<Type>:<obj>#rel"
  obj#rel@group#members   -> Group::"group" in Userset::"..."
  group#members@user      -> User in Group
  group#members@g2#members-> Group::"g2" in Group::"group"
  parent inheritance      -> Userset::"<parent>#rel" in Userset::"<child>#rel"
                             for rel in INHERITED (viewer, editor, owner).
                             `banned` is NOT inherited.

Usage: gen_entities.py [--out FILE]
"""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

USERS = {
    "alice": "employee",    # owns the root folder
    "bob": "employee",      # eng; owns spec and notes
    "carol": "employee",    # eng; banned on notes
    "dave": "employee",     # sales; owns budget
    "erin": "contractor",   # direct viewer of the eng folder
    "frank": "employee",    # all-staff only
    "mallory": "employee",  # all-staff; banned on notes through a 6-deep group chain
    "zoe": "employee",      # in no group: public objects only
}

# group -> members: "user" or "@group" (nested group)
GROUPS = {
    "eng": ["bob", "carol", "@eng-leads"],
    "eng-leads": ["alice"],
    "sales": ["dave", "erin"],
    "all-staff": ["@eng", "@sales", "frank", "mallory"],
    # Deny-list chain, deliberately deep: q5 > q4 > ... > q0 > mallory
    "q0": ["mallory"],
    "q1": ["@q0"], "q2": ["@q1"], "q3": ["@q2"], "q4": ["@q3"], "q5": ["@q4"],
}

# Folder tree: name -> parent (None = root)
FOLDERS = {
    "root": (None, "internal"),
    "eng": ("root", "internal"),
    "design": ("eng", "internal"),
    "drafts": ("design", "internal"),
}

DOCS = {
    # doc: (folder, classification)
    "roadmap": ("root", "public"),
    "spec": ("design", "confidential"),
    "notes": ("drafts", "internal"),
    "budget": ("root", "confidential"),
}

# Direct relationship tuples: (Type, object, relation, subject)
TUPLES = [
    ("Folder", "root", "owner", "alice"),
    ("Folder", "root", "viewer", "@all-staff"),
    ("Folder", "eng", "editor", "@eng"),
    ("Folder", "eng", "viewer", "erin"),
    ("Document", "spec", "owner", "bob"),
    ("Document", "notes", "owner", "bob"),
    ("Document", "notes", "viewer", "mallory"),   # shared directly...
    ("Document", "notes", "banned", "carol"),
    ("Document", "notes", "banned", "@q5"),       # ...but banned through a 6-deep deny-list
    ("Document", "budget", "owner", "dave"),
    ("Document", "budget", "editor", "@sales"),
    ("Document", "roadmap", "owner", "alice"),
]

RELATIONS = ["viewer", "editor", "owner", "banned"]
INHERITED = ["viewer", "editor", "owner"]


def us(typ, obj, rel):
    return {"type": "Userset", "id": f"{typ}:{obj}#{rel}"}


def ent(t, i):
    return {"type": t, "id": i}


def subj_parent(s):
    return ent("Group", s[1:]) if s.startswith("@") else None


def build():
    parents = {}  # uid tuple -> list of parent uids

    def add(child, parent):
        parents.setdefault((child["type"], child["id"]), []).append(parent)

    for g, members in GROUPS.items():
        for m in members:
            add(ent("Group", m[1:]) if m.startswith("@") else ent("User", m), ent("Group", g))
    for typ, obj, rel, s in TUPLES:
        add(ent("Group", s[1:]) if s.startswith("@") else ent("User", s), us(typ, obj, rel))
    # Parent inheritance (recursive tuple-to-userset) as Userset-in-Userset edges
    for f, (p, _) in FOLDERS.items():
        if p:
            for rel in INHERITED:
                add(us("Folder", p, rel), us("Folder", f, rel))
    for d, (f, _) in DOCS.items():
        for rel in INHERITED:
            add(us("Folder", f, rel), us("Document", d, rel))

    out = []
    for u, emp in USERS.items():
        out.append({"uid": ent("User", u), "attrs": {"employment": emp},
                    "parents": parents.get(("User", u), [])})
    for g in GROUPS:
        out.append({"uid": ent("Group", g), "attrs": {}, "parents": parents.get(("Group", g), [])})
    usersets = set()
    for typ, objs in (("Folder", FOLDERS), ("Document", DOCS)):
        for o in objs:
            for rel in RELATIONS:
                usersets.add(f"{typ}:{o}#{rel}")
    for u in sorted(usersets):
        out.append({"uid": ent("Userset", u), "attrs": {}, "parents": parents.get(("Userset", u), [])})
    for f, (p, cls) in FOLDERS.items():
        a = {rel: {"__entity": us("Folder", f, rel)} for rel in RELATIONS}
        a["classification"] = cls
        out.append({"uid": ent("Folder", f), "attrs": a, "parents": []})
    for d, (f, cls) in DOCS.items():
        a = {rel: {"__entity": us("Document", d, rel)} for rel in RELATIONS}
        a["classification"] = cls
        a["folder"] = {"__entity": ent("Folder", f)}
        out.append({"uid": ent("Document", d), "attrs": a, "parents": []})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "policy" / "entities.json"))
    a = ap.parse_args()
    Path(a.out).write_text(json.dumps(build(), indent=1) + "\n")
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
