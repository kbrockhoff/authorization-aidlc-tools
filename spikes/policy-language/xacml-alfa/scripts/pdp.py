"""Helpers: XACML request XML writer and AuthzForce invocation."""
import os
import subprocess
import tempfile
from xml.sax.saxutils import escape

import scenario as S

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
TOOLS = os.path.join(SPIKE, ".tools")


def request_xml(attrs: dict) -> str:
    by_cat = {}
    for name, vals in attrs.items():
        if not vals:
            continue
        c, i, dt, _m = S.ATTRS[name]
        by_cat.setdefault(c, []).append((i, dt, vals))
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" CombinedDecision="false" ReturnPolicyIdList="false">']
    for c, items in by_cat.items():
        out.append(f'  <Attributes Category="{c}">')
        for i, dt, vals in items:
            out.append(f'    <Attribute AttributeId="{i}" IncludeInResult="false">')
            for v in vals:
                txt = str(v).lower() if isinstance(v, bool) else str(v)
                out.append(f'      <AttributeValue DataType="{dt}">{escape(txt)}</AttributeValue>')
            out.append("    </Attribute>")
        out.append("  </Attributes>")
    out.append("</Request>")
    return "\n".join(out) + "\n"


def run_authzforce(policy_dir: str, requests: dict, root="urn:example:scn:policy:root", keep_dir=None) -> dict:
    """requests: key -> attrs. Returns key -> decision string ('Permit'/'Deny'/...)."""
    req_dir = keep_dir or tempfile.mkdtemp(prefix="reqs-", dir=os.environ.get("TMPDIR"))
    os.makedirs(req_dir, exist_ok=True)
    keys = {}
    for n, (k, attrs) in enumerate(requests.items()):
        fn = f"{n:05d}.xml"
        keys[fn] = k
        with open(os.path.join(req_dir, fn), "w") as f:
            f.write(request_xml(attrs))
    out = os.path.join(req_dir, "_out.tsv")
    cp = open(os.path.join(TOOLS, "pdp.classpath")).read().strip()
    cp = os.path.join(TOOLS, "pdp-classes") + ":" + cp
    r = subprocess.run(["java", "-cp", cp, "Runner", policy_dir, root, req_dir, out], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("AuthzForce runner failed:\n" + r.stderr[-3000:])
    res = {}
    for line in open(out):
        fn, dec, status = line.rstrip("\n").split("\t")
        res[keys[fn]] = dec
    res["_stderr"] = r.stderr.strip()
    return res
