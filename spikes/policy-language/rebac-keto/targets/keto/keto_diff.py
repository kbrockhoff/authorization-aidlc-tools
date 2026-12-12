#!/usr/bin/env python3
"""Exhaustive differential check of a generated Keto configuration against
the Cedar source, on the snapshot domain: every user x object x action
(purge with mfa true and false). Uses a REAL Keto v26.2.0 server
(in-memory DSN) and the REAL Cedar evaluator. No hand-written models.

  soundness violation : Keto allows, Cedar denies   (I6 broken: a hole)
  completeness gap    : Cedar allows, Keto denies   (must be reported)

Usage: keto_diff.py [--out DIR] [--json OUT]   exit 0 iff no soundness violation
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cedarlib  # noqa: E402

KETO = os.environ.get("KETO", str(ROOT / ".tools" / "bin" / "keto"))
CEDAR_CACHE = ROOT / "results" / "cedar_snapshot_decisions.json"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def cedar_decisions():
    src = (cedarlib.POLICIES.read_text() + cedarlib.ENTITIES.read_text()).encode()
    import hashlib
    h = hashlib.sha256(src).hexdigest()
    if CEDAR_CACHE.exists():
        c = json.loads(CEDAR_CACHE.read_text())
        if c.get("sha256") == h:
            return {tuple(json.loads(k)): v for k, v in c["decisions"].items()}
    out = {}
    for u, act, t, o, ctx in cedarlib.requests():
        dec, _, _ = cedarlib.authorize(f'User::"{u}"', f'Action::"{act}"', f'{t}::"{o}"', ctx)
        out[(u, act, t, o, json.dumps(ctx, sort_keys=True))] = dec
    CEDAR_CACHE.write_text(json.dumps({"sha256": h, "decisions": {json.dumps(list(k)): v for k, v in out.items()}}, indent=0) + "\n")
    return out


class Keto:
    def __init__(self, outdir):
        self.dir = Path(tempfile.mkdtemp())
        shutil.copy(outdir / "namespaces.keto.ts", self.dir / "namespaces.keto.ts")
        self.rp, self.wp = free_port(), free_port()
        cfg = (outdir / "keto.yml").read_text()
        cfg += f"serve:\n  read: {{host: 127.0.0.1, port: {self.rp}}}\n  write: {{host: 127.0.0.1, port: {self.wp}}}\n"
        (self.dir / "keto.yml").write_text(cfg)
        self.log = open(self.dir / "serve.log", "w")
        self.p = subprocess.Popen([KETO, "serve", "-c", "keto.yml", "--sqa-opt-out"], cwd=self.dir,
                                  stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.rp}/health/ready", timeout=1)
                return
            except Exception:
                if self.p.poll() is not None:
                    break
                time.sleep(0.1)
        raise SystemExit("keto failed to start:\n" + (self.dir / "serve.log").read_text())

    def put(self, t):
        req = urllib.request.Request(f"http://127.0.0.1:{self.wp}/admin/relation-tuples",
                                     data=json.dumps(t).encode(), method="PUT",
                                     headers={"content-type": "application/json"})
        try:
            urllib.request.urlopen(req)
        except urllib.error.HTTPError as e:
            raise SystemExit(f"tuple rejected {t}: {e.code} {e.read()[:300]}")

    def check(self, ns, obj, rel, sub):
        req = urllib.request.Request(f"http://127.0.0.1:{self.rp}/relation-tuples/check/openapi",
                                     data=json.dumps({"namespace": ns, "object": obj, "relation": rel,
                                                      "subject_id": sub}).encode(),
                                     method="POST", headers={"content-type": "application/json"})
        try:
            return "allow" if json.load(urllib.request.urlopen(req)).get("allowed") else "deny"
        except urllib.error.HTTPError as e:
            body = e.read()[:300]
            try:
                reason = json.loads(body).get("error", {}).get("reason", "")
            except ValueError:
                reason = ""
            if e.code == 400 and reason == f'relation "{rel}" does not exist':
                return "missing-relation"
            return f"error:{e.code}:{body!r}"

    def stop(self):
        self.p.terminate()
        self.p.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE / "out"))
    ap.add_argument("--json")
    a = ap.parse_args()
    outdir = Path(a.out)
    cedar = cedar_decisions()
    k = Keto(outdir)
    try:
        for t in json.loads((outdir / "tuples.json").read_text()):
            k.put(t)
        omitted = set(json.loads((outdir / "summary.json").read_text()).get("omitted_permits", []))
        rows, sound, gaps, errors = [], [], [], []
        for (u, act, t, o, ctx), cd in sorted(cedar.items()):
            # Always ask the server, even for permits the translator says it
            # omitted: a renderer/model mismatch must show up here. Keto
            # answers 400 "relation does not exist" for an absent permit; that
            # is a deny only when the translator really omitted it.
            kd = k.check(t, o, act, u)
            if kd == "missing-relation":
                kd = "deny" if f"{t}.{act}" in omitted else f"error:relation {act} missing from OPL"
            row = {"user": u, "action": act, "resource": f"{t}:{o}", "context": json.loads(ctx), "cedar": cd, "keto": kd}
            rows.append(row)
            if kd.startswith("error"):
                errors.append(row)
            elif kd == "allow" and cd != "allow":
                sound.append(row)
            elif cd == "allow" and kd != "allow":
                gaps.append(row)
    finally:
        k.stop()
    name = outdir.name
    print(f"Keto diff [{name}]: {len(rows)} requests (exhaustive over snapshot); "
          f"soundness violations {len(sound)}, completeness gaps {len(gaps)}, errors {len(errors)}")
    for r in sound[:6]:
        print(f"  HOLE  {r['user']} {r['action']} {r['resource']} ctx={r['context']}: keto allow, cedar {r['cedar']}")
    for r in gaps[:6]:
        print(f"  gap   {r['user']} {r['action']} {r['resource']} ctx={r['context']}: cedar allow, keto deny")
    if len(gaps) > 6:
        print(f"  ... {len(gaps) - 6} more gaps")
    res = {"out": name, "requests": len(rows), "soundness_violations": sound, "completeness_gaps": gaps,
           "errors": errors, "assurance": "exhaustive (snapshot)"}
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1) + "\n")
    sys.exit(1 if sound or errors else 0)


if __name__ == "__main__":
    main()
