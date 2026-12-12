"""Minimal Cerbos PDP HTTP client + local server lifecycle."""
import json, os, subprocess, time, urllib.request, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scenario_model import CERBOS, SPIKE

URL = "http://127.0.0.1:35920"


class PDP:
    def __init__(self, policy_dir=None, conf=os.path.join(SPIKE, "pdp-conf.yaml"), strict=True):
        args = [CERBOS, "server", f"--config={conf}", "--log-level=error"]
        if policy_dir:
            args.append(f"--set=storage.disk.directory={policy_dir}")
        if not strict:
            args.append("--set=engine.strictEvaluation=false")
        self.proc = subprocess.Popen(args, cwd=SPIKE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                urllib.request.urlopen(URL + "/_cerbos/health", timeout=1)
                return
            except Exception:
                time.sleep(0.1)
        self.close()
        raise RuntimeError("PDP did not start: " + self.proc.stderr.read().decode()[-2000:])

    def close(self):
        self.proc.terminate()
        self.proc.wait()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def _post(self, path, body):
        req = urllib.request.Request(URL + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read())

    def check(self, principal, resource, actions):
        body = {"requestId": "spike", "principal": principal,
                "resources": [{"actions": actions, "resource": resource}], "includeMeta": True}
        out = self._post("/api/check/resources", body)
        res = out["results"][0]
        if res.get("validationErrors"):
            res["_validation"] = res["validationErrors"]
        return {a: res["actions"][a] for a in actions}, res

    def plan(self, principal, kind, attr, action="read"):
        body = {"requestId": "spike", "action": action, "principal": principal,
                "resource": {"kind": kind, "attr": attr}, "includeMeta": True}
        return self._post("/api/plan/resources", body)
