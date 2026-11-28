"""Local-only single-instance chart checks. Never contacts a Kubernetes cluster."""
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
CHART = str(ROOT / "deploy/helm/brigalow")
egress = json.dumps([{"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}],
                      "ports": [{"protocol": "TCP", "port": 443}, {"protocol": "TCP", "port": 5432}]}])
args = ["--set-json", "networkPolicy.egress=" + egress, "--set", "image=example.invalid/brigalow@sha256:" + "0" * 64,
        "--set", "existingSecret=brigalow-test-only"]


def template(*extra):
    return subprocess.run(["helm", "template", "brigalow", CHART, *extra], capture_output=True, text=True, cwd=ROOT)


def check(condition, message):
    # Explicit failures, not assert: `python -O` would strip an assert.
    if not condition:
        raise SystemExit("AT-OPS-05 chart check failed: " + message)


subprocess.run(["helm", "lint", CHART, *args], check=True, cwd=ROOT)
rendered = subprocess.check_output(["helm", "template", "brigalow", CHART, *args], text=True, cwd=ROOT)
for needle, property_ in [
    ("type: ClusterIP", "service is cluster-internal"),
    ("automountServiceAccountToken: false", "no service-account token"),
    ("chmod 0600", "secret files are owner-only"),
    ("kind: NetworkPolicy", "network policy rendered"),
    ("policyTypes: [Ingress, Egress]", "ingress and egress restricted"),
    ("type: Recreate", "no overlapping replicas during updates"),
    ("value: production", "production mode"),
    ("path: /livez", "liveness probe"),
    ("terminationGracePeriodSeconds: 40", "shutdown grace matches Compose"),
    ("mountPath: /tmp", "bounded scratch space on read-only root"),
    ("app.kubernetes.io/instance: brigalow", "standard labels"),
]:
    check(needle in rendered, f"{property_} (expected {needle!r})")

check(template().returncode != 0, "rendering without image/secret must fail")
check(template("--set", "existingSecret=test", "--set", "image=example.invalid/brigalow:latest").returncode != 0,
      "mutable image tag must be refused")
check(template(*args, "--set", "replicas=2").returncode != 0, "more than one replica must be refused")
check(template(*args, "--set-json", "networkPolicy.egress=[]").returncode != 0, "empty egress policy must be refused")
print("AT-OPS-05: immutable image, single replica, restricted pod and explicit network policy enforced")
