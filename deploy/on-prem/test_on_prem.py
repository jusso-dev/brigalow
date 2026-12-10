#!/usr/bin/env python3
"""Offline checks for on-premises hosting references (RHEL 9 Podman Quadlet,
VMware Tanzu TKG, and Azure AKS Helm overlays). Never contacts a cluster, HSM, or registry.

Run: python3 deploy/on-prem/test_on_prem.py
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHART = ROOT / "deploy/helm/brigalow"
RHEL_DIR = HERE / "rhel-podman"
TANZU_DIR = HERE / "vmware-tanzu"
AKS_DIR = ROOT / "deploy/azure/aks"

spec = importlib.util.spec_from_file_location("brigalow_preflight", RHEL_DIR / "brigalow-preflight.py")
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)

TEST_DIGEST = "harbor.example.invalid/platform/brigalow-hsm@sha256:" + "a" * 64


class RhelPodmanTests(unittest.TestCase):
    def test_quadlet_templates_enforce_hardening(self):
        # Repository templates use an explicit placeholder digest; allow it only here.
        preflight.validate_quadlet_dir(RHEL_DIR / "quadlet", allow_placeholder_digest=True)
        # Without placeholder waiver, the unedited template MUST fail closed.
        with self.assertRaises(ValueError):
            preflight.validate_quadlet_dir(RHEL_DIR / "quadlet", allow_placeholder_digest=False)

    def test_containerfile_ubi9_rules(self):
        text = (RHEL_DIR / "Containerfile.ubi9").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", text)
        self.assertIn("--healthcheck", text)
        self.assertIn("BRIGALOW_MODE=production", text)
        self.assertNotIn("install -y softhsm", text.lower())

    def test_preflight_accepts_hardened_layout_and_rejects_violations(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        qdir = tmp / "quadlet"
        shutil.copytree(RHEL_DIR / "quadlet", qdir)
        srv = qdir / "brigalow-server.container"
        srv.write_text(
            srv.read_text(encoding="utf-8").replace(
                "registry.internal/brigalow-hsm@sha256:REPLACE_WITH_REVIEWED_64_HEX_DIGEST",
                TEST_DIGEST,
            ),
            encoding="utf-8",
        )
        preflight.validate_quadlet_dir(qdir, allow_placeholder_digest=False)

        cfg = tmp / "config"
        tls = tmp / "tls"
        cfg.mkdir(mode=0o700)
        tls.mkdir(mode=0o700)
        (cfg / "config.toml").write_text(
            'mode = "production"\nbackend = "pkcs11"\nhsm_module = "/opt/hsm/libpkcs11.so"\nhsm_token = "signing"\n',
            encoding="utf-8",
        )
        (cfg / "identity.json").write_text("{}", encoding="utf-8")
        (tls / "tls.crt").write_text("cert", encoding="utf-8")
        (tls / "tls.key").write_text("key", encoding="utf-8")
        for p in [*cfg.iterdir(), *tls.iterdir()]:
            p.chmod(0o600)

        owners = {str(cfg): 10001, str(tls): 101}
        for p in cfg.iterdir():
            owners[str(p)] = 10001
        for p in tls.iterdir():
            owners[str(p)] = 101

        orig_lstat = Path.lstat

        def fake_lstat(path):
            res = list(orig_lstat(path))
            res[4] = owners.get(str(path), res[4])
            return os.stat_result(res)

        with patch.object(Path, "lstat", fake_lstat):
            preflight.validate_private_dir(cfg, 10001, ("config.toml", "identity.json"))
            preflight.validate_private_dir(tls, 101, ("tls.crt", "tls.key"))
        preflight.validate_config_toml(cfg / "config.toml")

        # Reject software backend
        bad_cfg = tmp / "bad.toml"
        bad_cfg.write_text('mode = "production"\nbackend = "software"\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            preflight.validate_config_toml(bad_cfg)

        # Reject SoftHSM in production preflight
        bad_hsm = tmp / "softhsm.toml"
        bad_hsm.write_text(
            'mode = "production"\nbackend = "pkcs11"\nhsm_module = "/usr/lib/softhsm/libsofthsm2.so"\nhsm_token = "t"\n',
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            preflight.validate_config_toml(bad_hsm)

        # Reject inline secret key in TOML
        bad_sec = tmp / "sec.toml"
        bad_sec.write_text(
            'mode = "production"\nbackend = "pkcs11"\nhsm_module = "/opt/hsm/lib.so"\nhsm_token = "t"\nhsm_pin = "1234"\n',
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            preflight.validate_config_toml(bad_sec)


class KubernetesOverlayTests(unittest.TestCase):
    def _helm_render(self, values_file: Path, *extra: str) -> str:
        cmd = [
            "helm",
            "template",
            "brigalow",
            str(CHART),
            "-f",
            str(values_file),
            "--set",
            f"image={TEST_DIGEST}",
            "--set",
            "existingSecret=brigalow-runtime-secret",
            *extra,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        return res.stdout

    def test_vmware_tanzu_helm_overlay(self):
        rendered = self._helm_render(TANZU_DIR / "values-tanzu.yaml")
        for needle in (
            "replicas: 1",
            "type: Recreate",
            "automountServiceAccountToken: false",
            'kubernetes.io/metadata.name: "tanzu-system-ingress"',
            "app: envoy",
            "port: 1792",
            "port: 5432",
            "type: ClusterIP",
        ):
            self.assertIn(needle, rendered)
        self.assertNotIn("ingress-nginx", rendered)
        # Scaling above 1 must still fail closed.
        fail = subprocess.run(
            [
                "helm",
                "template",
                "brigalow",
                str(CHART),
                "-f",
                str(TANZU_DIR / "values-tanzu.yaml"),
                "--set",
                f"image={TEST_DIGEST}",
                "--set",
                "existingSecret=brigalow-runtime-secret",
                "--set",
                "replicas=2",
            ],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertNotEqual(fail.returncode, 0)

    def test_vmware_tanzu_manifests_invariants(self):
        httpproxy = (TANZU_DIR / "contour-httpproxy.yaml").read_text(encoding="utf-8")
        self.assertIn("kind: HTTPProxy", httpproxy)
        self.assertIn('minimumProtocolVersion: "1.2"', httpproxy)
        self.assertIn("count: 0", httpproxy)
        self.assertIn("Strict-Transport-Security", httpproxy)

        psa = (TANZU_DIR / "namespace-psa.yaml").read_text(encoding="utf-8")
        self.assertIn("pod-security.kubernetes.io/enforce: restricted", psa)

        job = (TANZU_DIR / "migrate-job.yaml").read_text(encoding="utf-8")
        self.assertIn("backoffLimit: 0", job)
        self.assertIn("brigalow-admin", job)
        self.assertIn("runAsUser: 10001", job)
        self.assertIn("automountServiceAccountToken: false", job)

    def test_azure_aks_helm_overlay(self):
        rendered = self._helm_render(AKS_DIR / "values-aks.yaml")
        for needle in (
            "replicas: 1",
            "type: Recreate",
            "automountServiceAccountToken: false",
            'kubernetes.io/metadata.name: "app-routing-system"',
            "app: nginx",
            "port: 5432",
            "type: ClusterIP",
        ):
            self.assertIn(needle, rendered)
        self.assertNotIn("ingress-nginx", rendered)


if __name__ == "__main__":
    unittest.main()
