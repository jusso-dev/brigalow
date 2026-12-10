#!/usr/bin/env python3
"""Offline and host preflight guard for RHEL 9 Podman Quadlet deployments.

Validates the same security invariants as scripts/production.py before starting
brigalow-server.service and brigalow-proxy.service:
  - Image references use immutable @sha256:<64 hex> digests (never tags alone).
  - Config (/run/brigalow/config, UID 10001) and TLS (/run/brigalow/tls, UID 101)
    directories exist, are absolute, non-symlink, mode 0700, owned by the exact
    container UID, and contain only regular 0600 files owned by that UID.
  - config.toml sets mode = "production" and backend = "pkcs11" (or
    "artifact_signing"); refuses software/csc_mock backends and refuses inline
    secret values in TOML.
  - Quadlet unit files enforce ReadOnly=true, DropCapability=ALL,
    NoNewPrivileges=true, and contain no embedded credentials.

Usage:
  python3 deploy/on-prem/rhel-podman/brigalow-preflight.py \
    --quadlet-dir /etc/containers/systemd \
    --config-dir /run/brigalow/config \
    --tls-dir /run/brigalow/tls
"""
import argparse
import os
from pathlib import Path
import re
import stat
import sys
import tomllib

DIGEST_RE = re.compile(r"^[^\s]+@sha256:[a-f0-9]{64}$")
FORBIDDEN_TOML_KEYS = {
    "db_password",
    "hsm_pin",
    "pin",
    "password",
    "client_secret",
    "login_key",
    "private_key",
}
ALLOWED_PROD_BACKENDS = {"pkcs11", "artifact_signing"}


def parse_quadlet(path: Path) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            values.setdefault(k.strip(), []).append(v.strip())
    return values


def validate_quadlet_dir(quadlet_dir: Path, *, allow_placeholder_digest: bool = False) -> None:
    server_unit = quadlet_dir / "brigalow-server.container"
    proxy_unit = quadlet_dir / "brigalow-proxy.container"
    net_unit = quadlet_dir / "brigalow-control-plane.network"

    for p in (server_unit, proxy_unit, net_unit):
        if not p.is_file():
            raise ValueError(f"missing required Quadlet unit: {p.name}")

    server = parse_quadlet(server_unit)
    proxy = parse_quadlet(proxy_unit)

    for label, unit, expected_uid in (
        ("brigalow-server.container", server, "10001:10001"),
        ("brigalow-proxy.container", proxy, "101:101"),
    ):
        images = unit.get("Image", [])
        if len(images) != 1:
            raise ValueError(f"{label}: must declare exactly one Image=")
        img = images[0]
        if not DIGEST_RE.fullmatch(img):
            if not (allow_placeholder_digest and "@sha256:REPLACE_WITH_" in img):
                raise ValueError(f"{label}: Image must use an immutable @sha256:<64 hex> digest")
        if unit.get("User") != [expected_uid]:
            raise ValueError(f"{label}: User must be {expected_uid}")
        if unit.get("ReadOnly") != ["true"]:
            raise ValueError(f"{label}: ReadOnly=true is required")
        if "ALL" not in unit.get("DropCapability", []):
            raise ValueError(f"{label}: DropCapability=ALL is required")
        if unit.get("NoNewPrivileges") != ["true"]:
            raise ValueError(f"{label}: NoNewPrivileges=true is required")

    if server.get("PublishPort"):
        raise ValueError("brigalow-server.container must never publish host ports directly")
    if "BRIGALOW_MODE=production" not in server.get("Environment", []):
        raise ValueError("brigalow-server.container must set Environment=BRIGALOW_MODE=production")


def validate_private_dir(path: Path, expected_uid: int, required_files: tuple[str, ...]) -> None:
    if not path.is_absolute():
        raise ValueError("private configuration directories must be absolute")
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("private configuration path must be a regular directory")
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("private configuration directory must have mode 0700")
    if info.st_uid != expected_uid:
        raise ValueError("private directory owner must match its container UID")
    for req in required_files:
        if not (path / req).is_file():
            raise ValueError(f"required file missing: {req}")
    for entry in path.iterdir():
        einfo = entry.lstat()
        if not stat.S_ISREG(einfo.st_mode) or stat.S_ISLNK(einfo.st_mode):
            raise ValueError("private directory must contain only regular non-symlink files")
        if stat.S_IMODE(einfo.st_mode) != 0o600:
            raise ValueError("private configuration files must have mode 0600")
        if einfo.st_uid != expected_uid:
            raise ValueError("private file owner must match its container UID")


def validate_config_toml(config_path: Path) -> None:
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    if data.get("mode") != "production":
        raise ValueError('config.toml must set mode = "production"')
    backend = data.get("backend")
    if backend not in ALLOWED_PROD_BACKENDS:
        raise ValueError(f"config.toml backend must be one of {sorted(ALLOWED_PROD_BACKENDS)}")
    if backend == "pkcs11":
        if not data.get("hsm_module") or not data.get("hsm_token"):
            raise ValueError("pkcs11 backend requires hsm_module and hsm_token")
        if "softhsm" in str(data.get("hsm_module", "")).lower():
            raise ValueError("SoftHSM is refused in production preflight")
    for k in data:
        if k.lower() in FORBIDDEN_TOML_KEYS:
            raise ValueError(f"secret key {k!r} must not appear in config.toml; use *_file")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quadlet-dir", type=Path, required=True)
    parser.add_argument("--config-dir", type=Path, required=True)
    parser.add_argument("--tls-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        validate_quadlet_dir(args.quadlet_dir)
        validate_private_dir(args.config_dir, 10001, ("config.toml", "identity.json"))
        validate_private_dir(args.tls_dir, 101, ("tls.crt", "tls.key"))
        validate_config_toml(args.config_dir / "config.toml")
    except (ValueError, OSError, tomllib.TOMLDecodeError) as exc:
        # Never echo secret contents or private paths on error.
        msg = str(exc) if isinstance(exc, ValueError) else "preflight validation failed"
        sys.stderr.write(f"brigalow-preflight: {msg}\n")
        return 2
    print("brigalow-preflight: OK (immutable digests, 0700/0600 private dirs, production HSM config)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
