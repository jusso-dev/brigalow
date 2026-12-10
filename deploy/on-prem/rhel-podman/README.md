# On-premises reference: RHEL 9 containers (Podman Quadlet)

This directory provides a hardened Red Hat Enterprise Linux 9 deployment reference using **Podman Quadlet** (systemd-managed containers) and a vendor **PKCS#11 HSM** client layered onto a Red Hat UBI 9 Minimal or upstream Brigalow `production` container image.

> **Status:** Reference configuration validated offline (`python3 deploy/on-prem/test_on_prem.py`). Not qualified against a specific vendor HSM model or customer RHEL host; run your organisation's acceptance and vendor-HSM qualification before production use. Brigalow claims no FIPS validation, public trust, or compliance certification.

## Supported topology

- **Single server instance** (`brigalow-server`, UID/GID `10001`, read-only rootfs, all capabilities dropped, no published host port).
- **Single TLS reverse proxy** (`brigalow-proxy`, `nginx-unprivileged`, UID/GID `101`, TLS 1.2/1.3, 64 KiB body limit, rate/connection limits, OIDC access/error logs disabled, `proxy_next_upstream off`).
- **External PostgreSQL 16+** with `sslmode=verify-full`, forced RLS, and separated database logins (`brigalow_owner` for offline `brigalow-admin` migrations only; `brigalow_runtime` inheriting `brigalow_app` for runtime).
- **Vendor PKCS#11 HSM** (network HSM such as Thales Luna, Entrust nShield, Utimaco, or local YubiHSM2 connector). No software fallback.

## 1. Build and digest-pin the operator HSM image

Use `Containerfile.ubi9` (or extend the root `Dockerfile` `production` target) with your licensed vendor PKCS#11 library, push to your internal registry (or mirror air-gapped with `skopeo copy`), and record the immutable `@sha256:` digest:

```bash
podman build \
  --build-arg BRIGALOW_BASE_IMAGE=registry.internal/brigalow@sha256:<64-hex> \
  --build-arg UBI9_MINIMAL_IMAGE=registry.access.redhat.com/ubi9/ubi-minimal@sha256:<64-hex> \
  -f deploy/on-prem/rhel-podman/Containerfile.ubi9 \
  -t registry.internal/brigalow-hsm:v1-ubi9 .

podman push registry.internal/brigalow-hsm:v1-ubi9
skopeo inspect --format '{{.Digest}}' docker://registry.internal/brigalow-hsm:v1-ubi9
```

## 2. Prepare host directories (tmpfs, 0700/0600, SELinux)

Keep secrets in tmpfs (`/run/brigalow`) populated at boot from your secret manager (HashiCorp Vault Agent, CyberArk Conjur, or systemd `LoadCredential=`):

```bash
sudo install -d -m 0700 -o 10001 -g 10001 /run/brigalow/config
sudo install -d -m 0700 -o 101 -g 101 /run/brigalow/tls
sudo install -d -m 0755 /etc/brigalow
sudo install -m 0644 deploy/production/nginx.conf /etc/brigalow/nginx.conf
```

Place `config.toml`, `identity.json`, `db-ca.pem`, `db-password`, `hsm-pin`, `login-key`, and trust anchors in `/run/brigalow/config` (`chmod 0600`, `chown 10001:10001`), and `tls.crt` + `tls.key` in `/run/brigalow/tls` (`chmod 0600`, `chown 101:101`).

Confirm SELinux is `Enforcing` (`getenforce`). The Quadlet units use `:ro,Z` volume flags so Podman assigns isolated MCS labels automatically.

## 3. Configure firewalld ingress and egress

Restrict host ingress strictly to the TLS proxy port from approved CI runner and staff CIDRs:

```bash
sudo firewall-cmd --permanent --new-zone=brigalow-ingress
sudo firewall-cmd --permanent --zone=brigalow-ingress --add-source=10.20.0.0/24
sudo firewall-cmd --permanent --zone=brigalow-ingress --add-port=8443/tcp
sudo firewall-cmd --reload
```

## 4. Run database migrations separately (owner credentials never touch the server)

From a separate admin bastion with `brigalow_owner` credentials in `/run/brigalow-admin` (never on `/run/brigalow/config`):

```bash
podman run --rm --read-only --user 10001:10001 \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -e BRIGALOW_CONFIG=/run/admin/admin.toml \
  -v /run/brigalow-admin:/run/admin:ro,Z \
  --entrypoint /usr/local/bin/brigalow-admin \
  registry.internal/brigalow-hsm@sha256:<64-hex> migrate

podman run --rm --read-only --user 10001:10001 \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -e BRIGALOW_CONFIG=/run/admin/admin.toml \
  -v /run/brigalow-admin:/run/admin:ro,Z \
  --entrypoint /usr/local/bin/brigalow-admin \
  registry.internal/brigalow-hsm@sha256:<64-hex> \
  org-create --org <ORG_UUID> --name "<Organisation>"
```

## 5. Install Quadlet units, run preflight, and start

```bash
sudo install -m 0644 deploy/on-prem/rhel-podman/quadlet/brigalow-control-plane.network /etc/containers/systemd/
sudo install -m 0644 deploy/on-prem/rhel-podman/quadlet/brigalow-server.container /etc/containers/systemd/
sudo install -m 0644 deploy/on-prem/rhel-podman/quadlet/brigalow-proxy.container /etc/containers/systemd/
# Edit /etc/containers/systemd/brigalow-server.container to replace Image= with your @sha256: digest.

sudo python3 deploy/on-prem/rhel-podman/brigalow-preflight.py \
  --quadlet-dir /etc/containers/systemd \
  --config-dir /run/brigalow/config \
  --tls-dir /run/brigalow/tls

sudo systemctl daemon-reload
sudo systemctl start brigalow-server.service brigalow-proxy.service
sudo systemctl status brigalow-server.service brigalow-proxy.service
```

## 6. Verify readiness

```bash
curl --fail-with-body -sS --cacert /path/to/tls-ca.pem https://127.0.0.1:8443/healthz
```

Expected: `{"status":"ok","mode":"production","signing_available":true}` (field order may vary).
