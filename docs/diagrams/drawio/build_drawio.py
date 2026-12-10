#!/usr/bin/env python3
"""Generates docs/diagrams/drawio/brigalow-design.drawio: Brigalow solution and hosting
architecture diagrams (8 pages), using real Microsoft Azure Architecture Icons
(draw.io built-in img/lib/azure2), official container/K8s/Red Hat/VMware/HSM icons,
and the Brigalow Ember-Graphite brand palette.

Python 3 standard library only. Output is deterministic (sequential IDs, no timestamps),
so the .drawio XML diffs cleanly and opens for editing in draw.io desktop or diagrams.net.
Export every page to vector SVG and 2x PNG via: docs/diagrams/drawio/export.sh

Usage: python3 docs/diagrams/drawio/build_drawio.py
"""
import base64
import os
from html import escape
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
DESIGN = os.path.normpath(os.path.join(HERE, "..", "..", "design"))
MARK_SVG = os.path.join(DESIGN, "brigalow-mark.svg")
OUT = os.path.join(HERE, "brigalow-design.drawio")

# Brigalow "Ember Ledger" brand palette + semantic flow colours
INK = "#1C1917"       # Deep warm graphite
MUTED = "#57534E"     # Warm charcoal muted
BRAND = "#B84514"     # Brigalow ember orange
DEEP = "#8A2E0B"      # Burnt ember
AMBER = "#D97706"     # Wattle gold
PAPER = "#FAF7F2"     # Warm engineered paper
RULE = "#DDD4C8"      # Warm hairline rule

# Semantic flow colours
F_INGRESS = BRAND     # Primary HTTPS / signing digest flow
F_PRIVATE = "#0369A1" # Private VNet / internal TLS / DB flow
F_IDENTITY = "#0F766E" # OIDC / Managed Identity / IMDS flow
F_HSM = "#7C2D12"     # HSM / PKCS#11 / Artifact Signing custody flow
F_AUDIT = "#15803D"   # Audit chain / checkpoint / verification flow
F_ADMIN = "#6D28D9"   # Offline admin / Bicep / migration / bootstrap flow
F_MUTED = "#78716C"   # Supporting / telemetry / backup flow

FONT = "Helvetica"

# Zone fills (fill, stroke)
Z_EXT = ("#FAFAF9", "#A8A29E")
Z_AZ_SUB = ("#F3F8FD", "#5B9BD5")
Z_AZ_VNET = ("#EBF3FC", "#0078D4")
Z_AZ_SUBNET = ("#FFFFFF", "#93C5FD")
Z_AZ_SVC = ("#F0F9FF", "#0284C7")
Z_BRIG = ("#FFF8F3", "#D97706")
Z_CUSTODY = ("#FEF2F2", "#DC2626")
Z_SELF = ("#F0FDF4", "#16A34A")
Z_PUB = ("#EFF6FF", "#2563EB")
Z_RHEL = ("#FEF2F2", "#B91C1C")
Z_TANZU = ("#F5F3FF", "#6D28D9")
Z_VLAN = ("#F8FAFC", "#64748B")
Z_SEC = ("#FFFBEB", "#D97706")

AZ = "img/lib/azure2/"
MS = "img/lib/mscae/"
ICON = {
    # Official Microsoft Azure Architecture Icons (img/lib/azure2)
    "subscription": AZ + "general/Subscriptions.svg",
    "rg": AZ + "general/Resource_Groups.svg",
    "vnet": AZ + "networking/Virtual_Networks.svg",
    "subnet": AZ + "networking/Subnet.svg",
    "nsg": AZ + "networking/Network_Security_Groups.svg",
    "pip": AZ + "networking/Public_IP_Addresses.svg",
    "pe": AZ + "networking/Private_Endpoint.svg",
    "dns": AZ + "networking/DNS_Zones.svg",
    "firewall": AZ + "networking/Firewalls.svg",
    "appgw": AZ + "networking/Application_Gateways.svg",
    "bastion": AZ + "networking/Bastions.svg",
    "nat": AZ + "networking/NAT.svg",
    "lb": AZ + "networking/Load_Balancers.svg",
    "vm": AZ + "compute/Virtual_Machine.svg",
    "linux": AZ + "compute/Azure_Linux.svg",
    "postgres": AZ + "databases/Azure_Database_PostgreSQL_Server.svg",
    "keyvault": AZ + "security/Key_Vaults.svg",
    "keys": AZ + "security/Keys.svg",
    "cert": AZ + "app_services/App_Service_Certificates.svg",
    "artifact_signing": AZ + "identity/Verifiable_Credentials.svg",
    "hsm": AZ + "other/Dedicated_HSM.svg",
    "mi": AZ + "identity/Entra_Managed_Identities.svg",
    "entra": AZ + "identity/Azure_Active_Directory.svg",
    "appreg": AZ + "identity/App_Registrations.svg",
    "users": AZ + "identity/Users.svg",
    "groups": AZ + "identity/Groups.svg",
    "ca": AZ + "security/Conditional_Access.svg",
    "mfa": AZ + "security/Multifactor_Authentication.svg",
    "security": AZ + "identity/Security.svg",
    "aks": AZ + "containers/Kubernetes_Services.svg",
    "aks_netpol": AZ + "containers/AKS_Network_Policy.svg",
    "acr": AZ + "containers/Container_Registries.svg",
    "openshift": AZ + "containers/Azure_Red_Hat_OpenShift.svg",
    "vmware": AZ + "azure_vmware_solution/AVS.svg",
    "sentinel": AZ + "security/Azure_Sentinel.svg",
    "defender": AZ + "security/Azure_Defender.svg",
    "monitor": AZ + "management_governance/Monitor.svg",
    "loganalytics": AZ + "analytics/Log_Analytics_Workspaces.svg",
    "backup": AZ + "management_governance/Recovery_Services_Vaults.svg",
    "storage": AZ + "storage/Storage_Accounts.svg",
    "policy": AZ + "management_governance/Policy.svg",
    "browser": AZ + "general/Browser.svg",
    "console": AZ + "general/Dev_Console.svg",
    "devops": AZ + "devops/Azure_DevOps.svg",
    "proxy": AZ + "other/API_Proxy.svg",
    # Container / CNCF / GitHub
    "docker": MS + "Docker.svg",
    "k8s": MS + "Kubernetes.svg",
    "github": "images/github-logo.svg",
    # Brigalow brand mark (embedded data URI)
    "brigalow": "file:brigalow-mark.svg",
}


def esc(s):
    return escape(s, quote=False)


def icon_style(key):
    ref = ICON[key]
    if ref.startswith("file:"):
        with open(os.path.join(DESIGN, ref[5:]), "rb") as f:
            data = base64.b64encode(f.read()).decode("ascii")
        return f"shape=image;aspect=fixed;html=1;imageAspect=1;image=data:image/svg+xml,{data};"
    return f"image;aspect=fixed;html=1;image={ref};"


def lines_html(rows, fs=11, colour=MUTED):
    return "<br>".join(f'<font color="{colour}" style="font-size:{fs:g}px">{r}</font>' for r in rows)


class Page:
    def __init__(self, pid, name, w, h):
        self.pid, self.name, self.w, self.h = pid, name, w, h
        self.cells, self.n = [], 0

    def _id(self):
        self.n += 1
        return f"{self.pid}-{self.n:03d}"

    def vertex(self, x, y, w, h, value, style, parent="1"):
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(value)} style={quoteattr(style)} vertex="1" parent="{parent}">'
            f'<mxGeometry x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" as="geometry"/></mxCell>')
        return cid

    def edge(self, src, tgt, value="", style="", points=(), pos=0.0, off=(0, 0), parent="1"):
        cid = self._id()
        pts = "".join(f'<mxPoint x="{x:g}" y="{y:g}"/>' for x, y in points)
        arr = f'<Array as="points">{pts}</Array>' if points else ""
        offset = f'<mxPoint x="{off[0]:g}" y="{off[1]:g}" as="offset"/>' if off != (0, 0) else ""
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(value)} style={quoteattr(style)} edge="1" parent="{parent}" '
            f'source="{src}" target="{tgt}"><mxGeometry x="{pos:g}" relative="1" as="geometry">{arr}{offset}'
            f'</mxGeometry></mxCell>')
        return cid

    def xml(self):
        return (f'<diagram id="{self.pid}" name={quoteattr(self.name)}>'
                f'<mxGraphModel dx="0" dy="0" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
                f'fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}" background="#ffffff" '
                f'math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
                + "".join(self.cells) + "</root></mxGraphModel></diagram>")

    def header(self, title, sub, pill="", pill_bg="#FFF5EE", pill_fg=BRAND):
        # Branded top accent bar (graphite -> ember -> gold) matching Brigalow cover
        w1 = int(self.w * 0.62)
        w2 = int(self.w * 0.24)
        w3 = self.w - w1 - w2
        self.vertex(0, 0, w1, 6, "", f"rounded=0;fillColor={INK};strokeColor=none;")
        self.vertex(w1, 0, w2, 6, "", f"rounded=0;fillColor={BRAND};strokeColor=none;")
        self.vertex(w1 + w2, 0, w3, 6, "", f"rounded=0;fillColor={AMBER};strokeColor=none;")
        # Brigalow brand mark
        self.vertex(20, 14, 42, 42, "", icon_style("brigalow"))
        self.vertex(74, 13, self.w - 310, 26, f"<b>{esc(title)}</b>",
                    f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=19;fontColor={INK};")
        self.vertex(74, 39, self.w - 310, 19, esc(sub),
                    f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=12;fontColor={MUTED};")
        if pill:
            self.vertex(self.w - 230, 18, 210, 32, f"<b>{esc(pill)}</b>",
                        f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;fillColor={pill_bg};strokeColor={pill_fg};"
                        f"strokeWidth=1.2;align=center;verticalAlign=middle;fontFamily={FONT};fontSize=11.5;fontColor={pill_fg};")

    def zone(self, x, y, w, h, title, sub="", colours=Z_EXT, dashed=False, title_colour=INK, fs=13, icon=None):
        fill, stroke = colours
        pad_l = 42 if icon else 12
        value = f"<b>{esc(title)}</b>" + (
            f'<br><font style="font-size:{fs - 2:g}px" color="{MUTED}">{esc(sub)}</font>' if sub else "")
        style = (f"rounded=1;absoluteArcSize=1;arcSize=14;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
                 f"strokeWidth=1.5;align=left;verticalAlign=top;spacingLeft={pad_l};spacingTop=5;fontFamily={FONT};"
                 f"fontSize={fs};fontColor={title_colour};" + ("dashed=1;dashPattern=8 4;" if dashed else ""))
        zid = self.vertex(x, y, w, h, value, style)
        if icon:
            self.vertex(x + 10, y + 8, 26, 26, "", icon_style(icon))
        return zid

    def card(self, x, y, w, h, icon, title, lines=(), fill="#ffffff", stroke=RULE, dashed=False, isz=38, fs=12,
             title_colour=INK):
        value = f'<font color="{title_colour}"><b>{esc(title)}</b></font>' + "".join(
            f'<br><font color="{MUTED}" style="font-size:{fs - 1.5:g}px">{esc(line)}</font>' for line in lines)
        style = (f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
                 f"strokeWidth=1.2;align=left;verticalAlign=middle;spacingLeft={(isz + 16) if icon else 10};spacingRight=6;"
                 f"fontFamily={FONT};fontSize={fs};fontColor={INK};" + ("dashed=1;dashPattern=6 4;" if dashed else ""))
        cid = self.vertex(x, y, w, h, value, style)
        if icon:
            self.vertex(x + 9, y + (h - isz) / 2, isz, isz, "", icon_style(icon))
        return cid

    def box(self, x, y, w, h, value, fill="#ffffff", stroke=RULE, fs=11.5, align="left", valign="top", dashed=False):
        return self.vertex(
            x, y, w, h, value,
            f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.2;align={align};verticalAlign={valign};spacing=8;fontFamily={FONT};fontSize={fs};"
            f"fontColor={INK};" + ("dashed=1;dashPattern=6 4;" if dashed else ""))

    def pill(self, x, y, w, h, text, fill="#FFF5EE", stroke=BRAND, colour=BRAND, fs=10.5):
        return self.vertex(
            x, y, w, h, f"<b>{esc(text)}</b>",
            f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;fillColor={fill};strokeColor={stroke};strokeWidth=1.2;"
            f"align=center;verticalAlign=middle;fontFamily={FONT};fontSize={fs};fontColor={colour};")

    def flow(self, src, tgt, label="", colour=F_INGRESS, kind="solid", n=None, exit=None, entry=None, points=(),
             pos=0.0, off=(0, 0), width=1.8, start=None, fs=10.5, straight=False):
        style = (f"html=1;rounded=1;strokeColor={colour};strokeWidth={width};endArrow=block;endFill=1;endSize=6.5;"
                 f"fontFamily={FONT};fontSize={fs};fontColor={INK};labelBackgroundColor=#ffffff;align=center;"
                 f"verticalAlign=middle;")
        style += "" if straight else "edgeStyle=orthogonalEdgeStyle;"
        if kind == "dashed":
            style += "dashed=1;dashPattern=8 4;"
        elif kind == "dotted":
            style += "dashed=1;dashPattern=2 4;"
        if start:
            style += f"startArrow={start};startFill=1;"
        if exit:
            style += f"exitX={exit[0]:g};exitY={exit[1]:g};exitDx=0;exitDy=0;exitPerimeter=0;"
        if entry:
            style += f"entryX={entry[0]:g};entryY={entry[1]:g};entryDx=0;entryDy=0;entryPerimeter=0;"
        value = ""
        if n is not None:
            value = (f'<span style="background-color:{colour};color:#ffffff;font-weight:bold;border-radius:8px;'
                     f'padding:0px 5px;">{esc(str(n))}</span>&nbsp;')
        value += label
        return self.edge(src, tgt, value, style, points, pos, off)

    def legend_bar(self, x, y, w, items, title="Flow Legend"):
        self.box(x, y, w, 46, "", fill=PAPER, stroke=RULE)
        self.vertex(x + 12, y + 11, 95, 24, f"<b>{esc(title)}</b>",
                    f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=11;fontColor={INK};")
        step = (w - 115) / max(len(items), 1)
        for i, (colour, kind, label) in enumerate(items):
            xx = x + 112 + i * step
            a = self.vertex(xx, y + 23, 1, 1, "", "text;html=1;")
            b = self.vertex(xx + 34, y + 23, 1, 1, "", "text;html=1;")
            st = f"html=1;strokeColor={colour};strokeWidth=2;endArrow=block;endFill=1;endSize=5;"
            st += {"dashed": "dashed=1;dashPattern=6 3;", "dotted": "dashed=1;dashPattern=2 3;"}.get(kind, "")
            self.edge(a, b, "", st)
            self.vertex(xx + 40, y + 10, step - 44, 26, esc(label),
                        f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=10.5;fontColor={INK};")


# =====================================================================================================================
# Page 1: Logical Solution Architecture & Two Trust Tiers
# =====================================================================================================================
def page_01_logical():
    p = Page("logical", "1 Logical Architecture", 1480, 920)
    p.header(
        "Brigalow: Logical Solution Architecture & Trust Tiers",
        "Self-hosted signing control plane: build hosts send SHA-256 digests only; private keys never leave the signing backend.",
        pill="Self-Hosted & Azure",
    )

    # Zone 1: Callers & Build Systems
    p.zone(20, 74, 270, 766, "Callers & Build Systems", "Artifacts stay local; digests only", Z_EXT)
    humans = p.card(36, 134, 238, 74, "users", "Human Operators", ["OrgAdmin · KeyCustodian", "ProjectAdmin · Approver · Auditor"])
    browser = p.card(36, 224, 238, 66, "browser", "Admin & Approval Web UI", ["OIDC Auth Code + PKCE", "SameSite=Strict · CSRF · CSP"])
    ci = p.card(36, 316, 238, 76, "github", "CI/CD Workloads", ["GitHub Actions (release/test)", "GitLab CI (test purpose only)", "OIDC JWT aud=brigalow:<org>"])
    cli = p.card(36, 410, 238, 76, "console", "brig CLI & PKCS#11 Client", ["Hashes artifacts locally (SHA-256)", "Outputs: raw, CMS/PKCS#7, TSA", "osslsigncode · jsign · cosign · GPG"])
    idp = p.card(36, 514, 238, 74, "entra", "Identity Providers (OIDC)", ["Microsoft Entra ID · Keycloak", "GitHub / GitLab JWKS (HTTPS)"])
    p.box(36, 610, 238, 212,
          "<b>Deliberate Non-Features</b><br>" + lines_html([
              "• No private key export API, ever",
              "• No bulk 'approve all' action",
              "• No silent HSM-to-software fallback",
              "• No whole-artifact upload by default",
              "• No public-trust / FIPS claims by Brigalow",
              "• Single server replica until AT-HA-02",
          ], fs=11, colour=INK), fill="#FFF5EE", stroke=BRAND, fs=11.5)

    p.flow(humans, browser, "", colour=F_IDENTITY, exit=(0.5, 1), entry=(0.5, 0), width=1.4)

    # Zone 2: Brigalow Control Plane
    p.zone(322, 74, 480, 766, "Brigalow Control Plane (Single Instance)", "Non-root UID 10001 · Read-only rootfs · No Node.js", Z_BRIG, icon="brigalow")
    proxy = p.card(340, 134, 444, 68, "proxy", "TLS 1.2/1.3 Reverse Proxy (NGINX / Contour / AppGW)",
                   ["64 KiB body cap · Rate & conn limits · OIDC access log off · retry=0"])
    srv = p.zone(340, 220, 444, 336, "brigalow-server (Axum HTTP API + Askama UI)", "Production mode refuses software keys", ("#FFFFFF", BRAND), fs=12)
    p.box(356, 270, 200, 72, "<b>Authn, RBAC & Tenancy</b><br>" + lines_html(["OIDC + PKCE, Workload JWTs", "Scoped API tokens, org_id RLS"], fs=10.5))
    p.box(568, 270, 200, 72, "<b>Policy & Submitter Rules</b><br>" + lines_html(["Verified OIDC claims only", "test vs release purpose binding"], fs=10.5))
    p.box(356, 354, 200, 74, "<b>k-of-n Approvals & Windows</b><br>" + lines_html(["Deny wins; requester/custodian", "excluded; atomic window caps"], fs=10.5))
    p.box(568, 354, 200, 74, "<b>Pre-Sign Gates & DSSE</b><br>" + lines_html(["HMAC-SHA256 webhooks (fail", "closed); claim-bound provenance"], fs=10.5))
    p.box(356, 440, 412, 54, "<b>brigalow-core (Pure, I/O-Free Domain Engine)</b><br>" + lines_html(["State machine, RBAC invariants, RFC 8785 canonical audit hash chain"], fs=10.5), fill=PAPER, stroke=AMBER)
    p.box(356, 502, 412, 42, "<b>brigalow-crypto (KeyBackend Trait)</b> — RustCrypto / x509-cert / cms / cryptoki", fill="#FFF5EE", stroke=RULE, fs=11, valign="middle")

    ops = p.zone(340, 574, 444, 118, "Separated Operator CLIs (Offline / Dedicated Credentials)", "Never mounted in runtime server", ("#F5F3FF", "#6D28D9"), dashed=True, fs=11.5)
    p.box(356, 622, 130, 56, "<b>brigalow-admin</b><br>" + lines_html(["SQLx migrate &", "org-create (owner)"], fs=10), fill="#FFFFFF")
    p.box(497, 622, 130, 56, "<b>brigalow-audit</b><br>" + lines_html(["HSM checkpoints", "& recover"], fs=10), fill="#FFFFFF")
    p.box(638, 622, 130, 56, "<b>brigalow-ca</b><br>" + lines_html(["Optional 72h CA", "& CRL ledger"], fs=10), fill="#FFFFFF")

    pg = p.card(340, 712, 444, 108, "postgres", "PostgreSQL 16+ (TLS verify-full · Forced Tenant RLS)",
                ["Runtime login: brigalow_runtime (brigalow_app, insert-only audit_entries)",
                 "Owner login: brigalow_owner (offline migrations only; never in server)",
                 "CA login: brigalow_ca (isolated issuance/revocation ledger)",
                 "Encrypted pending OIDC login state (AES-256-GCM via [login_keys])"])

    p.flow(browser, proxy, "HTTPS", colour=F_INGRESS, n=1, exit=(1, 0.5), entry=(0, 0.3))
    p.flow(ci, proxy, "Digest + JWT", colour=F_INGRESS, n=2, exit=(1, 0.5), entry=(0, 0.55), points=[(305, 354), (305, 171)])
    p.flow(cli, proxy, "Digest", colour=F_INGRESS, n=2, exit=(1, 0.5), entry=(0, 0.8), points=[(312, 448), (312, 188)])
    p.flow(proxy, srv, "HTTP :8080 (internal)", colour=F_INGRESS, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(srv, idp, "JWKS / Token", colour=F_IDENTITY, kind="dashed", n=3, exit=(0, 0.8), entry=(1, 0.5), points=[(308, 488), (308, 551)])
    p.flow(srv, pg, "TLS verify-full (brigalow_app)", colour=F_PRIVATE, n=4, exit=(0, 0.96), entry=(0, 0.5),
           points=[(330, 542), (330, 766)], pos=0.05, off=(6, -12))
    p.flow(ops, pg, "Owner / CA / Audit roles", colour=F_ADMIN, kind="dashed", exit=(0.75, 1), entry=(0.75, 0))

    # Zone 3: Two Separate Trust Tiers & External Dependencies
    p.zone(834, 74, 626, 300, "Trust Tier 1: Self-Hosted Trust (Brigalow Alone)", "Trusted by machines you configure (MDM, WDAC, admission controllers, repo keys)", Z_SELF, title_colour="#166534")
    hsm = p.card(852, 134, 290, 96, "hsm", "PKCS#11 Hardware Security Module",
                 ["Thales Luna · Entrust nShield · Utimaco", "CKA_SENSITIVE=true, EXTRACTABLE=false", "RSA-3072 / P-256 · Dedicated Audit Partition"])
    priv_ca = p.card(1158, 134, 284, 96, "cert", "Private CA / Enterprise PKI",
                     ["Optional brigalow-ca (72h leaf certs)", "Offline Root CA · Operator PEN OID arc", "24h CRL publication · Private anchors"])
    p.box(852, 244, 590, 114,
          "<b>On-Premises Hosting Targets</b><br>" + lines_html([
              "• <b>RHEL 9 Containers (Podman Quadlet)</b>: UBI 9 Minimal + vendor PKCS#11 .so, SELinux Enforcing, firewalld, systemd Quadlet",
              "• <b>VMware vSphere with Tanzu (TKG / TKGs)</b>: Single-replica Helm chart, Antrea CNI NetworkPolicy, Contour HTTPProxy, Harbor",
              "• <b>Hardened Linux Docker Compose</b>: scripts/production.py input guards + nginx-unprivileged TLS proxy",
              "• Fully air-gappable: zero SaaS dependency; offline audit verification via brig audit verify --expected-head",
          ], fs=10.8, colour=INK), fill="#FFFFFF", stroke="#86EFAC")

    p.zone(834, 392, 626, 232, "Trust Tier 2: External / Public Trust (Outside CA Required)", "OS/browser trust comes from the CA after identity validation, never from Brigalow", Z_PUB, title_colour="#1E40AF")
    az_sign = p.card(852, 452, 290, 98, "artifact_signing", "Azure Artifact Signing",
                     ["Microsoft.CodeSigning (rotating 72h keys)", "Managed Identity via IMDS (169.254.169.254)", "rotating::verify + pinned root & profile EKU"])
    ext_ca = p.card(1158, 452, 284, 98, "keys", "External Public CA (HSM / CSC)",
                    ["DigiCert · Sectigo · SSL.com", "HSM key attestation or CSC v2 remote API", "Labelled external-ca (never auto public-trust)"])
    p.box(852, 560, 590, 50,
          "<b>Azure Hosting Targets:</b> Single Trusted Launch VM Bicep Reference (deploy/azure/main.bicep) or Private AKS + Dedicated HSM (deploy/azure/aks).",
          fill="#FFFFFF", stroke="#93C5FD", fs=10.8, valign="middle")

    p.zone(834, 642, 626, 198, "External Verification, Timestamping & Gates", "HTTPS verified CA/hostname · No redirects · Fail closed", Z_EXT)
    tsa = p.card(852, 700, 290, 122, "security", "RFC 3161 Timestamp Authority (TSA)",
                 ["Operator-pinned HTTPS URL only", "HTTP TSAs (incl. MSFT HTTP) refused", "Pinned TSA signer EKU & CA anchor", "Nonce + imprint + signature verified"])
    gates = p.card(1158, 700, 284, 122, "policy", "Pre-Sign Gates & Off-Host Audit",
                   ["Signed HMAC-SHA256 webhooks", "Timeout / bad HMAC fails closed", "Notifications: opaque IDs only", "Off-host immutable audit checkpoints"])

    p.flow(srv, hsm, "PKCS#11 digest", colour=F_HSM, n=5, exit=(1, 0.2), entry=(0, 0.5), points=[(810, 287), (810, 182)])
    p.flow(srv, az_sign, "HTTPS + MI JWT", colour=F_HSM, n=6, exit=(1, 0.55), entry=(0, 0.5), points=[(810, 405), (810, 501)])
    p.flow(srv, tsa, "RFC 3161 (HTTPS)", colour=F_AUDIT, kind="dashed", n=7, exit=(1, 0.85), entry=(0, 0.35), points=[(810, 506), (810, 743)])
    p.flow(srv, gates, "Signed HMAC", colour=F_MUTED, kind="dashed", n=8, exit=(1, 0.92), entry=(0, 0.5), points=[(822, 529), (822, 632), (1146, 632), (1146, 761)])

    p.legend_bar(20, 856, 1440, [
        (F_INGRESS, "solid", "HTTPS / Digest API"),
        (F_PRIVATE, "solid", "PostgreSQL TLS verify-full"),
        (F_HSM, "solid", "Signing Backend (HSM / Azure)"),
        (F_IDENTITY, "dashed", "OIDC / JWKS Authn"),
        (F_AUDIT, "dashed", "RFC 3161 TSA / Audit"),
        (F_ADMIN, "dashed", "Offline Owner / CA Ops"),
    ])
    return p


# =====================================================================================================================
# Page 2: Azure Reference Deployment Architecture (Real Azure Icons!)
# =====================================================================================================================
def page_02_azure_reference():
    p = Page("azure_ref", "2 Azure Deployment Architecture", 1520, 960)
    p.header(
        "Brigalow on Microsoft Azure: Reference Deployment Architecture",
        "Exact resource topology provisioned by deploy/azure/main.bicep: Trusted Launch VM, Private PostgreSQL, Private Key Vault & Artifact Signing.",
        pill="deploy/azure/main.bicep",
        pill_bg="#EFF6FF",
        pill_fg="#0078D4",
    )

    # Left: External Callers, Operator Controls & Identity
    p.zone(20, 74, 270, 804, "External Callers & Control Plane", "Restricted to single httpsSourceCidr", Z_EXT)
    staff = p.card(34, 134, 242, 66, "users", "Staff Approvers & Admins", ["Browser OIDC + PKCE", "OrgAdmin / KeyCustodian / Approver"])
    ci = p.card(34, 214, 242, 66, "github", "Self-Hosted CI Runners", ["Fixed egress CIDR -> httpsSourceCidr", "brig sign (SHA-256 digest only)"])
    entra = p.card(34, 294, 242, 68, "entra", "Microsoft Entra ID / OIDC IdP", ["Human Auth Code + PKCE", "App Registration & group_roles"])
    reg = p.card(34, 376, 242, 64, "acr", "Container Registry (Reviewed)", ["Digest-pinned production image", "@sha256:<64-hex> (anonymous pull)"])
    tsa = p.card(34, 454, 242, 68, "security", "Optional HTTPS RFC 3161 TSA", ["Off by default (tsaUrl = '')", "HTTP TSAs refused; pinned signer/CA"])
    op_kv = p.card(34, 540, 242, 78, "keyvault", "Operator Key Vault (Pre-existing)",
                   ["enabledForTemplateDeployment=true", "Supplies 5 @secure() params via", "az.getSecret at Bicep deploy time"])
    bicep = p.card(34, 634, 242, 76, "devops", "Operator Workstation (Bicep)",
                   ["az deployment group create", "main.bicep + main.bicepparam", "(git-ignored, zero inline secrets)"])
    p.box(34, 726, 242, 138,
          "<b>Azure Reference Limits</b><br>" + lines_html([
              "• Single VM, 1 server process (no HA)",
              "• 72h rotating Artifact Signing certs",
              "• No PKCS#11 HSM -> no signed audit",
              "  checkpoints (export off-host)",
              "• Region must support Artifact Signing",
              "• Offline-validated Bicep (not live-run)",
          ], fs=10.5, colour=INK), fill="#FFFBEB", stroke=AMBER)

    # Middle-Right: Azure Subscription & Resource Group
    p.zone(316, 74, 1184, 804, "Azure Subscription  /  Resource Group (<resource-group>)",
           "All resources co-located in one Artifact Signing supported region (e.g. East US / West Europe / Japan East)", Z_AZ_SUB, icon="rg", title_colour="#005A9E")

    # VNet inside Resource Group
    p.zone(336, 132, 810, 728, "Virtual Network: <prefix>-vnet (10.40.0.0/16)",
           "3 isolated subnets · Explicit NSGs · Default-deny inbound (priority 4000) · Zero public DB or Key Vault exposure", Z_AZ_VNET, icon="vnet", title_colour="#005A9E")

    # Subnet 1: VM Subnet
    p.zone(354, 192, 422, 650, "Subnet: vm (10.40.0.0/24)", "NSG: <prefix>-vm-nsg (443 from httpsSourceCidr; 22 off by default)", Z_AZ_SUBNET, icon="nsg")
    pip = p.card(370, 248, 390, 56, "pip", "Standard Static Public IP (<prefix>-pip)", ["IPv4 static · DNS A record for <publicUrl>"])

    # Trusted Launch VM container box
    vm_box = p.zone(370, 318, 390, 358, "Linux VM: <prefix>-vm (Ubuntu 24.04 LTS)",
                    "Standard_D2s_v5 · Trusted Launch (Secure Boot + vTPM) · Premium_LRS", ("#FFF8F3", BRAND), icon="vm", fs=12)
    nginx = p.card(386, 374, 358, 62, "proxy", "nginx-unprivileged (UID 101 · Read-Only)",
                   ["TLS 1.2/1.3 (:443->:8443) · 64 KiB cap · no retry", "/run/brigalow/tls (tmpfs 0700/0600)"])
    b_srv = p.card(386, 448, 358, 72, "brigalow", "brigalow-server (UID 10001 · Read-Only)",
                   ["mode=production · backend=artifact_signing", "cap_drop=ALL · /run/brigalow/config (tmpfs)", "Internal HTTP :8080 only · --healthcheck"])
    boot = p.card(386, 532, 358, 62, "console", "brigalow.service + brigalow-boot.py",
                  ["Cloud-init embeds compose.yml & production.py", "Fetches vault secrets to tmpfs on every boot"])
    imds = p.card(386, 606, 358, 56, "mi", "Azure IMDS (169.254.169.254 · Link-Local)",
                  ["Fixed non-configurable URL · No proxy/redirect"])

    # Temporary Admin VM (dashed)
    admin_vm = p.card(370, 692, 390, 74, "vm", "Temporary Bootstrap Admin VM (<prefix>-admin)",
                      ["Short-lived in vm subnet (only subnet allowed to :5432)",
                       "NO Managed Identity · Runs brigalow-admin migrate & org-create",
                       "Deleted immediately after Phase 5 bootstrap"],
                      fill="#FAF5FF", stroke="#7C3AED", dashed=True)

    mi_res = p.card(370, 778, 390, 52, "mi", "User-Assigned Managed Identity (<prefix>-id)",
                    ["Exact 2 RBAC roles: KV Secrets User + Profile Signer"], fill="#F0FDFA", stroke=F_IDENTITY)

    # Subnet 2: Delegated PostgreSQL Subnet
    p.zone(794, 192, 334, 314, "Subnet: postgres (10.40.1.0/24)", "Delegated · NSG: <prefix>-db-nsg (:5432 from vm only)", Z_AZ_SUBNET, icon="nsg")
    pg = p.card(810, 252, 302, 108, "postgres", "Azure Database for PostgreSQL",
                ["Flexible Server v16 (Standard_B1ms)",
                 "publicNetworkAccess: Disabled",
                 "require_secure_transport=on (TLS 1.2+)",
                 "14-day backup · brigalow_runtime login"])
    pg_dns = p.card(810, 376, 302, 68, "dns", "Private DNS Zone (PostgreSQL)",
                    ["<server>.private.postgres.database.azure.com", "Linked to <prefix>-vnet (verify-full TLS)"])
    p.box(810, 456, 302, 38, "<b>Owner Role Isolation:</b> brigalow_owner never enters Key Vault or VM.", fill="#FAF5FF", stroke="#C4B5FD", fs=10, valign="middle")

    # Subnet 3: Private Endpoints Subnet
    p.zone(794, 524, 334, 318, "Subnet: endpoints (10.40.2.0/24)", "NSG: <prefix>-pe-nsg (:443 from vm only)", Z_AZ_SUBNET, icon="nsg")
    kv_pe = p.card(810, 584, 302, 74, "pe", "Key Vault Private Endpoint",
                   ["<prefix>-kv-pe (groupId: vault)", "Private IP 10.40.2.x inside VNet"])
    kv_dns = p.card(810, 672, 302, 68, "dns", "Private DNS Zone (Key Vault)",
                    ["privatelink.vaultcore.azure.net", "Linked to <prefix>-vnet"])
    p.box(810, 754, 302, 74,
          "<b>Key Vault Secret Inventory (10 items)</b><br>" + lines_html([
              "db-runtime-password · login-state-key · tls-crt/key",
              "image digest · config.toml · identity.json",
              "artifact-signing-root · optional tsa-signer/anchor",
          ], fs=10), fill=PAPER, stroke=RULE)

    # Right column inside RG: PaaS Services (Key Vault & Artifact Signing)
    p.zone(1164, 132, 318, 728, "Azure Security & Signing PaaS", "RBAC least-privilege · Private / regional endpoints", Z_AZ_SVC, icon="security", title_colour="#0369A1")
    kv = p.card(1180, 198, 286, 132, "keyvault", "Azure Key Vault (<prefix>kv...)",
                ["Standard SKU · RBAC authorisation",
                 "Purge Protection + 90-day Soft Delete",
                 "publicNetworkAccess: Disabled",
                 "networkAcls defaultAction: Deny",
                 "Role: Key Vault Secrets User (<prefix>-id)"])

    signing = p.card(1180, 360, 286, 148, "artifact_signing", "Azure Artifact Signing",
                     ["Microsoft.CodeSigning/codeSigningAccounts",
                      "Certificate Profile (PrivateTrust / PublicTrust)",
                      "https://<region>.codesigning.azure.net",
                      "Daily rotating RSA-3072 keys (72h leaves)",
                      "Role: Artifact Signing Cert Profile Signer"])

    id_val = p.card(1180, 536, 286, 86, "ca", "Identity Validation (Portal)",
                    ["Subscription-scoped (ARM cannot create)",
                     "Completed status -> identityValidationId",
                     "PrivateTrustCIPolicy refused (no EKU)"])

    p.box(1180, 646, 286, 196,
          "<b>Per-Operation Verification (AT-AZ-01)</b><br>" + lines_html([
              "1. One POST per request (no auto retry)",
              "2. Bounded poll (<= 25s total deadline)",
              "3. Parse single non-CA RSA-3072 leaf",
              "4. Validate chain via webpki to single",
              "   operator-pinned root anchor",
              "5. Require codeSigning EKU + configured",
              "   profile EKU (1.3.6.1.4.1.311.97.*)",
              "6. Verify RSASSA-PKCS1v15 SHA-256 sig",
              "   with RustCrypto before returning output",
          ], fs=10.3, colour=INK), fill="#FFFFFF", stroke=BRAND)

    # Flows
    p.flow(staff, pip, "443 TLS", colour=F_INGRESS, n=1, exit=(1, 0.5), entry=(0, 0.3), points=[(302, 167), (302, 265)])
    p.flow(ci, pip, "Digest", colour=F_INGRESS, n=2, exit=(1, 0.5), entry=(0, 0.7), points=[(296, 247), (296, 287)])
    p.flow(pip, nginx, "", colour=F_INGRESS, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(nginx, b_srv, ":8080", colour=F_INGRESS, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(b_srv, pg, "TLS :5432", colour=F_PRIVATE, n=3, exit=(1, 0.35), entry=(0, 0.5), points=[(778, 473), (778, 306)])
    p.flow(admin_vm, pg, "Owner migrate", colour=F_ADMIN, kind="dashed", n=4, exit=(1, 0.4), entry=(0, 0.8), points=[(784, 722), (784, 338)])
    p.flow(boot, kv_pe, "Boot secrets :443", colour=F_PRIVATE, n=5, exit=(1, 0.5), entry=(0, 0.5), points=[(778, 563), (778, 621)])
    p.flow(kv_pe, kv, "Private Link", colour=F_PRIVATE, exit=(1, 0.5), entry=(0, 0.75), points=[(1148, 621), (1148, 297)])
    p.flow(b_srv, imds, "MI Token", colour=F_IDENTITY, kind="dashed", n=6, exit=(0, 0.85), entry=(0, 0.5),
           points=[(377, 509), (377, 634)], off=(34, 0))
    p.flow(b_srv, signing, "HTTPS Sign/Poll", colour=F_HSM, n=7, exit=(1, 0.65), entry=(0, 0.5), points=[(786, 495), (786, 514), (1154, 514), (1154, 434)])
    p.flow(b_srv, entra, "JWKS / OIDC", colour=F_IDENTITY, kind="dashed", n=8, exit=(0, 0.3), entry=(1, 0.5), points=[(308, 470), (308, 328)])
    p.flow(op_kv, bicep, "az.getSecret", colour=F_ADMIN, kind="dashed", n=9, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(bicep, kv, "ARM deploy", colour=F_ADMIN, kind="dashed", n=10, exit=(1, 0.5), entry=(0.5, 0),
           points=[(304, 672), (304, 114), (1323, 114)], pos=0.2, off=(0, -10))

    p.legend_bar(20, 896, 1480, [
        (F_INGRESS, "solid", "HTTPS Ingress / Digest"),
        (F_PRIVATE, "solid", "Private VNet / Private Link"),
        (F_HSM, "solid", "Azure Artifact Signing"),
        (F_IDENTITY, "dashed", "Entra OIDC / IMDS MI"),
        (F_ADMIN, "dashed", "Bicep Deploy / Admin Bootstrap"),
    ])
    return p


# =====================================================================================================================
# Page 3: Azure Enterprise Hub-and-Spoke & Private AKS + Dedicated HSM Option (Real Azure Icons!)
# =====================================================================================================================
def page_03_azure_enterprise():
    p = Page("azure_ent", "3 Azure Enterprise AKS and HSM", 1520, 940)
    p.header(
        "Brigalow on Azure: Enterprise Hub-and-Spoke, Private AKS & HSM Option",
        "Regulated Azure landing-zone topology pairing single-replica AKS (deploy/azure/aks/values-aks.yaml) with Dedicated HSM or ExpressRoute HSM.",
        pill="Enterprise Azure Pattern",
        pill_bg="#EFF6FF",
        pill_fg="#0078D4",
    )

    # Hub VNet
    p.zone(20, 74, 340, 784, "Hub VNet (Connectivity & Edge)", "Shared security inspection, WAF & Bastion", Z_AZ_VNET, icon="vnet", title_colour="#005A9E")
    appgw = p.card(38, 134, 304, 82, "appgw", "Application Gateway (WAF v2)",
                   ["TLS 1.2/1.3 termination · 64 KiB body cap", "Zero upstream retries · OIDC URL redaction", "IP allow-list for CI runners & staff VPN"])
    azfw = p.card(38, 232, 304, 82, "firewall", "Azure Firewall Premium",
                  ["Centralised FQDN egress filtering", "Allows only OIDC IdP, JWKS, HTTPS TSA,", "pre-sign gates & Artifact Signing"])
    bastion = p.card(38, 330, 304, 72, "bastion", "Azure Bastion",
                     ["Zero public SSH on workloads", "JIT operator access to admin jumpbox"])
    entra = p.card(38, 420, 304, 78, "entra", "Microsoft Entra ID + Conditional Access",
                   ["Phishing-resistant MFA for approvers", "PIM for temporary admin / signer roles", "Group claims -> Brigalow RBAC roles"])
    er = p.card(38, 516, 304, 86, "lb", "ExpressRoute / VPN Gateway",
                ["Private link to on-premises datacenter", "Optional path to on-prem PKCS#11 HSM", "and corporate Active Directory / PKI"])
    p.box(38, 620, 304, 222,
          "<b>Governance & Guardrails</b><br>" + lines_html([
              "• <b>replicas: 1</b> enforced by Helm chart",
              "• <b>Recreate</b> rollout prevents overlap",
              "• <b>Azure CNI + Cilium</b> enforces",
              "  default-deny NetworkPolicy",
              "• Private ACR with digest-pinned image",
              "  (no anonymous pull needed in AKS)",
              "• Dedicated HSM enables HSM-signed",
              "  audit checkpoints (brigalow-audit)",
              "• Not live-qualified by this repo;",
              "  operator qualification required",
          ], fs=10.5, colour=INK), fill="#FFF5EE", stroke=BRAND)

    # Spoke VNet: Signing Workload
    p.zone(386, 74, 738, 784, "Spoke VNet: Brigalow Signing Control Plane (10.40.0.0/16)",
           "VNet-peered to Hub · UDR routes 0.0.0.0/0 via Azure Firewall · Private endpoints only", Z_AZ_SUB, icon="rg", title_colour="#005A9E")

    # AKS Subnet
    p.zone(406, 134, 412, 410, "Private AKS Cluster (Subnet 10.40.0.0/24)", "deploy/helm/brigalow + deploy/azure/aks/values-aks.yaml", Z_AZ_SUBNET, icon="aks")
    ing = p.card(422, 194, 380, 62, "proxy", "AKS App Routing / NGINX Ingress",
                 ["Namespace: app-routing-system (app: nginx)", "TLS passthrough or mTLS from AppGW"])
    pod = p.zone(422, 270, 380, 174, "Namespace: brigalow (PSA: restricted)", "Helm release: replicas=1 · Recreate · automountToken=false", ("#FFF8F3", BRAND), fs=11.5)
    p.card(436, 316, 352, 54, "brigalow", "brigalow-server (UID 10001 · Read-Only)",
           ["backend=pkcs11 · /run/brigalow (emptyDir Memory 0600)"], isz=32, fs=11)
    p.card(436, 378, 352, 54, "aks_netpol", "Default-Deny NetworkPolicy + Init Container",
           ["Ingress: app-routing-system only · Egress: DB/HSM/443"], isz=32, fs=11)
    mig = p.card(422, 458, 380, 72, "console", "One-Shot Migration Job (brigalow-admin)",
                 ["Runs only while Deployment scaled to 0", "Short-lived owner Secret deleted immediately"],
                 fill="#FAF5FF", stroke="#7C3AED", dashed=True)

    # ACR + Key Vault PE
    p.zone(834, 134, 272, 410, "Private Endpoints (10.40.2.0/24)", "Private DNS linked to Spoke VNet", Z_AZ_SUBNET, icon="pe")
    acr = p.card(848, 194, 244, 78, "acr", "Azure Container Registry",
                 ["Premium SKU · Private Endpoint", "Reviewed HSM image @sha256", "Defender vulnerability scan"])
    kv = p.card(848, 288, 244, 86, "keyvault", "Azure Key Vault (Private)",
                ["Secrets Store CSI / Operator sync", "Runtime DB pass, HSM PIN,", "login-state key (never owner)"])
    dns = p.card(848, 390, 244, 72, "dns", "Private DNS Zones",
                 ["privatelink.azurecr.io", "privatelink.vaultcore.azure.net"])
    mi = p.card(848, 474, 244, 56, "mi", "Workload / Managed Identity",
                ["AcrPull + Key Vault Secrets User"])

    # Data & Hardware Custody Subnets
    p.zone(406, 562, 340, 278, "Delegated DB Subnet (10.40.1.0/24)", "NSG admits :5432 from AKS subnet only", Z_AZ_SUBNET, icon="nsg")
    pg = p.card(422, 622, 308, 112, "postgres", "PostgreSQL Flexible Server 16",
                ["Private VNet · TLS 1.2+ verify-full",
                 "Forced tenant RLS · Insert-only audit",
                 "Zone-redundant / geo-backup option",
                 "brigalow_runtime (no BYPASSRLS)"])
    p.box(422, 748, 308, 76,
          "<b>Database Role Separation</b><br>" + lines_html([
              "• brigalow_owner: offline migrations only",
              "• brigalow_runtime: brigalow_app runtime",
              "• brigalow_ca: optional private CA ledger",
          ], fs=10.5), fill=PAPER, stroke=RULE)

    p.zone(764, 562, 342, 278, "HSM Custody Subnet (10.40.3.0/24)", "PKCS#11 over NTLS/mTLS · No export", Z_CUSTODY, icon="hsm", title_colour="#991B1B")
    dhsm = p.card(780, 622, 310, 106, "hsm", "Azure Dedicated HSM / PKCS#11",
                  ["Dedicated single-tenant hardware HSM",
                   "(or ExpressRoute to on-prem HSM)",
                   "Partition A: Signing keys (release/test)",
                   "Partition B: Audit checkpoint key"])
    p.box(780, 742, 310, 82,
          "<b>Alternative Backend</b><br>" + lines_html([
              "For Microsoft-hosted public/private",
              "trust without HSM management, use",
              "the VM + Azure Artifact Signing pattern",
              "(Diagram 2: deploy/azure/main.bicep).",
          ], fs=10.3), fill="#FFFFFF", stroke="#FCA5A5")

    # Right Column: Observability, SIEM & Immutable Off-Host Retention
    p.zone(1148, 74, 352, 784, "Observability, SIEM & Retention", "Independent administrative boundary (AT-AUD-03)", Z_SEC, icon="monitor", title_colour="#92400E")
    mon = p.card(1164, 134, 320, 78, "monitor", "Azure Monitor & Alerts",
                 ["AKS /healthz & /livez availability", "Postgres CPU/storage · KV access errors", "Never logs OIDC codes or HSM PINs"])
    la = p.card(1164, 228, 320, 78, "loganalytics", "Log Analytics Workspace",
                ["Diagnostic settings from AppGW,", "Firewall, Key Vault, PostgreSQL & AKS"])
    sent = p.card(1164, 322, 320, 86, "sentinel", "Microsoft Sentinel (SIEM)",
                  ["Correlates Key Vault reads, RBAC changes,", "429 rate-limit bursts & NSG denials", "SOC alerting on anomalous signing volume"])
    worm = p.card(1164, 428, 320, 114, "storage", "Immutable Storage (WORM Blob)",
                  ["Separate subscription / RBAC boundary",
                   "Stores brigalow-audit checkpoint bundles",
                   "(audit.jsonl, checkpoint.json/.sig, COMPLETE)",
                   "Independent expected-head record"])
    bkp = p.card(1164, 560, 320, 92, "backup", "Backup Vault & DR Drills",
                 ["Encrypted Postgres dumps & retention",
                  "Rehearsed restore + audit reconciliation",
                  "HSM backup via vendor HA/backup tools"])
    p.box(1164, 672, 320, 168,
          "<b>Independent Verification Rule</b><br>" + lines_html([
              "Trust in signed audit checkpoints",
              "requires TWO off-host inputs:",
              "1. Pinned audit public key DER",
              "   (distributed out of band)",
              "2. Latest expected head",
              "   &lt;org&gt;:&lt;seq&gt;:&lt;entry_hash&gt;",
              "Run brig audit verify --expected-head",
              "before advancing the external record.",
          ], fs=10.5, colour=INK), fill="#FFFFFF", stroke=AMBER)

    # Flows
    p.flow(appgw, ing, "HTTPS", colour=F_INGRESS, n=1, exit=(1, 0.5), entry=(0, 0.5), points=[(372, 175), (372, 225)])
    p.flow(ing, pod, ":8080", colour=F_INGRESS, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(pod, pg, "TLS :5432", colour=F_PRIVATE, n=2, exit=(0, 0.9), entry=(0, 0.5),
           points=[(396, 427), (396, 678)], pos=0.1, off=(36, 0))
    p.flow(pod, dhsm, "PKCS#11 :1792", colour=F_HSM, n=3, exit=(1, 0.8), entry=(0, 0.4), points=[(824, 409), (824, 552), (756, 552), (756, 664)])
    p.flow(pod, azfw, "Egress :443", colour=F_IDENTITY, kind="dashed", n=4, exit=(0, 0.45), entry=(1, 0.5), points=[(378, 348), (378, 273)])
    p.flow(kv, pod, "CSI Secrets", colour=F_PRIVATE, kind="dashed", n=5, exit=(0, 0.5), entry=(1, 0.35), points=[(822, 331), (822, 331)])
    p.flow(acr, pod, "Image Pull", colour=F_MUTED, kind="dotted", exit=(0, 0.5), entry=(1, 0.15), points=[(826, 233), (826, 296)])
    p.flow(pg, la, "Diag Logs", colour=F_MUTED, kind="dotted", exit=(1, 0.9), entry=(0, 0.7), points=[(752, 723), (752, 850), (1134, 850), (1134, 283)])
    p.flow(la, sent, "Analytics", colour=F_MUTED, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(dhsm, worm, "Signed Checkpoints", colour=F_AUDIT, kind="dashed", n=6, exit=(1, 0.5), entry=(0, 0.5), points=[(1128, 675), (1128, 485)])

    p.legend_bar(20, 876, 1480, [
        (F_INGRESS, "solid", "HTTPS / Digest Ingress"),
        (F_PRIVATE, "solid", "Private VNet / Postgres / CSI"),
        (F_HSM, "solid", "PKCS#11 Hardware HSM"),
        (F_IDENTITY, "dashed", "Firewall Egress (OIDC / TSA)"),
        (F_AUDIT, "dashed", "Off-Host Signed Checkpoints"),
        (F_ADMIN, "dashed", "Offline Migration Job"),
    ])
    return p


# =====================================================================================================================
# Page 4: On-Premises Reference: RHEL 9 Hardened Containers (Podman Quadlet & PKCS#11 HSM)
# =====================================================================================================================
def page_04_onprem_rhel():
    p = Page("onprem_rhel", "4 On-Prem RHEL 9 Podman Quadlet", 1500, 940)
    p.header(
        "Brigalow On-Premises: RHEL 9 Hardened Containers (Podman Quadlet)",
        "Air-gap capable enterprise Linux deployment: Red Hat UBI 9 HSM image, systemd Quadlet, SELinux Enforcing, firewalld & PKCS#11 HSM.",
        pill="deploy/on-prem/rhel-podman",
        pill_bg="#FEF2F2",
        pill_fg="#B91C1C",
    )

    # Zone 1: Corporate / Build Network
    p.zone(20, 74, 272, 784, "Corporate & Build VLAN", "CI runners, staff & corporate OIDC", Z_EXT)
    staff = p.card(36, 134, 240, 68, "users", "Security & Release Staff", ["Approvers · Custodians · Auditors", "Browser -> HTTPS :8443 / :443"])
    ci = p.card(36, 214, 240, 74, "github", "Internal CI / Build Agents", ["GitHub Enterprise / GitLab / Jenkins", "brig CLI & brigalow-pkcs11 (.so)", "osslsigncode · jsign · cosign · GPG"])
    lb = p.card(36, 304, 240, 74, "lb", "Enterprise L4 / L7 LB (Optional)",
                ["F5 BIG-IP / HAProxy / Citrix ADC", "TCP passthrough or strict 64 KiB,", "zero retry, OIDC URL log redaction"])
    idp = p.card(36, 394, 240, 70, "entra", "Corporate OIDC IdP", ["Keycloak · AD FS · Entra ID", "RS256 JWKS (HTTPS verified CA)", "Group claims -> RBAC roles"])
    reg = p.card(36, 478, 240, 72, "acr", "Internal OCI Registry", ["Quay / Harbor / Artifactory", "Air-gapped mirror via skopeo copy", "UBI9 + Vendor PKCS#11 @sha256"])
    vault = p.card(36, 564, 240, 78, "keyvault", "Enterprise Secret Manager",
                   ["HashiCorp Vault / CyberArk Conjur", "Populates tmpfs /run/brigalow", "at boot (DB pass, HSM PIN, login key)"])
    p.box(36, 656, 240, 186,
          "<b>RHEL 9 Host Baseline</b><br>" + lines_html([
              "• SELinux: Enforcing (:ro,Z MCS)",
              "• firewalld zone: brigalow-ingress",
              "• No Docker daemon (rootless/systemd",
              "  Podman 4.4+ Quadlet units)",
              "• Preflight: brigalow-preflight.py",
              "• CIS RHEL 9 Level 1/2 hardening",
          ], fs=10.5, colour=INK), fill="#FEF2F2", stroke="#FCA5A5")

    # Zone 2: RHEL 9 Signing Host
    p.zone(320, 74, 590, 784, "RHEL 9 Signing Control-Plane Host (Single Instance)",
           "systemd Quadlet (/etc/containers/systemd) · SELinux Enforcing · tmpfs secrets only", Z_RHEL, icon="openshift", title_colour="#991B1B")

    fw = p.pill(340, 134, 550, 32, "firewalld: Allow TCP :8443 from Approved CI & Staff CIDRs Only  |  Default-Deny Inbound",
                fill="#FFFFFF", stroke="#B91C1C", colour="#991B1C", fs=10.5)

    net = p.zone(340, 180, 550, 412, "Podman Network: brigalow-control-plane.network",
                 "Internal container bridge · brigalow-server publishes ZERO host ports", ("#FFFFFF", "#DC2626"), fs=12)

    proxy = p.card(358, 236, 514, 92, "proxy", "brigalow-proxy.container (nginx-unprivileged · UID 101)",
                   ["Image: nginx-unprivileged@sha256:cd3396... · ReadOnly=true · DropCapability=ALL",
                    "TLS 1.2/1.3 · 64 KiB body limit · 10 req/s IP budget · proxy_next_upstream off",
                    "Mounts: /etc/brigalow/nginx.conf:ro,Z  &  /run/brigalow/tls:ro,Z (0700/0600)"])

    srv = p.card(358, 352, 514, 132, "brigalow", "brigalow-server.container (UBI 9 + Vendor PKCS#11 · UID 10001)",
                 ["Image: registry.internal/brigalow-hsm@sha256:<digest> (Containerfile.ubi9)",
                  "BRIGALOW_MODE=production · backend=pkcs11 · NO SoftHSM / NO software fallback",
                  "ReadOnly=true · DropCapability=ALL · NoNewPrivileges=true · PidsLimit=128",
                  "Tmpfs: /tmp (16m, noexec, nosuid) · HealthCmd: brigalow-server --healthcheck",
                  "Mounts: /run/brigalow/config:/run/brigalow:ro,Z  (+ vendor HSM non-secret conf)"])

    tmpfs = p.box(358, 502, 514, 74,
                  "<b>Host tmpfs Secret Directories (/run/brigalow — memory-backed, never persisted to disk)</b><br>" + lines_html([
                      "• /run/brigalow/config (0700, UID 10001): config.toml, identity.json, db-ca.pem, db-password, hsm-pin, login-key, anchors (0600)",
                      "• /run/brigalow/tls    (0700, UID 101):   tls.crt, tls.key (0600) — validated by brigalow-preflight.py before systemd start",
                  ], fs=10), fill=PAPER, stroke=AMBER)

    # Separate Operator Bastion (below Podman network)
    bastion = p.zone(340, 610, 550, 230, "Separate Operator Admin Host (Offline / Maintenance Only)",
                     "Owner DB credentials and CA/Audit HSM tokens NEVER exist on the signing host", ("#FAF5FF", "#7C3AED"), dashed=True, fs=12)
    p.card(358, 666, 250, 74, "console", "brigalow-admin (Owner)",
           ["podman run --rm --read-only", "migrate & org-create only"], isz=34, fs=11)
    p.card(622, 666, 250, 74, "keys", "brigalow-audit (Checkpoints)",
           ["Dedicated HSM audit partition", "Atomic RENAME_NOREPLACE"], isz=34, fs=11)
    p.card(358, 752, 514, 72, "cert", "brigalow-ca (Optional Private CA Operator CLI)",
           ["Separate brigalow_ca DB role + dedicated HSM intermediate partition · 72h leaf certs & 24h CRLs"], isz=34, fs=11)

    # Zone 3: Restricted Data, HSM & Audit VLANs
    p.zone(938, 74, 542, 784, "Restricted Data, HSM & Audit VLANs", "Dedicated firewall-segmented infrastructure zones", Z_VLAN, title_colour=INK)

    pg = p.card(956, 134, 506, 128, "postgres", "Enterprise PostgreSQL 16+ Cluster",
                ["TLS 1.2/1.3 mandatory (sslmode=verify-full against corporate CA)",
                 "Forced tenant RLS on all org-owned tables · Insert-only audit_entries",
                 "3 isolated logins: brigalow_runtime (app), brigalow_owner (admin),",
                 "brigalow_ca (optional private CA) · Encrypted WAL/pgBackRest backups"])

    hsm_zone = p.zone(956, 282, 506, 270, "Hardware Security Module VLAN (PKCS#11)",
                      "Network HSM (NTLS / mTLS) or FIPS-validated PCIe / USB HSM", Z_CUSTODY, icon="hsm", title_colour="#991B1B")
    p.card(974, 342, 470, 62, "hsm", "Partition 1: Signing Keys (Release & Test)",
           ["Thales Luna (:1792) · Entrust nShield (:9004) · Utimaco (:3001)",
            "CKA_SENSITIVE=true, CKA_EXTRACTABLE=false · Vendor HA/backup"], isz=34, fs=11)
    p.card(974, 414, 470, 56, "keys", "Partition 2: Audit Checkpoint Key (Dedicated)",
           ["Never registered as a signing policy key · Signs RFC 8785 checkpoints"], isz=34, fs=11)
    p.card(974, 480, 470, 56, "cert", "Partition 3: Optional Private CA Intermediate (Offline Root)",
           ["Separate token/PIN · Issues 72h short-lived code-signing leaves & CRLs"], isz=34, fs=11)

    tsa = p.card(956, 572, 506, 86, "security", "Internal HTTPS RFC 3161 TSA & Pre-Sign Gates",
                 ["Internal enterprise TSA (HTTPS, pinned signer & CA anchor)",
                  "Signed HMAC-SHA256 malware / deterministic-rebuild gates",
                  "Air-gapped safe: zero public Internet egress required"])

    audit_off = p.card(956, 676, 506, 164, "storage", "Off-Host Immutable Audit Archive & SIEM",
                       ["WORM object store / dedicated audit server (separate admin boundary)",
                        "Retains signed checkpoint bundles + external expected head",
                        "Independent audit public key DER pinned out of band",
                        "Offline verification: brig audit verify --expected-head",
                        "Platform/firewall/PostgreSQL telemetry -> Splunk / Elastic / Sentinel"])

    # Flows
    p.flow(staff, lb, "HTTPS", colour=F_INGRESS, exit=(0, 0.5), entry=(0, 0.35), points=[(27, 168), (27, 330)], pos=-0.1, off=(18, 0))
    p.flow(ci, lb, "Digest", colour=F_INGRESS, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(lb, proxy, "TLS :8443", colour=F_INGRESS, n=1, exit=(1, 0.5), entry=(0, 0.5), points=[(302, 341), (302, 282)])
    p.flow(proxy, srv, "HTTP :8080 (internal)", colour=F_INGRESS, n=2, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(vault, tmpfs, "Boot (0600)", colour=F_ADMIN, kind="dashed", n=3, exit=(1, 0.35), entry=(0, 0.5),
           points=[(306, 591), (306, 539)], pos=-0.25, off=(-10, -14))
    p.flow(srv, idp, "JWKS / OIDC", colour=F_IDENTITY, kind="dashed", n=4, exit=(0, 0.55), entry=(1, 0.5), points=[(312, 425), (312, 429)])
    p.flow(srv, pg, "TLS :5432", colour=F_PRIVATE, n=5, exit=(1, 0.2), entry=(0, 0.5), points=[(920, 378), (920, 198)])
    p.flow(srv, hsm_zone, "PKCS#11 NTLS", colour=F_HSM, n=6, exit=(1, 0.5), entry=(0, 0.35), points=[(920, 418), (920, 376)])
    p.flow(srv, tsa, "HTTPS TSA / Gates", colour=F_MUTED, kind="dashed", n=7, exit=(1, 0.8), entry=(0, 0.5), points=[(920, 458), (920, 615)])
    p.flow(bastion, pg, "Owner/CA", colour=F_ADMIN, kind="dashed", n=8, exit=(1, 0.25), entry=(0, 0.85), points=[(928, 667), (928, 243)])
    p.flow(bastion, audit_off, "Signed Checkpoints", colour=F_AUDIT, kind="dashed", n=9, exit=(1, 0.75), entry=(0, 0.5), points=[(924, 782), (924, 758)])

    p.legend_bar(20, 876, 1460, [
        (F_INGRESS, "solid", "HTTPS / Digest Traffic"),
        (F_PRIVATE, "solid", "PostgreSQL TLS verify-full"),
        (F_HSM, "solid", "PKCS#11 Network HSM"),
        (F_IDENTITY, "dashed", "Corporate OIDC / JWKS"),
        (F_ADMIN, "dashed", "Vault Boot / Offline Admin"),
        (F_AUDIT, "dashed", "Immutable Audit Checkpoints"),
    ])
    return p


# =====================================================================================================================
# Page 5: On-Premises Reference: VMware vSphere with Tanzu (TKG / TKGs)
# =====================================================================================================================
def page_05_onprem_tanzu():
    p = Page("onprem_tanzu", "5 On-Prem VMware Tanzu TKG", 1500, 940)
    p.header(
        "Brigalow On-Premises: VMware vSphere with Tanzu (TKG / TKGs)",
        "Single-replica Helm deployment (deploy/on-prem/vmware-tanzu) with Antrea CNI NetworkPolicy, Contour HTTPProxy, NSX ALB & Harbor.",
        pill="deploy/on-prem/vmware-tanzu",
        pill_bg="#F5F3FF",
        pill_fg="#6D28D9",
    )

    # Left: Callers & SDDC Edge
    p.zone(20, 74, 272, 784, "Clients, SDDC Edge & Registry", "NSX-T / Avi Load Balancer & Harbor", Z_EXT)
    clients = p.card(36, 134, 240, 78, "users", "Staff & CI Build Systems",
                     ["Browser approvers (OIDC + PKCE)", "CI runners: brig CLI / PKCS#11", "SHA-256 digests only"])
    avi = p.card(36, 232, 240, 90, "lb", "VMware NSX ALB (Avi) / NSX-T",
                 ["Virtual Service VIP (:443)", "Source IP allow-listing (CI/staff)", "64 KiB body cap & DDoS protection", "Forwards to Contour Envoy"])
    harbor = p.card(36, 342, 240, 92, "acr", "VMware Harbor Private Registry",
                    ["Trivy scan + image signing gate", "Reviewed HSM image @sha256", "Air-gapped pull inside vSphere", "Immutable tag retention rules"])
    idp = p.card(36, 454, 240, 74, "entra", "Corporate OIDC IdP",
                 ["Entra ID / Keycloak / Ping", "RS256 JWKS + group_roles"])
    ext_sec = p.card(36, 548, 240, 86, "keyvault", "External Secret Store",
                     ["HashiCorp Vault / CyberArk", "Syncs runtime-only K8s Secret", "(never syncs brigalow_owner)"])
    p.box(36, 654, 240, 188,
          "<b>Helm Chart Hard Gates</b><br>" + lines_html([
              "• replicas != 1 -> template FAIL",
              "• Mutable image tag -> template FAIL",
              "• Missing existingSecret -> FAIL",
              "• Empty egress list -> template FAIL",
              "• Strategy: Recreate (no overlap)",
              "• automountServiceAccountToken:",
              "  false",
              "• Validated by test_on_prem.py",
          ], fs=10.5, colour=INK), fill="#F5F3FF", stroke="#8B5CF6")

    # Middle: VMware vSphere with Tanzu Cluster
    p.zone(320, 74, 626, 784, "VMware vSphere with Tanzu  /  TKG Workload Cluster",
           "Antrea CNI (NetworkPolicy enforced) · Pod Security Admission: restricted · vSphere CSI", Z_TANZU, icon="vmware", title_colour="#5B21B6")

    # Contour Ingress Namespace
    p.zone(340, 134, 586, 134, "Namespace: tanzu-system-ingress (Contour / Envoy)",
           "contour-httpproxy.yaml · TLS 1.2/1.3 · HSTS · retryPolicy.count: 0", ("#FFFFFF", "#7C3AED"), icon="k8s", fs=12)
    envoy = p.card(356, 190, 554, 64, "proxy", "Contour HTTPProxy + Envoy DaemonSet (app: envoy)",
                   ["FQDN: signing.corp.internal · Secret: brigalow-ingress-tls · response timeout 30s",
                    "Strips X-Forwarded-Host/Original-URL · Routes HTTP :8080 -> ClusterIP svc/brigalow"])

    # Brigalow Namespace (PSA Restricted)
    p.zone(340, 284, 586, 392, "Namespace: brigalow  (PSA: enforce=restricted · audit=restricted)",
           "namespace-psa.yaml + Helm release (deploy/helm/brigalow -f values-tanzu.yaml)", ("#FFF8F3", BRAND), icon="brigalow", fs=12)

    svc = p.pill(356, 342, 554, 30, "Service: brigalow (ClusterIP :8080 — Cluster-Internal Only, Never NodePort/LoadBalancer)",
                 fill="#FFFFFF", stroke=BRAND, colour=BRAND, fs=10.5)

    netpol = p.card(356, 384, 554, 66, "aks_netpol", "Antrea NetworkPolicy: Default-Deny Ingress & Egress",
                    ["Ingress: ONLY tanzu-system-ingress (app: envoy) TCP :8080",
                     "Egress: ONLY kube-dns (:53), Postgres (:5432), HSM (:1792), IdP/TSA/Gates (:443)"])

    pod = p.zone(356, 464, 554, 198, "Pod: brigalow-server (Deployment replicas=1 · Recreate · UID 10001)",
                 "readOnlyRootFilesystem: true · cap_drop: ALL · seccomp: RuntimeDefault · grace: 40s", ("#FFFFFF", AMBER), fs=11.5)
    init_c = p.card(372, 514, 248, 66, "console", "Init: private-config",
                    ["Copies K8s Secret symlinks ->", "emptyDir Memory (0600 regular)"], isz=30, fs=10.5)
    srv_c = p.card(634, 514, 260, 66, "brigalow", "Container: server (:8080)",
                   ["/livez & /healthz probes", "Vendor PKCS#11 .so in image"], isz=30, fs=10.5)
    p.box(372, 592, 522, 56,
          "<b>Memory-Backed Volumes & Secret Boundary</b><br>" + lines_html([
              "• /run/brigalow (emptyDir Memory 4Mi, 0600) <- brigalow-runtime-secret (config.toml, identity.json, db-password, hsm-pin, login-key)",
              "• /tmp (emptyDir Memory 16Mi) · Owner DB credentials NEVER exist in this Secret",
          ], fs=9.8), fill=PAPER, stroke=RULE)

    # Separate Migration Job
    mig = p.card(340, 692, 586, 78, "console", "One-Shot Maintenance Job: brigalow-admin-migrate (migrate-job.yaml)",
                 ["Run ONLY while Deployment scaled to 0 · backoffLimit: 0 · ttlSecondsAfterFinished: 600",
                  "Mounts temporary brigalow-owner-migrate-secret (deleted immediately after completion)"],
                 fill="#FAF5FF", stroke="#7C3AED", dashed=True)

    p.box(340, 784, 586, 58,
          "<b>vSphere Cluster Placement:</b> Pin Brigalow workload to dedicated security node pool (taint/toleration) with vSphere vTPM/encrypted datastore and NSX-T micro-segmentation.",
          fill="#FFFFFF", stroke="#C4B5FD", fs=10.5, valign="middle")

    # Right: On-Premises Dependencies (VLANs outside TKG)
    p.zone(974, 74, 506, 784, "Dedicated Infrastructure VLANs (Outside Cluster)", "Explicitly allow-listed in Antrea NetworkPolicy", Z_VLAN, title_colour=INK)
    pg = p.card(992, 134, 470, 122, "postgres", "On-Premises PostgreSQL 16+ (DB VLAN)",
                ["TLS 1.2/1.3 verify-full · Forced tenant RLS",
                 "Insert-only audit_entries for brigalow_app",
                 "Separate logins: brigalow_runtime / owner / ca",
                 "Encrypted backups & tested restore drills"])
    hsm = p.card(992, 276, 470, 128, "hsm", "Dedicated Network HSM VLAN (PKCS#11)",
                 ["Thales Luna (:1792) / Entrust (:9004) / Utimaco (:3001)",
                  "Partition 1: Signing keys (release/test, non-extractable)",
                  "Partition 2: Dedicated audit checkpoint key",
                  "Partition 3: Optional Private CA intermediate"])
    tsa = p.card(992, 424, 470, 96, "security", "Internal HTTPS TSA & Signed Gates",
                 ["RFC 3161 HTTPS TSA (pinned signer & CA anchor)",
                  "Pre-sign HMAC-SHA256 malware / rebuild gates",
                  "Outbound notification webhooks (opaque IDs only)"])
    audit = p.card(992, 540, 470, 138, "storage", "Off-Host Audit & Operator CLI Station",
                   ["Runs brigalow-audit checkpoint & brigalow-ca",
                    "Publishes bundles via RENAME_NOREPLACE",
                    "WORM immutable archive + external expected head",
                    "Offline verification: brig audit verify --expected-head"])
    siem = p.card(992, 698, 470, 142, "sentinel", "Enterprise SIEM & Tanzu Observability",
                  ["vRealize Log Insight / Splunk / Microsoft Sentinel",
                   "Collects Envoy metrics (no OIDC query strings),",
                   "Antrea NetworkPolicy denials, K8s audit logs,",
                   "PostgreSQL & HSM access logs"])

    # Flows
    p.flow(clients, avi, "HTTPS :443", colour=F_INGRESS, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(avi, envoy, "TLS :443", colour=F_INGRESS, n=1, exit=(1, 0.5), entry=(0, 0.5), points=[(304, 277), (304, 222)])
    p.flow(envoy, svc, "HTTP :8080", colour=F_INGRESS, n=2, exit=(0.78, 1), entry=(0.78, 0), off=(56, -2))
    p.flow(svc, srv_c, "", colour=F_INGRESS, exit=(0.8, 1), entry=(0.5, 0), points=[(800, 470), (764, 470)])
    p.flow(init_c, srv_c, "0600 tmpfs", colour=F_PRIVATE, kind="dashed", exit=(1, 0.5), entry=(0, 0.5))
    p.flow(harbor, pod, "Pull @sha256", colour=F_MUTED, kind="dotted", n=3, exit=(1, 0.5), entry=(0, 0.25), points=[(306, 388), (306, 513)])
    p.flow(ext_sec, init_c, "Runtime Secret", colour=F_ADMIN, kind="dashed", n=4, exit=(1, 0.5), entry=(0, 0.7), points=[(302, 591), (302, 560)])
    p.flow(srv_c, idp, "JWKS / OIDC", colour=F_IDENTITY, kind="dashed", n=5, exit=(0.35, 0), entry=(1, 0.5),
           points=[(725, 456), (312, 456), (312, 491)], pos=-0.35, off=(0, -10))
    p.flow(srv_c, pg, "TLS :5432", colour=F_PRIVATE, n=6, exit=(1, 0.2), entry=(0, 0.5), points=[(956, 527), (956, 195)])
    p.flow(srv_c, hsm, "PKCS#11 :1792", colour=F_HSM, n=7, exit=(1, 0.5), entry=(0, 0.5), points=[(962, 547), (962, 340)])
    p.flow(srv_c, tsa, "HTTPS :443", colour=F_MUTED, kind="dashed", n=8, exit=(1, 0.8), entry=(0, 0.5), points=[(956, 567), (956, 472)])
    p.flow(mig, pg, "Owner migrate", colour=F_ADMIN, kind="dashed", n=9, exit=(1, 0.5), entry=(0, 0.85), points=[(948, 731), (948, 238)])
    p.flow(audit, hsm, "Audit Key", colour=F_AUDIT, kind="dashed", exit=(1, 0.35), entry=(1, 0.5),
           points=[(1472, 588), (1472, 340)], pos=0.0, off=(-34, 0))

    p.legend_bar(20, 876, 1460, [
        (F_INGRESS, "solid", "HTTPS / Envoy Ingress"),
        (F_PRIVATE, "solid", "PostgreSQL TLS / tmpfs"),
        (F_HSM, "solid", "PKCS#11 Network HSM"),
        (F_IDENTITY, "dashed", "OIDC / JWKS"),
        (F_ADMIN, "dashed", "Secret Sync / Migration Job"),
        (F_AUDIT, "dashed", "Off-Host Signed Checkpoints"),
    ])
    return p


# =====================================================================================================================
# Page 6: End-to-End Signing Request, Approval, Gate & Audit Lifecycle
# =====================================================================================================================
def page_06_signing_lifecycle():
    p = Page("lifecycle", "6 Signing Request Lifecycle", 1480, 860)
    p.header(
        "Brigalow: End-to-End Signing Request, Approval, Gate & Audit Lifecycle",
        "Every state transition commits atomically inside PostgreSQL with an RFC 8785 hash-chained audit entry; every guard fails closed.",
        pill="State Machine & Guards",
    )

    # Top row: Main happy-path state progression
    s1 = p.card(28, 120, 210, 118, "console", "1. Submit (Digest Only)",
                ["brig hashes artifact locally", "Sends SHA-256 digest (32 B)", "Single-use request_id", "Max body 64 KiB"], fill="#FFFFFF", stroke=BRAND)
    s2 = p.card(268, 120, 216, 118, "entra", "2. Authorise & Policy",
                ["Verify OIDC JWT / API token", "Match repo/ref/env claims", "Check purpose (test/release)", "Check key binding & cap"], fill="#FFFFFF", stroke=F_IDENTITY)
    s3 = p.card(514, 120, 224, 118, "users", "3. k-of-n Approvals",
                ["Async queue (default 24h TTL)", "Requester & custodians excluded", "No bulk approve · Deny wins", "DB-clock deadline & lock"], fill="#FFFBEB", stroke=AMBER)
    s4 = p.card(768, 120, 216, 118, "policy", "4. Pre-Sign Gates",
                ["Durable gating intent first", "Signed HMAC-SHA256 webhooks", "Per-call nonce + digest bind", "Timeout / error fails closed"], fill="#FFFFFF", stroke=F_MUTED)
    s5 = p.card(1014, 120, 216, 118, "hsm", "5. Sign (Backend)",
                ["Revalidate policy/key/window", "Atomic window cap decrement", "Durable signing intent commit", "PKCS#11 or Artifact Signing"], fill="#FEF2F2", stroke=F_HSM)
    s6 = p.card(1258, 120, 198, 118, "cert", "6. Output & TSA",
                ["Raw sig / detached CMS", "Optional HTTPS RFC 3161 TSA", "Optional DSSE provenance", "No auto retry on crash"], fill="#F0FDF4", stroke=F_AUDIT)

    p.flow(s1, s2, "submitted", colour=F_INGRESS, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s2, s3, "authorised", colour=F_IDENTITY, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s3, s4, "quorum", colour=AMBER, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s4, s5, "passed", colour=F_HSM, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s5, s6, "signed", colour=F_AUDIT, exit=(1, 0.5), entry=(0, 0.5))

    # Middle row: Fail-closed terminal states
    p.zone(28, 286, 1428, 138, "Fail-Closed Terminal States (Zero Signature Returned · Every Rejection Audited)",
           "No fallback, no retry, no silent bypass across any stage", ("#FEF2F2", "#DC2626"), dashed=True, title_colour="#991B1B")
    f1 = p.box(34, 342, 198, 66, "<b>401 / 404 / 409 / 429</b><br>" + lines_html(["Bad token, unknown org,", "replayed request_id, rate limit"], fs=10), fill="#FFFFFF", stroke="#FCA5A5")
    f2 = p.box(274, 342, 204, 66, "<b>rejected</b><br>" + lines_html(["Claim mismatch, test/release", "mismatch, unreachable quorum"], fs=10), fill="#FFFFFF", stroke="#FCA5A5")
    f3 = p.box(520, 342, 212, 66, "<b>denied / expired</b><br>" + lines_html(["Single deny rejects immediately;", "expired window or TTL rejects"], fs=10), fill="#FFFFFF", stroke="#FCA5A5")
    f4 = p.box(774, 342, 204, 66, "<b>gate_failed</b><br>" + lines_html(["Gate fail, bad HMAC, replayed", "nonce, timeout, or redirect"], fs=10), fill="#FFFFFF", stroke="#FCA5A5")
    f5 = p.box(1020, 342, 204, 66, "<b>failed / stranded signing</b><br>" + lines_html(["Window cap exhausted, HSM err,", "rotating::verify fail, crash"], fs=10), fill="#FFFFFF", stroke="#FCA5A5")
    f6 = p.box(1264, 342, 184, 66, "<b>failed (TSA / DSSE)</b><br>" + lines_html(["Required TSA down or", "provenance fail -> no output"], fs=10), fill="#FFFFFF", stroke="#FCA5A5")

    p.flow(s1, f1, "", colour="#DC2626", kind="dashed", exit=(0.5, 1), entry=(0.5, 0))
    p.flow(s2, f2, "", colour="#DC2626", kind="dashed", exit=(0.5, 1), entry=(0.5, 0))
    p.flow(s3, f3, "", colour="#DC2626", kind="dashed", exit=(0.5, 1), entry=(0.5, 0))
    p.flow(s4, f4, "", colour="#DC2626", kind="dashed", exit=(0.5, 1), entry=(0.5, 0))
    p.flow(s5, f5, "", colour="#DC2626", kind="dashed", exit=(0.5, 1), entry=(0.5, 0))
    p.flow(s6, f6, "", colour="#DC2626", kind="dashed", exit=(0.5, 1), entry=(0.5, 0))

    # Bottom row: Transactional Audit & Backend Detail Boxes
    p.zone(28, 456, 462, 316, "Same-Transaction Audit Chain (PostgreSQL)",
           "Every transition above commits with an append-only audit row", Z_SELF, icon="postgres", title_colour="#166534")
    p.box(46, 518, 426, 236,
          "<b>Audit Record Contract (Encoding v1)</b><br>" + lines_html([
              "• Per-organisation transaction advisory lock serialises appends",
              "• Fields: seq, org_id, at (Unix ms), actor, action, subject,",
              "  details (JSON), prev_hash, entry_hash",
              "• entry_hash = SHA-256(RFC 8785 canonical JSON without entry_hash)",
              "• Runtime login (brigalow_app) has SELECT + INSERT ONLY",
              "  (no UPDATE, DELETE, or TRUNCATE grants)",
              "• Captures exact request ID, policy, key, claims, gate results,",
              "  and for Azure Artifact Signing: leaf SHA-256 + operation ID",
              "• Read-only stranded-request inspection (AT-REC-01) exposes",
              "  outcome_unknown=true without mutating state or retrying HSM",
          ], fs=10.5, colour=INK), fill="#FFFFFF", stroke="#86EFAC")

    p.zone(514, 456, 462, 316, "Backend Path A: PKCS#11 HSM (On-Prem / AKS)",
           "Pinned non-extractable key objects in operator HSM", Z_BRIG, icon="hsm", title_colour=DEEP)
    p.box(532, 518, 426, 236,
          "<b>PKCS#11 Custody & Signing Rules</b><br>" + lines_html([
              "• RSA-3072 and P-256 keys generated inside HSM token",
              "• Verified CKA_SENSITIVE=true & CKA_EXTRACTABLE=false",
              "• Imported certificate chain validated against pinned anchor",
              "  (codeSigning EKU, digitalSignature, CA=false, validity)",
              "• Certificate chain rechecked at sign time (expiry / anchor)",
              "• Offline keys require an active release window with remaining",
              "  signature cap (decremented atomically before HSM call)",
              "• Supports raw signature, detached CMS/PKCS#7, RFC 3161 TSA,",
              "  and claim-bound DSSE in-toto/SLSA provenance",
          ], fs=10.5, colour=INK), fill="#FFFFFF", stroke=AMBER)

    p.zone(1000, 456, 456, 316, "Backend Path B: Azure Artifact Signing",
           "Rotating 72h keys verified fail-closed on every response", Z_PUB, icon="artifact_signing", title_colour="#1E40AF")
    p.box(1018, 518, 420, 236,
          "<b>Rotating-Key Verification (rotating::verify)</b><br>" + lines_html([
              "• Managed Identity token from fixed IMDS (169.254.169.254)",
              "• Exactly one POST to https://<region>.codesigning.azure.net",
              "• Bounded polling <= 25s total; redirects & retries refused",
              "• Returned bundle parsed for single non-CA RSA-3072 leaf",
              "• Chain validated via webpki to single operator-pinned root",
              "• Enforces codeSigning EKU + configured 1.3.6.1.4.1.311.97.*",
              "  profile EKU (blocks cross-profile substitution)",
              "• RustCrypto verifies RSASSA-PKCS1v15 SHA-256 signature over",
              "  exact digest before persisting or returning any output",
          ], fs=10.5, colour=INK), fill="#FFFFFF", stroke="#93C5FD")

    p.legend_bar(28, 796, 1428, [
        (F_INGRESS, "solid", "Request Submission"),
        (F_IDENTITY, "solid", "Authn & Policy"),
        (AMBER, "solid", "k-of-n Approvals"),
        (F_HSM, "solid", "Backend Signing"),
        (F_AUDIT, "solid", "Verified Output & Audit"),
        ("#DC2626", "dashed", "Fail-Closed Rejection"),
    ])
    return p


# =====================================================================================================================
# Page 7: Identity, RBAC Separation of Duties & STRIDE Trust Boundaries (B1-B7)
# =====================================================================================================================
def page_07_identity_trust():
    p = Page("trust", "7 Identity RBAC Trust Boundaries", 1480, 900)
    p.header(
        "Brigalow: Identity, RBAC Separation of Duties & Trust Boundaries (B1–B7)",
        "STRIDE boundary map (docs/threat-model.md), deny-by-default RBAC enforcement in brigalow-core, and PostgreSQL forced tenant RLS.",
        pill="Security Architecture",
        pill_bg="#FFFBEB",
        pill_fg="#B45309",
    )

    # Left: Trust Boundaries B1-B7
    p.zone(20, 74, 730, 742, "STRIDE Trust Boundaries (B1 – B7)", "Every boundary enforces strict TLS, bounded payloads, and fail-closed verification", Z_SEC, icon="security", title_colour="#92400E")

    b1 = p.card(38, 134, 336, 94, "github", "B1: Build / CI -> Brigalow API",
                ["Workload OIDC JWT (RS256, aud=brigalow:<org>)", "or scoped API token (256-bit, SHA-256, <=30d)", "Digest-only body (<=64 KiB) · Replay ID (409)"])
    b2 = p.card(396, 134, 336, 94, "browser", "B2: Human Browser -> Web UI",
                ["OIDC Auth Code + S256 PKCE + Nonce + State", "Secure; HttpOnly; SameSite=Strict cookies", "Origin + CSRF · Strict CSP (no inline script)"])
    b3 = p.card(38, 246, 336, 102, "hsm", "B3: Server -> Key Backend",
                ["PKCS#11 HSM (non-extractable) or", "Azure Artifact Signing (rotating::verify)", "No software fallback in production mode", "Durable signing intent before backend call"])
    b4 = p.card(396, 246, 336, 102, "postgres", "B4: Server -> PostgreSQL",
                ["TLS verify-full mandatory (even in lab)", "Forced tenant RLS + transaction org context", "brigalow_app: no superuser/BYPASSRLS/owner", "AES-256-GCM encrypted pending OIDC logins"])
    b5 = p.card(38, 366, 336, 102, "policy", "B5: Server -> IdP, Gates & TSA",
                ["Operator-pinned HTTPS URLs · No redirects", "JWKS 60s cache (<=32 keys) · Unknown iss rejected", "Gates: dual-direction HMAC-SHA256 + nonce", "TSA: pinned signer EKU + CA + nonce check"])
    b6 = p.card(396, 366, 336, 102, "keyvault", "B6: Operator -> Host & Secrets",
                ["Secrets via 0600 regular non-symlink files", "Redacted Debug wrappers · No /debug route", "Owner DB creds isolated to brigalow-admin", "Digest-pinned images · Read-only containers"])
    b7 = p.card(38, 486, 694, 86, "mi", "B7: Server -> Azure IMDS (169.254.169.254)  [artifact_signing only]",
                ["Fixed non-configurable link-local HTTP address · Metadata: true header · No proxy/redirect",
                 "Bounded timeout/size · In-memory token cache with refresh margin · Never logged · Single-profile RBAC"])

    p.box(38, 590, 694, 210,
          "<b>Key Controls Mapping (Threat Model T1 – T21)</b><br>" + lines_html([
              "• <b>T1 / T14 / T16 (Key Custody):</b> Non-extractable HSM keys, RSA>=3072 / P-256, production refuses software backend (AT-KEY-01..03)",
              "• <b>T2 / T3 / T4 (CI Identity):</b> Exact issuer/aud/exp/nbf/claims verification, single-use request IDs (AT-ID-02..04, AT-POL-02)",
              "• <b>T5 / T6 / T7 / T8 (Authority):</b> Core-enforced requester/custodian exclusions, no bulk approve, atomic release windows (AT-APR/REL)",
              "• <b>T9 (Multi-Tenancy):</b> org_id + forced RLS + cross-tenant 404 (no existence leaks) generated from route registry (AT-TEN-01)",
              "• <b>T10 (Audit Tampering):</b> RFC 8785 hash chain + insert-only grants + dedicated HSM checkpoints + external head (AT-AUD-01..03)",
              "• <b>T11 / T19 (Gates & Web):</b> Bidirectional HMAC fail-closed gates; Askama auto-escape + CSRF + CSP (AT-GATE-01, AT-WEB-01)",
              "• <b>T20 / T21 (Azure Artifact Signing):</b> Per-op root/EKU/signature verify + fixed IMDS + scoped signer RBAC (AT-AZ-01)",
          ], fs=10.3, colour=INK), fill="#FFFFFF", stroke=AMBER)

    # Right: RBAC Roles & Separation of Duties Matrix
    p.zone(774, 74, 686, 742, "RBAC Roles & Separation of Duties (Core-Enforced)",
           "Enforced inside brigalow-core (not only in UI); cross-tenant access returns 404", Z_BRIG, icon="groups", title_colour=DEEP)

    p.card(792, 134, 316, 76, "users", "OrgAdmin",
           ["Creates projects, configures policies", "Inspects stranded requests (read-only)", "Does NOT grant signing/approval alone"])
    p.card(1126, 134, 316, 76, "keys", "KeyCustodian (Strictly Isolated)",
           ["Generate, CSR, import, activate, disable,", "retire keys. CANNOT submit or approve,", "even when holding combined roles!"])
    p.card(792, 224, 316, 76, "policy", "ProjectAdmin",
           ["Manages project signing policies,", "submitter rules & release windows", "Cannot export or directly invoke keys"])
    p.card(1126, 224, 316, 76, "ca", "Approver (Human Only)",
           ["Approves or denies individual requests", "Requester & custodians excluded", "One deny rejects; no bulk approve"])
    p.card(792, 314, 316, 76, "github", "Submitter (CI / Scoped Token)",
           ["Submits SHA-256 digests under policy", "Matched on verified OIDC claims", "GitLab restricted to test purpose only"])
    p.card(1126, 314, 316, 76, "monitor", "Auditor (Read-Only)",
           ["Reads audit logs & exports JSONL", "Inspects stranded requests (AT-REC-01)", "Zero mutation or signing authority"])

    p.box(792, 410, 650, 178,
          "<b>Separation-of-Duties Invariants</b><br>" + lines_html([
              "1. <b>Custodian != Submitter != Approver:</b> A principal with KeyCustodian is refused submission,",
              "   API token issuance, and approval even if combined with OrgAdmin or Approver groups.",
              "2. <b>No Self-Approval:</b> The verified requester of a signing request is excluded from its",
              "   eligible approver set; unreachable quorum rejects immediately at submission.",
              "3. <b>Purpose Separation:</b> Release keys cannot bind to test policies; software/lab keys",
              "   and untrusted certificates cannot bind to release policies; GitLab cannot reach release.",
              "4. <b>Database Role Separation:</b> brigalow_owner (migrations), brigalow_runtime (app),",
              "   and brigalow_ca (optional private CA) are distinct Postgres roles with zero overlap.",
          ], fs=10.5, colour=INK), fill="#FFFFFF", stroke=BRAND)

    p.box(792, 604, 650, 196,
          "<b>Encrypted Shared Login State ([login_keys] — ADR 0004)</b><br>" + lines_html([
              "• Pending browser OIDC logins (PKCE verifier + nonce) stored in Postgres under forced RLS",
              "• Sealed with AES-256-GCM (aws-lc-rs RandomizedNonceKey) using dedicated 256-bit key file",
              "• AAD binds version, org UUID, provider, state hash, browser cookie hash, expiry & key ID",
              "• Runtime role has SELECT / INSERT / DELETE only (no UPDATE)",
              "• Bounds: 1,024 rows/tenant, 4,096 rows global, 2^31 seals/key ID, 5-minute DB-clock TTL",
              "• Rotation: promote new active key ID, retain old in previous (<=4) past 5-minute window",
              "• Survives controlled restarts; does NOT enable multi-replica signing (AT-HA-02 pending)",
          ], fs=10.5, colour=INK), fill="#F0FDFA", stroke=F_IDENTITY)

    p.legend_bar(20, 836, 1440, [
        (F_INGRESS, "solid", "B1 / B2 Client & Browser Ingress"),
        (F_HSM, "solid", "B3 Signing Backend Custody"),
        (F_PRIVATE, "solid", "B4 Postgres RLS & Login Crypto"),
        (F_IDENTITY, "dashed", "B5 / B7 OIDC, Gates, TSA & IMDS"),
        (F_ADMIN, "dashed", "B6 Operator Secret Boundary"),
    ])
    return p


# =====================================================================================================================
# Page 8: Tamper-Evident Audit Chain, Signed Checkpoints & DR Recovery Flow
# =====================================================================================================================
def page_08_audit_dr():
    p = Page("audit_dr", "8 Audit Checkpoints and DR", 1480, 860)
    p.header(
        "Brigalow: Signed Audit Checkpoints, Freshness Verification & DR Recovery",
        "Tamper-evident RFC 8785 hash chain, dedicated HSM checkpoint signing, atomic no-replace bundle publication, and 5-step restore reconciliation.",
        pill="AT-AUD-01..03 & AT-OPS-03",
        pill_bg="#F0FDF4",
        pill_fg="#15803D",
    )

    # Top Zone: Audit Generation & Checkpoint Publication
    p.zone(20, 74, 1440, 344, "Signed Audit Checkpoint Publication & Off-Host Freshness (AT-AUD-02 & AT-AUD-03)",
           "Note: Azure Artifact Signing reference has no PKCS#11 HSM, so it checks chain integrity only unless paired with an HSM checkpoint key", Z_SELF, icon="security", title_colour="#166534")

    pg = p.card(36, 138, 240, 118, "postgres", "PostgreSQL audit_entries",
                ["Append-only (SELECT + INSERT)", "RFC 8785 canonical JSON + SHA-256", "Genesis = 64 zeros; seq starts at 1", "Checkpoint records table (INSERT)"])
    aud_cli = p.card(354, 138, 246, 118, "console", "brigalow-audit checkpoint",
                     ["Uses restricted brigalow_app role", "Verifies full prefix before signing", "Signs canonical checkpoint payload", "Persists record, then stages bundle"])
    hsm_k = p.card(354, 278, 246, 102, "hsm", "Dedicated HSM Audit Key",
                   ["Separate HSM key (never a policy", "or CA key) · P-256 / RSA-3072", "Public DER pinned independently"])
    stage = p.card(682, 138, 294, 118, "storage", "Atomic No-Replace Publication",
                   ["0700 sibling stage -> 0400 files + fsync", "audit.jsonl · checkpoint.json/.bytes/.sig", "COMPLETE.json marker written last", "renameat2(RENAME_NOREPLACE) / EXCL"])
    recov = p.card(682, 278, 294, 102, "console", "brigalow-audit recover (Read-Only)",
                   ["Loads NO key backend (disabled)", "Verifies DB record with pinned key", "Rebuilds byte-identical bundle after fault"])
    offhost = p.card(1056, 138, 386, 118, "backup", "Off-Host Immutable Archive & Head",
                     ["Separate administrative boundary (WORM / air-gapped)",
                      "Stores independently pinned audit-public.der",
                      "Records latest head: <org>:<seq>:<entry_hash>",
                      "Detects DB rollback, rewrite, or suffix truncation"])
    verify = p.card(1056, 278, 386, 102, "policy", "Offline Verification (brig & OpenSSL)",
                    ["brig audit verify audit.jsonl --checkpoint ... --public-key ...",
                     "  --expected-head <org>:<seq>:<entry_hash>",
                     "OpenSSL: pkeyutl -verify -pubin -keyform DER -pkeyopt digest:sha256"])

    p.flow(pg, aud_cli, "1. Read prefix", colour=F_PRIVATE, exit=(1, 0.35), entry=(0, 0.35))
    p.flow(aud_cli, hsm_k, "2. Sign head", colour=F_HSM, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(aud_cli, pg, "3. Persist", colour=F_PRIVATE, kind="dashed", exit=(0, 0.72), entry=(1, 0.72))
    p.flow(aud_cli, stage, "4. Publish", colour=F_AUDIT, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(stage, offhost, "5. Off-host", colour=F_AUDIT, kind="dashed", exit=(1, 0.5), entry=(0, 0.5))
    p.flow(pg, recov, "Fault recovery (read-only)", colour=F_ADMIN, kind="dashed", exit=(0.5, 1), entry=(0.5, 1),
           points=[(156, 404), (829, 404)], pos=-0.1, off=(0, -10))
    p.flow(offhost, verify, "Pinned key + head", colour=F_AUDIT, exit=(0.5, 1), entry=(0.5, 0))

    # Bottom Zone: 5-Step Disaster Recovery & Reconciliation Sequence
    p.zone(20, 440, 1440, 336, "Disaster Recovery & Post-Restore Reconciliation Sequence (AT-OPS-03)",
           "A DB-only backup cannot recover HSM keys; an older DB snapshot can lose revocations or consumed release-window caps", Z_BRIG, icon="backup", title_colour=DEEP)

    r1 = p.box(40, 504, 258, 178,
               "<b>Step 1 · Quiesce & Restore</b><br>" + lines_html([
                   "• Stop brigalow-server and brigalow-ca",
                   "• Preserve current off-host audit",
                   "  checkpoints and latest CRLs",
                   "• Restore encrypted Postgres dump",
                   "  into isolated DB as brigalow_owner",
                   "• Restore restricted brigalow_runtime",
                   "  & brigalow_ca roles + TLS verify-full",
               ], fs=10.3, colour=INK), fill="#FFFFFF", stroke=BRAND)
    r2 = p.box(324, 504, 260, 178,
               "<b>Step 2 · Audit & Head Check</b><br>" + lines_html([
                   "• Export every organisation's chain",
                   "• Verify against external expected head:",
                   "  brig audit verify --expected-head",
                   "• An older DB snapshot fails this check",
                   "• Reconcile snapshot age, CA revocations,",
                   "  CRL numbers & release-window caps",
                   "  against external evidence first",
               ], fs=10.3, colour=INK), fill="#FFFFFF", stroke=F_AUDIT)
    r3 = p.box(610, 504, 260, 178,
               "<b>Step 3 · HSM Handle Check</b><br>" + lines_html([
                   "• Restore HSM via vendor HA/backup",
                   "  procedure (no private key export)",
                   "• Confirm every key UUID resolves to",
                   "  its exact expected public key",
                   "• Confirm CKA_SENSITIVE=true &",
                   "  CKA_EXTRACTABLE=false",
                   "• Never fall back to software keys",
               ], fs=10.3, colour=INK), fill="#FFFFFF", stroke=F_HSM)
    r4 = p.box(896, 504, 260, 178,
               "<b>Step 4 · Stranded Intents</b><br>" + lines_html([
                   "• Confirm pending approvals intact",
                   "• Inspect gating/signing/CA/CRL intents",
                   "  via GET .../requests/{id}/inspection",
                   "• Outcome is ALWAYS marked unknown",
                   "• Verify HSM vendor logs before any",
                   "  replacement submission; never blindly",
                   "  retry or refund window capacity",
               ], fs=10.3, colour=INK), fill="#FFFFFF", stroke=AMBER)
    r5 = p.box(1182, 504, 258, 178,
               "<b>Step 5 · Reconcile & Resume</b><br>" + lines_html([
                   "• Reconcile credentials, policies,",
                   "  release windows & [login_keys]",
                   "• Run preflight / schema parity checks",
                   "• Start single brigalow-server instance",
                   "• Confirm /healthz 200 OK & sign a",
                   "  test-purpose digest verified with",
                   "  OpenSSL before resuming releases",
               ], fs=10.3, colour=INK), fill="#FFFFFF", stroke=F_PRIVATE)

    p.flow(r1, r2, "", colour=BRAND, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(r2, r3, "", colour=F_AUDIT, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(r3, r4, "", colour=F_HSM, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(r4, r5, "", colour=AMBER, exit=(1, 0.5), entry=(0, 0.5))

    p.box(40, 700, 1400, 58,
          "<b>Automated Drill Note:</b> scripts/backup_restore.py (invoked by scripts/e2e.sh) drills dump -> scratch wipe -> restore -> chain/checkpoint verify -> OpenSSL-verified SoftHSM sign against disposable local Compose resources. It validates software recovery paths only and does NOT replace rehearsing your vendor HSM backup and production PostgreSQL restore.",
          fill=PAPER, stroke=RULE, fs=10.5, valign="middle")

    p.legend_bar(20, 796, 1440, [
        (F_PRIVATE, "solid", "PostgreSQL Audit Read/Write"),
        (F_HSM, "solid", "Dedicated HSM Audit Key"),
        (F_AUDIT, "solid", "Atomic Publish & Verification"),
        (F_ADMIN, "dashed", "Read-Only Fault Recovery"),
        (BRAND, "solid", "DR Recovery Sequence"),
    ])
    return p


def main():
    pages = [
        page_01_logical(),
        page_02_azure_reference(),
        page_03_azure_enterprise(),
        page_04_onprem_rhel(),
        page_05_onprem_tanzu(),
        page_06_signing_lifecycle(),
        page_07_identity_trust(),
        page_08_audit_dr(),
    ]
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mxfile host="app.diagrams.net" agent="brigalow/build_drawio.py" version="24.0.0">\n'
        + "\n".join(pg.xml() for pg in pages)
        + "\n</mxfile>\n"
    )
    os.makedirs(HERE, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(xml)
    print(f"Wrote {OUT} ({len(pages)} pages)")


if __name__ == "__main__":
    main()
