#!/usr/bin/env python3
"""Builds the Brigalow operational and engineering documents as branded PDF and editable Word files.

Sources live in docs/admin and remain clean, readable Markdown on GitHub (hand-numbered headings,
document control table, and contents list). This script prepares each file for tools/docs/build-doc.sh:
the title moves to the cover, hand-written document control and contents are converted to template
metadata and generated TOC, hand-typed heading numbers are stripped (the builder numbers them), and
headings shift up one level.

Usage: python3 tools/docs/build-admin-docs.py [--skip-pack]
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD = os.path.join(REPO, "tools", "docs", "build-doc.sh")

DOCS = [
    ("deployment-guide.md", "Brigalow-Deployment-Guide", "Deployment Guide",
     "Deploy, bootstrap, harden, upgrade, and verify Brigalow on Microsoft Azure (Bicep VM & AKS) and on-premises (RHEL 9 Podman Quadlet, VMware Tanzu, Docker Compose)"),
    ("admin-sops.md", "Brigalow-Admin-SOPs", "Administrator SOPs",
     "Standard operating procedures for Brigalow platform administrators, PKI/HSM key custodians, approvers, and auditors"),
    ("developer-guide.md", "Brigalow-Developer-Guide", "Developer Guide",
     "Architecture, security invariants, acceptance test suites, parser fuzzing, and branded documentation rebuilds for Brigalow"),
]


def control_table(lines):
    rows, inside = [], False
    for line in lines:
        if line.startswith("## Document control"):
            inside = True
            continue
        if inside and line.startswith("## "):
            break
        if inside and line.startswith("|") and not line.startswith("|---") and "Item" not in line:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 2:
                rows.append((cells[0], cells[1]))
    return rows


def convert(text):
    lines = text.splitlines()
    title = lines[0].lstrip("# ").strip()
    rows = control_table(lines)
    body, skip = [], False
    for line in lines[1:]:
        if line.startswith("## Document control") or line.startswith("## Contents"):
            skip = True
            continue
        if skip and line.startswith("## "):
            skip = False
        if skip:
            continue
        body.append(line)

    out, fenced = [], False
    for line in body:
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if not fenced:
            m = re.match(r"^(#{2,6})\s+(?:\d+(?:\.\d+)*\.?\s+)?(.*)$", line)
            if m:
                line = "#" * (len(m.group(1)) - 1) + " " + m.group(2)
            # Keep link text for relative repo links that do not resolve in Word; keep external URLs and figure images.
            line = re.sub(r"(?<!\!)\[([^\]]+)\]\((?!https?://)(?!#)[^)]*\)", r"\1", line)
            line = re.sub(r"(?<!\!)\[([^\]]+)\]\(#[^)]*\)", r"\1", line)
        out.append(line)
    first = next((i for i, l in enumerate(out) if l.startswith("# ")), len(out))
    intro = "\n".join(out[:first]).strip()
    rest = "\n".join(out[first:])
    md = (f"# About this document {{.unnumbered}}\n\n{intro}\n\n" if intro else "") + rest + "\n"
    return title, rows, md


def metadata(title, kicker, note, rows):
    version = next((v for k, v in rows if k == "Version"), "1.0")
    date = next((v for k, v in rows if k == "Date"), "10-12-2026")
    table = "\n".join(f"  | {k} | {v} |" for k, v in rows)
    return f'''title: "{title}"
running-title: "{title}"
kicker: "{kicker}"
subtitle: "Self-Hosted Signing Control Plane"
note: "{note}"
version: "{version}"
date: "{date}"
status: "Draft for review"
lang: en-AU
toc-title: Contents
control: |
  ## Document control

  | Item | Value |
  |---|---|
{table}
  | Source | `docs/admin/` in the `brigalow` repository; rebuilt with `python3 tools/docs/build-admin-docs.py` |

  Commands, configuration files, and expected outputs match the `brigalow` repository at this version. Nothing here claims public trust, FIPS validation, or compliance certification.
'''


def artefact_pack():
    subprocess.run([sys.executable, os.path.join(REPO, "tools", "docs", "build-artefact-pack.py")], check=True)


def main():
    args = set(sys.argv[1:])
    unknown = args - {"--skip-pack"}
    if unknown:
        sys.exit(f"unknown option {' '.join(sorted(unknown))}")

    for source, name, kicker, note in DOCS:
        with open(os.path.join(REPO, "docs", "admin", source), encoding="utf-8") as f:
            title, rows, md = convert(f.read())
        work = tempfile.mkdtemp(prefix="brigalow-admin-")
        try:
            with open(os.path.join(work, "01-body.md"), "w", encoding="utf-8") as f:
                f.write(md)
            with open(os.path.join(work, "metadata.yaml"), "w", encoding="utf-8") as f:
                f.write(metadata(title, kicker, note, rows))
            result = subprocess.run([BUILD, work, name], cwd=REPO, capture_output=True, text=True,
                                    env={**os.environ, "BRIGALOW_SKIP_PACK": "1"})
            noise = [l for l in result.stderr.splitlines() if "word-break" not in l and l.strip()]
            if result.returncode != 0:
                sys.stderr.write("\n".join(noise) + "\n")
                sys.exit(result.returncode)
            print(result.stdout.strip())
        finally:
            shutil.rmtree(work, ignore_errors=True)

    if "--skip-pack" not in args:
        artefact_pack()


if __name__ == "__main__":
    main()
