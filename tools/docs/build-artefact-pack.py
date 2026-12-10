#!/usr/bin/env python3
"""Builds the numbered figure artefact pack in docs/artefacts for every Brigalow branded document,
matching the Kelpie and GRiCk artefact-pack standard, and verifies built PDF and DOCX outputs.

Writes:
  docs/artefacts/<document>/Figure-NN-<name>.png   byte-identical copy of the figure
  docs/artefacts/<document>/Figure-NN-<name>.svg   matching vector SVG beside each PNG diagram
  docs/artefacts/<document>/register.csv and .md   figure number, file, caption, section, source, pixel size
  docs/artefacts/<document>/editable/              editable draw.io source behind the diagrams
  docs/artefacts/register.csv and .md              master register across all built documents

Usage: python3 tools/docs/build-artefact-pack.py [--check]
"""
import csv
import glob
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = os.path.join(REPO, "docs")
DESIGN = os.path.join(DOCS, "design")
OUT = os.path.join(DOCS, "artefacts")
DRAWIO_FILE = os.path.join(DOCS, "diagrams", "drawio", "brigalow-design.drawio")
READER = "markdown+pipe_tables+raw_html+fenced_divs+bracketed_spans"
COLUMNS = [
    "Document", "Figure", "File", "Caption", "Caption as printed",
    "Section", "Markdown source", "Image source", "Editable source", "Width (px)", "Height (px)",
]


def rel(path):
    return os.path.relpath(path, REPO).replace(os.sep, "/")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def png_size(path):
    with open(path, "rb") as f:
        header = f.read(24)
    if header[:8] != b"\x89PNG\r\n\x1a\n":
        return ("", "")
    w, h = struct.unpack(">II", header[16:24])
    return (str(w), str(h))


def pandoc_blocks(text):
    res = subprocess.run(
        ["pandoc", "--from", READER, "--to", "json"],
        input=text, capture_output=True, text=True, encoding="utf-8", check=True,
    )
    return json.loads(res.stdout)["blocks"]


def stringify(inlines):
    out = []
    for el in inlines:
        t, c = el["t"], el.get("c")
        if t == "Str":
            out.append(c)
        elif t in ("Space", "SoftBreak", "LineBreak"):
            out.append(" ")
        elif t in ("Code", "Math"):
            out.append(c[1])
        elif t in ("Emph", "Strong", "Underline", "Strikeout", "Superscript", "Subscript", "SmallCaps"):
            out.append(stringify(c))
        elif t == "Quoted":
            out.append(stringify(c[1]))
        elif t in ("Link", "Image", "Span"):
            out.append(stringify(c[1]))
    return "".join(out).strip()


def extract_figures(sources):
    """Extract ordered (section, caption, img_path, md_source) tuples from a document's Markdown sources."""
    figs = []
    section = "Introduction"

    def walk(blocks, md_path):
        nonlocal section
        for b in blocks:
            t, c = b["t"], b.get("c")
            if t == "Header":
                if c[0] <= 2:
                    section = stringify(c[2])
            elif t == "Div":
                walk(c[1], md_path)
            elif t == "Figure":
                caption = stringify(c[1][1][0]["c"]) if c[1][1] and "c" in c[1][1][0] else ""
                for sub in c[2]:
                    if sub["t"] in ("Plain", "Para"):
                        for inl in sub["c"]:
                            if inl["t"] == "Image":
                                img_ref = inl["c"][2][0]
                                cap = caption or stringify(inl["c"][1])
                                figs.append((section, cap, img_ref, md_path))
            elif t in ("Para", "Plain"):
                for inl in c:
                    if inl["t"] == "Image":
                        img_ref = inl["c"][2][0]
                        cap = stringify(inl["c"][1])
                        figs.append((section, cap, img_ref, md_path))

    for md_path, text in sources:
        walk(pandoc_blocks(text), md_path)
    return figs


def resolve_image(img_ref):
    for base in (DESIGN, DOCS, REPO):
        cand = os.path.normpath(os.path.join(base, img_ref))
        if os.path.isfile(cand):
            return cand
    raise FileNotFoundError(f"cannot resolve figure image: {img_ref}")


def documents():
    docs = []
    # 1. Solution Design Document
    sdd_files = sorted(glob.glob(os.path.join(DESIGN, "[0-9][0-9]-*.md")))
    if sdd_files:
        docs.append((
            "Brigalow-Solution-Design-Document",
            [(p, open(p, encoding="utf-8").read()) for p in sdd_files],
        ))
    # 2. Admin / Engineering Guides
    admin = load("build_admin_docs", os.path.join(REPO, "tools", "docs", "build-admin-docs.py"))
    for source, name, _, _ in admin.DOCS:
        path = os.path.join(DOCS, "admin", source)
        if os.path.isfile(path):
            _, _, md = admin.convert(open(path, encoding="utf-8").read())
            docs.append((name, [(path, md)]))
    return docs


def slug(name):
    return re.sub(r"^Brigalow-", "", name).lower()


def write_register(folder, rows):
    with open(os.path.join(folder, "register.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    lines = ["# Figure register\n", "| " + " | ".join(COLUMNS) + " |", "| " + " | ".join("---" for _ in COLUMNS) + " |"]
    for r in rows:
        lines.append("| " + " | ".join(str(r[c]).replace("|", "\\|") for c in COLUMNS) + " |")
    with open(os.path.join(folder, "register.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def check_built_outputs(docs_meta):
    errors = []
    for doc_name, expected_figs in docs_meta:
        pdf = os.path.join(DOCS, f"{doc_name}.pdf")
        docx = os.path.join(DOCS, f"{doc_name}.docx")
        if not os.path.isfile(pdf) or os.path.getsize(pdf) < 5000:
            errors.append(f"missing or empty PDF: {rel(pdf)}")
        if not os.path.isfile(docx) or os.path.getsize(docx) < 5000:
            errors.append(f"missing or empty DOCX: {rel(docx)}")
            continue
        with zipfile.ZipFile(docx) as z:
            doc_xml = z.read("word/document.xml").decode("utf-8", "ignore")
            seq_count = doc_xml.count("SEQ Figure")
            if seq_count != expected_figs:
                errors.append(f"{doc_name}.docx has {seq_count} Figure SEQ fields, expected {expected_figs}")
    if errors:
        raise SystemExit("Artefact pack verification failed:\n  - " + "\n  - ".join(errors))


def main():
    check_only = "--check" in sys.argv[1:]
    os.makedirs(OUT, exist_ok=True)
    master = []
    docs_meta = []

    for doc_name, sources in documents():
        figs = extract_figures(sources)
        docs_meta.append((doc_name, len(figs)))
        if not figs:
            continue
        folder = os.path.join(OUT, slug(doc_name))
        if not check_only:
            if os.path.isdir(folder):
                shutil.rmtree(folder)
            os.makedirs(os.path.join(folder, "editable"), exist_ok=True)
            if os.path.isfile(DRAWIO_FILE):
                shutil.copy2(DRAWIO_FILE, os.path.join(folder, "editable", os.path.basename(DRAWIO_FILE)))

        doc_rows = []
        for idx, (section, caption, img_ref, md_path) in enumerate(figs, 1):
            src_png = resolve_image(img_ref)
            base_stem = re.sub(r"^\d+-", "", os.path.splitext(os.path.basename(src_png))[0])
            fig_png = f"Figure-{idx:02d}-{base_stem}.png"
            fig_svg = f"Figure-{idx:02d}-{base_stem}.svg"
            src_svg = os.path.splitext(src_png)[0] + ".svg"
            if not check_only:
                shutil.copy2(src_png, os.path.join(folder, fig_png))
                if os.path.isfile(src_svg):
                    shutil.copy2(src_svg, os.path.join(folder, fig_svg))
            w, h = png_size(src_png)
            row = {
                "Document": doc_name,
                "Figure": f"Figure {idx}",
                "File": fig_png,
                "Caption": caption,
                "Caption as printed": f"Figure {idx}. {caption}",
                "Section": section,
                "Markdown source": rel(md_path),
                "Image source": rel(src_png),
                "Editable source": rel(DRAWIO_FILE) if os.path.isfile(DRAWIO_FILE) else "",
                "Width (px)": w,
                "Height (px)": h,
            }
            doc_rows.append(row)
            master.append(row)

        if not check_only:
            write_register(folder, doc_rows)

    if not check_only:
        write_register(OUT, master)
        print(f"Wrote artefact pack in {rel(OUT)} ({len(master)} figures across {len(docs_meta)} documents)")
    check_built_outputs(docs_meta)
    print(f"Verified PDF and DOCX builds for {len(docs_meta)} documents ({sum(n for _, n in docs_meta)} figures)")


if __name__ == "__main__":
    main()
