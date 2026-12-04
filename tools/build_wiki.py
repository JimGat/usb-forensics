#!/usr/bin/env python3
"""Generate the GitHub wiki pages from the repo docs (docs/SOP.md is the source of truth).

    python3 tools/build_wiki.py OUT_DIR [--version v1.0.0]

Writes Home.md, Standard-Operating-Procedure.md, Dependencies.md, _Sidebar.md and _Footer.md into OUT_DIR.
Relative links are rewritten to absolute GitHub URLs so they work from the wiki.
Publish with tools/publish_wiki.sh (never edit the wiki by hand: changes are overwritten).
"""
import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/JimGat/usb-forensics"
SOP_PAGE = "Standard-Operating-Procedure"
DEPS_PAGE = "Dependencies"


def anchor(title):
    """GitHub heading anchor: lowercase, drop punctuation (keep - and _), spaces -> '-'."""
    a = title.strip().lower()
    a = re.sub(r"[^\w\- ]", "", a)
    return a.replace(" ", "-")


def absolutize(md, src_dir, ref):
    """Rewrite relative markdown links/images to absolute GitHub blob URLs."""
    def fix(m):
        text, url = m.group(1), m.group(2)
        if re.match(r"^(https?:|mailto:|#)", url):
            return m.group(0)
        path, _, frag = url.partition("#")
        target = (src_dir / path).resolve().relative_to(ROOT).as_posix()
        if target == "docs/SOP.md":
            return f"[{text}]({SOP_PAGE}{'#' + frag if frag else ''})"
        if target == "docs/DEPENDENCIES.md":
            return f"[{text}]({DEPS_PAGE}{'#' + frag if frag else ''})"
        return f"[{text}]({REPO}/blob/{ref}/{target}{'#' + frag if frag else ''})"
    # skip fenced code blocks
    parts = re.split(r"(```.*?```)", md, flags=re.S)
    return "".join(p if p.startswith("```") else re.sub(r"\[([^\]]*)\]\(([^)\s]+)\)", fix, p) for p in parts)


def headings(md):
    out, fenced = [], False
    for line in md.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and (m := re.match(r"^(#{2,3}) (.+)$", line)):
            out.append((len(m.group(1)), m.group(2).strip()))
    return out


def section(md, title):
    """Return the body of a '## title' section of the README (until the next '## ')."""
    m = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", md, flags=re.S | re.M)
    return m.group(1).strip() if m else ""


def version():
    try:
        return subprocess.run(["git", "-C", str(ROOT), "describe", "--tags", "--always"],
                              capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "main"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--version", default=None)
    a = ap.parse_args()
    ver = a.version or version()
    ref = ver if re.fullmatch(r"v\d+(\.\d+)*", ver) else "main"
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    sop = (ROOT / "docs" / "SOP.md").read_text()
    readme = (ROOT / "README.md").read_text()
    sop = absolutize(sop, ROOT / "docs", ref)

    # --- SOP page with a table of contents after the title block
    hs = headings(sop)
    toc = ["## Contents", ""]
    for lvl, t in hs:
        toc.append(f"{'  ' * (lvl - 2)}- [{t}](#{anchor(t)})")
    lines = sop.splitlines()
    first_rule = next((i for i, l in enumerate(lines) if l.strip() == "---"), 0)
    body = lines[1:]  # the wiki shows the page name as title; drop the H1
    insert_at = max(first_rule - 1, 0)
    page = body[:insert_at] + [""] + toc + [""] + body[insert_at:]
    (out / f"{SOP_PAGE}.md").write_text("\n".join(page).rstrip() + "\n")

    # --- Dependencies (generated from data/dependencies.json via docs/DEPENDENCIES.md)
    deps = absolutize((ROOT / "docs" / "DEPENDENCIES.md").read_text(), ROOT / "docs", ref)
    deps = "\n".join(deps.splitlines()[1:]).lstrip("\n")       # wiki shows the page name as title
    (out / f"{DEPS_PAGE}.md").write_text(deps.rstrip() + "\n")

    # --- Home
    intro = readme.split("\n## ", 1)[0].split("\n", 1)[1].strip()
    # drop the README's blockquote pointing at the docs/wiki (the wiki *is* the docs)
    intro = re.sub(r"(?m)^> \*\*Documentation:\*\*.*?(?:\n>.*)*\n?", "", intro).strip()
    install = absolutize(section(readme, "Install (one line)"), ROOT, ref)
    quick = section(readme, "Quick start")
    home = f"""# usb-forensics

{absolutize(intro, ROOT, ref)}

**Read the procedure first: [[Standard Operating Procedure|{SOP_PAGE}]]**

## Install

{install}

## Quick start

{quick}

## Links

- [[Standard Operating Procedure|{SOP_PAGE}]]: full step-by-step procedure
- [[Dependencies|{DEPS_PAGE}]]: every package, why it's needed, per distribution (apt, dnf, pacman, zypper)
- [Source code and README]({REPO})
- [Releases]({REPO}/releases) / [Issues]({REPO}/issues)
- [License: Apache-2.0]({REPO}/blob/{ref}/LICENSE)
"""
    (out / "Home.md").write_text(home)

    # --- Sidebar: jump to every SOP section
    side = ["[PinZero Labs](https://pinzerolabs.com)", "", "**[[Home]]**", "", f"**[[Standard Operating Procedure|{SOP_PAGE}]]**", ""]
    for lvl, t in hs:
        side.append(f"{'  ' * (lvl - 2)}- [{t}]({SOP_PAGE}#{anchor(t)})")
    side += ["", f"**[[Dependencies|{DEPS_PAGE}]]**", "", f"[Source code]({REPO})"]
    (out / "_Sidebar.md").write_text("\n".join(side) + "\n")

    (out / "_Footer.md").write_text(
        f"[PinZero Labs](https://pinzerolabs.com) · "
        f"Generated from [`docs/SOP.md`]({REPO}/blob/{ref}/docs/SOP.md), "
        f"[`data/dependencies.json`]({REPO}/blob/{ref}/data/dependencies.json) and the README at **{ver}**. "
        f"Don't edit the wiki directly: change the repo docs and run `tools/publish_wiki.sh`.\n")
    print(f"wiki pages for {ver} written to {out}: " + ", ".join(sorted(p.name for p in out.glob('*.md'))))


if __name__ == "__main__":
    main()
