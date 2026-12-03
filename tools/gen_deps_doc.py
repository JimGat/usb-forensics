#!/usr/bin/env python3
"""Generate docs/DEPENDENCIES.md from data/dependencies.json.

    python3 tools/gen_deps_doc.py           write docs/DEPENDENCIES.md
    python3 tools/gen_deps_doc.py --check   exit 1 if docs/DEPENDENCIES.md is out of date (self-test / CI)
    python3 tools/gen_deps_doc.py --stdout  print instead of writing
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "data" / "dependencies.json"
OUT = ROOT / "docs" / "DEPENDENCIES.md"
PMS = [("apt", "Debian / Kali / Ubuntu<br>(apt)"), ("dnf", "Fedora<br>(dnf)"),
       ("pacman", "Arch<br>(pacman)"), ("zypper", "openSUSE<br>(zypper)")]
INSTALL_CMD = {"apt": "sudo apt-get install -y", "dnf": "sudo dnf install -y",
               "pacman": "sudo pacman -S --needed", "zypper": "sudo zypper install"}
STDLIB = ["argparse", "ctypes", "csv", "fcntl", "grp", "hashlib", "ipaddress", "json", "pwd",
          "resource", "sqlite3", "statistics", "struct", "subprocess", "zipfile", "zlib"]


def pk_cell(dep, pm):
    specs = dep["packages"].get(pm, [])
    if dep.get("pipx"):
        return f"pipx: `{dep['pipx']}`"
    if not specs:
        return "*not packaged*"
    return "<br>".join(" or ".join(f"`{a}`" for a in s.split("|")) for s in specs)


def render(d):
    L = ["# Dependencies", "",
         "> **Generated file - do not edit.** Source of truth: "
         "[`data/dependencies.json`](../data/dependencies.json), which the installer "
         "(`install_deps.sh`) and the dependency check (`usbf-doctor`) also read. "
         "Regenerate with `python3 tools/gen_deps_doc.py`.", "",
         "Check any host at any time with:", "", "```bash", "usbf-doctor            # or: bash bin/check_deps.sh",
         "```", "",
         "## Supported platforms", "",
         "The analysis host is expected to be a **sacrificial Linux machine**. The tools are portable "
         "Python plus standard Linux kernel features. Only the package names differ between "
         "distributions.", "",
         "| Package manager | Distributions | Status |", "|---|---|---|"]
    for pm, info in d["package_managers"].items():
        L.append(f"| `{pm}` | {info['distros']} | {info['status']} |")
    L += ["", "Other distributions: install the equivalent packages by hand, then run `usbf-doctor`. "
          "Not supported as an analysis host: Windows, macOS, WSL (no usbmon / USB authorization), "
          "and containers (no direct USB control).", "",
          "## Levels", ""]
    for lvl, txt in d["levels"].items():
        L.append(f"- **{lvl}**: {txt}")
    L += ["", "## Install everything by hand", "",
          "`sudo bash install.sh` (or `sudo bash install_deps.sh`) does this for you. These are the "
          "equivalent manual commands for the required and recommended packages:", ""]
    for pm, label in PMS:
        pk = []
        for dep in d["dependencies"]:
            if dep["level"] in ("required", "recommended"):
                for s in dep["packages"].get(pm, []):
                    pk.extend(s.split("|")[0].split())
        L += [f"**{label.replace('<br>', ' ')}**", "", "```bash",
              f"{INSTALL_CMD[pm]} {' '.join(dict.fromkeys(pk))}", "sudo pipx install --global oletools", "```", ""]
    for lvl in ("required", "recommended", "optional"):
        L += [f"## {lvl.capitalize()}", "",
              "| Dependency | Commands | Used for | " + " | ".join(lbl for _, lbl in PMS) + " |",
              "|---|---|---|" + "---|" * len(PMS)]
        for dep in d["dependencies"]:
            if dep["level"] != lvl:
                continue
            purpose = dep["purpose"] + (f" *({dep['notes']})*" if dep.get("notes") else "")
            cmds = ", ".join(f"`{c}`" for c in dep["commands"])
            L.append(f"| **{dep['id']}** | {cmds} | {purpose} | " +
                     " | ".join(pk_cell(dep, pm) for pm, _ in PMS) + " |")
        L.append("")
    L += ["## Python", "",
          "Python **3.8 or newer**, **standard library only**: there are no pip requirements for the tools "
          "themselves. Modules used: " + ", ".join(f"`{m}`" for m in STDLIB) + ". "
          "Some minimal Python builds omit `ctypes`, `sqlite3` or `zlib`; `usbf-doctor` checks for them.", "",
          "oletools is the only PyPI package. It is optional (recommended), installed system-wide with pipx "
          "into `/opt/pipx`, with launchers in `/usr/local/bin`.", "",
          "## Host and kernel requirements", "",
          "| Requirement | Level | Check | Why |", "|---|---|---|---|"]
    for h in d["host_requirements"]:
        L.append(f"| {h['name']} | {h['level']} | {h['check']} | {h['why']} |")
    L += ["", "## Changing dependencies", "",
          "1. Edit `data/dependencies.json`. Every entry needs a `packages` value for apt, dnf, pacman and "
          "zypper (`[]` if not packaged). `a|b` means alternatives (first available wins), and "
          "`\"a b\"` means install both.",
          "2. Run `python3 tools/gen_deps_doc.py` and commit both files. The self-test fails if they disagree.",
          "3. On push to `main`, CI runs the installer and self-test in Debian, Ubuntu, Kali, Fedora, "
          "Arch and openSUSE containers, and republishes the wiki.", ""]
    return "\n".join(L)


def main():
    d = json.loads(SRC.read_text())
    md = render(d)
    if "--stdout" in sys.argv:
        print(md, end="")
    elif "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != md:
            print("docs/DEPENDENCIES.md is out of date - run: python3 tools/gen_deps_doc.py")
            sys.exit(1)
        print("docs/DEPENDENCIES.md is up to date")
    else:
        OUT.write_text(md)
        print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
