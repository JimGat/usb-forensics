#!/usr/bin/env python3
"""Query data/dependencies.json (the single source of truth for dependencies).

    deps.py pm                      detect the package manager: apt | dnf | pacman | zypper | none
    deps.py packages LEVEL [PM]     package specs for LEVEL (required|recommended|optional), one per line;
                                    a spec may contain '|' alternatives (first available wins)
    deps.py pipx LEVEL              PyPI packages to install with pipx for LEVEL
    deps.py checks [PM]             TSV for check_deps.sh: level, section title, command, id, purpose, packages
    deps.py validate                sanity-check the JSON (used by the self-test)

Standard library only, so it works before anything else is installed (except python3 itself).
"""
import json
import shutil
import sys
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "dependencies.json"
PMS = {"apt": "apt-get", "dnf": "dnf", "pacman": "pacman", "zypper": "zypper"}
LEVELS = ("required", "recommended", "optional")


def load():
    return json.loads(DATA.read_text())


def detect_pm():
    for pm, binary in PMS.items():
        if shutil.which(binary):
            return pm
    return "none"


def validate(d):
    errs = []
    if d.get("schema") != 1:
        errs.append("schema must be 1")
    ids = set()
    for dep in d["dependencies"]:
        i = dep.get("id")
        if not i or i in ids:
            errs.append(f"missing/duplicate id {i!r}")
        ids.add(i)
        if dep.get("level") not in LEVELS:
            errs.append(f"{i}: bad level {dep.get('level')!r}")
        if dep.get("section") not in d["sections"]:
            errs.append(f"{i}: unknown section {dep.get('section')!r}")
        if not dep.get("commands"):
            errs.append(f"{i}: no commands")
        if not dep.get("purpose"):
            errs.append(f"{i}: no purpose")
        pk = dep.get("packages", {})
        for pm in PMS:
            if pm not in pk:
                errs.append(f"{i}: no '{pm}' entry (use [] if not packaged)")
        if dep["level"] == "required" and not pk.get("apt"):
            errs.append(f"{i}: required but not installable with apt (primary platform)")
    return errs


def main(argv):
    if not argv:
        sys.exit(__doc__)
    d = load()
    cmd = argv[0]
    if cmd == "pm":
        print(detect_pm())
    elif cmd == "packages":
        level, pm = argv[1], (argv[2] if len(argv) > 2 else detect_pm())
        for dep in d["dependencies"]:
            if dep["level"] == level:
                for spec in dep["packages"].get(pm, []):
                    print(spec)
    elif cmd == "pipx":
        for dep in d["dependencies"]:
            if dep["level"] == argv[1] and dep.get("pipx"):
                print(dep["pipx"])
    elif cmd == "checks":
        pm = argv[1] if len(argv) > 1 else detect_pm()
        for sec_key, title in d["sections"].items():
            for dep in d["dependencies"]:
                if dep["section"] != sec_key:
                    continue
                pk = " ".join(s.split("|")[0] for s in dep["packages"].get(pm, []))
                pk = pk or (f"pipx install {dep['pipx']}" if dep.get("pipx") else "not packaged - see docs/DEPENDENCIES.md")
                for c in dep["commands"]:
                    print("\t".join([dep["level"], title, c, dep["id"], dep["purpose"].replace("\t", " "), pk]))
    elif cmd == "validate":
        errs = validate(d)
        for e in errs:
            print("  " + e)
        sys.exit(1 if errs else 0)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
