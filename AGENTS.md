# Instructions for AI agents and contributors

Read this before changing anything in this repository. These rules apply to every agent
(the branding/website agent, the CardputerZero app agent, coding assistants) and to human
contributors.

## 1. The wiki is generated: never edit it directly

> **The wiki is regenerated automatically on every push to `main`. Any branding applied
> directly in the wiki will be overwritten on the next push. Branding has to go into the
> generator (`tools/build_wiki.py`) or the repo docs.**

How the wiki is built:

| Wiki page | Generated from | Edit this instead |
|---|---|---|
| Home | `README.md` (intro, Install, Quick start sections) + template in `tools/build_wiki.py` | `README.md`, `tools/build_wiki.py` |
| Standard-Operating-Procedure | `docs/SOP.md` | `docs/SOP.md` |
| Dependencies | `data/dependencies.json` → `docs/DEPENDENCIES.md` (via `tools/gen_deps_doc.py`) | `data/dependencies.json`, `tools/gen_deps_doc.py` |
| `_Sidebar`, `_Footer` | `tools/build_wiki.py` | `tools/build_wiki.py` |

- `.github/workflows/ci.yml` (job `wiki`) runs `tools/publish_wiki.sh` on every push to `main`.
  The script deletes and rewrites the pages above. Other wiki pages and uploaded files (e.g.
  logos or images) are left alone.
- **Branding** (logo, banner, colours, page headers/footers, badges, tone): put it in
  `tools/build_wiki.py` (templates for Home, sidebar, footer), in `README.md`, or in the docs.
  Store image assets in the repo (e.g. `docs/assets/`) and reference them by URL, so they are
  versioned and reviewed.
- Preview locally without publishing: `python3 tools/build_wiki.py /tmp/wiki-preview`.
- `docs/CARDPUTERZERO_HANDOFF.md` is deliberately **not** on the wiki (owner's decision).
  Don't add it until the owner says so.

## 2. Sources of truth (edit these, regenerate the rest)

| Topic | Source of truth | Generated / consumers |
|---|---|---|
| Procedure | `docs/SOP.md` | wiki page |
| Dependencies | `data/dependencies.json` | `docs/DEPENDENCIES.md` (`python3 tools/gen_deps_doc.py`), `install_deps.sh`, `usbf-doctor`, wiki |
| Host-kernel CVEs | `data/kernel_vulns.json` | triage kernel gate, `usbf-doctor` |
| Suspicious USB IDs | `data/suspicious_usb_ids.json` | triage scoring |
| YARA rules | `rules/yara/*.yar` | image analysis |

After editing `data/dependencies.json`, run `python3 tools/gen_deps_doc.py` and commit both files.
The self-test and CI fail if they disagree.

## 3. Before you push

```bash
bash tests/run_tests.sh          # must end with "ALL TESTS PASSED" (no SKIP sections)
python3 tools/gen_deps_doc.py --check
```

CI then runs the real installer and the self-test on Debian, Ubuntu, Kali, Fedora, Arch and openSUSE.

## 4. Rules that protect evidence and safety

- **Never commit evidence**: `cases/`, disk images, captures. `.gitignore` covers them; use synthetic
  test data only (`tests/make_test_*.py`).
- The safety behaviour of the tools is the product. Don't weaken it for convenience: quarantine
  before plug-in, user-space imaging by default, URLs only ever defanged and never fetched,
  extracted files non-executable, honest reporting with coverage gaps and never "safe". See
  `docs/SOP.md` and §4 of `docs/CARDPUTERZERO_HANDOFF.md`.
- Installer changes must keep its fail-safe properties (staged deploy, atomic swap, `cases/`
  never deleted, refuses dangerous prefixes). Re-run the installer scenarios if you touch it.

## 5. Working with the owner

- **Outward-facing actions need the owner's explicit go-ahead**: pushing to `main`, creating
  releases or tags, publishing, repo settings, or anything that changes what the public sees.
  The wiki updates automatically on push, so a push to `main` *is* a wiki publish.
- The owner's development host requires a sudo password: agents can't run root steps. Ask the
  owner to run them and paste the output. Its sudo `secure_path` excludes `/usr/local/bin`
  (the installer handles this).
- Commit with the owner's GitHub noreply identity, never a work e-mail.
- **No AI attribution** (owner's decision): don't add `Co-Authored-By:` trailers for AI tools,
  "Generated with ..." footers, or similar lines to commits, PRs or files.
- License: Apache-2.0. New files are covered by the repository LICENSE.
