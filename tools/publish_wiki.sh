#!/usr/bin/env bash
# Rebuild the GitHub wiki from docs/SOP.md + README.md and push it.
#   tools/publish_wiki.sh [--version vX.Y.Z] [--dry-run]
# Needs push access to https://github.com/JimGat/usb-forensics (gh auth login; gh auth setup-git).
# GitHub only creates the wiki's git repo after the FIRST page is saved in the web UI:
# if the clone fails, open https://github.com/JimGat/usb-forensics/wiki, click
# "Create the first page", save it (any content), then re-run this script.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WIKI_URL="${USBF_WIKI_URL:-https://github.com/JimGat/usb-forensics.wiki.git}"   # CI passes a token URL
DRY=0 VER=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --version) VER=(--version "$2"); shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
if ! GIT_TERMINAL_PROMPT=0 git clone -q "$WIKI_URL" "$W/wiki" 2>/dev/null; then
  echo "Could not clone the wiki repository." >&2
  echo "Create the first wiki page in the browser (https://github.com/JimGat/usb-forensics/wiki), then re-run." >&2
  exit 1
fi
# remove previously generated pages, keep anything else (e.g. images) untouched
rm -f "$W/wiki/Home.md" "$W/wiki/Standard-Operating-Procedure.md" "$W/wiki/Dependencies.md" "$W/wiki/_Sidebar.md" "$W/wiki/_Footer.md"
python3 "$ROOT/tools/build_wiki.py" "$W/wiki" "${VER[@]}"
cd "$W/wiki"
git add -A
if git diff --cached --quiet; then echo "wiki already up to date"; exit 0; fi
name="$(git -C "$ROOT" config user.name || true)"; email="$(git -C "$ROOT" config user.email || true)"
git -c user.name="${name:-github-actions[bot]}" -c user.email="${email:-41898282+github-actions[bot]@users.noreply.github.com}" \
    commit -qm "Sync wiki from docs ($(git -C "$ROOT" describe --tags --always))"
if [[ $DRY == 1 ]]; then git show --stat HEAD; echo "(dry run: not pushed)"; exit 0; fi
git push -q origin HEAD
echo "wiki published: https://github.com/JimGat/usb-forensics/wiki"
