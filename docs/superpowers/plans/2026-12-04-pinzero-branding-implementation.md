# PinZero Labs Branding Implementation Plan

> Execution: one assigned writer, direct bounded work with TDD and final review; already authorized by Jim.

**Goal:** faithful terminal and documentation branding without forensic output changes.
**Architecture:** shipped ANSI asset and shared Python stdlib helper; help-only CLI hooks and pre-tee installer display.
**Tech Stack:** Python >=3.8, Bash, unittest; Pillow for offline asset generation only.
**Spec:** docs/superpowers/specs/2026-12-04-pinzero-branding-design.md
**Glossary / ADRs:** AGENTS.md and docs/CARDPUTERZERO_HANDOFF.md are controlling equivalents.

## Review focus / constraints
Both output descriptors must be TTY. Quiet/machine help must suppress branding. Optional installer branding must not make Python a bootstrap requirement. Preserve canonical geometry and bytes, Apache-2.0 code, evidence and all defaults. Do not push/publish or touch main.

### 1. Terminal helper and integrations (acceptance 1-4,6)
- [x] Create tests/test_branding.py first: assert production module exists, RGB SGR/static half-block art size, wrapped ASCII fallback, both-TTY gating and silent machine/quiet modes. Exercise actual help via subprocess and PTYs (both, one and neither stream redirected).
- [x] Run `python3 tests/test_branding.py -v`; record expected RED before implementation.
- [x] Create bin/branding.py with `render_banner(columns, environ, encoding)` and `emit_banner(argv=None)`; `HelpParser.print_help` emits once before ordinary argparse help. Read shipped bin/pinzero-banner.ans, never generate at runtime.
- [x] Add tools/generate_branding.py: hash-check explicit source path, proportional full-canvas RGB downsample, pair pixels with ANSI foreground/background on U+2580, inline exact labels. Ship result; copy canonical bytes only for documentation logo.
- [x] Replace only main parser constructors in bin/{usb_triage,usb_pcap_analyze,analyze_image}.py with HelpParser. Installer uses optional local helper before tee and in usage, shell ASCII fallback if helper unavailable; both TTY checked before anything emits. No generated wrapper edits.
- [x] Run tests and shell/Python syntax checks. Add branding suite to tests/run_tests.sh.

### 2. Documentation and local previews (acceptance 1,2,5)
- [x] Brand README.md and docs/SOP.md using docs/assets/pinzero-p-trace-logo.png and textual identity; document terminal policy, preview command, provenance/rights in docs/BRANDING.md and docs/assets/README.md.
- [x] Brand tools/build_wiki.py sidebar/footer; test generated Home, SOP, footer/sidebar and retained source links in a scratch directory. No publishing.
- [x] Produce .ans and PNG rendering under scratch, inspect actual preview on dark background; record paths and limitations.

### 3. Regression and handoff (acceptance 4,6)
- [x] Run `USBF_REQUIRE_ALL_TESTS=1 bash tests/run_tests.sh` and `python3 tools/gen_deps_doc.py --check`; if host dependencies absent use Docker-only fixture tests, never host root installs.
- [x] Run safe installer scenarios (local owned scratch prefix; invalid prefix, install/upgrade evidence sentinel/uninstall preservation) inside disposable container. No host links or devices.
- [x] Review diff, Python 3.8 syntax, asset hashes and absence of public side effects. Record exact commands/results/remaining gates in docs/BRANDING-HANDOFF.md. Commit coherent local changes only if gates pass.
