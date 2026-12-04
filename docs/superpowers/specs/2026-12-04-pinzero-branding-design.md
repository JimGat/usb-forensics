# PinZero Labs branding design

Status: approved for local implementation and preview by Jim Gatwood in the task brief.
Controlling vocabulary/safety: AGENTS.md and docs/CARDPUTERZERO_HANDOFF.md; no pre-existing glossary/ADR collection.

## Scope and choice
Use a static, full-color half-block terminal downsample of the exact approved P PCB-trace image, not a hand-drawn approximation or AI replacement. Full canvas, proportional 28x28 RGB sampling gives 28 columns by 14 terminal lines. Place PINZERO LABS, usb-forensics and https://pinzerolabs.com beside it (under 60 columns). Runtime is Python >=3.8 stdlib only. Pillow is build-time only. Plain ASCII text wraps to terminal width for NO_COLOR (including empty), TERM=dumb, narrow terminals or missing Unicode support.

Prefer help-only Python integration (triage, image, pcap), rather than repeated banners on forensic runs. Installer emits at help and before tee logging, without making branding a prerequisite for install. No bot-imager, doctor, lockdown or selftest runtime banner; these are integration/internal or operational surfaces. No wrapper changes. Both stdout and stderr must be TTY; banner goes to stderr. Quiet, JSON, event-JSON and noninteractive flags suppress it, even when combined with help. Never fetch the branding URL or add OSC links.

Alternative: a banner at every main entry is noisier and risks app parsers; shell-only duplicated art drifts. Shared Python helper with narrowly selected calls is the chosen approach.

## Acceptance
1. Canonical original untouched; exact source hash verified; full-canvas derivative and provenance documented. Code remains Apache-2.0; marks/art do not gain a general reuse license.
2. Static logo under 60 columns and 15 lines, colors recognizable on dark background; human-reviewed local ANSI and PNG previews.
3. Interactive help shows one stderr banner; either redirected stream suppresses it; NO_COLOR/dumb/ASCII/narrow use plain text; machine/quiet/internal runs remain unchanged.
4. Installer display happens before tee, never affects validation, staging, evidence preservation, swaps, wrapper defaults or exits. Missing helper/Python is harmless.
5. README/SOP and wiki generator carry branding; wiki generated only into scratch, never edited or published.
6. Tests written and observed RED before production implementation, then GREEN. Full selftest must say ALL TESTS PASSED with no SKIP and dependency docs check must pass, or report blocker honestly. Local commit only if gates permit.

## Compatibility, security and rollback
No forensic/report schema changes, image/network runtime dependencies, device access or URL handling changes. Preserve six supported distributions and all CLI exits/defaults. Installer and CLI help are exposed regression surfaces; test PTY/redirection, safe synthetic installer scenarios, syntax and full selftest. Roll back local commit if rejected; no deployed state exists. Owner visual acceptance is separate from automated verification. No open implementation-blocking questions; publication remains unapproved.
