# PinZero Labs branding

usb-forensics is a PinZero Labs project: https://pinzerolabs.com.

## Terminal behavior

Interactive `--help` for triage, image and capture analysis displays the static color P-trace mark on stderr. Installer help and startup do likewise, before tee logging. Both stdout and stderr must be terminals; redirecting either disables the banner. Quiet, JSON/events and noninteractive flags suppress it. Operational forensic command runs, reports, doctor, lockdown, imager, selftest and generated wrappers receive no new banners.

Color art uses 54 columns and 14 lines. `NO_COLOR` (including an empty value), `TERM=dumb`, non-Unicode encoding and narrow terminals use wrapped ASCII identity/website text. Runtime needs only Python's standard library; no image decoding, graphics packages, network requests or terminal hyperlinks. A missing art file falls back to text. The shell installer falls back to plain text if Python/helper is unavailable, so branding never becomes a bootstrap dependency.

Preview after checking out this development branch (no USB or root needed):

```sh
python3 bin/usb_triage.py --help
NO_COLOR=1 python3 bin/usb_triage.py --help
python3 bin/usb_triage.py --help > help.txt  # no banner
```

Static ANSI: `bin/pinzero-banner.ans`. To display it directly in a trusted UTF-8 true-color terminal: `cat bin/pinzero-banner.ans`. Unlike automatic help, direct display intentionally bypasses terminal/fallback checks.

The logo and [rights/provenance](assets/README.md) are versioned. Pillow is required only to regenerate artwork with `tools/generate_branding.py`; it is not a toolkit runtime dependency. Do not regenerate on install.

## Documentation and wiki

Edit README.md, docs/SOP.md and tools/build_wiki.py, never generated live wiki pages. A local preview is generated with `python3 tools/build_wiki.py PREVIEW_DIRECTORY`. Relative logo URLs refer to repository content; a new branding asset is unavailable publicly until an owner-authorized publication includes it. CardputerZero handoff remains off the wiki.

This change does not alter case data, forensic logic, safety procedures, schemas, default exits or distribution package lists. Full supported-distribution CI remains required before release; local Debian tests do not establish the full matrix.
