#!/usr/bin/env python3
"""Build-time-only canonical image to static ANSI and pixel-aligned preview.

Requires Pillow only on the artwork-generation host. Runtime never imports it.
Usage: python3 tools/generate_branding.py SOURCE_PNG PREVIEW_DIRECTORY
"""
import argparse
import hashlib
from pathlib import Path
import shutil
from PIL import Image, ImageDraw, ImageFont

SOURCE_SHA256 = '2870847b00c90d46c02b368be0a4b531e25938575c5bc07c5a3449ef821da8e5'
ROOT = Path(__file__).resolve().parent.parent
LABELS = {4: 'PINZERO LABS', 6: 'usb-forensics', 8: 'https://pinzerolabs.com'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('source', type=Path)
    ap.add_argument('preview', type=Path)
    args = ap.parse_args()
    if hashlib.sha256(args.source.read_bytes()).hexdigest() != SOURCE_SHA256:
        ap.error('source does not match the approved canonical logo')
    source = Image.open(args.source).convert('RGB')
    if source.width != source.height:
        ap.error('canonical full-frame square geometry expected')
    # Full canvas, no crop/retrace: two square sample pixels per terminal cell.
    logo = source.resize((28, 28), Image.Resampling.LANCZOS)
    lines = []
    preview = Image.new('RGB', (54 * 12, 14 * 24), (12, 13, 20))
    draw = ImageDraw.Draw(preview)
    font = ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf', 17)
    for row in range(14):
        pieces = []
        previous = None
        for col in range(28):
            top, bottom = logo.getpixel((col, row * 2)), logo.getpixel((col, row * 2 + 1))
            assert isinstance(top, tuple) and isinstance(bottom, tuple)
            pair = top, bottom
            if pair != previous:
                pieces.append('\033[38;2;{};{};{}m\033[48;2;{};{};{}m'.format(*(top + bottom)))
                previous = pair
            pieces.append('▀')
            draw.rectangle((col * 12, row * 24, col * 12 + 11, row * 24 + 11), fill=top)
            draw.rectangle((col * 12, row * 24 + 12, col * 12 + 11, row * 24 + 23), fill=bottom)
        label = LABELS.get(row, '')
        pieces.append('\033[0m' + ('  ' + label if label else ''))
        lines.append(''.join(pieces))
        draw.text((30 * 12, row * 24 + 2), label, font=font, fill=(224, 234, 245))
    art = '\n'.join(lines) + '\n'
    asset = ROOT / 'bin/pinzero-banner.ans'
    asset.write_text(art, encoding='utf-8')
    docs = ROOT / 'docs/assets'
    docs.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(args.source, docs / 'pinzero-p-trace-logo.png')
    args.preview.mkdir(parents=True, exist_ok=True)
    (args.preview / 'pinzero-banner.ans').write_text(art, encoding='utf-8')
    preview.save(args.preview / 'pinzero-banner.png')
    print('Generated static ANSI, exact documentation source and preview:', args.preview)


if __name__ == '__main__':
    main()
