#!/usr/bin/env python3
"""Optional static PinZero branding; stdlib only, never used in forensic output."""
import argparse
import os
from pathlib import Path
import shutil
import sys
import textwrap

LABELS = ('PINZERO LABS', 'usb-forensics', 'https://pinzerolabs.com')
SUPPRESS = {'--quiet', '-q', '--json', '--events-json', '-y', '--yes'}


def render_banner(columns, environ, encoding):
    """Return fixed artwork or width-bounded ASCII, without terminal side effects."""
    columns = max(1, columns)
    unicode_ok = True
    try:
        '▀'.encode(encoding or 'ascii')
    except (UnicodeError, LookupError):
        unicode_ok = False
    if (columns >= 54 and unicode_ok and environ.get('TERM', 'dumb') != 'dumb'
            and 'NO_COLOR' not in environ):
        try:
            return Path(__file__).with_name('pinzero-banner.ans').read_text(encoding='utf-8')
        except OSError:
            pass  # A missing decorative asset must not block the utility.
    return '\n'.join(part for label in LABELS for part in
                     textwrap.wrap(label, width=columns, break_long_words=True,
                                   break_on_hyphens=False)) + '\n'


def emit_banner(argv=None):
    """Write only to interactive stderr when neither stream is redirected."""
    args = sys.argv[1:] if argv is None else argv
    if any(arg.split('=', 1)[0] in SUPPRESS for arg in args):
        return
    if not (sys.stdout.isatty() and sys.stderr.isatty()):
        return
    try:
        columns = os.get_terminal_size(sys.stderr.fileno()).columns
    except (OSError, ValueError, AttributeError):
        columns = shutil.get_terminal_size((80, 24)).columns
    try:
        sys.stderr.write(render_banner(columns, os.environ, sys.stderr.encoding))
    except (OSError, UnicodeError):
        pass  # Branding cannot turn a successful help request into a failure.


class HelpParser(argparse.ArgumentParser):
    """Ordinary argparse behavior with decoration only on terminal help."""
    def print_help(self, file=None):
        if file is None or file is sys.stdout:
            emit_banner()
        super().print_help(file)


if __name__ == '__main__':
    emit_banner()
