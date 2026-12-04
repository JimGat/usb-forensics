#!/usr/bin/env python3
"""Branding regression tests; no devices, network or third-party modules."""
import errno
import importlib.util
import io
import os
from pathlib import Path
import pty
import re
import struct
import subprocess
import sys
import tempfile
import termios
import fcntl
import unittest
import threading
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SGR = re.compile(r"\x1b\[[0-9;]*m")


class Terminal(io.StringIO):
    encoding = 'utf-8'

    def isatty(self):
        return True


def run_help(command, stdout_tty=True, stderr_tty=True, extra_env=None, input_data=None, cwd=None):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 80, 0, 0))
    env = dict(os.environ, TERM='xterm-256color', COLUMNS='80', PYTHONIOENCODING='utf-8')
    env.pop('NO_COLOR', None)
    env.update(extra_env or {})
    proc = subprocess.Popen(command, cwd=str(cwd or ROOT), env=env,
                            stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                            stdout=slave if stdout_tty else subprocess.PIPE,
                            stderr=slave if stderr_tty else subprocess.PIPE)
    os.close(slave)
    chunks = []
    def drain():
        while True:
            try:
                chunk = os.read(master, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    out, err = proc.communicate(input=input_data, timeout=20)
    reader.join(timeout=5)
    os.close(master)
    return proc.returncode, b''.join(chunks).decode('utf-8'), out or b'', err or b''


class BrandingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module_path = ROOT / 'bin/branding.py'
        if cls.module_path.exists():
            spec = importlib.util.spec_from_file_location('branding', cls.module_path)
            assert spec is not None and spec.loader is not None
            cls.brand = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.brand)

    def test_helper_is_shipped(self):
        self.assertTrue(self.module_path.is_file(), 'shared branding helper is missing')

    def helper(self):
        if not hasattr(self, 'brand'):
            self.fail('shared branding helper is missing')
        return self.brand

    def test_full_color_art_is_compact(self):
        art = self.helper().render_banner(80, {'TERM': 'xterm'}, 'utf-8')
        self.assertIn('\x1b[38;2;', art)
        self.assertIn('▀', art)
        lines = SGR.sub('', art).splitlines()
        self.assertTrue(all(not line.endswith(' ') for line in lines))
        self.assertLessEqual(len(lines), 15)
        self.assertLessEqual(max(map(len, lines)), 60)
        for text in ('PINZERO LABS', 'usb-forensics', 'https://pinzerolabs.com'):
            self.assertIn(text, art)
        self.assertNotIn('\x1b]', art)  # no terminal hyperlinks/control sequences

    def test_plain_fallbacks_are_width_aware(self):
        brand = self.helper()
        for env, encoding, width in [({'NO_COLOR': ''}, 'utf-8', 80),
                                      ({'TERM': 'dumb'}, 'utf-8', 80),
                                      ({'TERM': 'xterm'}, 'ascii', 80),
                                      ({'TERM': 'xterm'}, 'utf-8', 18),
                                      ({}, 'utf-8', 1)]:
            with self.subTest(env=env, encoding=encoding, width=width):
                text = brand.render_banner(width, env, encoding)
                self.assertNotIn('\x1b', text)
                text.encode('ascii')
                self.assertTrue(all(len(line) <= width for line in text.splitlines()))
                self.assertIn('https://pinzerolabs.com', text.replace('\n', ''))

    def test_emission_requires_both_ttys_and_human_mode(self):
        brand = self.helper()
        for stdout_tty, stderr_tty in [(True, True), (True, False), (False, True), (False, False)]:
            out = Terminal() if stdout_tty else io.StringIO()
            err = Terminal() if stderr_tty else io.StringIO()
            with patch.object(sys, 'stdout', out), patch.object(sys, 'stderr', err):
                brand.emit_banner([])
            self.assertEqual(bool(err.getvalue()), stdout_tty and stderr_tty)
            self.assertEqual(out.getvalue(), '')
        for flag in ['--quiet', '-q', '--json', '--json=pretty', '--events-json', '-y', '--yes']:
            err = Terminal()
            with patch.object(sys, 'stdout', Terminal()), patch.object(sys, 'stderr', err):
                brand.emit_banner([flag, '--help'])
            self.assertEqual(err.getvalue(), '', flag)

    def test_actual_help_and_redirection(self):
        commands = [[sys.executable, 'bin/' + name, '--help'] for name in
                    ('usb_triage.py', 'analyze_image.py', 'usb_pcap_analyze.py')]
        commands.append(['bash', 'install.sh', '--help'])
        for command in commands:
            for out_tty, err_tty in [(True, True), (True, False), (False, True), (False, False)]:
                with self.subTest(command=command, stdout_tty=out_tty, stderr_tty=err_tty):
                    rc, terminal, out, err = run_help(command, out_tty, err_tty)
                    self.assertEqual(rc, 0)
                    combined = terminal + out.decode() + err.decode()
                    self.assertEqual(combined.count('PINZERO LABS'), int(out_tty and err_tty))
                    self.assertEqual(err, b'')  # banner never enters redirected stderr
                    if not out_tty:
                        self.assertNotIn(b'\x1b', out)

    def test_machine_help_is_silent_even_with_a_terminal(self):
        for flag in ['--quiet', '--json', '--events-json', '-y']:
            rc, terminal, _, _ = run_help([sys.executable, 'bin/usb_triage.py', '--help', flag])
            self.assertEqual(rc, 0)
            self.assertNotIn('PINZERO LABS', terminal)

    def test_piped_installer_never_executes_cwd_branding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'bin').mkdir()
            marker = root / 'executed'
            (root / 'bin/branding.py').write_text(
                "from pathlib import Path; Path(%r).touch()" % str(marker))
            rc, terminal, _, _ = run_help(
                ['bash', '-s', '--', '--prefix', '/usr', '--no-deps', '--no-test'],
                input_data=(ROOT / 'install.sh').read_bytes(), cwd=root)
            self.assertEqual(rc, 2, terminal)
            self.assertIn('refusing --prefix /usr', terminal)
            self.assertNotIn('unbound variable', terminal)
            self.assertFalse(marker.exists())

    def test_wiki_branding_is_generated_from_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run([sys.executable, 'tools/build_wiki.py', directory, '--version', 'v1.0.0'],
                           cwd=str(ROOT), check=True, stdout=subprocess.PIPE)
            for page in ['Home.md', 'Standard-Operating-Procedure.md', '_Sidebar.md', '_Footer.md']:
                text = (Path(directory) / page).read_text()
                self.assertIn('PinZero Labs', text, page)
                self.assertIn('https://pinzerolabs.com', text, page)
            home = (Path(directory) / 'Home.md').read_text()
            self.assertIn('docs/assets/pinzero-p-trace-logo.png', home)
            self.assertFalse((Path(directory) / 'CARDPUTERZERO_HANDOFF.md').exists())


if __name__ == '__main__':
    unittest.main()
