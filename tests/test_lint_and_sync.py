#!/usr/bin/env python3
"""Unit tests for scripts/lint_rules.py and scripts/check_rule_sync.py.

No Suricata and no scapy needed:

    python -m unittest discover -s tests -p "test_*.py" -v
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_rule_sync as sync  # noqa: E402
import lint_rules as lint  # noqa: E402

GOOD = (
    'alert tcp any any -> $HOME_NET 502 (msg:"OT test one"; classtype:attempted-recon; '
    'sid:1001001; rev:1; metadata:mitre T0846;)\n'
    'alert udp any any -> $HOME_NET 161 (msg:"OT test two"; classtype:policy-violation; '
    'sid:1001002; rev:2;)\n'
)


def rule(sid, rev, msg="OT test", extra=""):
    return (f'alert tcp any any -> $HOME_NET 502 (msg:"{msg}"; {extra}classtype:attempted-recon; '
            f'sid:{sid}; rev:{rev};)\n')


class LintTests(unittest.TestCase):
    def test_clean_file(self):
        self.assertEqual(lint.lint_rule_text(GOOD), [])

    def test_comments_and_blank_lines_ignored(self):
        self.assertEqual(lint.lint_rule_text("# a comment\n\n" + GOOD), [])

    def test_duplicate_sid(self):
        out = lint.lint_rule_text(rule(1001001, 1) + rule(1001001, 2))
        self.assertTrue(any("duplicate sid 1001001" in p for p in out), out)

    def test_missing_options(self):
        for key, line in (
            ("sid", 'alert tcp any any -> any any (msg:"x"; classtype:a; rev:1;)\n'),
            ("rev", 'alert tcp any any -> any any (msg:"x"; classtype:a; sid:1001003;)\n'),
            ("msg", 'alert tcp any any -> any any (classtype:a; sid:1001003; rev:1;)\n'),
            ("classtype", 'alert tcp any any -> any any (msg:"x"; sid:1001003; rev:1;)\n'),
        ):
            out = lint.lint_rule_text(line)
            self.assertTrue(any(f"missing {key}" in p for p in out), (key, out))

    def test_sid_range(self):
        out = lint.lint_rule_text(rule(2000000, 1))
        self.assertTrue(any("outside" in p for p in out), out)

    def test_retired_sids_stay_unused(self):
        for sid in (1001060, 1001061):
            out = lint.lint_rule_text(rule(sid, 1))
            self.assertTrue(any("retired" in p for p in out), out)

    def test_stray_text_is_not_a_rule(self):
        out = lint.lint_rule_text("this is not a rule\n")
        self.assertTrue(any("not a rule line" in p for p in out), out)

    def test_literal_ip_flagged_documentation_range_allowed(self):
        bad = lint.lint_rule_text(rule(1001004, 1).replace("any any ->", "10.1.2.3 any ->"))
        self.assertTrue(any("10.1.2.3" in p for p in bad), bad)
        ok = lint.lint_rule_text(rule(1001004, 1).replace("any any ->", "198.51.100.7 any ->"))
        self.assertEqual(ok, [])

    def test_limited_broadcast_allowed_but_not_its_neighbours(self):
        self.assertEqual(lint.bad_addresses("-> [$HOME_NET,255.255.255.255] 47808"), [])
        self.assertEqual(len(lint.bad_addresses("-> 255.255.255.254 47808")), 1)

    def test_ip_in_comment_flagged(self):
        out = lint.lint_rule_text("# the host at 172.16.0.9 is noisy\n" + GOOD)
        self.assertTrue(any("172.16.0.9" in p for p in out), out)

    def test_version_numbers_are_not_addresses(self):
        self.assertEqual(lint.bad_addresses("SIP/2.0 and version 1.2.3.4.5 and 999.1.1.1"), [])

    def test_dashes(self):
        em, en = chr(0x2014), chr(0x2013)
        out = lint.lint_dashes(f"fine\nbad {em} here\nalso {en} bad\n", "f")
        self.assertEqual(len(out), 2)
        self.assertIn("em dash", out[0])
        self.assertIn("en dash", out[1])

    def test_duplicate_sid_across_files(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d, "a.rules.in"), Path(d, "b.rules.in")
            a.write_text(rule(1001010, 1), encoding="utf-8")
            b.write_text(rule(1001010, 1), encoding="utf-8")
            out = lint.lint_files([a, b], [], root=Path(d))
            self.assertTrue(any("also used in" in p for p in out), out)

    def test_repo_rule_files_are_clean(self):
        files = sorted((ROOT / "rules").glob("*.rules.in"))
        self.assertTrue(files)
        files += sorted((ROOT / "lookups" / "suricata").glob("*.rules"))
        self.assertEqual(lint.lint_files(files, lint.repo_files(lint.DASH_GLOBS)), [])


class SyncTests(unittest.TestCase):
    def write(self, d, name, text):
        p = Path(d, name)
        p.write_text(text, encoding="utf-8")
        return p

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "check_rule_sync.py"), *map(str, args)],
                              capture_output=True, text=True)

    def test_identical_copies_in_sync(self):
        with tempfile.TemporaryDirectory() as d:
            ref, other = self.write(d, "ref", GOOD), self.write(d, "other", GOOD)
            r = self.run_cli(other, "--reference", ref)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_rev_drift_exit_1(self):
        with tempfile.TemporaryDirectory() as d:
            ref = self.write(d, "ref", rule(1001001, 2))
            other = self.write(d, "other", rule(1001001, 1))
            r = self.run_cli(other, "--reference", ref)
            self.assertEqual(r.returncode, 1)
            self.assertIn("rev 2 in the reference, rev 1", r.stdout)

    def test_missing_sid_exit_1(self):
        with tempfile.TemporaryDirectory() as d:
            ref = self.write(d, "ref", rule(1001001, 1) + rule(1001002, 1))
            other = self.write(d, "other", rule(1001001, 1))
            r = self.run_cli(other, "--reference", ref)
            self.assertEqual(r.returncode, 1)
            self.assertIn("sid 1001002: missing", r.stdout)

    def test_extra_sid_is_drift_unless_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            ref = self.write(d, "ref", rule(1001001, 1))
            other = self.write(d, "other", rule(1001001, 1) + rule(1001099, 1))
            self.assertEqual(self.run_cli(other, "--reference", ref).returncode, 1)
            self.assertEqual(self.run_cli(other, "--reference", ref, "--allow-extra").returncode, 0)

    def test_ignore(self):
        with tempfile.TemporaryDirectory() as d:
            ref = self.write(d, "ref", rule(1001001, 1) + rule(1001002, 3))
            other = self.write(d, "other", rule(1001001, 1))
            self.assertEqual(self.run_cli(other, "--reference", ref, "--ignore", "1001002").returncode, 0)

    def test_strict_text_and_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            ref = self.write(d, "ref", rule(1001001, 1, msg="OT a"))
            other = self.write(d, "other", rule(1001001, 1, msg="LAB OT a"))
            self.assertEqual(self.run_cli(other, "--reference", ref).returncode, 0)
            self.assertEqual(self.run_cli(other, "--reference", ref, "--strict-text").returncode, 1)
            self.assertEqual(self.run_cli(other, "--reference", ref, "--strict-text",
                                          "--strip-msg-prefix", "LAB ").returncode, 0)

    def test_missing_file_exit_2(self):
        r = self.run_cli(Path(tempfile.gettempdir(), "no-such-rules-file.in"))
        self.assertEqual(r.returncode, 2)

    def test_compare_function(self):
        ref = {1: (1, "a"), 2: (2, "b")}
        self.assertEqual(sync.compare(ref, dict(ref)), [])
        self.assertEqual(len(sync.compare(ref, {1: (1, "a")})), 1)


if __name__ == "__main__":
    unittest.main()
