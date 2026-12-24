#!/usr/bin/env python3
"""Unit tests for scripts/render_rules.py. They need PyYAML, not Suricata:

    python -m unittest discover -s tests -p "test_*.py" -v
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import render_rules as render  # noqa: E402


def load(text: str) -> dict:
    return yaml.load(text, Loader=render.GroupsLoader)


class GroupsFileTests(unittest.TestCase):
    def test_unquoted_port_range_stays_a_range(self):
        groups = load("A_PORTS: [20:21, 502]\nB_PORTS:\n  - 21:23\n")
        self.assertEqual(render.render_group("A_PORTS", groups["A_PORTS"]), "[20:21,502]")
        self.assertEqual(render.render_group("B_PORTS", groups["B_PORTS"]), "21:23")

    def test_community_keeps_its_spelling(self):
        groups = load("C_RE: [0123, yes, 12:34, 1e3]\n")
        self.assertEqual(render.render_group("C_RE", groups["C_RE"]), "0123|yes|12\\x3a34|1e3")

    def test_group_defined_twice_is_refused(self):
        with self.assertRaises(SystemExit):
            load("A: [192.0.2.1]\nA: [192.0.2.2]\n")

    def test_empty_groups_are_refused(self):
        for text in ("A:\n", "A: []\n", "A: ['']\n", "A_PORTS:\n", "A_RE:\n", "A_RE: ['']\n"):
            (name, value), = load(text).items()
            with self.assertRaises(SystemExit, msg=text):
                render.render_group(name, value)


class RenderTests(unittest.TestCase):
    def test_ports_refused(self):
        for bad in ("0", "65536", "23:21", "http", "80,443", "!80"):
            with self.assertRaises(SystemExit, msg=bad):
                render.render_ports("A_PORTS", [bad])

    def test_addresses(self):
        good = ["192.0.2.1", "192.0.2.0/24", "192.0.2.9/24", "2001:db8::/32", "$HOME_NET", "$DNP3_SERVER"]
        self.assertEqual(render.render_address("A", good), "[" + ",".join(good) + "]")
        for bad in ("192.0.2", "::::", "192.0.2.1/99", "host", "$home", "any", "192.0.2.1]"):
            with self.assertRaises(SystemExit, msg=bad):
                render.render_address("A", [bad])

    def test_community_cannot_break_out_of_the_rule(self):
        for text in ('a;b', 'q"x', "a/b", "a\nb", "a|b", "a\\b", "p.q", "x)", "caf\u00e9"):
            out = render.render_regex("C_RE", [text])
            self.assertRegex(out, r"\A(?:[A-Za-z0-9_-]|\\x[0-9a-f]{2})+\Z")
            self.assertTrue(re.fullmatch(out.encode(), text.encode("utf-8")), (text, out))


if __name__ == "__main__":
    unittest.main()
