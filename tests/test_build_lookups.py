#!/usr/bin/env python3
"""Unit tests for scripts/build_fingerprint_lookups.py. They need PyYAML, not Suricata:

    python -m unittest discover -s tests -p "test_*.py" -v
"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_fingerprint_lookups as build  # noqa: E402

FAMILY = {"id": "acme_box", "vendor": "Acme", "family": "Box", "device_class": "hmi",
          "confidence": 0.5, "tcp_ports": [80], "http_server": ["Acme Web"], "bacnet_vendor_id": 300}
CATALOG = {"families": [FAMILY], "device_classes": {"hmi": {"tcp_ports": [80]}},
           "bacnet_udp_ports": [47808]}


def catalog(**changes) -> dict:
    cat = copy.deepcopy(CATALOG)
    cat["families"][0].update(changes)
    return cat


class CatalogTests(unittest.TestCase):
    def refused(self, cat):
        with self.assertRaises(SystemExit):
            build.check_catalog(cat)

    def test_good_catalog(self):
        build.check_catalog(catalog())
        build.check_catalog(build.load_catalog())

    def test_names_that_would_end_a_rule_option(self):
        self.refused(catalog(id="acme; sid:1"))
        self.refused(catalog(id="acme\nbox"))
        self.refused(catalog(device_class="hmi, x"))
        cat = catalog()
        cat["device_classes"]["a: b"] = {}
        self.refused(cat)

    def test_text_with_a_line_break(self):
        self.refused(catalog(vendor="Acme\nalert ip any any -> any any (sid:1;)"))
        self.refused(catalog(family=""))
        self.refused(catalog(http_server=["Acme\r\nWeb"]))
        self.refused(catalog(http_server=[""]))

    def test_numbers_out_of_range(self):
        for bad in (65536, -1, "36", True):
            self.refused(catalog(bacnet_vendor_id=bad))
        self.refused(catalog(snmp_enterprise=2**32))
        self.refused(catalog(tcp_ports=[0]))

    def test_duplicate_family(self):
        cat = catalog()
        cat["families"].append(copy.deepcopy(FAMILY))
        self.refused(cat)


class SidTests(unittest.TestCase):
    def test_existing_sid_never_moves_and_new_key_takes_a_free_one(self):
        out = build.assign_sids(["a", "b", "c"], {"b": 1001200, "gone": 1001201})
        self.assertEqual(out, {"b": 1001200, "gone": 1001201, "a": 1001202, "c": 1001203})

    def test_collision_or_foreign_sid_in_the_map(self):
        for bad in ({"a": 1001200, "b": 1001200}, {"a": 1001050}, {"a": "1001200"}):
            with self.assertRaises(SystemExit, msg=str(bad)):
                build.assign_sids(["a"], bad)


class OutputTests(unittest.TestCase):
    def test_same_catalog_same_output(self):
        cat = build.load_catalog()
        first = build.render_all(cat, build.load_sidmap())
        self.assertEqual(first, build.render_all(build.load_catalog(), build.load_sidmap()))

    def test_awkward_banner_is_one_rule_with_the_right_bytes(self):
        cat = catalog(http_server=['A"b;c|d\\e:f'], vendor='Ac"me; Inc')
        build.check_catalog(cat)
        cat["families"][0].setdefault("udp_ports", [])
        text = build.build_suricata(cat, {})["ot-fingerprints.rules"]
        rules = [ln for ln in text.splitlines() if ln.startswith("alert http")]
        self.assertEqual(len(rules), 1)
        self.assertIn('content:"A|22|b|3b|c|7c|d|5c|e|3a|f"', rules[0])
        self.assertIn('msg:"OT fingerprint: Ac\\"me\\; Inc Box (Server header)"', rules[0])


if __name__ == "__main__":
    unittest.main()
