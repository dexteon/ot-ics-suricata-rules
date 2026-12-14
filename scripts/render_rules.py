#!/usr/bin/env python3
"""Render rules/ot-attacks.rules.in into a loadable Suricata rule file.

Reads a groups file (YAML) that names the hosts which legitimately speak each protocol,
substitutes every {{PLACEHOLDER}}, and writes the result. With --test it then runs
`suricata -T` so a broken rule is caught before it reaches a sensor.

Usage:
    python scripts/render_rules.py --groups groups.yaml --out rules/ot-attacks.rules
    python scripts/render_rules.py --groups groups.yaml --out /tmp/ot.rules --test
    python scripts/render_rules.py --groups groups.yaml --out /tmp/ot.rules \
        --test --suricata "C:/Program Files/Suricata/suricata.exe"
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

# Keep suricata -T from opening a console window when this runs unattended on Windows.
NOWIN = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}

TEMPLATE = Path(__file__).resolve().parent.parent / "rules" / "ot-attacks.rules.in"

# Groups whose value is a list of addresses, rendered as a Suricata address group.
ADDRESS_GROUPS = (
    "MODBUS_CLIENTS",
    "MODBUS_WRITERS",
    "DNP3_MASTERS",
    "SNMP_MANAGERS",
    "BACNET_CLIENTS",
    "WEB_LOGIN_CLIENTS",
    "WEB_LOGIN_SERVERS",
    "RESET_SOURCES_EXCLUDED",
    "HIGH_SESSION_SOURCES",
)
# Groups whose value is a list of strings, rendered as a regex alternation.
REGEX_GROUPS = ("SNMP_COMMUNITIES_RE",)


def render_address(name: str, value) -> str:
    if isinstance(value, str):
        value = [value]
    if not value:
        raise SystemExit(
            f"[err] group {name} is empty. A negated empty group matches everything, "
            "which would alert on all traffic. Give it at least one address."
        )
    items = [str(v).strip() for v in value]
    for item in items:
        if not re.fullmatch(r"[0-9a-fA-F:./]+|\$[A-Z_]+", item):
            raise SystemExit(f"[err] group {name}: {item!r} is not an address, CIDR or $VAR")
    if len(items) == 1:
        return items[0]
    return "[" + ",".join(items) + "]"


def render_regex(name: str, value) -> str:
    if isinstance(value, str):
        value = [value]
    if not value:
        raise SystemExit(f"[err] group {name} is empty")
    return "|".join(re.escape(str(v)) for v in value)


def main() -> int:
    ap = argparse.ArgumentParser(description="Render the OT/ICS rule template")
    ap.add_argument("--groups", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--template", type=Path, default=TEMPLATE)
    ap.add_argument("--test", action="store_true", help="validate with suricata -T")
    ap.add_argument("--suricata", default=None, help="path to the suricata binary")
    args = ap.parse_args()

    with open(args.groups, "r", encoding="utf-8") as fh:
        groups = yaml.safe_load(fh) or {}

    text = args.template.read_text(encoding="utf-8")

    for name in ADDRESS_GROUPS:
        if name not in groups:
            raise SystemExit(f"[err] {args.groups} is missing group {name}")
        marker = "{{" + name + "}}"
        if marker not in text:
            raise SystemExit(f"[err] {args.template} has no {marker} to substitute")
        text = text.replace(marker, render_address(name, groups[name]))
    for name in REGEX_GROUPS:
        if name not in groups:
            raise SystemExit(f"[err] {args.groups} is missing group {name}")
        marker = "{{" + name + "}}"
        if marker not in text:
            raise SystemExit(f"[err] {args.template} has no {marker} to substitute")
        text = text.replace(marker, render_regex(name, groups[name]))

    # Digits matter here: a bare [A-Z_]+ would not match {{DNP3_MASTERS}} and would pass
    # an unresolved placeholder straight through to the sensor.
    left = re.findall(r"\{\{[A-Z0-9_]+\}\}", text)
    if left:
        raise SystemExit(f"[err] placeholders still unresolved: {sorted(set(left))}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    rule_count = len([ln for ln in text.splitlines() if ln.startswith("alert ")])
    print(f"[done] {rule_count} rules written to {args.out}")

    if not args.test:
        return 0

    binary = args.suricata or shutil.which("suricata")
    if not binary:
        print("[warn] suricata not found on PATH, skipping -T. Pass --suricata PATH.",
              file=sys.stderr)
        return 0

    # -T needs HOME_NET and the OT parsers, so pass them the same way a sensor would.
    with tempfile.TemporaryDirectory() as tmp:
        # -v so the run prints "N rules successfully loaded, M rules failed". Without it a
        # passing test says nothing about how many rules actually made it in.
        cmd = [
            binary, "-T", "-v", "-S", str(args.out), "-l", tmp,
            "--set", "app-layer.protocols.modbus.enabled=yes",
            "--set", "app-layer.protocols.modbus.detection-ports.dp=502",
            "--set", "app-layer.protocols.dnp3.enabled=yes",
            "--set", "app-layer.protocols.dnp3.detection-ports.dp=20000",
            "--set", "app-layer.protocols.snmp.enabled=yes",
        ]
        print("[test] " + " ".join(cmd))
        proc = subprocess.run(cmd, capture_output=True, text=True, **NOWIN)
        out = (proc.stdout + proc.stderr).strip()
        print(out[-4000:] if out else "(no output)")
        if proc.returncode != 0:
            print(f"[fail] suricata -T exited {proc.returncode}", file=sys.stderr)
            return proc.returncode
        print("[ok] suricata -T passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
