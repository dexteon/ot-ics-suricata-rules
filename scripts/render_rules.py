#!/usr/bin/env python3
"""Render a rule template into a loadable Suricata rule file.

Reads a groups file (YAML) that names hosts and ports for your site, substitutes every
{{PLACEHOLDER}} the template uses, and writes the result. With --test it then runs
`suricata -T` so a broken rule is caught before it reaches a sensor.

The template decides which groups are needed: every {{NAME}} in it must be in the groups
file, and groups the template does not use are ignored. One groups.yaml can therefore serve
both templates. The kind of a group comes from its name: a name ending in _RE is a list of
strings rendered as a regex alternation, a name ending in _PORTS is a list of ports, and
anything else is a list of addresses.

Usage:
    python scripts/render_rules.py --groups groups.yaml --out rules/ot-attacks.rules
    python scripts/render_rules.py --groups groups.yaml --out /tmp/ot.rules --test
    python scripts/render_rules.py --groups groups.yaml --out /tmp/ot.rules \
        --test --suricata "C:/Program Files/Suricata/suricata.exe"
    python scripts/render_rules.py --groups groups.yaml \
        --template rules/ot-device-anchored.rules.in --out rules/ot-device-anchored.rules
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

# Digits matter here: a bare [A-Z_]+ would not match {{DNP3_MASTERS}} and would pass an
# unresolved placeholder straight through to the sensor.
PLACEHOLDER = re.compile(r"\{\{([A-Z0-9_]+)\}\}")


def render_ports(name: str, value) -> str:
    if isinstance(value, (int, str)):
        value = [value]
    if not value:
        raise SystemExit(
            f"[err] group {name} is empty. A negated empty port group matches every port, "
            "which would alert on all traffic. Give it at least one port."
        )
    items = []
    for item in value:
        text = str(item).strip()
        # A single port or a low:high range.
        if not re.fullmatch(r"\d{1,5}(:\d{1,5})?", text):
            raise SystemExit(f"[err] group {name}: {item!r} is not a port or a port range")
        if any(not 0 < int(part) < 65536 for part in text.split(":")):
            raise SystemExit(f"[err] group {name}: {item!r} is outside 1 to 65535")
        items.append(text)
    if len(items) == 1:
        return items[0]
    return "[" + ",".join(items) + "]"


def render_group(name: str, value) -> str:
    if name.endswith("_RE"):
        return render_regex(name, value)
    if name.endswith("_PORTS"):
        return render_ports(name, value)
    return render_address(name, value)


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

    needed = sorted(set(PLACEHOLDER.findall(text)))
    if not needed:
        raise SystemExit(f"[err] {args.template} has no placeholders; is it a template?")
    missing = [name for name in needed if name not in groups]
    if missing:
        raise SystemExit(f"[err] {args.groups} is missing group(s): {', '.join(missing)}")
    for name in needed:
        text = text.replace("{{" + name + "}}", render_group(name, groups[name]))

    left = PLACEHOLDER.findall(text)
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
