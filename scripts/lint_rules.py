#!/usr/bin/env python3
"""Static checks for the rule templates. Standard library only, no Suricata needed.

    python scripts/lint_rules.py                 # lint every rules/*.rules.in and the
                                                 # generated lookups/suricata/*.rules
    python scripts/lint_rules.py path/one.in     # lint chosen files

Checks, per rule file:
  * every rule line has sid, rev, msg and classtype
  * no sid is used twice in one file, or across the files given in one run
  * sid is inside 1001000 to 1001999, and is not one of the retired sids
  * no sid in the templates is also used by the generated identification rules
  * no literal IPv4 address outside the three documentation ranges
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and the limited broadcast address
    255.255.255.255, which names no host; groups come from {{PLACEHOLDERS}}

Every text file in the repo that ships (rules, scripts, tests, README, YAML, workflow) is also
checked for em and en dashes.

Exit status: 0 clean, 1 findings, 2 usage error.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SID_MIN, SID_MAX = 1001000, 1001999
# Removed on purpose and never reused; the comment in rules/ot-attacks.rules.in says why.
RETIRED_SIDS = (1001060, 1001061)
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                              "255.255.255.255/32")]
REQUIRED = ("sid", "rev", "msg", "classtype")
ACTIONS = ("alert", "drop", "reject", "pass", "config")
# Built from code points so this file does not contain the characters it forbids.
BAD_DASHES = {chr(0x2014): "em dash", chr(0x2013): "en dash"}
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DASH_GLOBS = ("rules/*", "scripts/*.py", "tests/*.py", "*.md", "*.yaml", ".github/workflows/*.yml")


def option(body: str, name: str) -> str | None:
    """Value of a rule option such as sid or classtype, or None when absent.

    Options sit inside the outer parentheses and end with ';'. A quoted msg can contain ';'
    only when escaped, so a plain scan for 'name:' at an option boundary is enough here.
    """
    m = re.search(r'(?:^|[;(\s])' + re.escape(name) + r'\s*:\s*("(?:[^"\\]|\\.)*"|[^;]*);', body)
    return m.group(1).strip() if m else None


def parse_rules(text: str) -> list[dict]:
    """Rule lines of one file as dicts: line number, sid, rev, msg, classtype, raw text."""
    rules = []
    for no, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.split(None, 1)[0] not in ACTIONS:
            rules.append({"line": no, "raw": s, "bad": True})
            continue
        body = s[s.find("("):] if "(" in s else ""
        sid, rev = option(body, "sid"), option(body, "rev")
        rules.append({
            "line": no,
            "raw": s,
            "sid": int(sid) if sid and sid.isdigit() else None,
            "rev": int(rev) if rev and rev.isdigit() else None,
            "msg": option(body, "msg"),
            "classtype": option(body, "classtype"),
        })
    return rules


def bad_addresses(text: str) -> list[tuple[int, str]]:
    found = []
    for no, line in enumerate(text.splitlines(), 1):
        for m in IPV4.finditer(line):
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue    # 300.1.1.1 and the like are not addresses
            if not any(ip in net for net in DOC_NETS):
                found.append((no, m.group(0)))
    return found


def lint_rule_text(text: str, name: str = "<text>") -> list[str]:
    problems = []
    seen: dict[int, int] = {}
    for r in parse_rules(text):
        where = f"{name}:{r['line']}"
        if r.get("bad"):
            problems.append(f"{where}: not a rule line (does not start with an action)")
            continue
        for key in REQUIRED:
            if r[key] is None:
                problems.append(f"{where}: missing {key}")
        sid = r["sid"]
        if sid is not None:
            if not SID_MIN <= sid <= SID_MAX:
                problems.append(f"{where}: sid {sid} outside {SID_MIN} to {SID_MAX}")
            if sid in RETIRED_SIDS:
                problems.append(f"{where}: sid {sid} is retired and must stay unused")
            if sid in seen:
                problems.append(f"{where}: duplicate sid {sid} (first on line {seen[sid]})")
            else:
                seen[sid] = r["line"]
    for no, addr in bad_addresses(text):
        problems.append(f"{name}:{no}: literal IPv4 address {addr} (use a group or a documentation range)")
    return problems


def lint_dashes(text: str, name: str) -> list[str]:
    problems = []
    for no, line in enumerate(text.splitlines(), 1):
        for ch, label in BAD_DASHES.items():
            if ch in line:
                problems.append(f"{name}:{no}: {label}")
    return problems


def repo_files(patterns, root: Path = ROOT) -> list[Path]:
    out = []
    for pat in patterns:
        out += [p for p in sorted(root.glob(pat)) if p.is_file()]
    return out


def lint_files(rule_files: list[Path], dash_files: list[Path], root: Path = ROOT) -> list[str]:
    problems: list[str] = []
    sids: dict[int, str] = {}
    for p in rule_files:
        text = p.read_text(encoding="utf-8")
        rel = p.relative_to(root).as_posix() if p.is_relative_to(root) else str(p)
        problems += lint_rule_text(text, rel)
        for r in parse_rules(text):
            sid = r.get("sid")
            if sid is None:
                continue
            if sid in sids and sids[sid] != rel:
                problems.append(f"{rel}:{r['line']}: sid {sid} is also used in {sids[sid]}")
            sids.setdefault(sid, rel)
    for p in dash_files:
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = p.relative_to(root).as_posix() if p.is_relative_to(root) else str(p)
        problems += lint_dashes(text, rel)
    return problems


def main(argv: list[str]) -> int:
    if argv:
        rule_files = [Path(a) for a in argv]
        missing = [str(p) for p in rule_files if not p.is_file()]
        if missing:
            print("[err] not a file: " + ", ".join(missing), file=sys.stderr)
            return 2
        dash_files = rule_files
    else:
        rule_files = sorted((ROOT / "rules").glob("*.rules.in"))
        rule_files += sorted((ROOT / "lookups" / "suricata").glob("*.rules"))
        dash_files = repo_files(DASH_GLOBS)
        if not rule_files:
            print("[err] no rules/*.rules.in found", file=sys.stderr)
            return 2
    problems = lint_files(rule_files, dash_files)
    for p in problems:
        print(p)
    n_rules = sum(len([r for r in parse_rules(f.read_text(encoding="utf-8")) if not r.get("bad")]) for f in rule_files)
    if problems:
        print(f"[fail] {len(problems)} problem(s) in {len(rule_files)} rule file(s), {n_rules} rules")
        return 1
    print(f"[ok] {n_rules} rules in {len(rule_files)} file(s), {len(dash_files)} file(s) checked for dashes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
