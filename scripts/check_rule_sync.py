#!/usr/bin/env python3
"""Compare this repo's rule template with another copy of it. Standard library only.

    python scripts/check_rule_sync.py PATH_TO_OTHER_COPY
    python scripts/check_rule_sync.py OTHER --reference rules/ot-attacks.rules.in

Compares sid and rev. A sid the other copy lacks, a sid only the other copy has, and a rev
that differs are all drift. Exit status: 0 in sync, 1 drift, 2 usage error.

Options for copies that are allowed to differ on purpose:
  --ignore SID         skip this sid on both sides (repeatable)
  --allow-extra        sids that only the other copy has are not drift (private additions)
  --strict-text        also fail when the rule text differs at the same sid and rev
  --strip-msg-prefix P remove P from the start of each msg before comparing text, for a copy
                       that labels its messages (for example "LAB ")

Updating a copy on disk does not update a running sensor: reload the sensor afterwards.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lint_rules import ROOT, parse_rules  # noqa: E402

DEFAULT_REFERENCE = ROOT / "rules" / "ot-attacks.rules.in"


def load(path: Path, strip_prefix: str = "") -> dict[int, tuple[int | None, str]]:
    rules = {}
    for r in parse_rules(path.read_text(encoding="utf-8")):
        if r.get("bad") or r["sid"] is None:
            continue
        text = r["raw"]
        if strip_prefix:
            text = text.replace('msg:"' + strip_prefix, 'msg:"', 1)
        rules[r["sid"]] = (r["rev"], re.sub(r"\s+", " ", text))
    return rules


def compare(ref: dict, other: dict, ignore=(), allow_extra=False, strict_text=False) -> list[str]:
    ignore = set(ignore)
    drift = []
    for sid in sorted(set(ref) | set(other)):
        if sid in ignore:
            continue
        if sid not in other:
            drift.append(f"sid {sid}: missing from the other copy (reference rev {ref[sid][0]})")
        elif sid not in ref:
            if not allow_extra:
                drift.append(f"sid {sid}: only in the other copy (rev {other[sid][0]})")
        elif ref[sid][0] != other[sid][0]:
            drift.append(f"sid {sid}: rev {ref[sid][0]} in the reference, rev {other[sid][0]} in the other copy")
        elif strict_text and ref[sid][1] != other[sid][1]:
            drift.append(f"sid {sid}: same rev {ref[sid][0]} but the rule text differs")
    return drift


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("other", type=Path, help="the other copy of the rule file")
    ap.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    ap.add_argument("--ignore", type=int, action="append", default=[])
    ap.add_argument("--allow-extra", action="store_true")
    ap.add_argument("--strict-text", action="store_true")
    ap.add_argument("--strip-msg-prefix", default="")
    args = ap.parse_args(argv)
    for p in (args.reference, args.other):
        if not p.is_file():
            print(f"[err] not a file: {p}", file=sys.stderr)
            return 2
    ref = load(args.reference)
    other = load(args.other, args.strip_msg_prefix)
    drift = compare(ref, other, args.ignore, args.allow_extra, args.strict_text)
    for line in drift:
        print(line)
    if drift:
        print(f"[drift] {len(drift)} difference(s): {args.other} vs {args.reference}")
        return 1
    print(f"[ok] in sync: {len(ref)} rules in the reference, {len(other)} in the other copy")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
