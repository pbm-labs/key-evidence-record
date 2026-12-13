#!/usr/bin/env python3
"""Reference check for the one profile rule JSON Schema cannot express.

Decision class names are unique within a profile. This script checks that
rule and nothing else. A profile it rejects can still pass the profile schema.
"""

import json
import sys


def main(argv):
    if len(argv) != 2:
        print("usage: check-class-names.py <profile.json>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        profile = json.load(fh)
    classes = profile.get("decisionClasses") or []
    seen = {}
    duplicates = []
    for index, item in enumerate(classes):
        name = item.get("name") if isinstance(item, dict) else None
        if name in seen:
            duplicates.append((name, seen[name], index))
        else:
            seen[name] = index
    if duplicates:
        for name, first, again in duplicates:
            print(
                f"duplicate decision class name {name!r} "
                f"at decisionClasses {first} and {again}"
            )
        return 1
    print(f"ok: {len(classes)} decision class name(s), all unique")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
