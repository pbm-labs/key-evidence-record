#!/usr/bin/env python3
"""One-shot local watch for the Auctaine sign-in audit profile.

Starts the example identity provider, takes a few reads, replaces the key,
takes a few more, and writes a bundle the verifier can check. For a watch
that stays running and resumes the same chain, use witness/watch.py.

  python3 witness/observe.py
  python3 verifier/verify.py examples/witness-local
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from idp import serve, rotate
from runtime import DEFAULT_OUT, PRIVATE, Watch


def build(out, reads_before, reads_after, pause):
    server = serve()
    watch = Watch(out)
    try:
        watch.fresh()
        for index in range(reads_before):
            watch.observe_once()
            if index + 1 < reads_before:
                time.sleep(pause)
        watch.checkpoint()
        rotate()
        for index in range(reads_after):
            watch.observe_once()
            if index + 1 < reads_after:
                time.sleep(pause)
        watch.checkpoint()
        return Path(out)
    finally:
        server.shutdown()


def main(argv):
    parser = argparse.ArgumentParser(description="Watch a local example identity provider and write a Level 1 bundle.")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--reads-before", type=int, default=3)
    parser.add_argument("--reads-after", type=int, default=2)
    parser.add_argument("--pause", type=float, default=1)
    args = parser.parse_args(argv[1:])
    out = build(Path(args.out), args.reads_before, args.reads_after, args.pause)
    print(out)
    print("private keys:", PRIVATE)
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main(sys.argv))
