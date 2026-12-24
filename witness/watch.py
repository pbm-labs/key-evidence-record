#!/usr/bin/env python3
"""Keep a local Level 1 watch running.

Reads the example identity provider on the declared cadence, appends signed
Observations to the same chain, and anchors a new checkpoint after each
cycle. A later start resumes the bundle already on disk.

  python3 witness/watch.py
  python3 witness/watch.py --cycles 3 --every 2
  python3 witness/watch.py --rotate
  python3 verifier/verify.py examples/witness-local

Test keys only. Ctrl-C writes a final checkpoint and stops.
"""

from __future__ import annotations

import argparse
import signal
import sys
import time
from pathlib import Path

from idp import serve, rotate
from runtime import DEFAULT_OUT, Watch

STOP = False


def request_stop(signum, frame):
    global STOP
    STOP = True


def run(out, cycles, every, fresh, do_rotate):
    server = serve()
    watch = Watch(out)
    try:
        if fresh or not (Path(out) / "watch" / "idp.cose").exists():
            watch.fresh()
        else:
            watch.resume()
        if do_rotate:
            rotate()
            print("provider key replaced")
        done = 0
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)
        while not STOP:
            watch.observe_once()
            watch.checkpoint()
            done += 1
            print("cycle %d, records %d, checkpoints %d" % (
                done, len(watch.records), watch.checkpoint_index,
            ))
            if cycles and done >= cycles:
                break
            deadline = time.time() + every
            while not STOP and time.time() < deadline:
                time.sleep(0.2)
        if STOP:
            watch.checkpoint()
            print("stopped, records %d" % len(watch.records))
        print(out)
        return 0
    finally:
        server.shutdown()


def main(argv):
    parser = argparse.ArgumentParser(description="Keep watching the local example identity provider.")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--cycles", type=int, default=0, help="Stop after this many cycles. 0 means keep running.")
    parser.add_argument("--every", type=float, default=60, help="Seconds between reads. The declaration stays PT1M.")
    parser.add_argument("--fresh", action="store_true", help="Start a new chain, replacing the local bundle.")
    parser.add_argument("--rotate", action="store_true", help="Replace the provider key before the next reads.")
    args = parser.parse_args(argv[1:])
    return run(Path(args.out), args.cycles, args.every, args.fresh, args.rotate)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main(sys.argv))
