#!/usr/bin/env python3
"""Keep a Level 1 watch running.

Reads an identity provider on the declared cadence, appends signed
Observations to the same chain, and anchors a new checkpoint after each
cycle. A later start resumes the bundle already on disk.

  python3 witness/watch.py
  python3 witness/watch.py --cycles 3 --every 2
  python3 witness/watch.py --rotate
  python3 witness/watch.py --issuer https://accounts.google.com --cycles 2
  python3 verifier/verify.py examples/witness-local
  python3 verifier/verify.py examples/witness-public

Test keys only. Ctrl-C writes a final checkpoint and stops.
"""

from __future__ import annotations

import argparse
import signal
import sys
import time
from pathlib import Path

from idp import serve, rotate, ISSUER
from runtime import (
    DEFAULT_OUT, DID_OUT, DID_WEB, DIRECTORY, DIRECTORY_OUT, PREFIX,
    PUBLIC_DID_ORIGIN, PUBLIC_DIRECTORY_ORIGIN, PUBLIC_OUT,
    Watch, is_local_issuer,
)

STOP = False


def request_stop(signum, frame):
    global STOP
    STOP = True


def run(out, cycles, every, fresh, do_rotate, issuer, prefix, adapter):
    local = is_local_issuer(issuer)
    if do_rotate and not local:
        raise SystemExit("--rotate is only for the local example identity provider")
    server = serve() if local else None
    watch = Watch(out, issuer, prefix, adapter)
    try:
        watch_path = Path(out) / "watch" / "idp.cose"
        if fresh or not watch_path.exists():
            watch.fresh()
        else:
            watch.resume()
            expected = issuer.rstrip("/")
            current = watch.issuer.rstrip("/")
            if current != expected and watch.subject.rstrip("/") != expected and not (
                local and watch.local
            ):
                raise SystemExit(
                    "bundle subject is %s, not %s" % (watch.subject, issuer)
                )
        print("watching", watch.subject, "at", watch.source)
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
        if server is not None:
            server.shutdown()


def main(argv):
    parser = argparse.ArgumentParser(description="Keep watching an identity provider.")
    parser.add_argument("--out", default=None)
    parser.add_argument("--issuer", default=None, help="Issuer to watch. Omit for the local example identity provider.")
    parser.add_argument("--cycles", type=int, default=0, help="Stop after this many cycles. 0 means keep running.")
    parser.add_argument("--every", type=float, default=60, help="Seconds between reads. The declaration stays PT1M.")
    parser.add_argument("--fresh", action="store_true", help="Start a new chain, replacing the bundle.")
    parser.add_argument("--rotate", action="store_true", help="Replace the local provider key before the next reads.")
    parser.add_argument("--prefix", default=PREFIX, help="Citation location prefix. Default: the local read-only store.")
    parser.add_argument(
        "--adapter",
        default="auctaine-oidc-keys",
        choices=("auctaine-oidc-keys", "did-web", "http-message-signatures-directory"),
    )
    args = parser.parse_args(argv[1:])
    adapter = args.adapter
    if args.issuer:
        issuer = args.issuer.rstrip("/")
    elif adapter == DID_WEB:
        issuer = PUBLIC_DID_ORIGIN
    elif adapter == DIRECTORY:
        issuer = PUBLIC_DIRECTORY_ORIGIN
    else:
        issuer = ISSUER
    if args.out:
        out = Path(args.out)
    elif adapter == DID_WEB:
        out = DID_OUT if not is_local_issuer(issuer) else DEFAULT_OUT.parent / "witness-did-local"
    elif adapter == DIRECTORY:
        out = DIRECTORY_OUT
    elif is_local_issuer(issuer):
        out = DEFAULT_OUT
    else:
        out = PUBLIC_OUT
    return run(out, args.cycles, args.every, args.fresh, args.rotate, issuer, args.prefix, adapter)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main(sys.argv))
