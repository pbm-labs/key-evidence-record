#!/usr/bin/env python3
"""Publish a snapshot of the running watches to the static site.

Citation locations are rewritten to https://ker.pbm-labs.com. The signed
records stay as they are. Test keys only. Production citations wait for v1.

  python3 witness/publish.py
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SITE = REPO / "site"
PUBLIC = "https://ker.pbm-labs.com"

WATCHES = (
    {
        "name": "google",
        "bundle": REPO / "examples" / "witness-public",
        "from_prefix": "http://127.0.0.1:8770/records/",
        "to_prefix": PUBLIC + "/records/",
        "site_dir": SITE / "records",
        "answer_dir": SITE,
    },
    {
        "name": "did",
        "bundle": REPO / "examples" / "witness-did",
        "from_prefix": "http://127.0.0.1:8770/w/did/records/",
        "to_prefix": PUBLIC + "/did/records/",
        "site_dir": SITE / "did" / "records",
        "answer_dir": SITE / "did",
    },
)


def rewrite(value, old, new):
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, list):
        return [rewrite(item, old, new) for item in value]
    if isinstance(value, dict):
        return {key: rewrite(item, old, new) for key, item in value.items()}
    return value


def publish_watch(spec):
    bundle = spec["bundle"]
    records = bundle / "records"
    if not records.is_dir():
        return None
    site_dir = spec["site_dir"]
    if site_dir.exists():
        shutil.rmtree(site_dir)
    site_dir.mkdir(parents=True)
    count = 0
    latest = None
    subject = None
    source = None
    for path in sorted(records.glob("*.cose")):
        number = path.name.split("-", 1)[0]
        (site_dir / number).write_bytes(path.read_bytes())
        payload = path.with_suffix(".payload.json")
        if payload.exists():
            (site_dir / (number + ".json")).write_bytes(payload.read_bytes())
            data = json.loads(payload.read_text())
            latest = data.get("recordedAt") or latest
            subject = data.get("subject") or subject
        count += 1
    watch_path = bundle / "watch" / "idp.payload.json"
    if watch_path.exists():
        watch = json.loads(watch_path.read_text())
        subject = watch.get("subject") or subject
        source = watch.get("sourceUri")
    answer_dir = spec["answer_dir"]
    answer_dir.mkdir(parents=True, exist_ok=True)
    for name in (
        "asof-high-consequence.json",
        "asof-routine.json",
        "decision-high-consequence.json",
        "decision-routine.json",
    ):
        src = bundle / name
        if not src.exists():
            continue
        data = json.loads(src.read_text())
        data = rewrite(data, spec["from_prefix"], spec["to_prefix"])
        (answer_dir / name).write_text(json.dumps(data, indent=2) + "\n")
    return {
        "name": spec["name"],
        "subject": subject,
        "sourceUri": source,
        "records": count,
        "latestRecordedAt": latest,
        "prefix": spec["to_prefix"],
        "asOf": (
            PUBLIC + "/asof-high-consequence.json"
            if spec["name"] == "google"
            else PUBLIC + "/did/asof-high-consequence.json"
        ),
    }


def main():
    published = []
    for spec in WATCHES:
        item = publish_watch(spec)
        if item:
            published.append(item)
            print(item["name"], item["records"], item["prefix"])
    snapshot = {
        "_note": "Published snapshot of the draft watches. Test keys only. Production citations wait for v1.",
        "host": PUBLIC,
        "watches": published,
    }
    (SITE / "snapshot.json").write_text(json.dumps(snapshot, indent=2) + "\n")
    return 0 if published else 1


if __name__ == "__main__":
    sys.exit(main())
