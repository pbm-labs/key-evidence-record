#!/usr/bin/env python3
"""Publish a snapshot of the running watches to the static site.

Citation locations are rewritten to https://ker.pbm-labs.com. The signed
records stay as they are. Level 2 receipts are published beside them.
Test keys only. Production citations wait for v1.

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
        "level2_dir": SITE / "level2",
        "bundle_dir": SITE / "bundle",
        "bundle_zip": SITE / "bundle.zip",
        "answer_dir": SITE,
        "answer_base": PUBLIC,
    },
    {
        "name": "did",
        "bundle": REPO / "examples" / "witness-did",
        "from_prefix": "http://127.0.0.1:8770/w/did/records/",
        "to_prefix": PUBLIC + "/did/records/",
        "site_dir": SITE / "did" / "records",
        "level2_dir": SITE / "did" / "level2",
        "bundle_dir": SITE / "did" / "bundle",
        "bundle_zip": SITE / "did" / "bundle.zip",
        "answer_dir": SITE / "did",
        "answer_base": PUBLIC + "/did",
    },
    {
        "name": "directory",
        "bundle": REPO / "examples" / "witness-directory",
        "from_prefix": "http://127.0.0.1:8770/w/directory/records/",
        "to_prefix": PUBLIC + "/directory/records/",
        "site_dir": SITE / "directory" / "records",
        "level2_dir": SITE / "directory" / "level2",
        "bundle_dir": SITE / "directory" / "bundle",
        "bundle_zip": SITE / "directory" / "bundle.zip",
        "answer_dir": SITE / "directory",
        "answer_base": PUBLIC + "/directory",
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
    level2_dir = spec["level2_dir"]
    if level2_dir.exists():
        shutil.rmtree(level2_dir)
    receipts = 0
    level2 = bundle / "level2"
    if level2.is_dir():
        level2_dir.mkdir(parents=True)
        for path in sorted(level2.glob("*-with-receipt.cose")):
            number = path.name.split("-", 1)[0]
            (level2_dir / number).write_bytes(path.read_bytes())
            receipts += 1
        checkpoint = level2 / "checkpoint.cose"
        if checkpoint.exists():
            (level2_dir / "checkpoint").write_bytes(checkpoint.read_bytes())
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
    bundle_dir = spec["bundle_dir"]
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    shutil.copytree(
        bundle, bundle_dir,
        ignore=shutil.ignore_patterns(".DS_Store"),
    )
    zip_path = spec["bundle_zip"]
    if zip_path.exists():
        zip_path.unlink()
    shutil.make_archive(str(zip_path.with_suffix("")), "zip", bundle_dir)
    return {
        "name": spec["name"],
        "subject": subject,
        "sourceUri": source,
        "records": count,
        "receipts": receipts,
        "latestRecordedAt": latest,
        "prefix": spec["to_prefix"],
        "level2Prefix": spec["to_prefix"].replace("/records/", "/level2/"),
        "asOf": spec["answer_base"] + "/asof-high-consequence.json",
        "bundle": spec["answer_base"] + "/bundle/",
        "bundleZip": spec["answer_base"] + "/bundle.zip",
    }


def main():
    published = []
    for spec in WATCHES:
        item = publish_watch(spec)
        if item:
            published.append(item)
            print(item["name"], item["records"], item["receipts"], item["prefix"])
    snapshot = {
        "_note": "Published snapshot of the draft watches. Test keys only. Production citations wait for v1.",
        "host": PUBLIC,
        "watches": published,
    }
    (SITE / "snapshot.json").write_text(json.dumps(snapshot, indent=2) + "\n")
    return 0 if published else 1


if __name__ == "__main__":
    sys.exit(main())
