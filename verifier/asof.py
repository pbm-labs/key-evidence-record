"""Recompute an asOf answer from the records in a bundle.

The rules are the ones in spec.md: asOf answer, Conflicts, and Profiles.
A stored answer is compared with this result. The stored file is not trusted.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone


def parse_time(value):
    text = value.replace("Z", "+00:00")
    if "." in text:
        head, rest = text.split(".", 1)
        frac = ""
        tz = ""
        for index, char in enumerate(rest):
            if char.isdigit():
                frac += char
            else:
                tz = rest[index:]
                break
        text = head + "." + (frac + "000000")[:6] + tz
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def utc_z(moment):
    moment = moment.astimezone(timezone.utc)
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if moment.microsecond:
        frac = ("%06d" % moment.microsecond).rstrip("0")
        text += "." + frac
    return text + "Z"


def duration_seconds(text):
    if not text or not str(text).startswith("PT"):
        return None
    rest = text[2:]
    hours = minutes = seconds = 0
    if "H" in rest:
        hours, rest = rest.split("H", 1)
        hours = int(hours)
    if "M" in rest:
        minutes, rest = rest.split("M", 1)
        minutes = int(minutes)
    if rest.endswith("S"):
        seconds = int(float(rest[:-1] or 0))
    elif rest:
        return None
    return hours * 3600 + minutes * 60 + seconds


def format_duration(seconds):
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    text = "PT"
    if hours:
        text += "%dH" % hours
    if minutes:
        text += "%dM" % minutes
    if secs or text == "PT":
        text += "%dS" % secs
    return text


def existed(record, as_of):
    return parse_time(record["payload"]["recordedAt"]) <= as_of


def record_id(name):
    return name.split("-", 1)[0]


def location_of(record, prefix):
    return prefix + record_id(record["path"].name)


def citation(record, prefix):
    return {"recordHash": record["hash"], "location": location_of(record, prefix)}


def by_hash_location(items):
    return sorted(items, key=lambda item: (item["recordHash"], item.get("location") or ""))


def tolerance_of(watch):
    if "tolerance" in watch:
        return watch["tolerance"]
    interval = duration_seconds(watch["declaredInterval"])
    return format_duration(interval // 10)


def watch_for(source, watches, observations):
    hashes = []
    for item in observations:
        digest = item["payload"].get("watchDeclarationHash")
        if digest and digest not in hashes:
            hashes.append(digest)
    for digest in reversed(hashes):
        declaration = watches.get(digest)
        if declaration and declaration.get("sourceUri") == source:
            return declaration
    chosen = None
    for declaration in watches.values():
        if declaration.get("sourceUri") == source:
            chosen = declaration
    return chosen


def source_observations(observations, source):
    items = [item for item in observations if item["payload"].get("sourceUri") == source]
    items.sort(key=lambda item: parse_time(item["payload"]["fetchedAt"]))
    return items


def gaps_for(source_obs, as_of, as_of_text):
    gaps = []
    index = 0
    while index < len(source_obs):
        payload = source_obs[index]["payload"]
        if payload.get("status") != "unavailable":
            index += 1
            continue
        start = payload["fetchedAt"]
        look = index + 1
        end_text = None
        end_moment = None
        while look < len(source_obs):
            nxt = source_obs[look]["payload"]
            if nxt.get("status") != "unavailable":
                end_text = nxt["fetchedAt"]
                end_moment = parse_time(end_text)
                break
            look += 1
        if end_text is None:
            end_moment = as_of
            end_text = utc_z(as_of) if as_of_text.endswith("Z") else as_of_text
            if parse_time(start) < end_moment:
                gaps.append([start, end_text])
            break
        if parse_time(start) < end_moment:
            gaps.append([start, end_text])
        index = look
    gaps.sort(key=lambda item: parse_time(item[0]))
    return gaps


def missed_for(watch, source_obs, as_of, as_of_text):
    if watch is None:
        return []
    interval = duration_seconds(watch["declaredInterval"])
    tolerance = duration_seconds(tolerance_of(watch))
    if interval is None or tolerance is None:
        return []
    ended = parse_time(watch["endedAt"]) if watch.get("endedAt") else None
    due = parse_time(watch["startedAt"])
    observations = list(source_obs)
    index = 0
    missed = []
    guard = 0
    while guard < 100000:
        guard += 1
        limit = due + timedelta(seconds=tolerance)
        if not (limit < as_of and (ended is None or limit < ended)):
            break
        found = None
        while index < len(observations) and parse_time(observations[index]["payload"]["fetchedAt"]) <= limit:
            found = observations[index]
            index += 1
        if found is not None:
            due = parse_time(found["payload"]["fetchedAt"]) + timedelta(seconds=interval)
            continue
        end_text, end_moment = miss_end(observations, index, as_of, as_of_text, ended, watch)
        if limit < end_moment:
            missed.append([utc_z(limit), end_text])
        due = due + timedelta(seconds=interval)
    merged = []
    for start, end in missed:
        if merged and parse_time(start) <= parse_time(merged[-1][1]):
            if parse_time(end) > parse_time(merged[-1][1]):
                merged[-1][1] = end
        else:
            merged.append([start, end])
    merged.sort(key=lambda item: parse_time(item[0]))
    return merged


def miss_end(observations, index, as_of, as_of_text, ended, watch):
    next_obs = observations[index] if index < len(observations) else None
    next_moment = parse_time(next_obs["payload"]["fetchedAt"]) if next_obs else None
    if ended is not None and ended <= as_of and (next_moment is None or next_moment > ended):
        return watch["endedAt"], ended
    if next_obs is not None and next_moment <= as_of:
        return next_obs["payload"]["fetchedAt"], next_moment
    return (utc_z(as_of) if as_of_text.endswith("Z") else as_of_text), as_of


def covering_anchors(record, records, checkpoints):
    index = None
    for position, item in enumerate(records):
        if item["hash"] == record["hash"]:
            index = position + 1
            break
    if index is None:
        return []
    ordered = sorted(checkpoints, key=lambda item: item["size"])
    for checkpoint in ordered:
        if checkpoint["size"] >= index:
            anchors = [
                {"type": item["type"], "anchoredAt": item["anchoredAt"]}
                for item in checkpoint.get("anchors") or []
            ]
            anchors.sort(key=lambda item: (item["anchoredAt"], item["type"]))
            return anchors
    return []


def recompute(records, watches, checkpoints, profile, as_of_text, decision_class, prefix, subject, profile_hash=None):
    as_of = parse_time(as_of_text)
    present = [item for item in records if existed(item, as_of)]
    observations = [item for item in present if item["payload"].get("type") == "observation"]
    rotations = [item for item in present if item["payload"].get("type") == "rotation"]
    losses = [item for item in records if item["payload"].get("type") == "loss-declaration"]

    pairs_keys = []
    for item in observations:
        payload = item["payload"]
        if payload.get("status") == "unavailable" or not payload.get("keyFingerprint"):
            continue
        key = (payload["sourceUri"], payload["keyFingerprint"])
        if key not in pairs_keys:
            pairs_keys.append(key)
    pairs_keys.sort()

    by_source = {}
    for item in observations:
        by_source.setdefault(item["payload"]["sourceUri"], []).append(item)
    for source in by_source:
        by_source[source].sort(key=lambda item: parse_time(item["payload"]["fetchedAt"]))

    pairs = []
    for source, fingerprint in pairs_keys:
        source_obs = by_source.get(source, [])
        pair_obs = [
            item for item in source_obs
            if item["payload"].get("keyFingerprint") == fingerprint
            and item["payload"].get("status") in ("present", "absent")
        ]
        presents = [item for item in pair_obs if item["payload"]["status"] == "present"]
        observed = presents[0]["payload"]["fetchedAt"] if presents else None
        last = presents[-1]["payload"]["fetchedAt"] if presents else None
        first_absent = None
        first_absent_record = None
        if last is not None:
            for item in pair_obs:
                if item["payload"]["status"] == "absent" and parse_time(item["payload"]["fetchedAt"]) > parse_time(last):
                    first_absent = item["payload"]["fetchedAt"]
                    first_absent_record = item
                    break
        watch = watch_for(source, watches, source_obs)
        cited = []
        if presents:
            cited.append(presents[0])
            if presents[-1]["hash"] != presents[0]["hash"]:
                cited.append(presents[-1])
        if first_absent_record is not None:
            cited.append(first_absent_record)
        seen = set()
        citations = []
        for item in cited:
            if item["hash"] not in seen:
                seen.add(item["hash"])
                citations.append(citation(item, prefix))

        pair_rotations = []
        predecessors = set()
        for item in rotations:
            if item["payload"].get("successorKey") == fingerprint:
                pair_rotations.append({
                    "recordHash": item["hash"],
                    "location": location_of(item, prefix),
                    "mode": item["payload"]["mode"],
                    "proofChecked": item["payload"]["proofChecked"],
                })
                if item["payload"].get("predecessorKey"):
                    predecessors.add(item["payload"]["predecessorKey"])

        conflicts = []
        if observed is not None and last is not None:
            for item in pair_obs:
                if item["payload"]["status"] != "absent":
                    continue
                fetched = parse_time(item["payload"]["fetchedAt"])
                if parse_time(observed) <= fetched <= parse_time(last):
                    conflicts.append({
                        "recordHash": item["hash"],
                        "location": location_of(item, prefix),
                        "type": "observation",
                        "keyFingerprint": fingerprint,
                        "fetchedAt": item["payload"]["fetchedAt"],
                    })
        for item in rotations:
            payload = item["payload"]
            if payload.get("predecessorKey") in predecessors and payload.get("successorKey") != fingerprint:
                conflicts.append({
                    "recordHash": item["hash"],
                    "location": location_of(item, prefix),
                    "type": "rotation",
                    "mode": payload["mode"],
                    "successorKey": payload["successorKey"],
                })

        loss_now = []
        loss_later = []
        for item in losses:
            payload = item["payload"]
            if payload.get("keyFingerprint") != fingerprint:
                continue
            entry = {
                "recordHash": item["hash"],
                "location": location_of(item, prefix),
                "claimedEffectiveFrom": payload["claimedEffectiveFrom"],
                "recordedAt": payload["recordedAt"],
            }
            if payload.get("fetchedAt"):
                entry["fetchedAt"] = payload["fetchedAt"]
            if payload.get("corrects"):
                entry["corrects"] = payload["corrects"]
            if parse_time(payload["recordedAt"]) <= as_of:
                loss_now.append(entry)
            elif parse_time(payload["claimedEffectiveFrom"]) <= as_of:
                loss_later.append(entry)
        loss_now.sort(key=lambda item: (parse_time(item["recordedAt"]), item["recordHash"]))
        loss_later.sort(key=lambda item: (parse_time(item["recordedAt"]), item["recordHash"]))

        cited_hashes = [item["recordHash"] for item in citations]
        for item in pair_rotations + conflicts + loss_now + loss_later:
            cited_hashes.append(item["recordHash"])
        latest = None
        for item in records:
            if item["hash"] in cited_hashes:
                if latest is None or parse_time(item["payload"]["recordedAt"]) > parse_time(latest["payload"]["recordedAt"]):
                    latest = item
                elif (
                    parse_time(item["payload"]["recordedAt"]) == parse_time(latest["payload"]["recordedAt"])
                    and item["hash"] > latest["hash"]
                ):
                    latest = item
        anchors = covering_anchors(latest, records, checkpoints) if latest else []

        pair = {
            "sourceUri": source,
            "keyFingerprint": fingerprint,
            "observedSince": observed,
            "lastConfirmedBefore": last,
            "firstAbsentAfter": first_absent,
            "gaps": gaps_for(source_obs, as_of, as_of_text),
            "missedChecks": missed_for(watch, source_obs, as_of, as_of_text),
            "rotations": by_hash_location(pair_rotations),
            "anchors": anchors,
            "conflicts": by_hash_location(conflicts),
            "lossDeclarations": loss_now,
            "lossDeclaredLater": loss_later,
            "citations": by_hash_location(citations),
        }
        if watch is not None:
            pair["declaredInterval"] = watch["declaredInterval"]
            pair["tolerance"] = tolerance_of(watch)
        pairs.append(pair)

    answer = {
        "subject": subject,
        "asOf": as_of_text,
        "pairs": pairs,
    }
    if profile is None:
        return answer

    klass = None
    for item in profile.get("decisionClasses") or []:
        if item["name"] == decision_class:
            klass = item
    evaluation_pairs = []
    accepted = (profile.get("axes") or {}).get("authorization", {}).get("acceptedModes") or []
    min_anchors = ((profile.get("axes") or {}).get("time") or {}).get("minAnchors") or 0
    for pair in pairs:
        modes = [rotation["mode"] for rotation in pair["rotations"]]
        authorization = "none"
        for mode in accepted:
            if mode in modes:
                authorization = mode
                break
        if min_anchors:
            time_grade = "anchored" if len(pair["anchors"]) >= min_anchors else "none"
        else:
            time_grade = "anchored" if pair["anchors"] else "none"
        age = None
        if pair["lastConfirmedBefore"]:
            delta = (as_of - parse_time(pair["lastConfirmedBefore"])).total_seconds()
            age = format_duration(int(delta))
        grade = {
            "sourceUri": pair["sourceUri"],
            "keyFingerprint": pair["keyFingerprint"],
            "authorization": authorization,
            "time": time_grade,
            "observationAge": age,
            "maxAgeInForce": klass["maxObservationAge"] if klass else None,
            "observationAtDecision": "not-required",
        }
        if klass and klass.get("requireObservationAtDecision"):
            window = duration_seconds(klass["decisionWindow"])
            grade["decisionWindowInForce"] = klass["decisionWindow"]
            grade["observationAtDecision"] = "not-met"
            start = as_of - timedelta(seconds=window)
            matched = None
            for item in observations:
                payload = item["payload"]
                if payload.get("sourceUri") != pair["sourceUri"]:
                    continue
                if payload.get("keyFingerprint") != pair["keyFingerprint"]:
                    continue
                if payload.get("status") not in ("present", "absent"):
                    continue
                fetched = parse_time(payload["fetchedAt"])
                if start <= fetched <= as_of:
                    if matched is None or fetched > parse_time(matched["payload"]["fetchedAt"]):
                        matched = item
                    elif fetched == parse_time(matched["payload"]["fetchedAt"]) and item["hash"] > matched["hash"]:
                        matched = item
            if matched is not None:
                grade["observationAtDecision"] = "met"
                grade["observationAtDecisionRecord"] = citation(matched, prefix)
        evaluation_pairs.append(grade)

    answer["evaluation"] = {
        "profile": profile["name"],
        "profileVersion": profile["profileVersion"],
        "profileHash": profile_hash,
        "decisionClass": decision_class,
        "pairs": evaluation_pairs,
    }
    return answer


def differences(expected, actual, path=""):
    found = []
    if type(expected) != type(actual) and not (
        isinstance(expected, (int, float)) and isinstance(actual, (int, float))
    ):
        found.append("%s: expected %r, recomputed %r" % (path or "/", expected, actual))
        return found
    if isinstance(expected, dict):
        keys = set(expected) | set(actual)
        for key in sorted(keys):
            if key not in expected:
                found.append("%s/%s: unexpected %r" % (path, key, actual[key]))
            elif key not in actual:
                found.append("%s/%s: missing, expected %r" % (path, key, expected[key]))
            else:
                found.extend(differences(expected[key], actual[key], path + "/" + key))
        return found
    if isinstance(expected, list):
        if len(expected) != len(actual):
            found.append("%s: expected %d items, recomputed %d" % (path or "/", len(expected), len(actual)))
        for index, (left, right) in enumerate(zip(expected, actual)):
            found.extend(differences(left, right, "%s/%d" % (path, index)))
        return found
    if expected != actual:
        found.append("%s: expected %r, recomputed %r" % (path or "/", expected, actual))
    return found
