"""JSONL input and reporting for checksum inspections."""

import json
from itertools import islice

from crc_probe import ProbeRecord, rank_probes, split_probe_groups


def _probe_bytes(text):
    if not isinstance(text, str):
        raise ValueError("Expected hex bytes or ?? for each unknown byte")
    if "?" not in text:
        return bytes.fromhex(text)
    data = []
    for chunk in text.split():
        if len(chunk) % 2:
            raise ValueError("Each probe byte needs two hex digits or ??")
        for i in range(0, len(chunk), 2):
            token = chunk[i:i + 2]
            if token == "??":
                data.append(None)
            else:
                data.extend(bytes.fromhex(token))
    return tuple(data)


def read_probes(path):
    records = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict) or not isinstance(row.get("views", {}), dict):
                    raise ValueError("Expected an object with a record and optional named views")
                views = {name: None if value is None else _probe_bytes(value)
                         for name, value in row.get("views", {}).items()}
                records.append(ProbeRecord(_probe_bytes(row["record"]), views))
            except (ValueError, KeyError) as error:
                raise ValueError(f"Invalid probe in {path} on line {line_number} ({error})") from error
    return records


def _ids(indices):
    return [i + 1 for i in sorted(indices)]


def _query_report(query, count):
    unknown = query.unknown_reasons
    worst = query.worst_case
    return {
        "row": query.record_index + 1, "offset": query.offset, "width": query.width,
        "buckets": [{"hex": wire.hex(), "candidates": _ids(ids)} for wire, ids in query.partitions.items()],
        "unknown": _ids(unknown),
        "unknown_reasons": {str(i + 1): reason for i, reason in unknown.items()},
        "worst_remaining": worst, "guaranteed_eliminated": count - worst,
    }


def _apply_reveals(queries, count, reveals):
    by_site = {(q.record_index + 1, q.offset): q for q in queries}
    active = set(range(count))
    answered = set()
    known = {}
    observations = []
    reason = ""
    for raw_row, raw_offset, raw_hex in reveals:
        try:
            row, offset = int(raw_row), int(raw_offset)
            wire = bytes.fromhex(raw_hex)
        except ValueError as error:
            raise ValueError("A reveal requires a decimal row, a decimal offset and hex bytes in file order") from error
        site = row, offset
        query = by_site.get(site)
        if query is None:
            raise ValueError(f"No fitted candidate has an in-bounds field at probe {row}, byte offset {offset}")
        if len(wire) != query.width // 8:
            raise ValueError(f"Probe {row} at byte offset {offset} requires {query.width // 8} bytes in file order")
        for pos, byte in enumerate(wire, offset):
            if known.setdefault((row, pos), byte) != byte:
                active.clear()
                reason = f"The supplied observations disagree at probe {row}, byte offset {pos}."
        active.intersection_update(query.survivors(wire))
        if not active and not reason:
            reason = f"No surviving candidate agrees with the observation at probe {row}, byte offset {offset}."
        answered.add(site)
        observations.append({"row": row, "offset": offset, "hex": wire.hex(), "survivors": _ids(active)})
    return active, answered, observations, reason


def build_probe_report(matches, labelled_groups, probes, reveals, *, full_ranking=True):
    first = rank_probes(matches, probes)
    active, answered, observations, reason = _apply_reveals(first.queries, len(matches), reveals)
    groups = [[i for i in group if i in active] for group in labelled_groups]
    groups = split_probe_groups(matches, probes, [group for group in groups if group])
    ranking = first if len(active) == len(matches) else rank_probes(matches, probes, active=sorted(active))
    available = (q for q in ranking.queries if (q.record_index + 1, q.offset) not in answered)
    # The text report displays only the first ranked inspection. A large pool can
    # have many alternative locations, each with its own list of unknowns.
    queries = [_query_report(q, len(active)) for q in (available if full_ranking else islice(available, 1))]
    recommended = next((q for q in queries if q["guaranteed_eliminated"] > 0), None)

    if reason:
        status = "inconsistent"
    elif not active:
        status, reason = "no_matches", "No candidate matched the labelled training and validation records."
    elif len(groups) == 1:
        status, reason = "resolved", "One group survives on the supplied evidence. The payload checksum can be emitted."
    elif recommended:
        status, reason = "inspect", "The recommended inspection guarantees the largest reduction in the worst case."
    else:
        status, reason = "need_more_evidence", "No remaining inspection in this pool guarantees elimination."

    candidates = [
        {"id": i, "offset": layout.offset, "byte_order": layout.byte_order, "coverage": layout.coverage,
         "width": model.width, "description": layout.describe(), "crc_forms": model.crc_forms(),
         "initial": model.initial, "byte_offset": model.offset}
        for i, (layout, model) in enumerate(matches, 1)
    ]
    return {
        "status": status, "reason": reason, "candidates": candidates, "survivors": _ids(active),
        "labelled_groups": [_ids(group) for group in labelled_groups], "groups": [_ids(group) for group in groups],
        "observations": observations, "inspection_count": len(answered), "queries": queries, "recommended": recommended,
        "skipped": [{"row": item.record_index + 1, "reason": item.reason} for item in ranking.skipped],
        "can_emit_c": len(groups) == 1,
    }


def print_probe_report(report):
    print(f"The evidence retains {len(report['survivors'])} of {len(report['candidates'])} candidate descriptions.")
    for candidate in report["candidates"]:
        if candidate["id"] in report["survivors"]:
            print(f"[{candidate['id']}] {candidate['description']} {candidate['crc_forms']}")
    for observation in report["observations"]:
        print(f"Observed {observation['hex']} at probe {observation['row']}, byte offset {observation['offset']}. "
              f"Survivors {observation['survivors']}.")
    print(report["reason"])
    query = report["recommended"]
    if query:
        row, offset = query["row"], query["offset"]
        print(f"Inspect {query['width'] // 8} bytes at probe {row}, byte offset {offset}, in file order. "
              f"The worst case retains {query['worst_remaining']} of {len(report['survivors'])} descriptions.")
        for bucket in query["buckets"]:
            print(f"  {bucket['hex']} predicted by {bucket['candidates']}")
        if query["unknown"]:
            print(f"  {query['unknown']} remain possible for every value.")
        print(f"Supply those bytes with --reveal {row} {offset} HEX.")
    elif report["status"] == "need_more_evidence":
        if report["queries"]:
            first = report["queries"][0]
            print(f"Probe {first['row']} at byte offset {first['offset']} gives "
                  f"{len(first['buckets'])} distinct predicted values.")
            for candidate, reason in first["unknown_reasons"].items():
                print(f"  Candidate {candidate} is unresolved because {reason}.")
        elif report["skipped"]:
            skipped = report["skipped"][0]
            print(f"Probe {skipped['row']} was skipped. {skipped['reason']}")
        print("Supply additional probe records or independently known payload views.")
