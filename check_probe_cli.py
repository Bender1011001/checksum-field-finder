"""Replay masked CRC probe selection through the standalone finder CLI."""

from binascii import crc_hqx
from collections import Counter
from ctypes import CDLL, c_char_p, c_size_t, c_uint64
from fractions import Fraction
from io import BytesIO
from itertools import combinations
import json
import os
from pathlib import Path
from random import Random
import shutil
from struct import unpack_from
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


HERE = Path(__file__).resolve().parent
FINDER = HERE / "find_record_crc.py"
CRC32_C = HERE / "evidence" / "recovered_record_crc.c"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def row(data, views):
    return {"record": data.hex(), "views": {name: value.hex() for name, value in views.items()}}


def write_rows(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="ascii")


class Finder:
    """Own the three public JSONL inputs. Only the test driver holds answers."""

    def __init__(self, folder, training, validation, width, head, tail=0, inline=-1):
        self.folder = folder
        train, valid = folder / "train.jsonl", folder / "valid.jsonl"
        write_rows(train, training)
        write_rows(valid, validation)
        self.pool = folder / "probes.jsonl"
        self.command = [sys.executable, str(FINDER), str(train), str(valid),
                        "--width", str(width), "--head", str(head), "--tail", str(tail),
                        "--inline-start-max", str(inline), "--probes", str(self.pool), "--json"]

    def run(self, pool, observations=(), *, emit=None, status=0):
        write_rows(self.pool, pool)
        command = self.command.copy()
        for number, offset, wire in observations:
            command.extend(["--reveal", str(number), str(offset), wire])
        if emit is not None:
            command.extend(["--emit-c", str(emit)])
        result = subprocess.run(command, cwd=self.folder, capture_output=True, text=True, timeout=60)
        require(result.returncode == status,
                f"Expected finder exit {status}, received {result.returncode}. "
                f"stderr={result.stderr[-1200:]!r}, stdout={result.stdout[-1200:]!r}")
        return json.loads(result.stdout)


def wire_buckets(query):
    return {bucket["hex"]: set(bucket["candidates"]) for bucket in query["buckets"]}


def search_queries(report):
    return {(query["row"], query["offset"]): query for query in report["queries"]}


def select(report):
    query = report["recommended"]
    return None if query is None else (query["row"], query["offset"])


def inspect_field(record, offset, size):
    return record["record"][2 * offset:2 * (offset + size)]


def cover_field(record, offset, size, replacement="??"):
    raw = record["record"]
    return {**record, "record": raw[:2 * offset] + replacement * size + raw[2 * (offset + size):]}


def zip_entries(seed, methods):
    """Make a fresh single-member archive per row and frame its central-directory entry."""
    rng = Random(seed)
    rows = []
    for i, method in enumerate(methods):
        name = f"split-{seed}/{i}.bin"
        payload = rng.randbytes(18 + i % 7)
        out = BytesIO()
        with ZipFile(out, "w") as writer:
            writer.writestr(ZipInfo(name), payload, compress_type=method)
        archive = out.getvalue()
        # One local record, one central-directory entry, then a 22-byte EOCD without a comment.
        end = len(archive) - 22
        directory = unpack_from("<I", archive, end + 16)[0]
        name_size, extra_size = unpack_from("<HH", archive, 26)
        start = 30 + name_size + extra_size
        require(archive[:4] == b"PK\x03\x04" and archive[directory:directory + 4] == b"PK\x01\x02"
                and archive[end:end + 4] == b"PK\x05\x06", "Unexpected ZIP record framing")
        rows.append(row(archive[directory:end], {"member": payload, "stored_bytes": archive[start:directory]}))
    return rows


def compiled_crc_values(source, payloads, folder):
    compiler = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        return None
    library = folder / ("record.dll" if os.name == "nt" else "record.so")
    command = [compiler, "-std=c99", "-Wall", "-Wextra", "-Werror", "-shared"]
    if os.name != "nt":
        command.append("-fPIC")
    subprocess.run([*command, str(source), "-o", str(library)], check=True)
    # The child unloads the DLL before this process releases its temporary directory on Windows.
    output = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--read-library", str(library)],
                            input=json.dumps(payloads), text=True, capture_output=True, check=True)
    return json.loads(output.stdout)


def check_zip(folder):
    training = zip_entries(101, [ZIP_STORED] * 36)
    validation = zip_entries(202, [ZIP_STORED] * 16)
    records = zip_entries(303, [ZIP_STORED] * 5 + [ZIP_DEFLATED] * 2)
    offset, size = 16, 4
    pool = [cover_field(r, offset, size) for r in records]
    finder = Finder(folder, training, validation, 32, 20)
    initial = finder.run(pool)
    ids = {c["coverage"]: c["id"] for c in initial["candidates"]}
    require(set(ids) == {"member", "stored_bytes"} and len(initial["candidates"]) == 2,
            f"Unexpected ZIP layouts {initial['candidates']}")
    require(len(initial["labelled_groups"]) == 1 and len(initial["groups"]) == 2
            and set(initial["survivors"]) == set(ids.values()),
            "Store-only observations must keep both layouts")
    require(select(initial) == (6, offset), f"Wrong ZIP recommendation {initial['recommended']}")
    require(initial["recommended"]["width"] == 32 and initial["recommended"]["worst_remaining"] == 1,
            "The recommended ZIP checksum should resolve the two-way ambiguity")

    number, position = select(initial)
    selected = (number, position, inspect_field(records[number - 1], position, size))
    emitted = folder / "learned.c"
    emitted.write_bytes(b"preserve before resolving")
    finder.run(pool, emit=emitted, status=2)
    require(emitted.read_bytes() == b"preserve before resolving", "Known divergent ZIP views must block emission")
    final = finder.run(pool, [selected], emit=emitted)
    require(final["survivors"] == [ids["member"]] and select(final) is None,
            "The selected ZIP field should identify only the uncompressed member")
    require(len(final["observations"]) == 1 and final["observations"][0]["survivors"] == final["survivors"],
            "One inspected ZIP field should be recorded")
    require(emitted.read_text(encoding="ascii").split() == CRC32_C.read_text(encoding="ascii").split(),
            "The emitted C differs from the verified PNG/ZIP payload routine")

    # Arrival order gets only the current prefix. Its stopping rule uses survivor count alone.
    arrival = []
    counts = []
    for number in range(1, len(pool) + 1):
        arrival.append((number, offset, inspect_field(records[number - 1], offset, size)))
        replay = finder.run(pool[:number], arrival)
        counts.append(len(replay["survivors"]))
        if len(replay["survivors"]) == 1:
            break
    require(counts == [2, 2, 2, 2, 2, 1] and replay["survivors"] == final["survivors"],
            f"Arrival-order ZIP history {counts}")

    # Retrospective random-order comparator, separate from either policy's decisions.
    decisive = [q for q in initial["queries"] if q["worst_remaining"] == 1]
    first_disagreement = min(decisive, key=lambda q: q["row"])
    require(not first_disagreement["unknown"] and first_disagreement["row"] == selected[0],
            "The first ZIP disagreement should resolve the same two candidates in one inspection")
    for q in decisive:
        actual = inspect_field(records[q["row"] - 1], q["offset"], size)
        require(wire_buckets(q).get(actual) == {ids["member"]}, "A decisive row selected a different rule")
    n, k = len(pool), len(decisive)
    costs = [min(places) for places in combinations(range(1, n + 1), k)]
    mean = Fraction(sum(costs), len(costs))
    require(k == 2 and mean == Fraction(n + 1, k + 1) == Fraction(8, 3)
            and (min(costs), max(costs)) == (1, 6), "Unexpected mean or range over random input orders")

    # The independent split is first generated after both inspection policies have stopped.
    heldout = zip_entries(404, [ZIP_DEFLATED] * 41)
    require(all(r["views"]["member"] != r["views"]["stored_bytes"] for r in heldout),
            "The holdout needs genuinely deflated members")
    masked = [cover_field(r, offset, size) for r in heldout]
    evaluation = finder.run(masked)
    fields = [inspect_field(r, offset, size) for r in heldout]
    hits = Counter()
    for number, query in enumerate(evaluation["queries"], 1):
        require(query["row"] == number and query["offset"] == offset and not query["unknown"],
                "Expected two fully known competing ZIP predictions for each holdout")
        for candidate in wire_buckets(query).get(fields[number - 1], ()):
            hits[candidate] += 1
    require(len(evaluation["queries"]) == len(heldout) and hits == {ids["member"]: len(heldout)},
            f"Wire predictions on new ZIP archives {dict(hits)}")
    payloads = [r["views"]["member"] for r in heldout]
    compiled = compiled_crc_values(emitted, payloads, folder)
    if compiled is not None:
        require(compiled == [int.from_bytes(bytes.fromhex(wire), "little") for wire in fields],
                "Compiled C disagreed with a held-out ZIP field")
    c_result = ("Compiled C matched 41/41." if compiled is not None
                else "Generated C matched the verified source. No C compiler was available.")
    print(f"ZIP used 36 stored training entries, 16 stored validation entries and 7 masked probes. "
          f"Row 6 at byte 16 (wire {selected[2]}) resolved the rules in 1 inspection. Arrival order needed {len(arrival)}. "
          "Skipping unanimous predictions in arrival order also needed 1.")
    print(f"Of {n} ZIP probes, {k} distinguished the rules. Random order averaged {mean} inspections "
          f"over {len(costs)} equally likely placements, with a best of {min(costs)} and a worst of {max(costs)}.")
    print(f"Across {len(heldout)} fresh deflated archives, the uncompressed member matched {hits[ids['member']]}/41 "
          f"and the stored bytes matched {hits[ids['stored_bytes']]}/41. {c_result}")


def crc16(payload):
    return (crc_hqx(payload, 0x1d0f) ^ 0xa234).to_bytes(2, "little")


def synthetic_rows(seed, count, names):
    rng = Random(seed)
    rows = []
    for i in range(count):
        data = rng.randbytes(8 + i % 4)
        rows.append(row(crc16(data), dict.fromkeys(names, data)))
    return rows


def check_minimax(folder):
    names = "abcd"
    finder = Finder(folder, synthetic_rows(17, 40, names), synthetic_rows(18, 14, names), 16, 2)
    left, right = b"common input", b"different input"
    lo, hi = crc16(left).hex(), crc16(right).hex()
    require(lo != hi and lo != crc16(left)[::-1].hex(), "Wire-byte-order control needs distinct values")

    def proposal(pattern):
        return row(b"\x11\x22", {name: (left, right)[group] for name, group in zip(names, pattern)})

    pool = [proposal((0, 0, 0, 0)), proposal((0, 1, 1, 1)), proposal((0, 0, 1, 1)),
            proposal((0, 1, 0, 1))]
    initial = finder.run(pool)
    ids = {c["coverage"]: c["id"] for c in initial["candidates"]}
    require(set(ids) == set(names) and len(initial["candidates"]) == 4 and len(initial["labelled_groups"]) == 1,
            "Expected four observation-equivalent raw layouts")
    require(all(c["byte_order"] == "little" for c in initial["candidates"]), "Expected little-endian fields")
    queries = search_queries(initial)
    require(select(initial) == (3, 0) and queries[2, 0]["worst_remaining"] == 3
            and queries[3, 0]["worst_remaining"] == queries[4, 0]["worst_remaining"] == 2,
            "The 2+2 splits should tie ahead of the 1+3 split")
    require(wire_buckets(queries[3, 0]) == {lo: {ids["a"], ids["b"]}, hi: {ids["c"], ids["d"]}},
            "Predicted buckets must encode actual little-endian field bytes")
    for replacement in ("00", "e7", "??"):
        variant = [cover_field(r, 0, 2, replacement) for r in pool]
        require(finder.run(variant) == initial, "Candidate field contents changed blind ranking")
    first = (3, 0, lo)
    after = finder.run(pool, [first])
    require(set(after["survivors"]) == {ids["a"], ids["b"]} and select(after) == (2, 0),
            "Narrowing must keep both raw aliases and re-rank the remaining pool")
    answer = finder.run(pool, [first, (2, 0, hi)])
    require(select(answer) is None and answer["survivors"] == [ids["b"]],
            "Follow-up selected the wrong raw description")
    require([o["survivors"] for o in answer["observations"]] == [after["survivors"], answer["survivors"]],
            "Observation history must retain the survivors after each reveal")

    bad_wire = next(n.to_bytes(2, "big").hex() for n in range(3) if n.to_bytes(2, "big").hex() not in (lo, hi))
    contradiction = finder.run(pool, [(3, 0, bad_wire)], status=2)
    require(contradiction["survivors"] == [] and select(contradiction) is None, "Contradiction remained viable")
    same_views = finder.run(pool[:1], emit=folder / "alias.c")
    require(select(same_views) is None and len(same_views["groups"]) == 1 and len(same_views["survivors"]) == 4,
            "Agreeing raw aliases should allow one payload routine and give no separating query")
    print("Four CRC-16 layout descriptions produced two equal minimax splits with explicit little-endian bytes. "
          "Two observations resolved the chosen branch. Changed and hidden checksum bytes gave identical reports.")


def check_missing_and_offsets(folder):
    names = "ab"
    train, valid = synthetic_rows(31, 40, names), synthetic_rows(32, 14, names)
    finder = Finder(folder, train, valid, 16, 2, tail=2)
    x, y = b"position control A", b"position control B"
    lo, hi = crc16(x).hex(), crc16(y).hex()
    pool = [row(bytes(4), {"a": x, "b": y}), row(b"\x9f", {"a": x, "b": y})]
    initial = finder.run(pool)
    ids = {(c["offset"], c["coverage"]): c["id"] for c in initial["candidates"]}
    require(len(ids) == 4 and len(initial["labelled_groups"]) == 1, "Start/end aliases should coincide on fit records")
    queries = search_queries(initial)
    require(set(queries) == {(1, 0), (1, 2)} and select(initial) == (1, 0), "Bad position or short-record handling")
    q = queries[1, 0]
    require(wire_buckets(q) == {lo: {ids[0, "a"]}, hi: {ids[0, "b"]}}
            and set(q["unknown"]) == {ids[-2, "a"], ids[-2, "b"]} and q["worst_remaining"] == 3,
            "A read at the start cannot eliminate a candidate at the end")
    wrong = next(n.to_bytes(2, "big").hex() for n in range(3) if n.to_bytes(2, "big").hex() not in (lo, hi))
    after = finder.run(pool, [(1, 0, wrong)])
    require(set(after["survivors"]) == {ids[-2, "a"], ids[-2, "b"]} and select(after) == (1, 2),
            "Only candidates making a wrong prediction at the inspected position should be removed")
    require(finder.run(pool, [(1, 0, wrong), (1, 2, hi)])["survivors"] == [ids[-2, "b"]],
            "Resolved negative offset did not lead to the expected survivor")

    finder = Finder(folder, train, valid, 16, 2)
    ids = {c["coverage"]: c["id"] for c in finder.run(pool)["candidates"]}
    for views in ({"a": x.hex()}, {"a": x.hex(), "b": None}, {"a": x.hex(), "b": "c0??"}):
        partial = [{"record": "????", "views": views}]
        initial = finder.run(partial)
        require(select(initial) is None, "One prediction and one unknown guarantee no elimination")
        after = finder.run(partial, [(1, 0, wrong)])
        require(after["survivors"] == [ids["b"]], "An unavailable view must survive a conflicting observation")
    print("A read at byte 0 retained both end-relative layouts. A later read at byte 2 selected one. "
          "Short records and omitted, null and partially masked views were handled.")


def check_collision(folder):
    train = synthetic_rows(51, 40, "ab")
    valid = synthetic_rows(52, 14, "ab")
    left, right = b"sample-02885", b"sample-08660"
    require(left != right and crc16(left) == crc16(right), "Expected an independent CRC-16 collision")
    collision = row(crc16(left), {"a": left, "b": right})
    finder = Finder(folder, train, [*valid, collision], 16, 2)
    pool = [cover_field(collision, 0, 2)]
    report = finder.run(pool)
    require(len(report["groups"]) == len(report["survivors"]) == 2 and select(report) is None,
            "Different payloads with colliding wire predictions must remain distinct")
    output = folder / "existing.c"
    output.write_bytes(b"existing output")
    finder.run(pool, emit=output, status=2)
    require(output.read_bytes() == b"existing output", "Ambiguous emission changed the existing file")
    print("Two different payloads with colliding CRCs gave one wire prediction. Ambiguous emission preserved the file.")


def check_byte_orders(folder):
    def symmetric_records(seed, count):
        rng = Random(seed)
        result = []
        while len(result) < count:
            payload = rng.randbytes(8 + len(result) % 4)
            value = crc16(payload)
            if value[0] == value[1]:
                result.append(row(value, {"body": payload}))
        return result

    # Every training and validation field reads identically in both byte orders.
    finder = Finder(folder, symmetric_records(71, 40), symmetric_records(72, 14), 16, 2)
    data = b"new asymmetric checksum"
    little, big = crc16(data).hex(), crc16(data)[::-1].hex()
    pool = [cover_field(row(crc16(data), {"body": data}), 0, 2)]
    report = finder.run(pool)
    ids = {c["byte_order"]: c["id"] for c in report["candidates"]}
    require(little != big and len(report["survivors"]) == 2 and select(report) == (1, 0),
            "Fresh nonsymmetric bytes should separate the two field byte orders")
    require(wire_buckets(report["recommended"]) == {little: {ids["little"]}, big: {ids["big"]}},
            "Numeric checksum equality must still split different wire encodings")
    for order, wire in (("little", little), ("big", big)):
        require(finder.run(pool, [(1, 0, wire)])["survivors"] == [ids[order]], "Wrong byte-order survivor")
    print(f"Two field byte orders predicted the same CRC value and distinct wire bytes {little} and {big}.")


def check_cross_field_mask(folder):
    def records(seed, count):
        rng = Random(seed)
        result = []
        for i in range(count):
            external = rng.randbytes(7 + i % 3)
            body = rng.randbytes(12 + i % 4)
            prefix = crc16(external) + body
            result.append(row(prefix + crc16(prefix), {"external": external}))
        return result

    train, valid = records(61, 40), records(62, 14)
    finder = Finder(folder, train, valid, 16, 2, tail=2, inline=0)
    fresh, second = records(63, 2)
    end = len(fresh["record"]) // 2 - 2
    initial = finder.run([fresh])
    ids = {(c["offset"], c["coverage"]): c["id"] for c in initial["candidates"]}
    require(len(ids) == 2 and (0, "external") in ids and (-2, 0) in ids, f"Cross-field fit {ids}")
    changed = cover_field(cover_field(fresh, 0, 2, "af"), end, 2, "b0")
    require(finder.run([changed]) == initial, "An inline prediction consumed another candidate's checksum")
    require(select(initial) is None, "The two incomparable field locations give no guaranteed split")
    # The inline rule needs the checksum at the other candidate position. That input is concealed.
    wrong = (int(inspect_field(fresh, end, 2), 16) ^ 1).to_bytes(2, "big").hex()
    after = finder.run([fresh], [(1, end, wrong)])
    require(set(after["survivors"]) == set(ids.values()), "An unobservable inline prediction discarded a candidate")
    # Eliminate the start layout on row 1. Its still-unseen field on row 2 must stay concealed.
    first_wrong = (int(inspect_field(fresh, 0, 2), 16) ^ 1).to_bytes(2, "big").hex()
    second_end = len(second["record"]) // 2 - 2
    second_wrong = (int(inspect_field(second, second_end, 2), 16) ^ 1).to_bytes(2, "big").hex()
    follow_up = finder.run([fresh, second], [(1, 0, first_wrong), (2, second_end, second_wrong)])
    require(follow_up["survivors"] == [ids[-2, 0]], "Reranking exposed an eliminated layout's field on another row")
    print("An inline checksum covered another candidate field. The original mask held across follow-up observations.")


def main():
    with TemporaryDirectory(prefix="crc-probe-check-") as tmp:
        folder = Path(tmp)
        check_zip(folder)
        check_minimax(folder)
        check_missing_and_offsets(folder)
        check_collision(folder)
        check_byte_orders(folder)
        check_cross_field_mask(folder)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--read-library":
        crc = CDLL(sys.argv[2]).record_crc
        crc.argtypes = (c_char_p, c_size_t)
        crc.restype = c_uint64
        inputs = [bytes.fromhex(value) for value in json.load(sys.stdin)]
        print(json.dumps([crc(value, len(value)) for value in inputs]))
    else:
        main()
