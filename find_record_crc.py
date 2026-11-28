"""Find a CRC field and its covered bytes in a collection of framed records."""

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import chain
import json
from pathlib import Path

from recover_checksum import ChecksumModel, emit_c


BIT_REVERSE = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


@dataclass(frozen=True)
class Record:
    data: bytes
    views: dict[str, bytes] = field(default_factory=dict)


@dataclass(frozen=True)
class Layout:
    offset: int              # Nonnegative from the start, negative from the end.
    byte_order: str
    coverage: int | str | None  # Before field, named payload, or suffix (None).

    def position(self, record):
        return self.offset if self.offset >= 0 else len(record.data) + self.offset

    def observe(self, record, size):
        start = self.position(record)
        if start < 0 or start + size > len(record.data):
            return None
        if self.coverage is None:
            payload = record.data[start + size:]
        elif isinstance(self.coverage, int):
            if self.coverage > start:
                return None
            payload = record.data[self.coverage:start]
        else:
            payload = record.views.get(self.coverage)
            if payload is None:
                return None
        value = int.from_bytes(record.data[start:start + size], self.byte_order)
        return payload, value

    def describe(self):
        cover = (f"record[{self.coverage}:field]" if isinstance(self.coverage, int)
                 else self.coverage)
        if cover is None:
            cover = "record[field_end:]"
        return f"field {self.offset:+d}, {self.byte_order}-endian, coverage {cover}"

    def with_checksum(self, record, model):
        """Return these record bytes with the inferred checksum filled in."""
        size = model.width // 8
        pair = self.observe(record, size)
        if pair is None:
            raise ValueError("This record needs the fitted field position and payload view")
        pos = self.position(record)
        value = model.checksum(pair[0]).to_bytes(size, self.byte_order)
        return record.data[:pos] + value + record.data[pos + size:]


def _remainder(value, divisor):
    while value and value.bit_length() >= divisor.bit_length():
        value ^= divisor << (value.bit_length() - divisor.bit_length())
    return value


def _gcd(left, right):
    while right:
        left, right = right, _remainder(left, right)
    return left


def _infer_generator(groups, width):
    # At a fixed length, the public initial and output constants cancel.
    # Every difference of two message/checksum codewords is divisible by G.
    generator = 0
    for length in sorted(groups):
        observations = groups[length]
        first, reference = observations[0]
        anchor = int.from_bytes(first, "big")
        for payload, value in observations[1:]:
            difference = ((anchor ^ int.from_bytes(payload, "big")) << width) ^ reference ^ value
            if not difference:
                continue
            # A CRC generator has constant coefficient one.
            trailing_zeros = (difference & -difference).bit_length() - 1
            difference >>= trailing_zeros
            generator = _gcd(generator, difference)
            if generator.bit_length() <= width:
                return None
            if generator.bit_length() == width + 1:
                return generator
    return None


def fit_crc(pairs, width, reflected):
    """Fit the public byte transition from passive (payload, field value) pairs.

    Equal-length variation must isolate a unique generator of the given width.
    An adjacent pair of message lengths identifies the public byte offset.
    """
    def orient(value):
        if reflected:
            return int.from_bytes(value.to_bytes(width // 8, "little").translate(BIT_REVERSE), "big")
        return value

    groups = {}
    for payload, value in pairs:
        normalized = payload.translate(BIT_REVERSE) if reflected else payload
        groups.setdefault(len(payload), []).append((normalized, orient(value)))
    adjacent = next((n for n in sorted(groups) if n + 1 in groups), None)
    if adjacent is None:
        return None
    generator = _infer_generator(groups, width)
    if generator is None:
        return None
    mask = (1 << width) - 1
    polynomial = generator & mask
    table = tuple(_remainder(byte << width, generator) for byte in range(256))

    def advance(state, byte):
        return ((state << 8) & mask) ^ table[(state >> (width - 8)) ^ byte]

    biases = {}
    for n, observations in groups.items():
        for payload, value in observations:
            linear = 0
            for byte in payload:
                linear = advance(linear, byte)
            bias = value ^ linear
            if bias != biases.setdefault(n, bias):
                return None

    offset = biases[adjacent + 1] ^ advance(biases[adjacent], 0)
    shortest = min(biases)
    initial = biases[shortest]
    for _ in range(shortest):
        initial ^= offset
        for _ in range(8):
            high = initial & 1
            initial = ((initial ^ (polynomial if high else 0)) >> 1) | (high << (width - 1))

    # Check the remaining lengths too. A GCD can land at degree w by chance.
    state = initial
    for n in range(max(biases) + 1):
        if n in biases and state != biases[n]:
            return None
        state = advance(state, 0) ^ offset

    def public_update(state, byte):
        return orient(advance(orient(state), BIT_REVERSE[byte] if reflected else byte))

    return ChecksumModel(width, orient(initial), orient(offset),
                         tuple(public_update(1 << i, 0) for i in range(width)),
                         tuple(public_update(0, 1 << i) for i in range(8)))


def fit_layouts(training, width=32, head=0, tail=12, inline_start_max=8):
    """Fit candidate layouts and models using only the training records."""
    if width not in range(8, 65, 8) or min(head, tail) < 0 or inline_start_max < -1:
        raise ValueError("Use a whole-byte width from 8 to 64, nonnegative windows and inline start >= -1")
    size = width // 8
    if max(head, tail) < size or not training:
        raise ValueError("Provide training records and a window large enough for a field")
    offsets = [*range(head - size + 1), *range(-size, -tail - 1, -1)]
    covers = list(range(inline_start_max + 1))
    if inline_start_max >= 0:
        covers.append(None)
    covers.extend(sorted(set.intersection(*(set(r.views) for r in training))))
    orders = ("big", "little") if size > 1 else ("big",)
    for offset in offsets:
        for order in orders:
            for cover in covers:
                layout = Layout(offset, order, cover)
                observations = [layout.observe(record, size) for record in training]
                if None in observations or len({value for _, value in observations}) < 2:
                    continue
                pairs = list(dict.fromkeys(observations))
                for reflected in (False, True):
                    model = fit_crc(pairs, width, reflected)
                    if model is not None:
                        yield layout, model


def validates(layout, model, records):
    for record in records:
        pair = layout.observe(record, model.width // 8)
        if pair is None or model.checksum(pair[0]) != pair[1]:
            return False
    return True


def find_record_crcs(training, holdout, width=32, head=0, tail=12, inline_start_max=8):
    """Return every fitted layout that predicts every independent validation record."""
    if not holdout:
        raise ValueError("Provide validation records")
    return [(layout, model) for layout, model in fit_layouts(training, width, head, tail, inline_start_max)
            if validates(layout, model, holdout)]


def _group_match_ids(matches, records):
    """Group indices by model, field and exact payload on every labelled record."""
    by_encoding = defaultdict(list)
    for index, (layout, model) in enumerate(matches):
        by_encoding[model, layout.byte_order].append(index)
    groups = list(by_encoding.values())

    # Refine on one record at a time so payload copies from earlier records can be released.
    for record in records:
        if all(len(group) == 1 for group in groups):
            break
        refined = []
        for group in groups:
            if len(group) == 1:
                refined.append(group)
                continue
            by_field_and_payload = defaultdict(list)
            for index in group:
                layout, model = matches[index]
                payload, _ = layout.observe(record, model.width // 8)
                by_field_and_payload[layout.position(record), payload].append(index)
            refined.extend(by_field_and_payload.values())
        groups = refined
    return groups


def group_matches(matches, records):
    """Group validated matches that use the same model, field and payload on every supplied record."""
    matches = list(matches)
    return [[matches[i] for i in group] for group in _group_match_ids(matches, records)]


def read_records(path):
    records = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            records.append(Record(bytes.fromhex(row["record"]),
                                  {k: bytes.fromhex(v) for k, v in row.get("views", {}).items()}))
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path}, line {number}: expected a hex record and optional named hex views") from error
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("training", type=Path, help="JSONL rows with hex record and optional named hex views")
    parser.add_argument("holdout", type=Path, help="independently collected JSONL records")
    parser.add_argument("--width", type=int, default=32)
    parser.add_argument("--head", type=int, default=0, help="search within the first N bytes")
    parser.add_argument("--tail", type=int, default=12, help="search within the last N bytes")
    parser.add_argument("--inline-start-max", type=int, default=8,
                        help="last start to test before the field; also checks the suffix after the field "
                             "unless set to -1 for named views only")
    parser.add_argument("--emit-c", type=Path, help="write a C99 payload checksum if all matching layouts agree")
    parser.add_argument("--probes", type=Path, help="rank unlabelled JSONL records for a checksum inspection")
    parser.add_argument("--reveal", nargs=3, action="append", default=[], metavar=("ROW", "OFFSET", "HEX"),
                        help="supply checksum bytes in file order for a 1-based probe row and 0-based offset; repeatable")
    parser.add_argument("--json", action="store_true", help="print the probe report as JSON")
    args = parser.parse_args()
    if (args.reveal or args.json) and args.probes is None:
        parser.error("--reveal and --json require --probes")
    try:
        training, holdout = read_records(args.training), read_records(args.holdout)
        matches = find_record_crcs(training, holdout, args.width, args.head, args.tail, args.inline_start_max)
        groups = _group_match_ids(matches, chain(training, holdout))
    except (ValueError, OSError, KeyError) as error:
        parser.exit(2, f"{error}\n")
    if args.probes is not None:
        from crc_probe_cli import build_probe_report, print_probe_report, read_probes

        try:
            probes = read_probes(args.probes)
            report = build_probe_report(matches, groups, probes, args.reveal, full_ranking=args.json)
        except (ValueError, OSError) as error:
            parser.exit(2, f"{error}\n")
        if args.json:
            print(json.dumps(report, ensure_ascii=True))
        else:
            print_probe_report(report)
        if report["status"] == "inconsistent":
            parser.exit(2, report["reason"] + "\n")
        groups = [[public_id - 1 for public_id in group] for group in report["groups"]]
    else:
        print(f"{len(matches)} matching layouts")
        if len(matches) > 1:
            noun = "group" if len(groups) == 1 else "groups"
            print(f"{len(groups)} distinct {noun} on {len(training) + len(holdout)} supplied records")
        for number, group in enumerate(groups, 1):
            prefix = f"[group {number}] " if len(matches) > 1 else ""
            for index in group:
                layout, model = matches[index]
                print(prefix + layout.describe(), model.crc_forms(),
                      f"empty=0x{model.initial:x}, byte offset=0x{model.offset:x}")
    if args.emit_c:
        if len(groups) != 1:
            parser.exit(2, f"C output requires one group of matching layouts. Found {len(groups)}.\n")
        model = matches[groups[0][0]][1]
        source = "#include <stdint.h>\n#include <stddef.h>\n\n" + emit_c(model, "record_crc")
        try:
            args.emit_c.write_text(source, encoding="ascii")
        except OSError as error:
            parser.exit(2, f"Could not write C output ({error})\n")


if __name__ == "__main__":
    main()
