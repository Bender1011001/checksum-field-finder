"""Choose unlabelled fields to reveal among CRC layouts fitted on earlier records."""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field


ProbeBytes = bytes | Sequence[int | None]


@dataclass(frozen=True)
class ProbeRecord:
    """A known record length with nullable bytes and independently supplied payload views."""

    data: ProbeBytes
    views: Mapping[str, ProbeBytes | None] = field(default_factory=dict)


@dataclass(frozen=True)
class ProbeQuery:
    """Predictions for one absolute field. Indices refer to the original inputs."""

    record_index: int
    offset: int
    width: int  # Bits.
    partitions: dict[bytes, tuple[int, ...]]
    _active_fields: dict[int, tuple[int, int] | None] = field(repr=False)
    _unavailable: dict[int, str] = field(repr=False)

    @property
    def unknown_reasons(self) -> dict[int, str]:
        # All fields on a record share this position table. Expand the complement
        # only when the caller requests a detailed explanation or survivor list.
        reasons = {}
        span = (self.offset, self.offset + self.width // 8)
        for i, own in self._active_fields.items():
            if own is None:
                reasons[i] = "candidate field falls outside the record"
            elif own != span:
                reasons[i] = "candidate predicts a different field span"
            elif i in self._unavailable:
                reasons[i] = self._unavailable[i]
        return reasons

    @property
    def unknown(self) -> tuple[int, ...]:
        return tuple(self.unknown_reasons)

    @property
    def worst_case(self) -> int:
        """Maximum surviving raw descriptions over all possible observed wire values."""
        sizes = [len(group) for group in self.partitions.values()]
        return len(self._active_fields) - sum(sizes) + max(sizes, default=0)

    @property
    def informative(self) -> bool:
        """Two distinct predicted values guarantee that at least one description is eliminated."""
        return len(self.partitions) > 1

    @property
    def reason(self) -> str | None:
        if not self.partitions:
            return "No candidate can predict this field from the available bytes."
        if not self.informative:
            return "All testable candidates predict the same wire bytes."
        return None

    def survivors(self, observed: bytes) -> tuple[int, ...]:
        """Retain matching predictions and every description unable to predict this field."""
        if not isinstance(observed, (bytes, bytearray, memoryview)):
            raise ValueError("The observation must be wire bytes.")
        wire = bytes(observed)
        if len(wire) * 8 != self.width:
            raise ValueError(f"Expected {self.width // 8} observed bytes.")
        return tuple(sorted((*self.unknown_reasons, *self.partitions.get(wire, ()))))


@dataclass(frozen=True)
class SkippedProbe:
    record_index: int
    reason: str


@dataclass(frozen=True)
class ProbeRanking:
    queries: tuple[ProbeQuery, ...]
    skipped: tuple[SkippedProbe, ...]

    @property
    def best(self) -> tuple[ProbeQuery, ...]:
        """All queries tied for the smallest worst case that guarantees an elimination."""
        if not self.queries or not self.queries[0].informative:
            return ()
        best_score = self.queries[0].worst_case
        return tuple(query for query in self.queries if query.worst_case == best_score)


def _known_bytes(data: ProbeBytes, source: str) -> tuple[bytes | None, str]:
    if isinstance(data, bytes):
        return data, ""
    try:
        return bytes(data), ""
    except (TypeError, ValueError) as error:
        if any(value is None for value in data):
            return None, f"{source} contains masked bytes"
        raise ValueError(f"{source} must contain bytes or nulls.") from error


class _ProbeInputs:
    """Resolve positions first so inline extraction can conceal every possible field."""

    def __init__(self, matches, record):
        self.record = record
        self.matches = matches
        self.fields = []
        length = len(record.data)
        for layout, model in matches:
            if model.width <= 0 or model.width % 8:
                raise ValueError("A probe requires a positive whole-byte field width.")
            start = layout.position(record)
            end = start + model.width // 8
            self.fields.append((start, end) if 0 <= start and end <= length else None)
        self.hidden = sorted({span for span in self.fields if span is not None})
        self.payloads = {}

    def payload(self, candidate):
        """Return known payload bytes or the reason this candidate cannot be evaluated."""
        layout, _ = self.matches[candidate]
        start, end = self.fields[candidate]
        cover = layout.coverage
        if isinstance(cover, str):
            if cover not in self.payloads:
                view = self.record.views.get(cover)
                source = f"named view {cover!r}"
                self.payloads[cover] = ((None, f"{source} is unavailable") if view is None
                                         else _known_bytes(view, source))
            return self.payloads[cover]

        if cover is None:
            first, last = end, len(self.record.data)
        else:
            if cover > start:
                return None, "inline coverage starts after the field"
            first, last, _ = slice(cover, start).indices(len(self.record.data))
        key = (first, last)
        if key not in self.payloads:
            if first >= last:
                self.payloads[key] = (b"", "")
            elif any(first < right and left < last for left, right in self.hidden):
                self.payloads[key] = (None, "inline coverage overlaps a concealed candidate field")
            else:
                self.payloads[key] = _known_bytes(self.record.data[first:last], "inline coverage")
        return self.payloads[key]


def rank_probes(matches, probes: Iterable[ProbeRecord], *, active: Iterable[int] | None = None) -> ProbeRanking:
    """Rank each in-bounds active field by its largest possible surviving candidate count.

    Pass the full, original matches with an optional subset of active indices after a reveal.
    Field bytes stay hidden for every original match, including previously eliminated matches.
    A different field span, a missing view or concealed coverage leaves a prediction unknown.
    Views are independent inputs supplied by the caller and may themselves contain nulls.
    """
    matches = tuple(matches)
    ids = tuple(range(len(matches))) if active is None else tuple(sorted(set(active)))
    if any(type(i) is not int or not 0 <= i < len(matches) for i in ids):
        raise ValueError("Active candidates must be indices into the original matches.")

    queries, skipped = [], []
    for record_index, record in enumerate(probes):
        inputs = _ProbeInputs(matches, record)
        active_fields = {i: inputs.fields[i] for i in ids}
        by_field = {}
        for i, span in active_fields.items():
            if span is not None:
                by_field.setdefault(span, []).append(i)
        if not by_field:
            reason = "No active candidate has an in-bounds field." if ids else "No active candidates."
            skipped.append(SkippedProbe(record_index, reason))
            continue
        for (start, end), voters in by_field.items():
            unavailable = {}
            buckets = {}
            for i in voters:
                payload, reason = inputs.payload(i)
                if payload is None:
                    unavailable[i] = reason
                    continue
                layout, model = matches[i]
                wire = model.checksum(payload).to_bytes(end - start, layout.byte_order)
                buckets.setdefault(wire, []).append(i)
            partitions = {wire: tuple(buckets[wire]) for wire in sorted(buckets)}
            queries.append(ProbeQuery(record_index, start, (end - start) * 8, partitions,
                                      active_fields, unavailable))

    queries.sort(key=lambda q: (q.worst_case, q.record_index, q.offset, q.width))
    return ProbeRanking(tuple(queries), tuple(skipped))


def split_probe_groups(matches, probes: Iterable[ProbeRecord], groups) -> list[list[int]]:
    """Refine existing evidence groups by exact known field spans and payload bytes.

    The caller supplies groups already known to agree on the fitted model, wire order and
    labelled records. Each incomplete candidate stands alone on a new record.
    """
    matches = tuple(matches)
    refined = [list(group) for group in groups]
    for probe in probes:
        if all(len(group) <= 1 for group in refined):
            break
        inputs = _ProbeInputs(matches, probe)
        next_groups = []
        for group in refined:
            if len(group) <= 1:
                next_groups.append(group)
                continue
            by_input = {}
            for i in group:
                span = inputs.fields[i]
                payload = inputs.payload(i)[0] if span is not None else None
                key = i if payload is None else (span, payload)
                by_input.setdefault(key, []).append(i)
            next_groups.extend(by_input.values())
        refined = next_groups
    return refined
