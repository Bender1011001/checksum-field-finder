"""Recover a byte-at-a-time affine checksum from whole-message queries."""

from collections import deque
from dataclasses import dataclass


class IncompleteSpan(ValueError):
    """The observations do not span all checksum state inputs."""


def _reduce(basis, row, value=0):
    """Eliminate known pivots, applying the same XORs to the observed output."""
    while row:
        pivot = row.bit_length() - 1
        if pivot not in basis:
            break
        vector, reply = basis[pivot]
        row ^= vector
        value ^= reply
    return row, value


def _combine(columns, bits):
    answer = 0
    while bits:
        unit = bits & -bits
        answer ^= columns[unit.bit_length() - 1]
        bits ^= unit
    return answer


@dataclass(frozen=True)
class ChecksumModel:
    width: int
    initial: int
    offset: int
    state_columns: tuple[int, ...]
    byte_columns: tuple[int, ...]

    def step(self, state, byte):
        if not 0 <= state < 1 << self.width or not 0 <= byte < 256:
            raise ValueError("State or byte is outside the declared width")
        return self.offset ^ _combine(self.state_columns, state) ^ _combine(self.byte_columns, byte)

    def checksum(self, data):
        state = self.initial
        for byte in data:
            state = self.step(state, byte)
        return state

    def crc_forms(self):
        """Recognize conventional CRC bit order by checking the whole linear map."""
        if self.width < 8:
            return []
        mask = (1 << self.width) - 1
        forms = []
        for reflected, column in [(True, 7), (False, self.width - 8)]:
            polynomial = self.state_columns[column]

            def update(state, byte):
                state ^= byte if reflected else byte << (self.width - 8)
                for _ in range(8):
                    if reflected:
                        state = (state >> 1) ^ (polynomial if state & 1 else 0)
                    else:
                        high = state >> (self.width - 1)
                        state = ((state << 1) & mask) ^ (polynomial if high else 0)
                return state

            states = tuple(update(1 << i, 0) for i in range(self.width))
            bytes_ = tuple(update(0, 1 << i) for i in range(8))
            if states == self.state_columns and bytes_ == self.byte_columns:
                forms.append(("reflected" if reflected else "msb-first", polynomial))
        return forms


def recover_checksum(oracle, width):
    """oracle(bytes) returns the fixed-start checksum. Only the output width is given.

    The model assumes that the reported state updates by an affine GF(2) map
    of the previous state and the next byte, and its reachable states have
    full affine span. No streaming or caller-supplied-state API is queried.
    """
    if width <= 0:
        raise ValueError("A positive output width is required")

    def observe(message):
        reply = oracle(message)
        if not isinstance(reply, int) or not 0 <= reply < (1 << width):
            raise ValueError("Oracle reply is outside the declared width")
        return reply

    initial = observe(b"")
    pending = deque([(b"", initial)])
    seen = {initial}
    basis = {}
    dimension = width + 9
    intercept = 1 << (width + 8)
    trial_bytes = (0, *(1 << i for i in range(8)))

    while pending and len(basis) < dimension:
        prefix, state = pending.popleft()
        for byte in trial_bytes:
            feature = intercept | (byte << width) | state
            residual, known = _reduce(basis, feature)
            if not residual:
                continue
            longer = prefix + bytes([byte])
            new_state = observe(longer)
            basis[residual.bit_length() - 1] = residual, new_state ^ known
            if new_state not in seen:
                seen.add(new_state)
                pending.append((longer, new_state))
            if len(basis) == dimension:
                break

    if len(basis) != dimension:
        raise IncompleteSpan(f"Reached rank {len(basis)} of {dimension}; full-state recovery needs more independent states")

    def coefficient(feature):
        remainder, value = _reduce(basis, feature)
        if remainder:
            raise ArithmeticError("Incomplete transition basis")
        return value

    return ChecksumModel(width, initial, coefficient(intercept),
                         tuple(coefficient(1 << i) for i in range(width)),
                         tuple(coefficient(1 << (width+i)) for i in range(8)))


def emit_c(model, name):
    """Render the learned transition as standalone C99 for widths up to 64."""
    keywords = set(("auto break case char const continue default do double else enum extern float for "
                    "goto if inline int long register restrict return short signed sizeof static struct "
                    "switch typedef union unsigned void volatile while _Bool _Complex _Imaginary").split())
    if not name.isascii() or not name.isidentifier() or name in keywords or not 1 <= model.width <= 64:
        raise ValueError("Use a valid C99 function name and a width from 1 to 64")
    forms = model.crc_forms()
    if len(forms) == 1:
        orientation, poly = forms[0]
        if orientation == "reflected":
            mix = "state ^= data[n];"
            shift = ("const uint64_t bit = state & UINT64_C(1);\n"
                     "            state >>= 1;")
        else:
            mix = f"state ^= (uint64_t)data[n] << {model.width - 8};"
            shift = (f"const uint64_t bit = state >> {model.width - 1};\n"
                     f"            state = (state << 1) & UINT64_C(0x{(1 << model.width)-1:x});")
        offset = f"\n        state ^= UINT64_C(0x{model.offset:x});" if model.offset else ""
        return f"""uint64_t {name}(const unsigned char *data, size_t length)
{{
    uint64_t state = UINT64_C(0x{model.initial:x});
    for (size_t n = 0; n < length; ++n) {{
        {mix}
        for (unsigned i = 0; i < 8; ++i) {{
            {shift}
            if (bit) state ^= UINT64_C(0x{poly:x});
        }}{offset}
    }}
    return state;
}}
"""

    def constants(values):
        entries = [f"UINT64_C(0x{v:x})" for v in values]
        return ",\n        ".join(", ".join(entries[i:i+4]) for i in range(0, len(entries), 4))

    return f"""uint64_t {name}(const unsigned char *data, size_t length)
{{
    static const uint64_t state_column[] = {{
        {constants(model.state_columns)}
    }};
    static const uint64_t byte_column[] = {{
        {constants(model.byte_columns)}
    }};
    uint64_t state = UINT64_C(0x{model.initial:x});
    for (size_t n = 0; n < length; ++n) {{
        uint64_t next = UINT64_C(0x{model.offset:x});
        for (unsigned i = 0; i < {model.width}; ++i)
            if ((state >> i) & 1u) next ^= state_column[i];
        for (unsigned i = 0; i < 8; ++i)
            if ((data[n] >> i) & 1u) next ^= byte_column[i];
        state = next;
    }}
    return state;
}}
"""


def main():
    """Command adapter for programs which read a message on stdin and print a hex checksum."""
    import argparse
    from pathlib import Path
    from random import Random
    import re
    import subprocess

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--width", required=True, type=int, help="number of bits in the reported checksum")
    parser.add_argument("--output", required=True, type=Path, help="destination for the learned C99 function")
    parser.add_argument("command", nargs=argparse.REMAINDER,
                        help="after --, a command reading raw bytes from stdin and printing one hexadecimal value")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or not 1 <= args.width <= 64:
        parser.error("Provide a width from 1 to 64 and a checksum command after --")

    def invoke(message):
        result = subprocess.run(command, input=message, stdout=subprocess.PIPE, check=True)
        reply = result.stdout.strip()
        if not re.fullmatch(rb"(?:0[xX])?[0-9a-fA-F]+", reply):
            raise ValueError("The checksum command must print one hexadecimal value")
        return int(reply, 16)

    training = set()
    def observe(message):
        training.add(message)
        return invoke(message)

    model = recover_checksum(observe, args.width)
    rng = Random(8675309)
    held_out = set()
    for n in [1, 2, 3, 4, 5, 7, 8, 11, 16, 31, 32, 55, 128, 255, 256, 1024]:
        sample = rng.randbytes(n)
        while sample in training or sample in held_out:
            sample = rng.randbytes(n)
        held_out.add(sample)
        if model.checksum(sample) != invoke(sample):
            raise ValueError(f"Learned checksum disagrees on a fresh {n}-byte message")
    code = "#include <stdint.h>\n#include <stddef.h>\n\n" + emit_c(model, "recovered_checksum")
    args.output.write_text(code, encoding="utf-8")
    print(f"Recovered from {len(training)} queries and matched {len(held_out)} fresh messages.")
    for orientation, poly in model.crc_forms():
        print(f"{orientation} polynomial 0x{poly:X}")
    print(args.output)


if __name__ == "__main__":
    main()
