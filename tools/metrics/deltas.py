"""Measure bounded VCDIFF chains of synthetic prior record bodies, oldest first."""

import argparse
from hashlib import sha256, shake_256
import json
from pathlib import Path
import platform
import runpy
from statistics import median
from time import perf_counter_ns
from typing import NamedTuple


MAX_FRAME = 8 * 1024**2
MAX_BODY = MAX_FRAME - 1
MAX_HISTORY = 65535
MAX_STRIDE = 64
SEAL = 24 + 16
DIRECTORY_ROW = 32 + 4
RAW = b"\x00"
DELTA = b"\x01"
HEADER = bytes.fromhex("d6 c3 c4 00 00 01")  # RFC 3284 header and VCD_SOURCE.
ADD, COPY = 1, 19  # Explicit lengths, SELF addresses in the default table.


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value):
    digits = bytearray([value & 127])
    while value >= 128:
        value >>= 7
        digits.append(128 | (value & 127))
    return bytes(reversed(digits))


class Reader:
    def __init__(self, data):
        self.rest = memoryview(data)

    def take(self, size):
        require(size <= len(self.rest), "truncated VCDIFF section")
        value, self.rest = self.rest[:size], self.rest[size:]
        return value

    def uint(self):
        value = 0
        for i in range(4):
            digit = self.take(1)[0]
            require(i or digit != 128, "nonminimal integer")
            value = (value << 7) | (digit & 127)
            if digit < 128:
                return value
        raise ValueError("oversized integer")


def check_body(body):
    require(isinstance(body, bytes) and 0 < len(body) <= MAX_BODY, "invalid body size or type")


def vcdiff(base, target):
    """Encode one source window with a common prefix, replacement and common suffix."""
    check_body(base)
    check_body(target)
    limit = min(len(base), len(target))
    prefix = 0
    while prefix < limit and base[prefix] == target[prefix]:
        prefix += 1
    suffix = 0
    while suffix < limit - prefix and base[-1 - suffix] == target[-1 - suffix]:
        suffix += 1

    data = target[prefix:len(target) - suffix]
    instructions = bytearray()
    addresses = bytearray()
    if prefix:
        instructions.extend(bytes([COPY]) + integer(prefix))
        addresses.append(0)
    if data:
        instructions.extend(bytes([ADD]) + integer(len(data)))
    if suffix:
        instructions.extend(bytes([COPY]) + integer(suffix))
        addresses.extend(integer(len(base) - suffix))
    sections = (data, instructions, addresses)
    window = (integer(len(target)) + b"\x00" + b"".join(integer(len(s)) for s in sections)
              + b"".join(sections))
    return HEADER + integer(len(base)) + b"\x00" + integer(len(window)) + window


def apply_vcdiff(base, stream):
    """Read only the single-window subset emitted above. The caller verifies base identity."""
    check_body(base)
    require(0 < len(stream) <= MAX_BODY + 64, "invalid stream size")
    reader = Reader(stream)
    require(reader.take(len(HEADER)) == HEADER, "wrong VCDIFF profile")
    require(reader.uint() == len(base) and reader.uint() == 0, "wrong source segment")
    require(reader.uint() == len(reader.rest), "wrong delta length")
    size = reader.uint()
    require(0 < size <= MAX_BODY and reader.take(1)[0] == 0, "invalid target or compression")
    lengths = [reader.uint() for _ in range(3)]
    require(sum(lengths) == len(reader.rest), "wrong section sizes")
    data, instructions, addresses = [Reader(reader.take(n)) for n in lengths]
    result = bytearray()
    for _ in range(3):
        if not instructions.rest:
            break
        code = instructions.take(1)[0]
        count = instructions.uint()
        require(0 < count <= size - len(result), "invalid instruction size")
        if code == ADD:
            result.extend(data.take(count))
        elif code == COPY:
            offset = addresses.uint()
            require(offset + count <= len(base), "COPY outside base")
            result.extend(memoryview(base)[offset:offset + count])
        else:
            raise ValueError("unsupported VCDIFF instruction")
    require(len(result) == size and not (data.rest or instructions.rest or addresses.rest),
            "incomplete target or unused section bytes")
    target = bytes(result)
    require(vcdiff(base, target) == stream, "unexpected instruction sequence")
    return target


class Ticket(NamedTuple):
    version: bytes
    size: int
    address: bytes


class History(NamedTuple):
    manifest: list
    packets: list
    stride: int


def address(version, size, packet, base=None):
    # Stand in for authentication binding the prior ticket's existing address as additional data.
    digest = sha256(version + size.to_bytes(8, "big") + (base.address if base else bytes(32)))
    digest.update(packet)
    return digest.digest()


def check_layout(count, stride):
    require(1 <= count <= MAX_HISTORY, "invalid history length")
    require(isinstance(stride, int) and 1 <= stride <= MAX_STRIDE, "invalid checkpoint spacing")


def encode_history(bodies, stride=16, versions=None):
    check_layout(len(bodies), stride)
    if versions is None:
        versions = [(i + 1).to_bytes(16, "big") for i in range(len(bodies))]
    require(len(versions) == len(bodies), "version count mismatch")
    for version, body in zip(versions, bodies):
        require(isinstance(version, bytes) and len(version) == 16 and any(version), "invalid ID")
        check_body(body)
    require(len(set(versions)) == len(versions), "duplicate version")
    require(sum(map(len, bodies)) <= 64 * 1024**2, "synthetic history exceeds 64 MiB")

    history = History([], [], stride)
    for i, (version, target) in enumerate(zip(versions, bodies)):
        packet = RAW + target
        base = None
        if i % stride:
            patch = vcdiff(bodies[i - 1], target)
            if 16 + len(patch) < len(target):
                base = history.manifest[-1]
                packet = DELTA + versions[i - 1] + patch
        stamp = address(version, len(target), packet, base)
        history.manifest.append(Ticket(version, len(target), stamp))
        history.packets.append(packet)
    return history


def verified_packet(history, index):
    require(index < len(history.packets), "missing packet")
    packet = history.packets[index]
    require(isinstance(packet, bytes) and 1 < len(packet) <= MAX_FRAME, "missing or invalid packet")
    ticket = history.manifest[index]
    base = None
    if packet[:1] == DELTA:
        require(index % history.stride, "delta crosses a checkpoint")
        base = history.manifest[index - 1]
        require(packet[1:17] == base.version, "wrong base version")
    else:
        require(packet[:1] == RAW, "unknown packet kind")
    require(address(ticket.version, ticket.size, packet, base) == ticket.address,
            "changed packet, version or base")
    return packet


def expand(packet, size, base):
    if packet[:1] == RAW:
        require(len(packet) == size + 1, "wrong full body size")
        return packet[1:]
    require(len(packet) < size + 1, "delta would be no smaller than a full body")
    target = apply_vcdiff(base, memoryview(packet)[17:])
    require(len(target) == size, "wrong restored body size")
    return target


def restore(history, index):
    """Read one prior version, requiring only its nearest full body and intervening deltas."""
    check_layout(len(history.manifest), history.stride)
    require(0 <= index < len(history.manifest), "invalid history index")
    chain = []
    while True:
        packet = verified_packet(history, index)
        chain.append((packet, history.manifest[index].size))
        if packet[:1] == RAW:
            break
        index -= 1
    body = None
    for packet, size in reversed(chain):
        body = expand(packet, size, body)
    return body


def restore_all(history):
    check_layout(len(history.manifest), history.stride)
    require(len(history.packets) == len(history.manifest), "wrong packet count")
    body = None
    for i, ticket in enumerate(history.manifest):
        body = expand(verified_packet(history, i), ticket.size, body)
        yield body


def measure(bodies, rounds=5, stride=16, versions=None):
    """Return sizes and median Python timings for one synthetic history, excluding its live tip."""
    require(1 <= rounds <= 100, "invalid round count")
    history = encode_history(bodies, stride, versions)
    depths = []
    full = streams = checked = stored = original = 0
    growth = {}
    for i, (packet, body) in enumerate(zip(history.packets, bodies)):
        if packet[:1] == RAW:
            depths.append(0)
            full += len(body)
            checked += 33 + len(body)
        else:
            depths.append(depths[-1] + 1)
            streams += len(packet) - 17
            # Replace the base ID by a 32-byte checksum and add a target checksum to both kinds.
            checked += min(33 + len(body), 65 + len(packet) - 17)
        original += len(body) + SEAL + DIRECTORY_ROW
        stored += len(packet) + SEAL + DIRECTORY_ROW
        if i + 1 in (1, stride, stride + 1, 64, 80, 256, len(bodies)):
            growth[i + 1] = dict(full_bytes=original, candidate_bytes=stored)

    deepest = depths.index(max(depths))
    del history
    timings = []
    for _ in range(rounds):
        start = perf_counter_ns()
        history = encode_history(bodies, stride, versions)
        encoded = perf_counter_ns()
        recovered = list(restore_all(history))
        scanned = perf_counter_ns()
        selected = restore(history, deepest)
        end = perf_counter_ns()
        require(recovered == list(bodies) and selected == bodies[deepest], "incorrect restoration")
        timings.append(((encoded - start) / 1000, (scanned - encoded) / 1000, (end - scanned) / 1000))
        del history, recovered, selected
    encode_us, scan_us, restore_us = map(median, zip(*timings))
    count = len(bodies)
    deltas = count - depths.count(0)
    shared = count * (SEAL + DIRECTORY_ROW)
    require(full + streams + count + 16 * deltas + shared == stored, "inconsistent sizes")
    return dict(versions=count, stride=stride, deltas=deltas, checkpoints=(count - 1) // stride + 1,
                max_patches=max(depths), body_bytes=original - shared, frame_bytes=stored - shared,
                literal_body_bytes=full, vcdiff_bytes=streams, base_id_bytes=16 * deltas,
                kind_bytes=count, seal_bytes=count * SEAL, directory_bytes=count * DIRECTORY_ROW,
                full_bytes=original, candidate_bytes=stored, saved_bytes=original - stored,
                retaining_originals_bytes=original + stored,
                estimated_self_checked_bytes=checked + shared, growth=growth,
                encode_us=encode_us, scan_us=scan_us, deepest_restore_us=restore_us)


def workloads(count):
    workload = runpy.run_path(str(Path(__file__).with_name("workload.py")))
    rows, prior, _ = workload["data"](1, count)
    secrets = [value.encode() for value in prior]
    yield "password", secrets
    title, username, _ = rows[0]
    # The fixed seven-slot compact login uses short CBOR text and three 16-byte IDs.
    def text(value):
        raw = value.encode()
        require(len(raw) < 24, "expected a short synthetic name")
        return bytes([0x60 + len(raw)]) + raw

    prefix = b"\x87\x00\x50" + b"r" * 16 + text(title) + text(username) + b"\x58\x18"
    suffix = b"\x50" + b"u" * 16 + b"\x50" + b"p" * 16
    require(all(len(s) == 24 for s in secrets), "expected 24-byte passwords")
    yield "compact_login", [prefix + secret + suffix for secret in secrets]
    note = (b"Repeated synthetic note. " * 164)[:4096]
    binary = shake_256(b"synthetic basis").digest(4096)
    for name, body in (("note", note), ("stable_binary", binary)):
        yield name, [body[:2036] + secret + body[2060:] for secret in secrets]
    yield "unrelated", [shake_256(secret).digest(4096) for secret in secrets]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--versions", type=int, default=320)
    parser.add_argument("--stride", type=int, default=16)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if not (1 <= args.versions <= 4096 and 1 <= args.stride <= MAX_STRIDE and 1 <= args.rounds <= 100):
        parser.error("expected 1..4096 prior versions, 1..64 stride and 1..100 rounds")
    results = {name: measure(bodies, args.rounds, args.stride)
               for name, bodies in workloads(args.versions)}
    print(json.dumps(dict(python=platform.python_version(), rounds=args.rounds, results=results),
                     indent=2))


if __name__ == "__main__":
    main()
