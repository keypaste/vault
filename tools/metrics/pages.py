"""Measure independent compression of real index pages from a fresh synthetic Scoped 5 or CompactLogin file."""

import argparse
from compression import zstd
import gzip
import json
from math import isqrt
import os
import random
from pathlib import Path
import runpy
from statistics import median
from struct import pack, unpack_from
import tempfile
import time
import zlib


HERE = Path(__file__).resolve().parent
schema = runpy.run_path(str(HERE.parent / "check_schema.py"))["decode"]
exchange = runpy.run_path(str(HERE.parent / "check_paged.py"))
workload = runpy.run_path(str(HERE / "workload.py"))
reference = exchange["ref"]
require = reference["require"]
MAX_PAGE = 8 * 1024**2 - 40
MAX_HISTORY = 2 + 64 * 256
RAW, GZIP, ZSTANDARD = range(3)


def encode(kind, page):
    if kind == GZIP:
        return gzip.compress(page, compresslevel=6, mtime=0)
    if kind == ZSTANDARD:
        return zstd.compress(page, level=3)
    raise ValueError("Unknown compressor")


def frame(kind, page, limit):
    # Experimental inner envelope. Each page can fall back to raw bytes.
    require(0 < len(page) <= limit, "invalid expanded size")
    body = encode(kind, page)
    if len(body) >= len(page):
        body, kind = page, RAW
    require(len(body) <= limit - 5, "page needs splitting to fit the envelope")
    return pack(">BI", kind, len(page)) + body


def expand(packet, limit):
    require(5 < len(packet) <= limit, "invalid frame size")
    kind, count = unpack_from(">BI", packet)
    require(0 < count <= limit, "invalid expanded size")
    data = packet[5:]
    if kind == RAW:
        require(len(data) == count, "wrong raw length")
        return data
    if kind == GZIP:
        decoder = zlib.decompressobj(wbits=31)
    elif kind == ZSTANDARD:
        window = max(10, (limit - 1).bit_length())
        decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: window})
    else:
        raise ValueError("Unknown frame type")
    value = decoder.decompress(data, count + 1)
    require(len(value) == count and decoder.eof and not decoder.unused_data,
            "expected exactly one complete bounded frame")
    return value


def check_limits():
    for kind in (GZIP, ZSTANDARD):
        sample = b"x" * 2048
        packet = frame(kind, sample, MAX_HISTORY)
        boundary = random.Random(0).randbytes(MAX_HISTORY)
        packed = frame(kind, boundary[:-5], MAX_HISTORY)
        require(len(packed) == MAX_HISTORY and expand(packed, MAX_HISTORY) == boundary[:-5],
                "maximum raw frame failed")
        try:
            frame(kind, boundary, MAX_HISTORY)
        except ValueError:
            pass
        else:
            raise ValueError("An oversized frame needs repaging")
        require(expand(packet, MAX_HISTORY) == sample, "compressed sample failed")
        require(expand(frame(kind, b"x", MAX_HISTORY), MAX_HISTORY) == b"x", "raw fallback failed")
        for invalid in (
            packet[:-1], packet + packet[5:], bytes([99]) + packet[1:],
            pack(">BI", kind, 1) + packet[5:], pack(">BI", kind, MAX_HISTORY + 1) + packet[5:],
        ):
            try:
                expand(invalid, MAX_HISTORY)
            except (ValueError, zlib.error, zstd.ZstdError):
                continue
            raise ValueError("Accepted an incomplete, extra or oversized frame")


def package_part(objects, address, limit):
    # The inventory checked each digest before passing this immutable packet to the reader.
    packet = objects[bytes.fromhex(address)]
    require(0 < len(packet) <= limit, "invalid package part size")
    return packet


def check_login(group, objects, key, ticket, search, user, password, compact):
    identifier, version, size, part, wrapped, scheme, _, signature = ticket
    require(scheme == 1, "unexpected proof scheme")
    descriptor = dict(kind="record", id=identifier.hex(), version=version.hex(),
                      length=size, parts=[part.hex()])
    proof = {"ed25519-v1": dict(writer=group.writer.hex(), signature=signature.hex())}
    expanded = dict(descriptor=descriptor, wrapped=wrapped.hex(), proof=proof)
    body = reference["open_version"](group, objects, key, expanded, "record", read_part=package_part)
    if compact:
        login = schema("compact-login", body)
        if password is None:
            # The signed delta carrier must open without knowing the original value.
            password = login[4]
        fields = exchange["check_compact_login"](body, identifier, search, user, password)
        return fields, body
    record = schema("record", body)
    require(record[:2] == [identifier, search] and search[2] == [user], "wrong record or search")
    values = [field[1:3] for field in record[3]]
    require(values == [["UserName", user.encode()], ["Password", password.encode()]],
            "wrong synthetic fields")
    return tuple(field[0] for field in record[3]), body


def pages(identity, objects, logins, prior, compact, historical, framed):
    profile = "CompactFixture" if compact else "Scoped5Fixture"
    fixture = exchange["FramedFixture" if framed else profile]()
    writer = bytes.fromhex(identity["pin"]["writer"])
    group = reference["Group"](*(bytes.fromhex(identity[k]) for k in ("owner", "vault", "group")),
                               writer)
    catalog = objects[bytes.fromhex(identity["pin"]["head"])]
    root, key, _ = reference["open_catalog"](
        group, catalog, 1, prefix=fixture.catalog_tag, decode=fixture.decode_catalog)
    schema("catalog", catalog[len(fixture.catalog_tag):-64])
    packet = objects[bytes.fromhex(root)]
    header = fixture.update_header
    require(packet.startswith(header), "wrong signed root profile")
    aad = group.prefix(3) + header
    ciphertext = packet[len(header):-64]
    reference["verify"](writer, aad + reference["digest"](ciphertext), packet[-64:])
    root = schema("root", reference["unseal"](key, aad, ciphertext))
    result = {"current": [], "history": []}
    sizes = dict(catalog=len(catalog), root=len(packet), records=0, current=0, history=0)
    expected = {title: (user, secret) for title, user, secret in logins}
    first = logins[0][0]

    target = min(64, max(8, (isqrt(len(logins)) + 1) // 2)) if compact else 64
    require(len(root[4]) == (len(logins) + target - 1) // target, "wrong fresh page count")
    for address in root[4]:
        page = reference["unseal"](key, group.prefix(fixture.current_context), objects[address])
        sizes["current"] += len(objects[address])
        page = fixture.expand(page, MAX_PAGE)
        rows = schema("current5", page)
        require(1 <= len(rows) <= target, "unexpected fresh page size")
        result["current"].append(page)
        for i, row in enumerate(rows):
            ticket, search, _, alternatives, _, count, _, history = row
            require(not alternatives and ticket[6] == (writer if i == 0 else 0),
                    "unexpected current writer or conflict in single-writer fixture")
            title = search[0]
            user, password = expected.pop(title)
            require(count == (len(prior) if title == first else 0), "wrong record history")
            fields, _ = check_login(group, objects, key, ticket, search, user, password, compact)
            sizes["records"] += len(objects[ticket[3]])
            for ordinal, block in enumerate(history):
                aad = group.prefix(fixture.history_context) + ticket[0] + pack(">I", ordinal)
                data = reference["unseal"](key, aad, objects[block])
                data = fixture.expand(data, MAX_HISTORY)
                older = schema("history5", data)
                require(len(older) == min(64, count), "unexpected history size")
                for j, (past, _) in enumerate(older):
                    require(past[0] == ticket[0] and past[6] == (writer if j == 0 else 0),
                            "unexpected historical identity or writer")
                    password = prior[ordinal * 64 + j]
                    old, body = check_login(group, objects, key, past, search, user, password, compact)
                    require(old == fields, "changed field identity")
                    sizes["records"] += len(objects[past[3]])
                    historical.append((past[1], body))
                sizes["history"] += len(objects[block])
                count -= len(older)
                result["history"].append(data)
            require(count == 0, "missing historical page")
    require(not expected, "missing synthetic logins")
    return result, sizes


def collection(binary, source, identity, env, rows, prior, factors, payload, rounds):
    # Only the synthetic, already-verified index is eligible for this frame experiment.
    study = runpy.run_path(str(HERE.parent / "size_lab" / "check.py"))
    ids = json.loads(workload["run"]([binary, "verify", source], env,
                                     factors + workload["encode"](identity) + payload)[0])
    program = binary.with_name("size_lab")
    path = source.with_suffix(".set")
    pin = json.loads(workload["run"]([program, "seed", path], env,
                                     factors + payload + workload["encode"](ids))[0])
    indexes = []
    parts = study["check"](path, pin, reference["PASSWORD"], rows, prior, ids,
                            inspect_index=indexes.append)
    size = sum(parts.values())
    results = {}
    for kind, name in ((GZIP, "gzip_6"), (ZSTANDARD, "zstd_3")):
        stats = measure(kind, indexes, reference["MIB"] * 8, rounds)
        results[name] = dict(pages=dict(index=stats),
                             estimated_file_bytes=size - parts["index"] + stats["sealed_bytes"])
    return dict(file_bytes=size, component_bytes=parts, results=results)


def fixture(binary, records, history, compact=False, collection_rounds=None, framed=False, frames=None):
    rows, prior, _ = workload["data"](records, history)
    encode_json = workload["encode"]
    if frames is not None:
        require(len(frames) == history and compact and not framed, "expected a compact frame carrier")
        prior = frames
    sample = encode_json(dict(rows=rows, prior=prior if frames is None else list(map(list, frames))))
    factors = reference["PASSWORD"] + b"\n"
    with tempfile.TemporaryDirectory(prefix="vault-page-study-") as scratch:
        env = dict(HOME=scratch, TMPDIR=scratch, PATH="/usr/bin:/bin", LANG="C")
        mode, filename = ("seed-compact-pages", "compact") if compact else ("seed-pages", "scoped5")
        if frames is not None:
            mode = "seed-history-frames"
        if framed:
            mode, filename = "seed-zstd-pages", "compact_zstd"
        output, _ = workload["run"]([binary, mode, scratch], env, factors + sample)
        identity, = json.loads(output)
        db = Path(scratch) / f"{filename}.vault"
        checked, _ = workload["run"]([binary, "check-pages", db], env, factors + encode_json(identity))
        require(json.loads(checked) == [records, records + history], "Rust inspection disagreed")
        objects = {}
        _, head, _ = workload["STORES"]["inventory"](db, capture=objects)
        require(head.hex() == identity["pin"]["head"], "unexpected head")
        historical = []
        expected = prior if frames is None else [None] * history
        groups, sizes = pages(identity, objects, rows, expected, compact, historical, framed)
        require(len(historical) == history, "wrong prior body count")
        layout = workload["STORES"]
        sizes["framing"] = layout["HEADER_SIZE"] + layout["ENTRY"].size * len(objects)
        size = db.stat().st_size
        require(sum(sizes.values()) == size, "packet totals disagree with package length")
        batch = None
        if collection_rounds is not None:
            batch = collection(binary, db, identity, env, rows, prior, factors, sample, collection_rounds)
        return groups, sizes, size, historical, batch


def signed_round_trip(binary, frames):
    # The outer record carries opaque bytes. Rust signs every version and reopens in a new process.
    _, _, size, past, _ = fixture(binary, 1, len(frames), compact=True, frames=frames)
    return size, [schema("compact-login", body)[4] for _, body in past]


def measure(kind, values, limit, rounds):
    samples = []
    for _ in range(rounds):
        a = time.perf_counter_ns()
        packets = [frame(kind, page, limit) for page in values]
        b = time.perf_counter_ns()
        recovered = [expand(packet, limit) for packet in packets]
        c = time.perf_counter_ns()
        require(recovered == values, "a page changed in compression")
        samples.append(((b - a) / 1000, (c - b) / 1000))
    # Seal and authenticate each frame independently, outside the compression timer.
    key = os.urandom(32)
    sealed = []
    for i, packet in enumerate(packets):
        aad = b"VLTZLAB1" + pack(">II", i, limit)
        cipher = reference["seal"](key, aad, packet, os.urandom(24))
        clear = reference["unseal"](key, aad, cipher)
        require(expand(clear, limit) == values[i], "encrypted page recovery changed data")
        sealed.append(len(cipher))
    return dict(pages=len(values), raw_bytes=sum(map(len, values)), sealed_bytes=sum(sealed),
                framed_bytes=sum(map(len, packets)), fallbacks=sum(p[0] == RAW for p in packets),
                encode_us=median(t[0] for t in samples), decode_us=median(t[1] for t in samples))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--compact", action="store_true", help="use fresh compact logins")
    parser.add_argument("--framed", action="store_true",
                        help="read and verify compressed compact pages written by the study build")
    parser.add_argument("--collection", action="store_true",
                        help="also frame the signed collection's encrypted index")
    parser.add_argument("--deltas", action="store_true",
                        help="measure VCDIFF on the actual prior bodies")
    parser.add_argument("--xdelta3", type=Path, help="independently decode a sample of history patches")
    parser.add_argument("--records", type=int, default=1000)
    parser.add_argument("--history", type=int, default=0)
    parser.add_argument("--rounds", type=int, default=11)
    args = parser.parse_args()
    if not 1 <= args.records <= 16384 or not 0 <= args.history <= 65535 or args.rounds < 1:
        parser.error("expected 1..16384 records, 0..65535 past versions and positive rounds")
    os.umask(0o077)
    check_limits()
    binary = args.binaries.resolve() / "scoped_metrics"
    if args.framed:
        args.compact = True
    if args.collection and (not args.compact or args.records > 4096 or args.history > 320):
        parser.error("--collection expects --compact, at most 4096 records and 320 prior logins")
    if args.xdelta3:
        args.deltas = True
    if args.deltas and (not args.history or args.rounds > 100):
        parser.error("the delta study needs history and supports up to 100 rounds")
    if args.xdelta3 and args.history < 2:
        parser.error("an external delta check needs at least two prior versions")
    groups, sizes, size, history, batch = fixture(
        binary, args.records, args.history, args.compact, args.rounds if args.collection else None,
        framed=args.framed)
    results = {}
    for kind, name in ((GZIP, "gzip_6"), (ZSTANDARD, "zstd_3")):
        measurements = {key: measure(kind, data, MAX_HISTORY if key == "history" else MAX_PAGE,
                                     args.rounds)
                        for key, data in groups.items() if data}
        delta = sum(m["sealed_bytes"] - sizes[key] for key, m in measurements.items())
        results[name] = dict(pages=measurements, estimated_file_bytes=size + delta)
    if batch is not None:
        results["collection"] = batch
    if args.deltas:
        study = runpy.run_path(str(HERE / "delta_frames.py"))
        results["history_delta"] = study["experiment"](
            history, args.xdelta3, args.rounds, lambda frames: signed_round_trip(binary, frames))
    profile = "compact" if args.compact else "scoped5"
    print(json.dumps(dict(records=args.records, history=args.history, rounds=args.rounds,
                          profile="compact_zstd" if args.framed else profile,
                          file_bytes=size, component_bytes=sizes, zlib=zlib.ZLIB_RUNTIME_VERSION,
                          zstd=zstd.zstd_version_info, results=results), indent=2))


if __name__ == "__main__":
    main()
