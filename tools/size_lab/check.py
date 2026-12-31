"""Check a signed synthetic collection against its pin and original fixture in Python."""

from hashlib import sha256
import hmac
from pathlib import Path
import runpy
from struct import Struct, pack


exchange = runpy.run_path(str(Path(__file__).resolve().parents[1] / "check_paged.py"))
ref = exchange["ref"]
require = ref["require"]
argument = exchange["argument"]
HEADER = Struct(">128s16sQ32sII")
MAX_FILE = 32 * ref["MIB"]
OVERHEAD = 24 + 16


def cbor(value):
    """Encode only the expected fixture types. The fixed maps use integer keys in wire order."""
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return argument(0, value) if value >= 0 else argument(0x20, -1 - value)
    if isinstance(value, bytes):
        return exchange["string"](value, 0x40)
    if isinstance(value, str):
        return exchange["string"](value.encode(), 0x60)
    if isinstance(value, dict):
        entries = (cbor(k) + cbor(v) for k, v in value.items())
        return argument(0xa0, len(value)) + b"".join(entries)
    require(isinstance(value, list), "unknown fixture type")
    return argument(0x80, len(value)) + b"".join(map(cbor, value))


def digest(data):
    return sha256(data).digest()


def expand(prk, context):
    # A 32-byte key needs exactly the first block of RFC 5869 HKDF-Expand.
    return hmac.digest(prk, context + b"\x01", "sha256")


def unlock(envelope, password, group, pin):
    require(isinstance(password, bytes) and password, "expected synthetic password bytes")
    key = ref["output"](ref["sodium"]().crypto_pwhash, 32, 32, password, len(password),
                        envelope[8:24], 2, 64 * ref["MIB"], 2)
    clear = ref["unseal"](key, envelope[:48], envelope[24:])
    writer, _ = ref["keypair"](clear[32:])
    ref["matches"](pin["writer"], list(writer), "writer")
    return writer, hmac.digest(group, clear[:32], "sha256")


def check_entries(group, prk, index, payload, rows, prior, identities):
    seen = set()

    def unique_id(text):
        value = ref["identifier"](text)
        require(value not in seen, "duplicate fixture ID")
        seen.add(value)
        return value

    titles = {title for title, _, _ in rows}
    require(len(titles) == len(rows) and titles == set(identities), "wrong fixture titles")
    expected, hashes = [], []
    current = history = offset = 0
    for title, user, secret in sorted(rows, key=lambda row: identities[row[0]][0]):
        record, username, password, versions = identities[title]
        ids = [unique_id(text) for text in (record, username, password)]
        terms = [title.encode(), user.encode()]
        require(all(len(t) <= 4096 and b"\0" not in t for t in terms), "invalid search term")
        search = b"".join(pack(">H", len(t)) + t for t in terms)
        prefix = b"VLTLVER1" + group + b"".join(ids)
        values = [*prior.get(title, []), secret]
        require(len(values) == len(versions), "wrong fixture version count")
        descriptors = []
        for ordinal, (version, value) in enumerate(zip(versions, values)):
            identifier = unique_id(version)
            plain = value.encode()
            require(1 <= len(plain) <= 4096, "invalid synthetic password length")
            size = len(plain) + OVERHEAD
            descriptors.append([identifier, size])
            packet = payload[offset:offset + size]
            context = digest(prefix + identifier + pack(">I", ordinal) + search)
            require(ref["unseal"](expand(prk, context), context, packet) == plain,
                    "wrong synthetic password")
            entry = pack(">I", len(hashes)) + context + digest(packet)
            hashes.append(digest(b"\x00" + entry))
            offset += size
            if ordinal == len(versions) - 1:
                current += size
            else:
                history += size
        if title == rows[0][0]:
            position = len(hashes) - 1
        expected.append([*ids, title, user, descriptors])
    require(offset == len(payload), "wrong ciphertext total")
    require(index == cbor(expected), "unexpected index, version order or IDs")
    return hashes, position, current, history


def check_signature(writer, signature, aad, hashes, position, receipt):
    # Fold adjacent pairs from the bottom up, carrying an unpaired node unchanged.
    level, selected, siblings = hashes, position, []
    while len(level) > 1:
        neighbor = selected ^ 1
        if neighbor < len(level):
            siblings.append(level[neighbor])
        parents = [digest(b"\x01" + left + right)
                   for left, right in zip(level[::2], level[1::2])]
        if len(level) % 2:
            parents.append(level[-1])
        level = parents
        selected //= 2

    protected = cbor({1: -19, 395: 1})
    if receipt is not None:
        require(siblings, "singletons have no inclusion receipt")
        proof = cbor([len(hashes), position, siblings])
        expected = [protected, {396: {-1: [proof]}}, None, signature]
        require(receipt == argument(0xc0, 18) + cbor(expected), "unexpected inclusion receipt")
    ref["verify"](writer, cbor(["Signature1", protected, aad, level[0]]), signature)


def check(path, pin, password, rows, prior, identities, receipt=None, *, inspect_index=None):
    """Return file byte counts. Optional receipt bytes cover the first title's newest version."""
    require(1 <= len(rows) <= 4096, "invalid fixture size")
    if not isinstance(prior, dict):
        prior = {rows[0][0]: prior}
    require(prior.keys() <= identities.keys() and all(len(p) <= 65535 for p in prior.values()),
            "unexpected history title or count")
    with Path(path).open("rb") as source:
        data = source.read(MAX_FILE + 1)
    require(HEADER.size + 64 <= len(data) <= MAX_FILE, "invalid collection size")
    envelope, group, sequence, parent, count, size = HEADER.unpack_from(data)
    require(envelope[:8] in (b"VLTSET\x01\x01", b"VLTSET\x01\x02"), "unexpected envelope")
    require(group == ref["identifier"](pin["group"]), "wrong group")
    require(sequence > 0 and (sequence == 1) == (parent == bytes(32)), "invalid parent")
    ref["matches"](pin["sequence"], sequence, "sequence")
    require(count == len(rows) + sum(map(len, prior.values())) <= 131072, "wrong leaf count")
    start = HEADER.size + 64
    signature = data[HEADER.size:start]
    encrypted = data[start:start + size]
    require(len(encrypted) == size and OVERHEAD < size <= 8 * ref["MIB"] + OVERHEAD,
            "invalid encrypted index size")
    metadata = data[len(envelope):HEADER.size]
    aad = b"VLTLSET1" + digest(envelope) + metadata + digest(encrypted)
    ref["matches"](pin["digest"], list(digest(aad + signature)), "snapshot digest")
    writer, prk = unlock(envelope, password, group, pin)
    index = ref["unseal"](expand(prk, b"VLTLIDX1"), data[:HEADER.size], encrypted)
    if envelope[7] == 2:
        index = exchange["unframe"](index)
    hashes, position, current, history = check_entries(
        group, prk, index, data[start + size:], rows, prior, identities)
    check_signature(writer, signature, aad, hashes, position, receipt)
    sizes = dict(envelope=len(envelope), header=len(metadata), signature=len(signature),
                 index=size, current=current, history=history)
    require(sum(sizes.values()) == len(data), "collection component sizes disagree")
    if inspect_index is not None:
        inspect_index(index)
    return sizes
