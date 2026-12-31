"""Independent scoped-format conformance fixture. All contents are public test data.

Ordinary writes use fresh randomness. Reproducible streams are reserved for the
checked-in examples. No mode takes credentials or user data.
"""

import argparse
import base64
import ctypes
import ctypes.util
import json
import os
import sys
from copy import deepcopy
from dataclasses import dataclass
from functools import lru_cache
from itertools import count
from pathlib import Path
from struct import pack


MIB = 1 << 20
CATALOG = b"VLTOWN\x01\x01"
UPDATE = b"VLTUPD\x03\x01" + pack(">HI", 1, 64)
PASSWORD = b"scoped conformance only"
KEY_FILE = b"\x00\xffKEY\r\n"
SAMPLE = b"\x00\x7f\x80\xff\x0a"
SEARCH = dict(title="Café ☕", sites=[], usernames=[], tags=["demo"], places=[])


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


@lru_cache(maxsize=1)
def sodium():
    path = os.environ.get("SODIUM_LIBRARY")
    if path is not None:
        require(Path(path).is_absolute(), "SODIUM_LIBRARY must be an absolute path")
    else:
        path = ctypes.util.find_library("sodium") or ctypes.util.find_library("libsodium")
        if not path and sys.platform == "darwin":
            for prefix in ("/opt/homebrew", "/usr/local"):
                candidate = Path(prefix) / "lib/libsodium.dylib"
                if candidate.is_file():
                    path = str(candidate)
                    break
    require(path, "set SODIUM_LIBRARY to the installed libsodium shared library")
    lib = ctypes.CDLL(path)
    buf, size, length = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulonglong
    out_len = ctypes.POINTER(length)

    def bind(function, *types, result=ctypes.c_int):
        function.argtypes = types
        function.restype = result

    bind(lib.sodium_init)
    bind(lib.randombytes_buf, buf, size, result=None)
    bind(lib.crypto_hash_sha256, buf, buf, length)
    bind(lib.crypto_sign_seed_keypair, buf, buf, buf)
    bind(lib.crypto_sign_detached, buf, out_len, buf, length, buf)
    bind(lib.crypto_sign_verify_detached, buf, buf, length, buf)
    bind(lib.crypto_pwhash, buf, length, buf, length, buf, length, size, ctypes.c_int)
    bind(lib.crypto_aead_xchacha20poly1305_ietf_encrypt,
         buf, out_len, buf, length, buf, length, buf, buf, buf)
    bind(lib.crypto_aead_xchacha20poly1305_ietf_decrypt,
         buf, out_len, buf, buf, length, buf, length, buf, buf)
    require(lib.sodium_init() >= 0, "libsodium initialization failed")
    sizes = (
        (lib.crypto_hash_sha256_bytes, 32),
        (lib.crypto_sign_seedbytes, 32),
        (lib.crypto_sign_publickeybytes, 32),
        (lib.crypto_sign_secretkeybytes, 64),
        (lib.crypto_sign_bytes, 64),
        (lib.crypto_pwhash_saltbytes, 16),
        (lib.crypto_aead_xchacha20poly1305_ietf_keybytes, 32),
        (lib.crypto_aead_xchacha20poly1305_ietf_npubbytes, 24),
        (lib.crypto_aead_xchacha20poly1305_ietf_abytes, 16),
    )
    for query, expected in sizes:
        bind(query, result=size)
        require(query() == expected, "unexpected libsodium size for " + query.__name__)
    bind(lib.crypto_pwhash_alg_argon2id13)
    require(lib.crypto_pwhash_alg_argon2id13() == 2, "unexpected password profile")
    return lib


def output(function, size, *args):
    result = ctypes.create_string_buffer(size)
    require(function(result, *args) == 0, function.__name__ + " failed")
    return result.raw


def digest(data):
    return output(sodium().crypto_hash_sha256, 32, data, len(data))


def keypair(seed):
    require(len(seed) == 32, "wrong seed size")
    secret = ctypes.create_string_buffer(64)
    public = output(sodium().crypto_sign_seed_keypair, 32, secret, seed)
    return public, secret.raw


def sign(secret, message):
    require(len(secret) == 64, "wrong signing key size")
    return output(sodium().crypto_sign_detached, 64, None, message, len(message), secret)


def verify(writer, message, signature):
    require(len(writer) == 32 and len(signature) == 64, "wrong signature or writer size")
    status = sodium().crypto_sign_verify_detached(signature, message, len(message), writer)
    require(status == 0, "invalid Ed25519 signature")


def seal(key, aad, plain, nonce):
    require(len(key) == 32 and len(nonce) == 24, "wrong key or nonce size")
    require(1 <= len(plain) <= 8 * MIB, "wrong plaintext size")
    return nonce + output(sodium().crypto_aead_xchacha20poly1305_ietf_encrypt,
                          len(plain) + 16, None, plain, len(plain), aad, len(aad), None, nonce, key)


def unseal(key, aad, packet):
    require(len(key) == 32 and 41 <= len(packet) <= 8 * MIB + 40, "wrong key or packet size")
    nonce, body = packet[:24], packet[24:]
    return output(sodium().crypto_aead_xchacha20poly1305_ietf_decrypt,
                  len(body) - 16, None, None, body, len(body), aad, len(aad), nonce, key)


def compact(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def parse(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(pairs) == len(obj), "duplicate JSON member")
        return obj

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def matches(actual, expected, name):
    # Writer checks include member order and distinguish JSON booleans from numbers.
    require(compact(actual) == compact(expected), "unexpected " + name)


def raw(text, size):
    data = bytes.fromhex(text)
    require(len(data) == size and data.hex() == text, "invalid fixed-size hex")
    return data


def identifier(text):
    data = raw(text, 16)
    require(any(data), "zero ID")
    return data


def personal_prefix(mask):
    require(1 <= mask <= 7, "invalid factor mask")
    return b"VLTLK\x01\x01" + bytes([mask])


def sample_bytes(multipart):
    if multipart:
        return b"\x55" * MIB + b"\xaa" * MIB + SAMPLE
    return SAMPLE


def part_sizes(kind, length):
    require(type(length) is int, "invalid version length")
    if kind == "record":
        require(1 <= length <= 8 * MIB, "invalid record length")
        return [length]
    require(kind == "file" and 0 <= length <= 64 * MIB, "invalid file length")
    stored = max(1, length)  # The empty file has one sentinel byte.
    return [min(MIB, stored - start) for start in range(0, stored, MIB)]


@dataclass(frozen=True)
class Group:
    owner: bytes
    vault: bytes
    group: bytes
    writer: bytes
    generation: int = 1

    def scope(self):
        return dict(owner=self.owner.hex(), vault=self.vault.hex(), group=self.group.hex(),
                    generation=self.generation)

    def prefix(self, purpose):
        return (b"VLTSCP\x01\x01" + bytes([purpose]) + self.owner + self.vault
                + self.group + pack(">Q", self.generation))

    def factor_key(self, prefix, salt, challenge):
        require(len(salt) == 16 and len(challenge) == 32, "wrong salt or challenge size")
        mask = prefix[-1]
        require(mask & 4 or challenge == bytes(32), "challenge without hardware")

        def slot(tag, value):
            data = value if mask & tag else b""
            return pack(">BI", tag, len(data)) + data

        # The reversed challenge is a public test double for the hardware response.
        slots = slot(1, PASSWORD) + slot(2, KEY_FILE) + slot(4, challenge[::-1])
        factors = prefix + self.owner + self.vault + challenge + slots
        return output(sodium().crypto_pwhash, 32, 32, factors, len(factors), salt, 2, 64 * MIB, 2)

    def signer_aad(self):
        return b"VLTLSG\x01\x01" + self.owner + self.vault + self.writer

    def checkpoint(self, head):
        return dict(head=head, writer=self.writer.hex())

    def catalog(self, personal, signer, wrapped, head):
        grant = dict(scope=self.scope(), checkpoint=self.checkpoint(head), wrapped=wrapped.hex())
        return dict(owner=self.owner.hex(), vault=self.vault.hex(), personal=personal.hex(),
                    signer=signer.hex(), grants=[grant])

    def index(self, operation, history, current):
        row = dict(current=current, search=SEARCH, history=history)
        authority = digest(pack(">Q", 1) + self.writer).hex()
        return dict(previous=None, merged=None, operation=operation,
                    authority=authority, rows=[row])

    def part_context(self, purpose, descriptor):
        kind = {"record": 1, "file": 2}[descriptor["kind"]]
        return (self.prefix(purpose) + bytes([kind]) + identifier(descriptor["id"])
                + identifier(descriptor["version"]) + pack(">Q", descriptor["length"]))

    def part_aad(self, descriptor, number, total):
        return self.part_context(1, descriptor) + pack(">II", number, total)

    def binding(self, descriptor):
        digests = b"".join(raw(address, 32) for address in descriptor["parts"])
        return self.part_context(2, descriptor) + digests

    def proof_message(self, binding, wrapped):
        return self.prefix(5) + b"ed25519-v1" + self.writer + binding + wrapped


def record(record_id, field_ids, empty, sample=None):
    def field(field_id, label, value, kind, protected):
        info = dict(kind=kind, protected=protected, inferred=False, origin=None,
                    reference=None, external_id=None)
        return dict(id=field_id, label=label,
                    value=base64.b64encode(value).decode("ascii"), info=info)

    metadata = dict(kind="login", creator=None, folder=None, created_at=-1, modified_at=None,
                    expires_at=None, trash=None, project=None, external_id=None,
                    former_names=[], retired_ids=[])
    files = [dict(name="empty.bin", ticket=empty)]
    if sample is not None:
        files.append(dict(name="sample.bin", ticket=sample))
    token = b"\x00\x01\x02\xff" if sample is None else b"\x00A\xff\nB"
    fields = [field(field_ids[0], "Token", token, "secret", True),
              field(field_ids[1], "Note", "line 1\n雪".encode("utf-8"), "text", False)]
    return dict(id=record_id, search=SEARCH, metadata=metadata, fields=fields,
                names=[], names_withheld=False, files=files)


def write(directory: Path, *, vector=False, encode=None, multipart=False, mask=1, profile=None,
          record_bodies=None, public_fixture=None):
    """Create the public fixture. Tests may supply an encoder to exercise wire rules."""
    require(not vector or (encode is None and not multipart and mask == 1 and profile is None
                           and record_bodies is None and public_fixture is None),
            "fixed inputs are exclusive to the published vector")
    require(public_fixture is None or (profile is not None and public_fixture in
            (b"simple", b"detailed-files")), "unknown public package fixture")
    prefix = personal_prefix(mask)
    directory.mkdir(mode=0o700)
    store = directory / "store"
    store.mkdir(mode=0o700)
    sequence = count()

    def draw(size=32):
        if vector or public_fixture is not None:
            require(1 <= size <= 32, "unsupported deterministic fixture length")
            label = b"scoped public fixture v1" if vector else b"scoped public compact " + public_fixture
            return digest(label + pack(">I", next(sequence)))[:size]
        data = ctypes.create_string_buffer(size)
        sodium().randombytes_buf(data, size)
        return data.raw

    def serialize(kind, obj):
        # A malformed example must not change shared tickets or the next test's search terms.
        return compact(obj) if encode is None else encode(kind, deepcopy(obj))

    def put(packet):
        address = digest(packet).hex()
        with (store / (address + ".object")).open("xb") as target:
            target.write(packet)
        return address

    seed, personal_key, group_key = draw(), draw(), draw()
    writer, signing_key = keypair(seed)
    group = Group(draw(16), draw(16), draw(16), writer)

    def ticket(kind, object_id, plain):
        version_key = draw()
        descriptor = dict(kind=kind, id=object_id, version=draw(16).hex(),
                          length=len(plain), parts=[])
        sizes = part_sizes(kind, len(plain))
        payload = plain or b"\x00"
        start = 0
        for number, size in enumerate(sizes):
            aad = group.part_aad(descriptor, number, len(sizes))
            packet = seal(version_key, aad, payload[start:start + size], draw(24))
            descriptor["parts"].append(put(packet))
            start += size
        binding = group.binding(descriptor)
        wrapped = seal(group_key, binding, version_key, draw(24))
        signature = sign(signing_key, group.proof_message(binding, wrapped))
        proof = {"ed25519-v1": dict(writer=writer.hex(), signature=signature.hex())}
        return dict(descriptor=descriptor, wrapped=wrapped.hex(), proof=proof)

    record_id, field_ids = draw(16).hex(), [draw(16).hex(), draw(16).hex()]
    if record_bodies is None:
        empty = ticket("file", draw(16).hex(), b"")
        sample = ticket("file", draw(16).hex(), sample_bytes(multipart))
        old = serialize("history", record(record_id, field_ids, empty))
        new = serialize("record", record(record_id, field_ids, empty, sample))
    else:
        old, new = record_bodies(record_id, field_ids)
    history = ticket("record", record_id, old)
    current = ticket("record", record_id, new)
    index = group.index(draw(16).hex(), [history], current)
    if profile is None:
        header, catalog_tag, body = UPDATE, CATALOG, serialize("index", index)
    else:
        header, catalog_tag = profile.update_header, profile.catalog_tag
        body = profile.pages(group, group_key, index, put, draw)
    aad = group.prefix(3) + header
    encrypted = seal(group_key, aad, body, draw(24))
    update = put(header + encrypted + sign(signing_key, aad + digest(encrypted)))

    salt, nonce = draw(16), draw(24)
    challenge = draw() if mask & 4 else bytes(32)
    header = prefix + salt + nonce
    key = group.factor_key(prefix, salt, challenge)
    personal = prefix + salt + seal(key, header, personal_key, nonce) + challenge
    signer = seal(personal_key, group.signer_aad(), seed, draw(24))
    wrapped = seal(personal_key, group.prefix(4), group_key, draw(24))
    catalog = group.catalog(personal, signer, wrapped, update)
    message = catalog_tag + serialize("catalog", catalog)
    head = put(message + sign(signing_key, message))
    (store / (group.vault.hex() + ".head")).write_bytes(head.encode("ascii"))
    identity = dict(owner=group.owner.hex(), vault=group.vault.hex(), group=group.group.hex(),
                    head=head, writer=writer.hex())
    (directory / "identity.json").write_bytes(compact(identity))


def read(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(1 <= len(data) <= limit, "invalid file size")
    return data


def get(store, address, limit=8 * MIB):
    expected = raw(address, 32)
    packet = read(store / (address + ".object"), limit)
    require(digest(packet) == expected, "object address mismatch")
    return packet


def read_json_catalog(group, encoded):
    catalog = parse(encoded)
    grant, = catalog["grants"]
    head = grant["checkpoint"]["head"]
    personal = raw(catalog["personal"], 128)
    signer = raw(catalog["signer"], 72)
    wrapped = raw(grant["wrapped"], 72)
    expected = group.catalog(personal, signer, wrapped, head)
    require(encoded == compact(expected), "unexpected catalog contents or encoding")
    return head, personal, signer, wrapped


def open_catalog(group, packet, mask, *, prefix=CATALOG, decode=read_json_catalog):
    require(packet.startswith(prefix), "unexpected catalog header")
    verify(group.writer, packet[:-64], packet[-64:])
    head, personal, signer, wrapped = decode(group, packet[len(prefix):-64])
    prefix = personal_prefix(mask)
    require(personal.startswith(prefix), "wrong factors")
    key = group.factor_key(prefix, personal[8:24], personal[96:])
    personal_key = unseal(key, personal[:48], personal[24:96])
    seed = unseal(personal_key, group.signer_aad(), signer)
    require(keypair(seed)[0] == group.writer, "signing seed does not match the pinned writer")
    group_key = unseal(personal_key, group.prefix(4), wrapped)
    require(any(personal_key) and any(group_key), "invalid local key")
    return head, group_key, (personal, signer, wrapped)


def open_index(group, packet, group_key):
    require(packet.startswith(UPDATE), "unexpected group update header")
    aad = group.prefix(3) + UPDATE
    encrypted = packet[len(UPDATE):-64]
    verify(group.writer, aad + digest(encrypted), packet[-64:])
    body = unseal(group_key, aad, encrypted)
    index = parse(body)
    row, = index["rows"]
    history = row["history"]
    current = row["current"]
    identifier(index["operation"])
    expected = group.index(index["operation"], history, current)
    for key in ("previous", "merged"):
        parent = index.get(key)
        if parent is not None:
            raw(parent["head"], 32)
            expected[key] = group.checkpoint(parent["head"])
    require(not index["merged"] or index["previous"] and index["merged"] != index["previous"],
            "invalid merge parents")
    if "depths" in row:
        expected["rows"][0]["depths"] = list(range(len(history) + 1))
    require(body == compact(expected), "unexpected index contents or encoding")
    return index


def open_version(group, store, group_key, ticket, kind, *, read_part=get):
    descriptor = ticket["descriptor"]
    addresses = descriptor["parts"]
    length = descriptor["length"]
    sizes = part_sizes(kind, length)
    require(isinstance(addresses, list) and len(addresses) == len(sizes), "wrong part count")
    require(descriptor["id"] != descriptor["version"], "version ID equals object ID")
    wrapped = raw(ticket["wrapped"], 72)
    signature = raw(ticket["proof"]["ed25519-v1"]["signature"], 64)
    proof = {"ed25519-v1": dict(writer=group.writer.hex(), signature=signature.hex())}
    expected = dict(kind=kind, id=descriptor["id"], version=descriptor["version"],
                    length=length, parts=addresses)
    matches(ticket, dict(descriptor=expected, wrapped=wrapped.hex(), proof=proof), "ticket")

    binding = group.binding(descriptor)
    verify(group.writer, group.proof_message(binding, wrapped), signature)
    version_key = unseal(group_key, binding, wrapped)
    require(any(version_key), "invalid version key")
    plain = bytearray()
    for number, (address, size) in enumerate(zip(addresses, sizes)):
        part = read_part(store, address, size + 40)
        require(len(part) == size + 40, "part length mismatch")
        aad = group.part_aad(descriptor, number, len(sizes))
        plain.extend(unseal(version_key, aad, part))
    require(length or plain == b"\x00", "wrong empty file sentinel")
    return bytes(plain) if length else b""


def open_record(group, store, key, ticket):
    body = open_version(group, store, key, ticket, "record")
    obj = parse(body)
    require(body == compact(obj), "unexpected record encoding")
    return obj


@dataclass(frozen=True)
class Checked:
    group: Group
    head: str
    wrappers: tuple
    update: str
    operation: str
    versions: list


def read_identity(directory, generation=1):
    identity = parse(read(directory / "identity.json", 4096))
    require(set(identity) == {"owner", "vault", "group", "head", "writer"}, "wrong identity")
    ids = [identifier(identity[key]) for key in ("owner", "vault", "group")]
    require(len(set(ids)) == 3, "repeated scope ID")
    group = Group(*ids, raw(identity["writer"], 32), generation)
    return group, identity["head"]


def check_group(group, store, key, update, *, edited=False, multipart=False):
    index = open_index(group, get(store, update), key)
    row = index["rows"][0]
    versions = row["history"] + [row["current"]]
    require(len(versions) == (3 if edited else 2), "unexpected revision count")
    history, current = versions[:2]
    old = open_record(group, store, key, history)
    new = open_record(group, store, key, current)

    record_id = current["descriptor"]["id"]
    require(history["descriptor"]["id"] == record_id, "record ID changed")
    require(history["descriptor"]["version"] != current["descriptor"]["version"],
            "duplicate record version")
    field_ids = [field["id"] for field in old["fields"]]
    require(len(field_ids) == 2 and identifier(field_ids[0]) != identifier(field_ids[1]),
            "invalid field IDs")
    empty = old["files"][0]["ticket"]
    sample = new["files"][1]["ticket"]
    matches(old, record(record_id, field_ids, empty), "historical record")
    matches(new, record(record_id, field_ids, empty, sample), "current record")
    require(empty["descriptor"]["id"] != sample["descriptor"]["id"], "duplicate file ID")
    require(open_version(group, store, key, empty, "file") == b"", "unexpected empty file")
    require(open_version(group, store, key, sample, "file") == sample_bytes(multipart),
            "unexpected sample file")

    return index, versions, new


def check(directory: Path, prior=None, *, multipart=False, mask=1):
    """Verify the public fixture, optionally after one independently authored edit."""
    group, root = read_identity(directory)
    store = directory / "store"
    head = read(store / (group.vault.hex() + ".head"), 64)
    require(head == root.encode("ascii"), "unexpected catalog head")
    update, key, wrappers = open_catalog(group, get(store, root), mask)
    index, versions, new = check_group(group, store, key, update,
                                       edited=prior is not None, multipart=multipart)
    if prior is not None:
        require(group == prior.group and wrappers == prior.wrappers, "edit changed enrollment")
        require(index["operation"] != prior.operation, "repeated operation ID")
        matches(index["previous"], group.checkpoint(prior.update), "edit parent")
        require(index["merged"] is None, "ordinary edit acquired a merge parent")
        backup = read(store / (group.vault.hex() + ".backup"), 64)
        require(backup == prior.head.encode("ascii"), "wrong previous root")
        matches(versions[:2], prior.versions, "retained versions")
        require(len({t["descriptor"]["version"] for t in versions}) == 3, "version ID reused")
        edited = versions[-1]
        require(edited["descriptor"]["id"] == versions[0]["descriptor"]["id"],
                "record ID changed on edit")
        contents = open_record(group, store, key, edited)
        new["fields"][1]["value"] = base64.b64encode(b"edited by Rust").decode("ascii")
        matches(contents, new, "edited record")
    return Checked(group, root, wrappers, update, index["operation"], versions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("write", "vector", "check"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.mode == "check":
        check(args.directory)
    else:
        write(args.directory, vector=args.mode == "vector")


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError) as error:
        sys.exit(f"Scoped conformance fixture failed ({error})")
