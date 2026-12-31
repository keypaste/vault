"""Account for synthetic immutable packets and publication bytes outside the timed process."""

import hashlib
import struct

HEADER_SIZE = 125
ENTRY = struct.Struct(">32sI")


def _header(stream):
    header = stream.read(HEADER_SIZE)
    if len(header) != HEADER_SIZE or header[:8] != b"VLTPKG\x01\x01":
        raise ValueError("Unknown package framing")
    return header, int.from_bytes(header[40:44], "big")


def packets(db):
    with db.open("rb") as stream:
        return _header(stream)[1]


def size(db):
    if db.is_dir():
        return sum(path.stat().st_size for path in db.iterdir())
    return db.stat().st_size


def inventory(db, capture=None):
    objects = {}

    def check(address, packet):
        if address in objects or hashlib.sha256(packet).digest() != address:
            raise ValueError("Duplicate or changed immutable object")
        objects[address] = len(packet)
        if capture is not None:
            capture[address] = packet

    if db.is_dir():
        head, = db.glob("*.head")
        backup = head.with_suffix(".backup")
        for path in db.glob("*.object"):
            check(bytes.fromhex(path.stem), path.read_bytes())
        return (objects, bytes.fromhex(head.read_text()),
                bytes.fromhex(backup.read_text()) if backup.exists() else None)

    with db.open("rb") as stream:
        header, count = _header(stream)
        rows = stream.read(count * ENTRY.size)
        for address, length in ENTRY.iter_unpack(rows):
            check(address, stream.read(length))
        if stream.read(1) or len(objects) != count:
            raise ValueError("Packet lengths disagree with package size")
    return objects, header[60:92], header[93:] if header[92] else None


def changes(original, db):
    before, head, _ = original
    after, current, backup = inventory(db)
    if current == head or backup != head or not before.items() <= after.items():
        raise ValueError("Edit lost an immutable packet or its predecessor")
    added = after.keys() - before.keys()
    if current not in added:
        raise ValueError("Edit did not publish a new catalog")
    payload = sum(after[address] for address in added)
    result = dict(retained_packets=len(before), retained_object_bytes=sum(before.values()),
                  new_packets=len(added), added_object_bytes=payload)
    # A directory publishes two hex pointers. A file stages packets and replaces the package.
    if db.is_dir():
        pointers = sum(path.stat().st_size for path in db.iterdir() if path.suffix in (".head", ".backup"))
        return dict(result, pointer_bytes=pointers, application_write_bytes=payload+pointers)
    replacement = db.stat().st_size
    return dict(result, staging_bytes=payload, replacement_bytes=replacement,
                application_write_bytes=payload+replacement)
