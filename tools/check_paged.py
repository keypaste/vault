"""Exchange one synthetic Scoped 4 group with Rust using independent fixed CBOR layouts."""

import base64
from pathlib import Path
import runpy
from struct import pack, unpack
import sys
import tempfile


checks = runpy.run_path(str(Path(__file__).with_name("check_scoped.py")))
ref = checks["reference"]
require = ref["require"]
get = ref["get"]
digest = ref["digest"]
unseal = ref["unseal"]
engine = checks["engine"]


def ticket(value):
    # All record lengths in this fixture take a two-byte CBOR argument.
    d = value["descriptor"]
    proof = value["proof"]["ed25519-v1"]
    require(256 <= d["length"] <= 65535, "expected fixture record size")
    return bytes.fromhex(
        "88 50" + d["id"] + "50" + d["version"] + "19" + pack(">H", d["length"]).hex()
        + "5820" + d["parts"][0] + "5848" + value["wrapped"] + "01 5820" + proof["writer"]
        + "5840" + proof["signature"])


def read_ticket(data):
    parts = unpack(">2x16sx16sxH2x32s2x72s3x32s2x64s", data)
    record, version, length, part, wrapped, writer, signature = parts
    d = dict(kind="record", id=record.hex(), version=version.hex(), length=length,
             parts=[part.hex()])
    proof = {"ed25519-v1": dict(writer=writer.hex(), signature=signature.hex())}
    result = dict(descriptor=d, wrapped=wrapped.hex(), proof=proof)
    require(ticket(result) == data, "unexpected record ticket encoding")
    return result


def current_page(current, count, history):
    search = b"\x85\x69" + "Café ☕".encode() + b"\x80\x80\x81\x64demo\x80"
    return (b"\x81\x88" + ticket(current) + search + b"\xf4\x80\x81" +
            bytes([count, count, count]) + b"\x81\x58\x20" + history)


def history_page(past):
    return bytes([0x80 + len(past)]) + b"".join(
        b"\x82" + ticket(old) + bytes([i]) for i, old in enumerate(past))


def root(group, operation, address, previous):
    parent = (b"\xf6" if previous is None else
              b"\x82\x58\x20" + bytes.fromhex(previous) + b"\x58\x20" + group.writer)
    authority = digest(pack(">Q", 1) + group.writer)
    return (b"\x85" + parent + b"\xf6\x50" + operation + b"\x58\x20" +
            authority + b"\x81\x58\x20" + address)


class Fixture:
    update_header = b"VLTUPD\x04\x01" + pack(">HI", 1, 64)
    catalog_tag = b"VLTOWN\x02\x01"

    def pages(self, group, key, index, put, draw):
        def store(aad, body):
            return bytes.fromhex(put(ref["seal"](key, aad, body, draw(24))))

        row, = index["rows"]
        self.versions = row["history"] + [row["current"]]
        self.record_id = bytes.fromhex(row["current"]["descriptor"]["id"])
        self.operation = bytes.fromhex(index["operation"])
        self.aad = group.prefix(8) + self.record_id + pack(">I", 0)
        history = store(self.aad, history_page(row["history"]))
        page = store(group.prefix(7), current_page(row["current"], 1, history))
        return root(group, self.operation, page, None)

    def verify_edit(self, source, edited):
        group, before = ref["read_identity"](source)
        author, head = ref["read_identity"](edited)
        require(author == group and head != before, "unexpected edited identity")
        store = edited / "store"
        pointer = store / group.vault.hex()
        require(pointer.with_suffix(".head").read_bytes() == head.encode(), "wrong head")
        require(pointer.with_suffix(".backup").read_bytes() == before.encode(), "wrong backup")
        catalog = ref["open_catalog"]
        prior, _, enrollment = catalog(group, get(store, before), 1, prefix=self.catalog_tag)
        pin, key, wrappers = catalog(group, get(store, head), 1, prefix=self.catalog_tag)
        require(wrappers == enrollment, "edit changed credentials")

        packet = get(store, pin)
        tag = self.update_header
        require(packet.startswith(tag), "unexpected root header")
        aad = group.prefix(3) + tag
        encrypted = packet[len(tag):-64]
        ref["verify"](group.writer, aad + digest(encrypted), packet[-64:])
        body = unseal(key, aad, encrypted)
        # An ordinary edit has one 69-byte parent and a null second parent.
        operation = body[72:88]
        page = body[-32:]
        require(len(operation) == 16 and any(operation) and operation != self.operation,
                "missing or reused operation")
        require(body == root(group, operation, page, prior), "wrong root or parent")
        data = unseal(key, group.prefix(7), get(store, page.hex()))
        current = read_ticket(data[2:249])
        require(data == current_page(current, 2, data[-32:]), "wrong current page")
        history = unseal(key, self.aad, get(store, data[-32:].hex()))
        require(history == history_page(self.versions), "wrong order or retained tickets")

        versions = self.versions + [current]
        require(len({t["descriptor"]["version"] for t in versions}) == 3, "duplicate version")
        require(all(bytes.fromhex(t["descriptor"]["id"]) == self.record_id for t in versions),
                "changed record ID")
        old, middle, latest = [ref["open_record"](group, store, key, t) for t in versions]
        require(old["files"][0] == middle["files"][0], "missing old file")
        middle["fields"][1]["value"] = base64.b64encode(b"edited by Rust").decode("ascii")
        ref["matches"](latest, middle, "edited contents")
        files = [ref["open_version"](group, store, key, file["ticket"], "file")
                 for file in latest["files"]]
        require(files == [b"", ref["SAMPLE"]], "wrong file contents")


def main(binary):
    with tempfile.TemporaryDirectory(prefix="scoped4-") as work:
        source = Path(work) / "public"
        edited = Path(work) / "edited"
        fixture = Fixture()
        ref["write"](source, profile=fixture)
        before = checks["snapshot"](source)
        engine(binary, "check", source)
        engine(binary, "edit", edited, source=source)
        require(checks["snapshot"](source) == before, "source changed")
        fixture.verify_edit(source, edited)
        engine(binary, "validate", edited)
        print("Scoped 4 Python create, Rust read and edit, Python verification and Rust reopen passed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
