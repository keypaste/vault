"""Read a fresh Rust indexed snapshot and its immediate change. Synthetic data only."""

import argparse
from pathlib import Path
import runpy
from struct import pack
import subprocess


TOOLS = Path(__file__).resolve().parents[1]
paged = runpy.run_path(str(TOOLS / "check_paged.py"))
ref = paged["ref"]
require = ref["require"]
digest = ref["digest"]
unseal = ref["unseal"]
HEADER = b"VLTUPD\x06\x01" + pack(">HI", 1, 64)
USER = paged["LOGIN_USER"]
TITLE = ref["SEARCH"]["title"]


def schema_checker(enabled):
    if not enabled:
        return lambda rule, data: None

    from cddl_verifier import Validator

    vectors = TOOLS.parent / "vectors"
    files = ("scoped5/scoped.cddl", "compact/records.cddl", "indexed/indexed.cddl")
    schema = Validator("\n".join((vectors / f).read_text(encoding="utf-8") for f in files))

    def check(rule, data):
        result = schema.validate(data, root_type=rule, require_deterministic=True)
        if not result.valid:
            raise ValueError(f"CDDL mismatch for {rule}: {result.diagnostics[0]}")

    return check


def unlock(fixture):
    scope = fixture["scope"]
    ids = [ref["identifier"](scope[k]) for k in ("owner", "vault", "group")]
    group = ref["Group"](*ids, bytes(fixture["writer"]))
    require(len(set(ids)) == 3 and scope == group.scope(), "unexpected group scope")
    envelope = bytes(fixture["envelope"])
    prefix = ref["personal_prefix"](1)
    require(len(envelope) == 128 and envelope.startswith(prefix), "wrong test factors")
    factor = group.factor_key(prefix, envelope[8:24], envelope[96:])
    personal = unseal(factor, envelope[:48], envelope[24:96])
    key = unseal(personal, group.prefix(4), bytes(fixture["grant"]))
    require(any(personal) and any(key), "invalid local key")
    return group, key


def path(record):
    bits = int.from_bytes(digest(record)[:3], "big")
    return tuple((bits >> shift) & 63 for shift in (18, 12, 6))


def bstr(value):
    return paged["string"](value, 0x40)


class Transfer:
    """Every expected packet occurs once in this two-record example."""

    def __init__(self, group, key, schema, packets):
        self.group = group
        self.key = key
        self.schema = schema
        self.remaining = dict(packets)

    def packet(self, address, limit=8 * ref["MIB"]):
        require(address in self.remaining, "missing or repeated packet")
        data = bytes(self.remaining.pop(address))
        require(1 <= len(data) <= limit and digest(data).hex() == address, "wrong packet")
        return data

    def node(self, address, depth, prefix):
        aad = self.group.prefix(15) + pack(">BQ", depth, prefix)
        plain = unseal(self.key, aad, self.packet(address.hex()))
        self.schema("indexed-node", plain)
        return plain

    @staticmethod
    def children(data, digits):
        # Each child in the fixture has exactly one descendant record.
        expected = b"\x82\x00" + paged["argument"](0x80, len(digits))
        addresses = []
        for slot in digits:
            expected += b"\x82" + paged["argument"](0, slot) + b"\x82\x01\x58\x20"
            address = data[len(expected):len(expected) + 32]
            require(len(address) == 32, "missing child address")
            expected += address
            addresses.append(address)
        require(data == expected, "wrong branch, slot order or count")
        return addresses

    def root(self, pin, records, base=None):
        writer = self.group.writer
        require(pin == self.group.checkpoint(pin["head"]), "wrong checkpoint writer")
        packet = self.packet(pin["head"], 512)
        require(packet.startswith(HEADER), "wrong indexed header")
        aad = self.group.prefix(3) + HEADER
        encrypted = packet[len(HEADER):-64]
        ref["verify"](writer, aad + digest(encrypted), packet[-64:])
        body = unseal(self.key, aad, encrypted)
        self.schema("indexed-root", body)
        parent = b"\xf6" if base is None else b"\x82" + bstr(bytes.fromhex(base["head"])) + bstr(writer)
        prefix = b"\x86" + parent + b"\xf6\xf6\x50"
        operation = body[len(prefix):len(prefix) + 16]
        authority = digest(pack(">Q", 1) + writer)
        address = body[-32:]
        expected = prefix + operation + bstr(authority) + b"\x82\x02" + bstr(address)
        require(any(operation) and body == expected, "wrong parents, operation, authority or tree")
        slots = [path(record)[0] for record in records]
        require(slots[0] < 24 <= slots[1], "expected distinct first digits of both widths")
        return operation, self.children(self.node(address, 0, 0), slots)

    def row(self, address, record, title, count):
        prefix, second, third = path(record)
        for depth, digit in enumerate((second, third), 1):
            address, = self.children(self.node(address, depth, prefix), [digit])
            prefix = prefix * 64 + digit
        leaf = self.node(address, 3, prefix)
        # In these examples the embedded one-row page has a two-byte length argument.
        current = paged["read_ticket"](leaf[7:])
        search = paged["login_search"](title, USER, detailed=False)
        if count:
            address = leaf[-32:]
            page = paged["current_page"](current, count, address, search)
        else:
            page = b"\x81\x88" + paged["ticket"](current) + search + b"\xf4\x80\x81\x00\x00\x00\x80"
        require(leaf == b"\x82\x01" + bstr(page), "wrong current row or leaf encoding")
        self.schema("current5", page)
        if not count:
            return current, None
        aad = self.group.prefix(12) + record + pack(">I", 0)
        history = unseal(self.key, aad, self.packet(address.hex(), 16386 + 40))
        self.schema("history5", history)
        return current, history

    def login(self, ticket, record, revision, title, password):
        descriptor = ticket["descriptor"]
        require(descriptor["id"] == record.hex() and descriptor["version"] == revision,
                "unexpected signed identity")
        body = ref["open_version"](self.group, self, self.key, ticket, "record",
                                   read_part=Transfer.packet)
        self.schema("compact-record", body)
        search = [title, [], [USER], [], []]
        return paged["check_compact_login"](body, record, search, USER, password)


def check(fixture, schema):
    group, key = unlock(fixture)
    records = [ref["identifier"](value) for value in fixture["records"]]
    target, other = records
    first, second, third, stable = fixture["revisions"]
    require(len(set(fixture["revisions"])) == 4, "repeated revision")
    require(fixture["snapshot"].keys().isdisjoint(fixture["change"]), "retransmitted old packet")

    snapshot = Transfer(group, key, schema, fixture["snapshot"])
    operation, (left, right) = snapshot.root(fixture["base"], records)
    before, history = snapshot.row(left, target, TITLE, 1)
    original = paged["read_ticket"](history[2:])
    require(history == paged["history_page"]([original], True), "wrong first history page")
    fields = snapshot.login(original, target, first, TITLE, b"first")
    require(fields == snapshot.login(before, target, second, TITLE, b"second"), "changed fields")
    unchanged, _ = snapshot.row(right, other, "Separate", 0)
    snapshot.login(unchanged, other, stable, "Separate", b"first")
    require(not snapshot.remaining, "unreachable snapshot packet")

    change = Transfer(group, key, schema, fixture["change"])
    successor, (changed, kept) = change.root(fixture["next"], records, fixture["base"])
    require(operation != successor and kept == right, "reused operation or changed sibling")
    latest, history = change.row(changed, target, TITLE, 2)
    require(history == paged["history_page"]([original, before], True),
            "changed historical tickets, writer references or depths")
    require(fields == change.login(latest, target, third, TITLE, b"\0third\xff"), "changed fields")
    require(not change.remaining, "extra packet in immediate change")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="indexed_vector example built with scoped")
    parser.add_argument("--schema", action="store_true", help="also check the combined CDDL")
    args = parser.parse_args()
    validate = schema_checker(args.schema)
    data = subprocess.check_output([args.binary.resolve(strict=True)], timeout=30)
    check(ref["parse"](data), validate)
    print("Verified both signed roots, the unchanged branch, the edited path and all four revisions.")
    if args.schema:
        print("Validated deterministic CBOR against the combined CDDL.")
