"""Exchange synthetic paged groups with Rust using independent fixed CBOR layouts."""

import argparse
import base64
from copy import deepcopy
from pathlib import Path
import runpy
import shutil
from struct import Struct, pack, unpack
import tempfile


checks = runpy.run_path(str(Path(__file__).with_name("check_scoped.py")))
ref = checks["reference"]
require = ref["require"]
get = ref["get"]
digest = ref["digest"]
unseal = ref["unseal"]
engine = checks["engine"]
SAMPLE_SEARCH = b"\x85\x69" + "Café ☕".encode() + b"\x80\x80\x81\x64demo\x80"
LOGIN_USER = "user@example.test"
LOGIN_PASSWORD = bytes(range(23)) + b"\xff"
EDITED_PASSWORD = b"\x00edited by Rust\xff"
LOGIN_METADATA = b"\x8b\x01" + 8 * b"\xf6" + b"\x80\x80"
SECRET_INFO = b"\x86\x01\xf5\xf4\xf6\xf6\xf6"


def argument(major, length):
    require(0 <= length <= 8 * ref["MIB"], "unexpected fixture length")
    if length < 24:
        return bytes([major + length])
    if length <= 255:
        return pack(">BB", major + 24, length)
    if length <= 65535:
        return pack(">BH", major + 25, length)
    return pack(">BI", major + 26, length)


def ticket(value, writers=None):
    d = value["descriptor"]
    proof = value["proof"]["ed25519-v1"]
    writer = proof["writer"]
    if writers is not None and writer in writers:
        index = writers.index(writer)
        require(index < 24, "unexpected fixture writer index")
        encoded_writer = f"{index:02x}"
    else:
        if writers is not None:
            writers.append(writer)
        encoded_writer = "5820" + writer
    return bytes.fromhex(
        "88 50" + d["id"] + "50" + d["version"] + argument(0, d["length"]).hex()
        + "5820" + d["parts"][0] + "5848" + value["wrapped"] + "01" + encoded_writer
        + "5840" + proof["signature"])


FILE_TICKET = Struct(">2x16sx16sBx2x32s2x72s3x32s2x64s")


def read_ticket(data, *, file=False):
    if file:
        layout = FILE_TICKET
    else:
        # Short and full records use one and two bytes respectively for the length argument.
        width = {0x18: "B", 0x19: "H"}.get(data[35])
        require(width, "unexpected ticket length argument")
        layout = Struct(">2x16sx16sx" + width + "2x32s2x72s3x32s2x64s")
    record, version, length, part, wrapped, writer, signature = layout.unpack_from(data)
    d = dict(kind="file" if file else "record", id=record.hex(), version=version.hex(), length=length,
             parts=[part.hex()])
    proof = {"ed25519-v1": dict(writer=writer.hex(), signature=signature.hex())}
    result = dict(descriptor=d, wrapped=wrapped.hex(), proof=proof)
    encode = file_ticket if file else ticket
    require(encode(result) == data[:layout.size], "unexpected ticket encoding")
    return result


def current_page(current, count, history, search):
    return (b"\x81\x88" + ticket(current) + search + b"\xf4\x80\x81" +
            bytes([count, count, count]) + b"\x81\x58\x20" + history)


def history_page(past, indexed):
    writers = [] if indexed else None
    return bytes([0x80 + len(past)]) + b"".join(
        b"\x82" + ticket(old, writers) + bytes([i]) for i, old in enumerate(past))


def root(group, operation, address, previous):
    parent = (b"\xf6" if previous is None else
              b"\x82\x58\x20" + bytes.fromhex(previous) + b"\x58\x20" + group.writer)
    authority = digest(pack(">Q", 1) + group.writer)
    return (b"\x85" + parent + b"\xf6\x50" + operation + b"\x58\x20" +
            authority + b"\x81\x58\x20" + address)


class Fixture:
    update_header = b"VLTUPD\x04\x01" + pack(">HI", 1, 64)
    catalog_tag = b"VLTOWN\x02\x01"
    decode_catalog = staticmethod(ref["read_json_catalog"])
    current_context = 7
    history_context = 8
    indexed_writers = False
    search = SAMPLE_SEARCH
    check_action = "check"
    edit_action = "edit"

    def frame(self, body):
        return body

    def expand(self, frame, limit):
        return frame

    def write(self, source):
        ref["write"](source, profile=self)

    def history_aad(self, group, record_id):
        return group.prefix(self.history_context) + record_id + pack(">I", 0)

    def pages(self, group, key, index, put, draw):
        def store(aad, body):
            return bytes.fromhex(put(ref["seal"](key, aad, self.frame(body), draw(24))))

        row, = index["rows"]
        self.versions = row["history"] + [row["current"]]
        self.record_id = bytes.fromhex(row["current"]["descriptor"]["id"])
        self.operation = bytes.fromhex(index["operation"])
        history = store(self.history_aad(group, self.record_id),
                        history_page(row["history"], self.indexed_writers))
        page = store(group.prefix(self.current_context),
                     current_page(row["current"], 1, history, self.search))
        return root(group, self.operation, page, None)

    def verify_edit(self, source, edited):
        group, before = ref["read_identity"](source)
        author, head = ref["read_identity"](edited)
        require(author == group and head != before, "unexpected edited identity")
        store = edited / "store"
        pointer = store / group.vault.hex()
        require(pointer.with_suffix(".head").read_bytes() == head.encode(), "wrong head")
        require(pointer.with_suffix(".backup").read_bytes() == before.encode(), "wrong backup")

        def catalog(address):
            return ref["open_catalog"](group, get(store, address), 1,
                                       prefix=self.catalog_tag, decode=self.decode_catalog)

        prior, _, enrollment = catalog(before)
        pin, key, wrappers = catalog(head)
        require(wrappers == enrollment, "edit changed credentials")

        operation, current, history = self.read_pages(
            group, key, lambda address: get(store, address), pin, prior, 2)
        require(operation != self.operation, "reused operation")
        require(history == history_page(self.versions, self.indexed_writers),
                "wrong order, writer encoding or retained tickets")

        versions = self.versions + [current]
        require(len({t["descriptor"]["version"] for t in versions}) == 3, "duplicate version")
        require(all(bytes.fromhex(t["descriptor"]["id"]) == self.record_id for t in versions),
                "changed record ID")
        self.verify_records(group, store, key, versions)

    def read_pages(self, group, key, load, pin, prior, count):
        packet = load(pin)
        tag = self.update_header
        require(packet.startswith(tag), "unexpected root header")
        aad = group.prefix(3) + tag
        encrypted = packet[len(tag):-64]
        ref["verify"](group.writer, aad + digest(encrypted), packet[-64:])
        body = unseal(key, aad, encrypted)
        # An ordinary edit has one 69-byte parent and a null second parent.
        operation = body[72:88]
        page = body[-32:]
        require(len(operation) == 16 and any(operation), "missing operation")
        require(body == root(group, operation, page, prior), "wrong root or parent")
        data = unseal(key, group.prefix(self.current_context), load(page.hex()))
        data = self.expand(data, 8 * ref["MIB"] - 40)
        current = read_ticket(data[2:])
        require(data == current_page(current, count, data[-32:], self.search), "wrong current page")
        record_id = bytes.fromhex(current["descriptor"]["id"])
        history = unseal(key, self.history_aad(group, record_id), load(data[-32:].hex()))
        return operation, current, self.expand(history, 2 + 64 * 256)

    def verify_records(self, group, store, key, versions):
        old, middle, latest = [ref["open_record"](group, store, key, t) for t in versions]
        require(old["files"][0] == middle["files"][0], "missing old file")
        middle["fields"][1]["value"] = base64.b64encode(b"edited by Rust").decode("ascii")
        ref["matches"](latest, middle, "edited contents")
        self.verify_files(group, store, key, latest["files"])

    def verify_files(self, group, store, key, files):
        contents = [ref["open_version"](group, store, key, file["ticket"], "file")
                    for file in files]
        require(contents == [b"", ref["SAMPLE"]], "wrong file contents")


def string(value, major):
    return argument(major, len(value)) + value


def file_ticket(value):
    d = value["descriptor"]
    part, = d["parts"]
    require(0 <= d["length"] < 24, "unexpected file length")
    proof = value["proof"]["ed25519-v1"]
    return bytes.fromhex(
        "88 50" + d["id"] + "50" + d["version"] + f"{d['length']:02x}"
        + "81 5820" + part + "5848" + value["wrapped"] + "01 5820" + proof["writer"]
        + "5840" + proof["signature"])


def attachments(files):
    result = bytes([0x80 + len(files)])
    for file in files:
        result += bytes([0x82]) + string(file["name"].encode(), 0x60) + file_ticket(file["ticket"])
    return result


def record_body(row):
    # Fixed login fixture, creation at -1, protected secret and plain note.
    metadata = bytes.fromhex("8b 01 f6 f6 01 f6 f6 f6 f6 f6 80 80")
    result = bytes.fromhex("87 50" + row["id"]) + SAMPLE_SEARCH + metadata + bytes([0x82])
    for f, info in zip(row["fields"], (SECRET_INFO, b"\xf6")):
        result += (bytes.fromhex("84 50" + f["id"]) + string(f["label"].encode(), 0x60)
                   + string(base64.b64decode(f["value"]), 0x40) + info)
    return result + b"\x80\xf4" + attachments(row["files"])


class RecordFixture(Fixture):
    update_header = bytes.fromhex("564c54555044 84 01") + pack(">HI", 1, 64)
    catalog_tag = bytes.fromhex("564c544f574e 82 01")
    encode_catalog = staticmethod(ref["compact"])

    def write(self, source):
        def encode(kind, obj):
            if kind == "catalog":
                return self.encode_catalog(obj)
            if kind == "history":
                self.history = record_body(obj)
                return self.history
            require(kind == "record", "unexpected fixture object")
            self.current = obj
            return record_body(obj)

        ref["write"](source, profile=self, encode=encode)

    def verify_records(self, group, store, key, versions):
        latest = deepcopy(self.current)
        latest["fields"][1]["value"] = base64.b64encode(b"edited by Rust").decode("ascii")
        for t, body in zip(versions, (self.history, record_body(self.current), record_body(latest))):
            data = ref["open_version"](group, store, key, t, "record")
            require(data == body, "unexpected CBOR record bytes")
        self.verify_files(group, store, key, latest["files"])


class Scoped5Fixture(RecordFixture):
    update_header = b"VLTUPD\x05\x01" + pack(">HI", 1, 64)
    catalog_tag = b"VLTOWN\x05\x01"
    current_context = 9
    history_context = 10
    indexed_writers = True

    def encode_catalog(self, catalog):
        grant, = catalog["grants"]
        require(grant["scope"]["generation"] == 1, "unexpected fixture generation")
        return bytes.fromhex(
            "85 50" + catalog["owner"] + "50" + catalog["vault"]
            + "5880" + catalog["personal"] + "5848" + catalog["signer"]
            + "81 84 50" + grant["scope"]["group"] + "01 5820" + grant["checkpoint"]["head"]
            + "5848" + grant["wrapped"])

    def decode_catalog(self, group, data):
        # Extract the variable parts, then compare every byte against the trusted scope.
        parts = unpack(">2x16sx16s2x128s2x72s3x16sx2x32s2x72s", data)
        _, _, personal, signer, _, head, wrapped = parts
        expected = group.catalog(personal, signer, wrapped, head.hex())
        require(self.encode_catalog(expected) == data, "unexpected CBOR catalog bytes")
        return head.hex(), personal, signer, wrapped


class CompactFixture(Scoped5Fixture):
    update_header = b"VLTUPD\x85\x01" + pack(">HI", 1, 64)
    catalog_tag = b"VLTOWN\x85\x01"
    current_context = 11
    history_context = 12


def unframe(frame, limit=8 * ref["MIB"]):
    from compression import zstd

    require(5 < len(frame) <= 8 * ref["MIB"], "out-of-range index frame length")
    kind, count = unpack(">BI", frame[:5])
    data = frame[5:]
    require(1 <= count <= limit, "invalid index expansion")
    if kind == 0:
        require(len(data) == count, "wrong raw fallback size")
        return data
    require(kind == 2 and 6 <= len(data) < count, "unknown or unprofitable codec")
    require(data[:4] == bytes.fromhex("28b52ffd") and data[4] & 11 == 0, "invalid Zstandard header")
    require(data[4] & 32 or data[5] <= 104, "window above 8 MiB")
    require(zstd.get_frame_info(data).decompressed_size == count, "incorrect frame content size")
    decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 23})
    result = decoder.decompress(data, count + 1)
    require(len(result) == count and decoder.eof and not decoder.unused_data,
            "expected a single complete frame")
    return result


class FramedFixture(CompactFixture):
    update_header = b"VLTUPD\x86\x01" + pack(">HI", 1, 64)
    catalog_tag = b"VLTOWN\x86\x01"
    current_context = 13
    history_context = 14
    expand = staticmethod(unframe)

    def frame(self, body):
        from compression import zstd

        payload = zstd.compress(body, level=3)
        if len(payload) < len(body):
            return pack(">BI", 2, len(body)) + payload
        return pack(">BI", 0, len(body)) + body


def compact_login(identifier, title, user, password, username_id, password_id):
    for value in (identifier, username_id, password_id):
        require(len(value) == 16 and any(value), "invalid compact login ID")
    require(username_id != password_id, "duplicate compact field ID")
    title, user = title.encode(), user.encode()
    for term in (title, user):
        require(len(term) <= 4096 and b"\x00" not in term, "invalid compact login term")
    result = (b"\x87\x00\x50" + identifier + string(title, 0x60) + string(user, 0x60)
              + string(password, 0x40) + b"\x50" + username_id + b"\x50" + password_id)
    require(len(result) <= 8 * ref["MIB"], "oversized compact login")
    return result


def login_search(title, user, detailed):
    sites = b"\x81" + string(b"example.test", 0x60) if detailed else b"\x80"
    tags = b"\x81\x64test" if detailed else b"\x80"
    return (b"\x85" + string(title.encode(), 0x60) + sites
            + b"\x81" + string(user.encode(), 0x60) + tags + b"\x80")


def typed_login(identifier, title, user, password, username_id, password_id):
    # This fixture carries the Login type, a site, a tag and a protected Secret field.
    search = login_search(title, user, detailed=True)
    return (b"\x87\x01\x50" + identifier + search + b"\x83" + LOGIN_METADATA + b"\xf6" + SECRET_INFO
            + string(password, 0x40) + b"\x50" + username_id + b"\x50" + password_id)


def check_compact_login(body, identifier, search, user, password):
    """Read the field IDs and reconstruct every byte from the expected synthetic login."""
    require(len(search) == 5 and search[1:] == [[], [user], [], []], "wrong compact login search")
    require(len(body) >= 56, "truncated compact login")
    fields = unpack(">x16sx16s", body[-34:])
    secret = password.encode() if isinstance(password, str) else password
    expected = compact_login(identifier, search[0], user, secret, *fields)
    require(body == expected, "unexpected compact login encoding")
    return fields


class LoginFixture(CompactFixture):
    check_action = "validate"

    def __init__(self, detailed, *, add_files=False):
        self.detailed = detailed
        self.add_files = add_files
        self.files = []
        self.first_password = LOGIN_PASSWORD if add_files else b""
        self.encode_login = typed_login if detailed else compact_login
        self.edit_action = "edit-detailed-login" if detailed else "edit-simple-login"
        self.search = login_search(ref["SEARCH"]["title"], LOGIN_USER, detailed)

    def login(self, password, files=()):
        if not files:
            return self.encode_login(self.record_id, ref["SEARCH"]["title"], LOGIN_USER,
                                     password, *self.field_ids)
        # Adding attachments changes only the representation of the original login fields.
        user_id, password_id = self.field_ids
        metadata, info = (LOGIN_METADATA, SECRET_INFO) if self.detailed else (b"\xf6", b"\xf6")
        return (b"\x87\x50" + self.record_id + self.search + metadata + b"\x82"
                + b"\x84\x50" + user_id + b"\x68UserName" + string(LOGIN_USER.encode(), 0x40)
                + b"\xf6\x84\x50" + password_id + b"\x68Password" + string(password, 0x40)
                + info + b"\x80\xf4" + attachments(files))

    def write(self, source, *, public_fixture=None):
        def bodies(record_id, field_ids):
            self.record_id = bytes.fromhex(record_id)
            self.field_ids = [bytes.fromhex(field) for field in field_ids]
            return self.login(b""), self.login(LOGIN_PASSWORD)

        def encode(kind, row):
            if kind == "catalog":
                return self.encode_catalog(row)
            require(self.add_files and kind in ("history", "record"), "unexpected login fixture object")
            if kind == "history":
                self.record_id = bytes.fromhex(row["id"])
                self.field_ids = [bytes.fromhex(field["id"]) for field in row["fields"]]
                return self.login(self.first_password)
            self.files = row["files"]
            return self.login(LOGIN_PASSWORD, self.files)

        ref["write"](source, profile=self, encode=encode, record_bodies=None if self.add_files else bodies,
                     public_fixture=public_fixture)

    def verify_records(self, group, store, key, versions):
        expected = (self.login(self.first_password), self.login(LOGIN_PASSWORD, self.files),
                    self.login(EDITED_PASSWORD, self.files))
        for version, expected_body in zip(versions, expected):
            body = ref["open_version"](group, store, key, version, "record")
            require(body == expected_body, "unexpected login data or field IDs")
        if self.add_files:
            self.verify_files(group, store, key, self.files)


def package(source):
    """Encode a first publication with no predecessor, directly from the fixture packets."""
    group, head = ref["read_identity"](source)
    store = source / "store"
    objects = {bytes.fromhex(p.stem): get(store, p.stem) for p in store.glob("*.object")}
    return encode_package(group.vault, bytes.fromhex(head), objects)


def encode_package(namespace, head, packets, backup=None):
    objects = sorted(packets.items())
    previous = bytes(33) if backup is None else b"\x01" + backup
    rows = b"".join(pack(">32sI", address, len(data)) for address, data in objects)
    directory = pack(">I", len(objects)) + namespace + head + previous + rows
    return (b"VLTPKG\x01\x01" + digest(directory) + directory
            + b"".join(data for _, data in objects))


def fixed_packages(binary):
    for name, detailed in (("simple", False), ("detailed-files", True)):
        with tempfile.TemporaryDirectory(prefix="compact-package-") as work:
            fixture = LoginFixture(detailed, add_files=detailed)
            source = Path(work) / "regenerated"
            fixture.write(source, public_fixture=name.encode("ascii"))
            original = checks["ROOT"] / "vectors" / "compact" / name
            saved = Path(work) / "saved"
            saved.mkdir(mode=0o700)
            for filename, expected in (
                ("identity.json", (source / "identity.json").read_bytes()),
                ("store.vlt", package(source)),
            ):
                require((original / filename).read_bytes() == expected, f"changed {name}/{filename}")
                shutil.copyfile(original / filename, saved / filename)
            before = checks["snapshot"](saved)
            edited = Path(work) / "edited"
            action = "edit-detailed-package" if detailed else "edit-simple-package"
            engine(binary, action, edited, source=saved)
            require(checks["snapshot"](saved) == before, "package edit changed source")
            fixture.verify_edit(source, edited)
            engine(binary, "validate", edited)
    print("Both fixed packages regenerated byte for byte. Rust read each file and Python verified its edit.")


def check_wrong_username(binary):
    # Sign a valid index and body that disagree on which username the caller selected.
    fixture = LoginFixture(detailed=True)
    fixture.search = login_search(ref["SEARCH"]["title"], "other@example.test", detailed=True)
    with tempfile.TemporaryDirectory(prefix="scoped-login-") as work:
        source = Path(work) / "public"
        fixture.write(source)
        before = checks["snapshot"](source)
        engine(binary, "validate", source, "invalid_data")
        require(checks["snapshot"](source) == before, "refused login changed source")


def exchange(binary, fixture, other=None, *, unsupported=False):
    with tempfile.TemporaryDirectory(prefix="scoped-paged-") as work:
        source = Path(work) / "public"
        edited = Path(work) / "edited"
        fixture.write(source)
        before = checks["snapshot"](source)
        engine(binary, fixture.check_action, source)
        if other and unsupported:
            engine(other, "check", source, "unsupported_format_or_limit")
            require(checks["snapshot"](source) == before, "unsupported reader changed source")
        engine(binary, fixture.edit_action, edited, source=source)
        require(checks["snapshot"](source) == before, "source changed")
        fixture.verify_edit(source, edited)
        engine(binary, "validate", edited)
        if other and not unsupported:
            engine(other, "validate", edited)


def main(binary, earlier=None, scoped5=None, unframed=None, previous=None):
    fixed_packages(binary)
    for profile in (Fixture, RecordFixture):
        exchange(binary, profile(), earlier)
        if earlier:
            exchange(earlier, profile(), binary)
    for profile in (Scoped5Fixture, CompactFixture):
        exchange(binary, profile(), earlier, unsupported=True)
    for detailed in (False, True):
        exchange(binary, LoginFixture(detailed, add_files=True), previous)
        exchange(binary, LoginFixture(detailed), previous)
    check_wrong_username(binary)
    if previous:
        exchange(binary, CompactFixture(), previous)
        exchange(previous, CompactFixture(), binary)
        print("The previous compact reader verified short login edits and exchanged full records both ways.")
    if unframed:
        exchange(binary, FramedFixture(), unframed, unsupported=True)
        print("Framed compact pages passed the exchange. The unframed binary refused them.")
    if scoped5:
        exchange(binary, Scoped5Fixture(), scoped5)
        exchange(scoped5, Scoped5Fixture(), binary)
        exchange(binary, CompactFixture(), scoped5, unsupported=True)
        print("Scoped 5 edits passed in both directions. The Scoped 5 reader refused CompactLogin.")
    if earlier:
        print("Cross-version edits passed in both directions. "
              "The earlier reader refused Scoped 5 and CompactLogin.")
    print("Scoped 4, CBOR record, Scoped 5 and CompactLogin fixtures passed Python create, Rust edit, "
          "Python verification and Rust reopen.")
    print("Edits to a full record preserved both short login forms in history.")
    print("Both short login forms passed password edits, exact history checks and reopen. "
          "Rust refused a mismatched index username.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--earlier", type=Path,
                        help="reader supporting Scoped 4 and CBOR records before Scoped 5")
    parser.add_argument("--scoped5", type=Path, help="reader supporting Scoped 5 before CompactLogin")
    parser.add_argument("--previous", type=Path, help="previous reader with CompactLogin support")
    parser.add_argument("--unframed", type=Path,
                        help="check a Zstandard study build against an ordinary build")
    args = parser.parse_args()
    main(args.binary.resolve(strict=True), args.earlier.resolve(strict=True) if args.earlier else None,
         args.scoped5.resolve(strict=True) if args.scoped5 else None,
         args.unframed.resolve(strict=True) if args.unframed else None,
         args.previous.resolve(strict=True) if args.previous else None)
