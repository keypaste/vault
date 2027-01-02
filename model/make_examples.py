"""Write model/examples from fixed random input. Never use this input for a real vault."""
from contextlib import closing
import ctypes
import hashlib
from pathlib import Path
import json
import shutil
import sqlite3
import sys
from unittest.mock import patch

from cbor import dec, enc
from prim import H, ed_pub, ed_sign, lib, ok, u64, xw_enc
import fixtures
import private as P
import reader as R
import writer as W

FOLDER = Path(__file__).resolve().parent / "examples"
ANSWER = H(b"example hardware answer")[:20]
KEY_FILE = b"example key file\n"


class Stream:
    """SHA-256 of a label and a counter. Every example value is public."""
    def __init__(self):
        self.count = 0

    def __call__(self, size):
        out = b""
        while len(out) < size:
            out += H(b"KPV2 public example bytes" + u64(self.count))
            self.count += 1
        return out[:size]


def field(name, kind, value, number):
    return {1: H(name.encode() + bytes([number]))[:16], 2: name, 3: kind, 4: value}


def plain(x):
    """JSON form: bytes as hex text with a prefix, map keys as text."""
    if isinstance(x, bytes):
        return "hex:" + x.hex()
    if isinstance(x, dict):
        return {str(k): plain(v) for k, v in x.items()}
    return [plain(v) for v in x] if isinstance(x, (list, tuple)) else x


def signature_examples():
    """Crafted signatures. Implementations with the cofactor accept the second one; libsodium does not."""
    order = 2**252 + 27742317777372353535851937790883648493
    seed, message = bytes(range(32)), b"example"
    wide = lambda *x: int.from_bytes(hashlib.sha512(b"".join(x)).digest(), "little") % order
    le = lambda n: n.to_bytes(32, "little")
    secret = bytearray(hashlib.sha512(seed).digest()[:32])
    secret[0], secret[31] = secret[0] & 248, secret[31] & 127 | 64
    secret, nonce = int.from_bytes(secret, "little") % order, wide(b"nonce")
    public, good = ed_pub(seed), ed_sign(seed, message)
    small = bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
    one = le(1)  # The neutral point.

    def point(act, *parts):
        out = ctypes.create_string_buffer(32)
        ok(act(out, *parts))
        return out.raw
    plain = point(lib.crypto_scalarmult_ed25519_base_noclamp, le(nonce))
    mixed = point(lib.crypto_core_ed25519_add, plain, small)
    sign = lambda first, key, k, a: first + le((k + wide(first, key, message) * a) % order)
    part = point(lib.crypto_core_ed25519_add, public, small)
    even = next(m for m in (b"example %d" % n for n in range(99)) if wide(plain, part, m) % 8 == 0)
    cases = (
        ("ordinary", public, message, good, True),
        ("first half with a small-order part", public, message,
         sign(mixed, public, nonce, secret), False),
        ("public key with a small-order part", part, even,
         plain + le((nonce + wide(plain, part, even) * secret) % order), True),
        ("changed message", public, b"Example", good, False),
        ("second half not below the group order", public, message,
         good[:32] + le(int.from_bytes(good[32:], "little") + order), False),
        ("small-order public key", one, message, sign(plain, one, nonce, 0), False),
        ("noncanonical public key", le(2**255 - 18), message,
         sign(plain, le(2**255 - 18), nonce, 0), False),
        ("small-order first half", public, message, sign(one, public, 0, secret), False))
    return [{"case": c, "public": p.hex(), "message": m.hex(), "signature": s.hex(), "valid": v}
            for c, p, m, s, v in cases]


def damage(source, target, change):
    shutil.copyfile(source, target)
    with closing(sqlite3.connect(target)) as db:
        change(db)
        db.commit()
        db.execute("VACUUM")


def make(folder):
    folder.mkdir(exist_ok=True)
    for old in folder.glob("*.vault"):
        old.unlink()
    stream = Stream()

    def sealed(public, coins=None):
        return xw_enc(public, coins or stream(64))
    with patch.object(W, "rnd", stream), patch.object(P, "rnd", stream), \
            patch.object(fixtures, "rnd", stream), patch.object(W, "xw_enc", sealed):
        return build(folder, stream)


def build(folder, stream):
    tests = []
    small, full = folder / "password.vault", folder / "all-factors.vault"
    password = {"password": "example password é"}
    login, note, gone = (H(x)[:16] for x in (b"example login", b"example note", b"example gone"))
    v, code = P.create(small, **password)
    with v:
        home = v.home
        pointer = None
        v.save(home, {login: ({3: 1, 4: "Example login", 5: ["https://example.com"], 6: ["alex"],
                               11: 1700000000}, {3: [field("Password", 1, "first", 1)]}),
                      gone: ({3: 5, 4: "Deleted note"}, {5: "gone"})})
        v.save(home, {login: ({3: 1, 4: "Example login", 5: ["https://example.com"], 6: ["alex"],
                               7: ["work"], 11: 1700000000, 12: 1700000500},
                              {3: [field("Password", 1, "second", 1), field("Key", 1, b"\x00\x01", 2)],
                               5: "Invented."}), gone: None})
        before = v.opened.heads[b"S" + home]
        b = v.batch()
        pointer = W.attachment(b, home, b"example file 001", b"file contents\n")
        head = v.edit(b, home, {note: ({3: 5, 4: "Example note"},
                                       {4: [[b"example file 001", "note.txt", pointer]]})})
        v.commit(b, {b"S" + home: head.digest})
        known = v.remember()
        heads = v.opened.heads
        view = v.view(home)
        address = {i: view.entry(i)[2][0] for i in (login, note)}
        b = v.batch()
        bad = v.edit(b, home, {note: ({3: 5, 4: "x" * 4097}, {})})
        bad_blocks = dict(b.blocks)
        list_top = head.body[4]
        save_block = dec(v.get(head.digest))
    tests.append((small, {**password}, None, None))
    name = b"S" + home

    def block(digest, flip):
        def change(db):
            data = bytearray(db.execute("SELECT data FROM block WHERE hash=?", (digest,)).fetchone()[0])
            data[flip] ^= 1
            db.execute("UPDATE block SET data=? WHERE hash=?", (bytes(data), digest))
        return change

    def replaced_head(digest, blocks=()):
        def change(db):
            db.executemany("INSERT OR IGNORE INTO block VALUES(?,?)", list(blocks))
            db.execute("UPDATE head SET value=? WHERE name=?", (digest, name))
        return change
    save_block[2] = save_block[2][:-1] + bytes([save_block[2][-1] ^ 1])
    forged = enc(save_block)
    box = bytearray(heads[b"U"])
    box[-1] ^= 1
    cases = {
        "changed-item": (block(address[login][2][0], 40), None),
        "missing-file": (lambda db: db.execute("DELETE FROM block WHERE hash=?", (pointer[0],)), None),
        "invalid-title": (replaced_head(bad.digest, bad_blocks.items()), None),
        "changed-list": (block(list_top, 80), None),
        "bad-signature": (replaced_head(H(forged), [(H(forged), forged)]), None),
        "changed-box": (lambda db: db.execute("UPDATE head SET value=? WHERE name=?",
                                              (bytes(box), b"U")), None),
        "older-save": (replaced_head(before), known),
    }
    for case, (change, pin) in cases.items():
        damage(small, folder / ("damaged-" + case + ".vault"), change)
        tests.append((folder / ("damaged-" + case + ".vault"), {**password}, pin, None))

    factors = {**password, "file": KEY_FILE, "answer": ANSWER}
    w, _ = P.create(full, **password)
    with w:
        side = w.create_section()
        w.save(side, {login: ({3: 1, 4: "Second section"}, {3: [field("Password", 1, "kept", 1)]})})
        w.check(side)
        w.save(side, {login: ({3: 1, 4: "Mistake"}, {})})
        w.go_back(side, w.opened.sections[side].revision - 1)
        new = stream(32)
        text = P.printed(w.opened.ring[0], new)
        w.change_keys(new, text, **factors)
        w.check(side, w.review(side))
        w.check(w.home)
        w.clean()
        pin = w.remember()
    with closing(sqlite3.connect(full)) as db:
        db.execute("VACUUM")
    tests.append((full, factors, pin, text))
    tests.append(given_up(folder))
    tests += many_items(folder)
    lost = folder / "damaged-missing-section.vault"
    damage(full, lost, lambda db: db.execute("DELETE FROM head WHERE name=?", (b"S" + side,)))
    tests.append((lost, factors, None, text))
    tests += [member(folder), *organization(folder)]
    return [{"file": p.name, "open": plain(s), "remembered": plain(k), "code": c}
            for p, s, k, c in tests] + [{"code_for": "password.vault", "code": code}]


FIELDS = (  # One value of each field type, in the form that FORMAT gives.
    ("text", "plain"), ("secret", "hidden"), ("web address", "https://example.com/a"),
    ("email", "alex@example.com"), ("date", "2027-01-31"), ("note", "two\nlines"),
    ("one-time code", "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example"),
    ("checkbox", "true"),
    ("passkey", enc(["example.com", b"example credential", b"example user", b"example PKCS #8"])),
    ("private key", "-----BEGIN PRIVATE KEY-----\nZXhhbXBsZQ==\n-----END PRIVATE KEY-----\n"),
    ("certificate", "-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----\n"))


def many_items(folder):
    """A branch, erased IDs, a clash, links, large padding, a kept return, a section not renewed."""
    path, secrets = folder / "many-items.vault", {"password": "example password é"}
    v, text = P.create(path, **secrets)
    ids = [H(b"example item %d" % n)[:16] for n in range(66)]
    note = lambda t: ({3: 5, 4: "Note"}, {5: t})
    with v:
        home, side = v.home, v.create_section()
        v.save(side, {ids[0]: note("not renewed")})
        top = v.opened.sections[side].body[4]
        good = v.get(top)
        write = lambda data: v.db.execute("UPDATE block SET data=? WHERE hash=?", (data, top))
        write(b"\0")
        v.opened = R.open_file(v.get, v.opened.heads, v.remember(), **secrets)
        assert v.change_keys(**secrets) == [side]
        write(good)
        v.opened = R.open_file(v.get, v.opened.heads, v.remember(), **secrets)
        b = v.batch()  # A history limit of 1.
        v.commit(b, {b"S" + home: fixtures.change(
            b, v.opened.card[8][0], v.owner, v.opened.ring, [], v.opened.sections[home],
            limit=1).digest})
        v.save(home, {i: note("n") for i in ids})
        for n in range(3):
            v.save(home, {ids[1]: note("edit %d" % n)})
        v.check(home, v.review(home))
        v.clean()

        # Two edits of one item that did not know of each other.
        b, head, ring = v.batch(), v.opened.sections[home], v.opened.ring
        drafts = [v.edit(b, home, {ids[2]: note(t)}, head) for t in ("left", "right")]
        v.commit(b, {b"S" + home: fixtures.replay(b, *drafts, ring, ids[2]).digest})
        rows = [field(name, kind, x, kind) for kind, (name, x) in enumerate(FIELDS)]
        link = lambda n, field_id: {1: H(b"link %d" % n)[:16], 2: "link", 3: 11,
                                    6: [home, ids[1], field_id]}
        size = len(enc({1: ids[3], 2: bytes(24), 5: "x" * 16000})) - 16000
        v.save(home, {ids[3]: note("x" * (16381 - size)), ids[4]: (
            {3: 1, 4: "All field types"}, {3: rows + [link(1, None), link(2, rows[0][1])]})})
        v.save(home, {ids[1]: None})
        v.go_back(home, v.opened.sections[home].revision - 1)
        head = v.opened.sections[home]

        b, view = v.batch(), v.view(home)
        keys = W.Access(home, head.access, *view.keys)
        seed = fixtures.signing(ring)
        root = dec(view.obj(1, view.current[1]))
        bare = W.trees(b, home, None, None, {i: view.entry(i) for i in ids[1:]}, {}, None)
        bad = R.advance(b.blocks.get, v.opened.card[8][0], home, W.save(
            b, home, head.access, seed, W.tops(b, keys, bare[0], view.past), head), head)
        bad = v.edit(b, home, {ids[5]: note("on a broken save")}, bad)
        longer = b.add(W.signed(seed, b"save", [
            home, head.revision + 1, head.digest, *head.body[3:6], None, "later rule"]))
        row = R.radix.lookup(view.past, ids[1], 6, lambda p: view.obj(6, p))

        def head_row(digest):
            def change(db):
                db.executemany("INSERT OR IGNORE INTO block VALUES(?,?)", list(b.blocks.items()))
                db.execute("UPDATE head SET value=? WHERE name=?", (digest, b"S" + home))
            return change
        zero = lambda digest: lambda db: db.execute(
            "UPDATE block SET data=x'00' WHERE hash=?", (digest,))
        found = []
        for name, change in (("broken-save", head_row(bad.digest)), ("longer-record", head_row(longer)),
                             ("list-node", zero(next(c for c in root[4] if c)[1][0])),
                             ("history-page", zero(row[1][0]))):
            damage(path, folder / ("damaged-" + name + ".vault"), change)
            found.append((folder / ("damaged-" + name + ".vault"), secrets, None, None))
        b, data = v.batch(), b"0123456789abcdef" * 16384 + b"end"
        pointer = W.attachment(b, home, b"example file 002", data)
        v.commit(b, {b"S" + home: v.edit(b, home, {ids[6]: (
            {3: 5, 4: "Two pieces"}, {4: [[b"example file 002", "large.bin", pointer]]})}).digest})
        known = v.remember()
    with closing(sqlite3.connect(path)) as db:
        db.execute("VACUUM")
    return [(path, secrets, known, text)] + found


def note(text):
    return {3: 5, 4: "Note"}, {5: text}


def bookmark(head):
    return {3: 13}, {8: {1: head.roster[0], 2: head.sid, 3: head.revision, 4: head.digest}}


def add(b, head, holder, signer, edits):
    """New items. holder opens the section and signer signs the save."""
    rows = {i: {1: i, 2: [W.version(b, head.sid, i, 1, *x)]} for i, x in edits.items()}
    return fixtures.publish(b, R.View(b.blocks.get, head, holder), holder, rows, {}, signer=signer)


def member(folder):
    """Two sections of another person's vault: one to edit, one to read without history."""
    path, secrets = folder / "member.vault", {"password": "example password é"}
    v, text = P.create(path, **secrets)
    first, second = H(b"example first")[:16], H(b"example second")[:16]
    with v:
        b, me, other = v.batch(), v.opened.ring, W.new_ring()
        vault = W.owner(b, other)
        edited, read = (add(b, fixtures.change(b, vault, vault, other), other, other, {
            first: note("by the owner")}) for _ in range(2))
        edited = add(b, fixtures.enroll(b, edited, other, other, me, 2), me, me,
                     {second: note("by the member")})
        read = fixtures.enroll(b, read, other, other, me, 1, False)
        home = v.edit(b, v.home, {R.bookmark_id(h.sid): bookmark(h) for h in (edited, read)})
        v.commit(b, {b"O" + vault: vault, **{b"S" + h.sid: h.digest for h in (edited, read, home)}})
        known = v.remember()
    with closing(sqlite3.connect(path)) as db:
        db.execute("VACUUM")
    return path, secrets, known, text


def organization(folder):
    """An owner opens the first section with the own keys and the others with the organization's.

    The owner also has a row without history in one of them. That must not hide the history.
    """
    path, secrets = folder / "organization.vault", {"password": "example password é"}
    v, text = P.create(path, **secrets)
    item = H(b"example team note")[:16]
    with v:
        b, me, entity = v.batch(), v.opened.ring, W.new_ring()
        vault = W.owner(b, entity, True, owners=[me], voters=[me])
        directory = fixtures.change(b, vault, vault, entity, [W.member(me)], control=True)
        plain, listed = (add(b, fixtures.change(b, vault, vault, entity), entity, me, {
            item: note("first")}) for _ in range(2))
        listed = fixtures.enroll(b, listed, entity, me, me, 1, False)
        listed = fixtures.one(b, listed, entity, item, b"second", me)
        directory = add(b, directory, me, me,
                        {R.bookmark_id(h.sid): bookmark(h) for h in (plain, listed)})
        home = v.edit(b, v.home, {R.bookmark_id(h.sid): bookmark(h) for h in (directory, listed)})
        v.commit(b, {b"O" + vault: vault, **{
            b"S" + h.sid: h.digest for h in (directory, plain, listed, home)}})
        known = v.remember()
    with closing(sqlite3.connect(path)) as db:
        db.execute("VACUUM")
    bad = folder / "damaged-missing-votes.vault"
    damage(path, bad, lambda db: db.execute("DELETE FROM head WHERE name=?", (b"N" + vault,)))
    return (path, secrets, known, text), (bad, secrets, None, None)


def given_up(folder):
    """One section never opens again. The remembered value still names it."""
    path, secrets = folder / "given-up.vault", {"password": "example password é"}
    x, text = P.create(path, **secrets)
    with x:
        side, login = x.create_section(), H(b"example login")[:16]
        x.save(x.home, {login: ({3: 5, 4: "Kept note"}, {5: "kept"})})
        known = x.remember()
        x.db.execute("DELETE FROM block WHERE hash=?", (x.opened.sections[side].body[4],))
        x.opened = R.open_file(x.get, x.opened.heads, known, **secrets)
        x.give_up(side, x.loss(side))
        x.check(x.home, x.review(x.home))
        x.clean()
    with closing(sqlite3.connect(path)) as db:
        db.execute("VACUUM")
    return path, secrets, known, text


def main():
    from open_examples import describe
    tests = make(FOLDER)
    extra = tests.pop()
    tests[0]["code"] = extra["code"]
    for test in tests:
        test["expected"] = describe(FOLDER, test)
    (FOLDER / "signatures.json").write_text(json.dumps(signature_examples(), indent=1) + "\n")
    (FOLDER / "expected.json").write_text(json.dumps(tests, indent=1, ensure_ascii=False) + "\n")
    print(len(tests), "examples,", sum(p.stat().st_size for p in FOLDER.iterdir()), "bytes")


if __name__ == "__main__":
    sys.exit(main())
