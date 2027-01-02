"""Read the draft fixtures from bytes. No writer state, application accounts or network."""
from dataclasses import dataclass
import sqlite3
import unicodedata

from cbor import dec, enc
from prim import H, LP, aead_dec, argon, ed_ok, ed_pub, hkdf, same, u8, xw_dec, xw_pair
import radix


NEWER = "needs newer app"  # never an answer for damage
BROKEN = "does not follow the save before"  # no value of this save is used
MAX_RECORDS, MAX_DEVICES = 4096, 32  # in one identity chain, in one identity record


class Refused(ValueError):
    pass


def need(result, reason):
    if not result:
        raise Refused(reason)


def size(b, n):
    return type(b) is bytes and len(b) == n


class Many:
    """An array of any length with one shape for each element."""
    def __init__(self, of):
        self.of = of


def fits(value, shape):
    """A shape is a byte length, a type, None, a list of positions, Many, or a tuple of choices."""
    if type(shape) is tuple:
        return any(fits(value, s) for s in shape)
    if type(shape) is list:
        return type(value) is list and len(value) == len(shape) and all(map(fits, value, shape))
    if type(shape) is Many:
        return type(value) is list and all(fits(v, shape.of) for v in value)
    if shape is None:
        return value is None
    return size(value, shape) if type(shape) is int else type(value) is shape


MAYBE, POINTER = (32, None), [32, 32]
MEMBER = [32, int, bool, 32]  # identity record, role, history, address of the locked copy
OWNER = [32, 32]  # identity record, address of the locked organization keys
SIGNED = {
    b"person": [32, MAYBE, 32, 1216, [1216, 32], 32, 32, Many([1216, 32]), [32, 32], MAYBE],
    b"owner": [MAYBE, 32, int, 32, 32, 1216, Many(OWNER), (int, None),
               MAYBE],
    b"access": [32, 32, MAYBE, MAYBE, 32, bytes, Many(MEMBER), MAYBE, bool, MAYBE, int],
    b"save": [32, int, MAYBE, 32, 32, 32, (None, bool)],
    b"vote": [32],
    b"kit": [32, str, str, 32],
    b"blocks": [32, 32, int, int, Many(32), Many(32)],
    b"offer": [[int, 32, 32, 32, (32, [32, 1216]), int, bool, int], 32, 1225],
    b"accept": [32, 32, 32, 1225],
    b"confirm": [32, 32, 32, int],
}
KEYRING = [32, [32, 32], Many([32, 32])]
READS = {}  # positions that a newer app understands, by label. Only a test fills it.
SEALS = {}  # later signature methods, by the number of parts in a seal. Only a test fills it.


def shaped(value, shape):
    need(fits(value, shape), "malformed record")
    return value


def block(get, digest):
    need(size(digest, 32), "address")
    data = get(digest)
    need(data is not None, "missing block")
    need(type(data) is bytes and 0 < len(data) <= 2 << 20 and H(data) == digest, "damaged block")
    return data


def sql_store(db):
    expected = {
        "CREATE TABLE block (hash BLOB NOT NULL UNIQUE, data BLOB NOT NULL) STRICT",
        "CREATE TABLE head (name BLOB NOT NULL PRIMARY KEY, value BLOB NOT NULL) STRICT",
    }
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA mmap_size=0")
    db.execute("PRAGMA cell_size_check=ON")
    if hasattr(db, "setlimit"):
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 3 << 20)
    if hasattr(db, "setconfig"):
        db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    need(db.execute("PRAGMA user_version").fetchone()[0] <= 2, NEWER)
    for key, value in (("application_id", 0x4B505632), ("user_version", 2),
                       ("page_size", 4096), ("integrity_check", "ok")):
        need(db.execute("PRAGMA " + key).fetchall() == [(value,)], key)
    actual = {sql for sql, in db.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL")}
    need(actual == expected, "schema")

    def get(digest):
        row = db.execute("SELECT value FROM head WHERE name=?" if len(digest) == 33 else
                         "SELECT data FROM block WHERE hash=?", (digest,)).fetchone()
        return row[0] if row else None
    return get


def unlock(key, label, ctx, raw):
    need(len(raw) >= 72, "short lock")
    check = hkdf(key, b"KPV2 check " + label, 32)
    mark, nonce = raw[:32], raw[32:56]
    need(same(mark, H(b"KPV2 mark" + check + LP(ctx) + nonce)), "wrong lock")
    k = hkdf(key, b"KPV2 lock " + label, 32)
    data = aead_dec(k, nonce, ctx, raw[56:])
    need(data is not None, "damaged lock")
    return data


def unpad(raw):
    need(len(raw) >= 4, "short padding")
    length = 4 + int.from_bytes(raw[:4], "big")
    step = 256 if length <= 16384 else 4096
    need(len(raw) == (length + step - 1) // step * step, "padding length")
    need(not any(raw[length:]), "padding bytes")
    return raw[4:length]


def unwrap(seed, label, ctx, data):
    need(data[:1] > b"\0", "wrap method")
    need(data[0] == 1, NEWER)
    need(len(data) >= 1193, "wrap length")
    public, secret = xw_pair(seed)
    k = xw_dec(data[1:1121], secret)
    need(k is not None, "wrap key")
    return unlock(k, label, u8(1) + ctx + H(public), data[1121:])


def signed(get, digest, label, width, longer=False):
    return unseal(block(get, digest), label, width, longer)


def unseal(raw, label, width, longer=False):
    """The number of positions is the version. longer reads only the known positions."""
    parts = dec(raw)
    need(type(parts) is list and fits(parts[:3], [bytes, 32, 64]), "malformed record")
    body, key, sig = parts[:3]
    need(ed_ok(key, b"KPV2 sign " + LP(label) + H(body), sig), "signature")
    need(len(parts) == 3 or len(parts) in SEALS, NEWER)
    if len(parts) in SEALS:
        key = SEALS[len(parts)](b"KPV2 sign " + LP(label) + H(body), key, *parts[3:])
    value = dec(body)
    need(type(value) is list and len(value) >= width, "signed fields")
    need(longer or len(value) <= max(width, READS.get(label, 0)), NEWER)
    shape = SIGNED[label]
    shaped(value[:width], shape if len(shape) == width else [32])
    return value, key


def double(raw, label, width):
    a, proof = shaped(dec(raw), [bytes, bytes])
    body, key = unseal(a, label, width)
    tag, witness = unseal(proof, label, 1)
    need(tag == [H(a)], "proof of another part")
    return body, key, witness


def party(get, record):
    """What an identity record says. Only its chain proves that the ID belongs to the keys."""
    card = signed(get, record, b"person", 10)[0]
    return [card[0], *card[2:4]]


def parties(get, body):
    issuer = party(get, body[3])
    if type(body[4]) is list:  # A new device of the issuer. It has no record of its own.
        return issuer, [issuer[0], *body[4]]
    return issuer, party(get, body[4])


def exchange(get, package, proof):
    """Both sides proved their keys. Return the offer and the two parties."""
    (body, check, _), issuer, witness = double(package, b"offer", 3)
    (offer, x, response, box), target, signer = double(proof, b"accept", 4)
    need(offer == H(package), "answer to another offer")
    need(H(x) == check, "offer answer")
    need(signer == witness, "proof secret")
    sides = parties(get, body)
    need(issuer == sides[0][1], "offer signer")
    need(target == sides[1][1], "answer signer")
    return body, sides, witness, response, box


def receipt(get, address):
    package, proof, seal = shaped(dec(block(get, address)), [bytes, bytes, bytes])
    body, sides, witness, response, _ = exchange(get, package, proof)
    (p, q, y, when), signer = unseal(seal, b"confirm", 4)
    need(p == H(package), "confirmation of another offer")
    need(q == H(proof), "confirmation of another answer")
    need(H(y) == response, "confirmation answer")
    need(signer == sides[0][1], "confirmation signer")
    need(when < body[7], "confirmed after expiry")
    return body, sides, witness


def code_secrets(code):
    """One printed code makes two secrets: one opens the box, one proves the kit."""
    return hkdf(code, b"KPV2 code open", 32), hkdf(code, b"KPV2 code prove", 32)


def code_public(code):
    opening, proving = code_secrets(code)
    return [xw_pair(opening)[0], ed_pub(proving)]


def box_header(raw):
    need(type(raw) is bytes and len(raw) <= 65536 and raw[:4] == b"KPB2", "unlock box")
    n = int.from_bytes(raw[4:8], "big")
    need(0 < n <= 1024 and 8 + n + 72 <= len(raw), "unlock header")
    header = raw[8:8+n]
    fields = dec(header)
    need(type(fields) is list and fields and type(fields[0]) is int, "unlock header")
    need(fields[0] <= 1, NEWER)
    suite, passes, kib, salt, _ = shaped(fields, [int, int, int, 16, 32])
    need(suite == 1, "suite")
    return header, passes, kib, salt, raw[8+n:]


def recovery_box(get, card):
    """Method, ciphertext and the least lock. Nobody can tell more without the code."""
    raw = block(get, card[5])
    need(raw[0] <= 1, NEWER)
    need(len(raw) >= 1 + 1120 + 72, "recovery box")


def password_box(raw, password=None, file=None, answer=None):
    header, passes, kib, salt, sealed = box_header(raw)
    factors = [None if password is None else unicodedata.normalize("NFC", password).encode(),
               file, answer]
    need(any(factors) and all(f is None or (type(f) is bytes and f) for f in factors)
         and (answer is None or len(answer) == 20), "factor")
    key = argon(H(b"KPV2 factors" + enc(factors)), salt, passes, kib)
    return shaped(dec(unpad(unlock(key, b"unlock", header, sealed))), KEYRING)


def profile(get, digest, known=None):
    """The newest record, after its whole chain. The chain proves that the ID belongs to the keys.

    known is the record that was accepted before. A competing record never replaces it.
    """
    seen, head, newer, child, used = set(), None, None, None, set()
    later = set()  # every key of a newer record
    while digest is not None:
        need(digest not in seen, "person cycle")
        seen.add(digest)
        need(len(seen) <= MAX_RECORDS, "too many identity records")
        card, signer = signed(get, digest, b"person", 10)
        pid, previous, pub, opening, recovery, _, _, devices, home, proof = card
        need([x[0] for x in devices] == sorted({x[0] for x in devices}), "devices")
        need(len(devices) <= MAX_DEVICES, "too many devices")
        if head is None:
            head = card
        else:
            need(pid == head[0], "identity ID changed")
            need(pub == newer, "identity succession")
            need(home == head[8], "home changed")
        if child is not None:
            same_keys = (pub, opening) == tuple(child[2:4])
            old, new = dict(devices), dict(child[7])
            added = new.keys() - old.keys()
            need(not same_keys or all(new[k] == old[k] for k in new.keys() & old.keys()),
                 "device delivery changed")
            if added:
                need(same_keys, "device added with a key change")
                body, sides, witness = receipt(get, child[9])
                need(body[:3] == [1, *home], "device invitation scope")
                need(body[5:7] == [0, False], "device invitation rights")
                need(sides[0] == [pid, pub, opening], "device inviter")
                need(added == {sides[1][2]}, "device grant")
                need(witness not in used, "device invitation used")
                used.add(witness)
            else:
                need(child[9] is None, "extra device receipt")
            need((recovery[0] == child[4][0]) == (recovery[1] == child[4][1]), "half a new code")
            if old.keys() - new.keys() or recovery != child[4]:
                need(not same_keys, "removed device keeps the keys")
            if not same_keys:
                need(not {pub, opening} & later, "identity keys used before")
        later |= {pub, opening}
        child = card
        if previous is None:
            need(not devices and proof is None, "first devices")
            need(pub == signer, "first identity signer")
            need(pid == entity_id(pub), "identity ID without its key")
        newer, digest = signer, previous
    need(head is not None, "missing person")
    need(known is None or known in seen, "identity does not match last seen")
    return head


def entity_id(signing_public):
    """The ID of an identity or organization comes from its first signing key."""
    return H(b"KPV2 person" + signing_public)


def still_on_old_keys(card, heads):
    """Sections that name a replaced key: those this identity changes, and those that wait.

    The identity changes the sections that it owns or manages. Another manager or owner must
    change the rest.
    """
    mine, waiting = [], []
    for head in heads:
        rows = [(p[:3], p[3] == 3) for p in head.roster[6]] + [(head.owner[3:6], True)]
        rows += [(p, False) for p in head.owner[6] if head.owner[2] == 1]
        old = [able for p, able in rows if p[0] == card[0] and p[1:] != card[2:4]]
        if old:
            (mine if all(old) else waiting).append(head.sid)
    return mine, waiting


def not_renewed(heads, record):
    """Sections that are frozen until an owner renews them under the newest owner record."""
    return [h.sid for h in heads if h.roster[1] != record]


def replace_box(get, drafts, ring):
    """Before the old box goes, every unsent draft must open with the new keyring."""
    for draft in drafts:
        try:
            open_keys(get, draft, ring)
        except Refused:
            need(False, "draft still needs the old box")
    return True


def check_ring(card, ring):
    need(H(enc(ring)) == card[6], "keyring commitment")
    need(len({enc(pair) for pair in [ring[1], *ring[2]]}) == 1 + len(ring[2]), "repeated pair")
    need(ring[0] == card[0], "keyring of another person")
    need(xw_pair(ring[1][0])[0] == card[3] and ed_pub(ring[1][1]) == card[2], "keyring keys")
    return ring


def recover(get, digest, finder, code):
    """finder is the printed half of the identity ID. It selects a record and proves nothing."""
    card = profile(get, digest)
    need(size(finder, 16) and card[0][:16] == finder, "different person")
    need(code_public(code) == card[4], "incorrect or replaced code")
    raw = unwrap(code_secrets(code)[0], b"recovery", card[0], block(get, card[5]))
    return check_ring(card, shaped(dec(unpad(raw)), KEYRING))


def prove_code(get, digest, finder, typed):
    """Before the new record is accepted: the typed code opens its box. No key is returned."""
    recover(get, digest, finder, typed)
    return True


def check_kit(card, raw, service, purpose, challenge):
    """service comes from the verifier itself, never from the person who shows the proof."""
    value, key = unseal(raw, b"kit", 4)
    need(key == card[4][1], "proof by another code")
    need(value[0] == card[0], "proof for another person")
    need(value[3] == challenge, "proof for another challenge")
    need(value[1:3] == [service, purpose], "proof for another service")
    return True


def superseded(get, digest):
    """Recovery boxes and device deliveries of earlier records. They leave with the change."""
    def boxes(card):
        return {card[5]} | {h for _, h in card[7]}
    card = signed(get, digest, b"person", 10)[0]
    now, old = boxes(card), set()
    while card[1] is not None:
        card = signed(get, card[1], b"person", 10)[0]
        old |= boxes(card)
    return old - now


def voters(get, record):
    """Keys with a valid vote. Anything else beside the record is ignored."""
    found = set()
    try:
        votes = dec(get(b"N" + record) or b"\x80")
    except ValueError:
        return found
    for vote in votes if fits(votes, Many(bytes)) else ():
        try:
            value, author = unseal(vote, b"vote", 1)
        except ValueError:
            continue
        found |= {author} if value == [record] else set()
    return found


def past_owners(get, newest, oldest):
    """IDs of every owner from one owner record through a later one."""
    found = set()
    while True:
        row = signed(get, newest, b"owner", 9)[0]
        found |= {party(get, r[0])[0] for r in row[6]}
        if newest == oldest:
            return found
        newest = row[0]


def owner(get, vault, digest):
    """A record is named by its seal. Votes lie beside it, so their choice changes no hash.

    Return the record with a party for each owner, then the rows as signed, and the chain.
    """
    chain, pending, used, spent = set(), [], set(), set()
    while digest is not None:
        need(digest not in chain, "owner cycle")
        need(len(chain) < MAX_RECORDS, "too many owner records")
        chain.add(digest)
        record, signer = signed(get, digest, b"owner", 9)
        pending.append((record, digest, signer))
        digest = record[0]
    need(bool(chain), "missing owner")
    prior, records = None, {}  # owner ID to the identity record that the last row named
    for row, address, signer in reversed(pending):
        _, _, kind, pid, key, opening, signed_rows, count, proof = row
        need(kind in (0, 1) and (type(count) is int if kind else not signed_rows and count is None),
             "owner record")
        # A private vault has one owner: the entity itself.
        count = count if kind else 1
        people = ([named_party(get, p[0], records) for p in signed_rows] if kind else
                  [[pid, key, opening]])
        records = {p[0]: r[0] for p, r in zip(people, signed_rows)}
        row = [*row[:6], people, count, proof, signed_rows]
        ids = [p[0] for p in people]
        need(ids == sorted(set(ids)), "owner order")
        need(1 <= count <= len(ids), "owner count")
        need(all(len({p[j] for p in people}) == len(ids) for j in (1, 2)), "owner keys")
        if kind:
            need(all(pid != p and key != k and opening != o for p, k, o in people), "shared key")
        if prior is None:
            need(address == vault, "owner of another vault")
            need(pid == entity_id(key), "owner ID without its key")
            need(len(people) == 1 and proof is None, "first owner")
            prior = row
        need(row[2:4] == prior[2:4], "owner identity changed")
        need(signer == prior[4], "owner succession")
        fresh = key != prior[4] and opening != prior[5]
        need((key, opening) == (prior[4], prior[5]) or fresh and not {key, opening} & spent,
             "owner keys used before")
        spent |= {key, opening}
        if kind == 0:
            need(proof is None, "unexpected owner proof")
            prior = row
            continue
        gone = any(p not in people for p in prior[6])
        need(not gone or fresh, "removed owner keeps the keys")
        signed_by = voters(get, address) & {p[1] for p in prior[6]}
        need(len(signed_by) >= max(prior[7], count), "more owners must sign")
        before = {p[0] for p in prior[6]}
        added = [r[0] for p, r in zip(people, signed_rows) if p[0] not in before]
        if added:
            body, sides, witness = receipt(get, proof)
            need(body[:2] == [2, vault], "owner invitation")
            need(body[5:7] == [3, True], "owner invitation rights")
            need(sides[0] in prior[6], "owner inviter")
            need(added == [body[4]], "owner invitation of another person")
            need(witness not in used, "owner invitation used")
            used.add(witness)
        else:
            need(proof is None, "extra owner invitation")
        prior = row
    return prior, chain


def named_party(get, record, before):
    """A listed ID gets new keys only from a later record in the chain of its earlier one."""
    card = profile(get, record)
    known = before.get(card[0])
    if known is not None and known != record:
        profile(get, record, known)
    return [card[0], *card[2:4]]


def organization_keys(get, root, ring):
    """Each owner has its own copy of the organization's keys, named by the owner record."""
    place = next((n for n, p in enumerate(root[6]) if p[0] == ring[0]), None)
    need(root[2] == 1 and place is not None, "no copy")
    seed = matching(ring, *root[6][place][1:])[0]
    raw = unwrap(seed, b"organization", root[3] + ring[0], block(get, root[9][place][1]))
    found = shaped(dec(unpad(raw)), KEYRING)
    need(found[0] == root[3] and [ed_pub(found[1][1]), xw_pair(found[1][0])[0]] == root[4:6],
         "organization keys")
    return found


def every_key(get, root, ring):
    """The own copy, which must have each pair of the organization so far. Otherwise this owner
    could not renew a section that is still under an earlier one."""
    found, prior = organization_keys(get, root, ring), root[0]
    held = [[ed_pub(p[1]), xw_pair(p[0])[0]] for p in [found[1], *found[2]]]
    while prior is not None:
        row = signed(get, prior, b"owner", 9)[0]
        need(row[4:6] in held, "earlier organization keys")
        prior = row[0]
    return found


def additions_of(get, newest, oldest):
    """Receipts of every owner added after one owner record, oldest first."""
    found = []
    while newest != oldest:
        row = signed(get, newest, b"owner", 9)[0]
        found += [row[8]] if row[8] else []
        newest = row[0]
    return found[::-1]


@dataclass(frozen=True)
class Head:
    sid: bytes
    digest: bytes
    revision: int
    access: bytes
    body: list
    roster: list
    owner: list
    events: tuple
    used: frozenset
    checks: dict  # current owner ID to the last revision that this owner opened
    since: dict   # current owner ID to the first revision that names this owner
    last: int     # the last check by any owner, zero if none
    person: bytes  # in a home: the newest identity record that a list names, or None


def roster(get, vault, sid, digest, author, parent=None):
    row, signer = signed(get, digest, b"access", 11)
    vid, authority, before, save, _, copy, listed, proof, control, source, limit = row[:11]
    need(vid == vault, "wrong vault")
    need(parent is None or len(row) >= len(parent.roster), "shorter access list")
    root, chain = owner(get, vault, authority)
    need(copy[:1] <= b"\1", NEWER)
    need(size(copy, 1257) and copy[0] == 1, "owner copy")
    need(author == signer, "list and save signer")
    need(1 <= limit <= 1000, "history limit")
    need(len(listed) <= 256, "people")
    previous = {p[0]: p for p in parent.roster[6]} if parent else {}
    known = {pid: p[6] for pid, p in previous.items()}
    # Position 7, with the party that each record names before its rights.
    people = [[*named_party(get, r[0], known), *r[1:], r[0]] for r in listed]
    row = [*row[:6], people, *row[7:]]
    events, used = (), frozenset()
    person = parent.person if parent else None
    if parent is None:
        need(before is None and save is None and source is None, "first list")
        need(signer == root[4], "first list signer")
    else:
        need([before, save] == [parent.access, parent.digest], "old list")
        need(parent.roster[1] in chain, "old owner")
        need(control == parent.roster[8], "first section changed")
        need(limit == parent.roster[10] or signer == root[4], "history setting")
        events, used = parent.events, parent.used
        # A manager who stays signs with the keys in this list.
        issuers = {p[1] for p in root[6]} | {p[1] for p in people if p[3] == 3 and
                                             p[0] in previous and previous[p[0]][3] == 3}
        need(signer == root[4] or (authority == parent.roster[1] and signer in issuers),
             "access signer")
    if parent is not None and authority != parent.roster[1] and not control and root[2]:
        gone = past_owners(get, authority, parent.roster[1]) - {p[0] for p in root[6]}
        need(not gone & {p[0] for p in people}, "removed owner is still a member")
    if proof is not None and parent is not None and root[2] == 0 and not people and not previous:
        # Nobody was added, so this is a home that names the identity's new record.
        card = profile(get, proof, person)
        need(card[8] == [vault, sid], "identity record of another home")
        need([card[0], *card[2:4]] == root[3:6], "identity record with other keys")
        person, proof = proof, None
    last = b""
    signers, recipients = {root[4]}, {root[5]}
    for pid, key, opening, role, past, *_ in people:
        need(pid > last, "duplicate person")
        need(pid != root[3], "owner as a member")
        need(key not in signers, "duplicate signing key")
        need(opening not in recipients, "duplicate opening key")
        # A record can name the public keys of anyone.
        need(all(p[0] == pid or p[1] != key and p[2] != opening for p in root[6]), "keys of an owner")
        need(role in (1, 2, 3) and (role == 1 or past), "role")
        last = pid
        signers.add(key)
        recipients.add(opening)
    if source is not None:
        # Outside the first section, a return can also be the renewal of a damaged section.
        need(signer == root[4], "owner restore")
        need(not control or authority == parent.roster[1], "return with other owners")
        before = [p[:5] + p[6:] for p in parent.roster[6]]
        need(all(p[:5] + p[6:] in before for p in people), "restore grants")
        need(not control or len(people) == len(before), "first section without an owner")
        need(proof is None, "restore grant proof")
        need(source in {point(get, parent, n) for n in
                        range(keep_from(parent), parent.revision + 1)}, "not a kept save")
    elif control:
        need(root[2] == 1, "first section of an organization")
        need(proof is None, "receipt in the first section")
        need(signer == root[4], "first section signer")
        need([r[:3] for r in listed] == [[r[0], 3, True] for r in root[9]], "first section rows")
        for address in additions_of(get, authority, parent.roster[1]) if parent else ():
            body, sides, witness = receipt(get, address)
            need(body[2] == sid, "owner invitation here")  # The owner chain refuses a second use.
            events += ((sides[0][0], sides[1][0]),)
            used |= {witness}
    else:
        added = [[p[6], *p[3:5]] for p in people if p[0] not in previous]
        if added:
            body, sides, witness = receipt(get, proof)
            issuer = root[6] + [p[:3] for p in previous.values() if p[3] == 3]
            need(body[:3] == [0, vault, sid], "invitation of another section")
            need(added == [[body[4], *body[5:7]]], "invitation scope")
            need(sides[0] in issuer and sides[0][1] == signer, "inviter")
            need(witness not in used, "invitation used")
            events += ((sides[0][0], sides[1][0]),)
            used |= {witness}
        else:
            need(proof is None, "extra invitation")
    return row, root, events, used, person


def point(get, head, revision):
    """The save hash at an earlier revision of this chain."""
    need(type(revision) is int and 1 <= revision <= head.revision, "check ancestry")
    cursor = head.digest
    for _ in range(head.revision - revision):
        cursor = signed(get, cursor, b"save", 7)[0][2]
    return cursor


def advance(get, vault, sid, digest, parent=None, active_owner=None):
    """Signatures, rights and order only. An ordering service can do this without a key."""
    body, author = signed(get, digest, b"save", 7)
    identity, number, before, access, _, _, check = body[:7]
    if parent is not None:
        need(parent.sid == sid and parent.roster[0] == vault, "wrong section")
        need(len(body) >= len(parent.body), "shorter record")
    need(identity == sid, "save of another section")
    need(number == (parent.revision + 1 if parent else 1)
         and before == (parent.digest if parent else None), "out of date")
    if parent is None or access != parent.access:
        need(parent is not None or sid == access, "second first list")
        data, root, events, used, person = roster(get, vault, sid, access, author, parent)
    else:
        data, root, events, used = parent.roster, parent.owner, parent.events, parent.used
        person = parent.person
        need(check is not None or author in {p[1] for p in root[6]} or
             any(p[1] == author and p[3] >= 2 for p in data[6]),
             "writer removed or read only")
    if active_owner is not None:
        need(data[1] == active_owner, "owner change pending")
    checks = {p[0]: parent.checks[p[0]] for p in root[6] if parent and p[0] in parent.checks}
    since = {p[0]: parent.since.get(p[0], number) if parent else number for p in root[6]}
    last = parent.last if parent else 0
    if check is not None:
        past = (owner(get, vault, h)[0] for h in owner(get, vault, data[1])[1])
        who = next((p[0] for o in past for p in o[6] if p[1] == author), None)
        need(author in {p[1] for p in root[6]}, "owner check")
        need(parent is not None and body[3:6] == parent.body[3:6], "a check changes nothing")
        need(check is True, "check value")
        checks[who] = last = number
    return Head(sid, digest, number, access, body, data, root, events, used, checks, since, last,
                person)


def keep_from(head):
    """Earlier states may go. An organization's first section waits for each current owner."""
    if not head.roster[8]:
        return head.last or 1
    return min(head.checks.get(pid, first) for pid, first in head.since.items())


def check_from(head, pid):
    """An owner opens every save after this one. Only the first section counts each owner."""
    return head.checks.get(pid, 0) if head.roster[8] else head.last


def older(get, head, revision):
    return trace(get, head.roster[0], head.sid, point(get, head, revision), FIRST)


def heads_of(get, head):
    """Every save of this chain by hash, checked in one pass."""
    found, last = {}, None
    for digest in reversed(chain(get, head.digest)):
        last = found[digest] = advance(get, head.roster[0], head.sid, digest, last)
    return found


def base_of(head, line):
    """What a save is compared with: its predecessor, or the save it goes back to."""
    source = head.roster[9]
    fresh_list = head.roster[3] == head.body[2]
    target = source if source is not None and fresh_list else head.body[2]
    return line[target], target == source


COMPARED = {  # Damage can be given up. A broken comparison needs going back.
    "item disappeared", "restored version needs a new ID", "replaced version returned",
    "version disappeared", "erased version returned", "version content changed", "erased within the history limit",
    "current value erased at once", "history above the limit", "version step"}


def transition(get, before, after, ring, back=False, dropped=None):
    """Compare one save with its base. Return what the save deleted and erased.

    Only an owner signs a return. What it leaves out of its source goes to dropped as
    (item ID or None, version ID, or a count of items without a name, or None for all).
    """
    dropped = [] if dropped is None else dropped
    new, limit = View(get, after, ring), after.roster[10]
    counts = {"deleted": 0, "erased": 0}
    try:
        old = View(get, before, ring)
    except ValueError as error:
        need(back and str(error) != NEWER, str(error))
        dropped.append((None, None))
        return counts
    if back:
        return returned(old, new, limit, counts, dropped)
    touched = {i for i, _, _ in radix.changes(old.current, new.current, 1,
               lambda p: old.obj(1, p), lambda p: new.obj(1, p))}
    full = old.keys[1] is not None and new.keys[1] is not None
    if full:
        touched |= {i for i, _, _ in radix.changes(old.past, new.past, 6,
                    lambda p: old.obj(6, p), lambda p: new.obj(6, p))}
    for iid in sorted(touched):
        a, b = old.entry(iid), new.entry(iid)
        need(b is not None, "item disappeared")
        if b is None:
            continue
        count_deletion(a, b, counts)
        if full:
            gone = versions(a, b, old.history(iid), new.history(iid), limit, counts)
            need(not gone, "version disappeared")
    return counts


def count_deletion(a, b, counts):
    counts["deleted"] += bool(a) and any(v[1] for v in a[2]) and not any(v[1] for v in b[2])


def returned(old, new, limit, counts, dropped):
    """Going back or giving up. Every part of the source is kept, or listed as dropped.

    What stays follows every other rule.
    """
    faults = []
    before = dict(radix.walk(old.current, 1, lambda p: old.obj(1, p),
                             lambda depth, prefix, _: faults.append(prefix.hex()[:depth])))
    after = dict(radix.walk(new.current, 1, lambda p: new.obj(1, p)))
    found = []
    for iid in sorted(after.keys() - before.keys()):
        if any(H(iid).hex().startswith(path) for path in faults):
            found.append((iid, None))  # Its content is from an earlier save.
        else:
            versions(None, after[iid], {2: [], 3: []}, new.history(iid), limit, counts)
    dropped += found
    if faults:
        hidden = (old.current[0] if old.current else 0) - len(before)
        dropped.append((None, max(0, hidden - len(found))))
    for iid, a in before.items():
        b = after.get(iid)
        if b is None:
            dropped.append((iid, None))
            continue
        count_deletion(a, b, counts)
        need(not {v[0] for v in a[2]} & {v[0] for v in b[2]}, "restored version needs a new ID")
        past, hb = {2: [], 3: []}, new.history(iid)
        try:
            past = old.history(iid)
        except ValueError as error:
            need(str(error) != NEWER, str(error))
            dropped.append((iid, None))
        dropped.extend((iid, v) for v in sorted(versions(a, b, past, hb, limit, counts)))
    return counts


def versions(a, b, ha, hb, limit, counts):
    """The version rules for one item. Return the IDs that are gone."""
    was = {v[0]: v for v in a[2]} if a else {}
    now, current = {v[0]: v for v in b[2]}, set(was)
    need(not now.keys() & ({v[0] for v in ha[2]} | set(ha[3])), "replaced version returned")
    was.update({v[0]: v for v in ha[2]})
    now.update({v[0]: v for v in hb[2]})
    known, seen = was.keys() | set(ha[3]), now.keys() | set(hb[3])
    need(not set(ha[3]) & now.keys(), "erased version returned")
    need(all(now[i] == was[i] for i in was.keys() & now.keys()), "version content changed")
    past = seen - {v[0] for v in b[2]}
    beyond = set(sorted(past, reverse=True)[limit:])
    gone = was.keys() & set(hb[3])
    need(gone <= beyond, "erased within the history limit")
    need(not gone & current, "current value erased at once")
    need({v[0] for v in hb[2]} & beyond <= current, "history above the limit")
    counts["erased"] += len(gone)
    top = max([int.from_bytes(i[:8], "big") for i in known], default=0)
    for vid in sorted(seen - known):
        step = int.from_bytes(vid[:8], "big")
        need(step <= top + 1, "version step")
        top = max(top, step)
    return known - seen


def item_ids(view):
    return {i for i, _ in radix.walk(view.current, 1, lambda p: view.obj(1, p), lambda *_: None)}


def accepted_identity(get, home, digest):
    """An identity record counts only through the accepted home save that first names it."""
    card = profile(get, digest, home.person)
    need(digest == home.person or home.person is None and card[1] is None,
         "identity record that home does not name")
    return card


def take(get, live, digest, newest, ring=None, first=None):
    """Accept one or more successors in order. With a ring, each one must also compare.

    Only the last save must name the newest owner record. first is the accepted head of the
    section that orders owner records: home, or the organization's first section.
    """
    need(first is None or newest == first.roster[1], "owner record without its save")
    vault, chain = live.roster[0], owner(get, live.roster[0], newest)[1]
    need(live.roster[1] in chain, "old owner record")
    path, cursor = [], digest
    while cursor is not None and cursor != live.digest:
        path.append(cursor)
        body = signed(get, cursor, b"save", 7)[0]
        cursor = body[2] if body[1] > live.revision + 1 else None
    heads = [live]
    for step in reversed(path):
        heads.append(advance(get, vault, live.sid, step, heads[-1],
                             newest if step == digest else None))
    if ring is not None:
        View(get, heads[-1], ring)
        for fault in follow(get, heads[-1], ring, live)[1]:
            raise Refused(fault)
    return heads[-1]


def home_keys(get, head):
    """New owner keys in home count only with the identity record that has them."""
    for save in heads_of(get, head).values():
        card = signed(get, save.person, b"person", 10)[0] if save.person else None
        keys = [card[0], *card[2:4]] if card else owner(get, head.roster[0], head.roster[0])[0][3:6]
        need(save.owner[3:6] == keys, "owner keys without an identity record")


def last_of_old_keys(head, newest, marks):
    """The key change put a bookmark at the last save of each section under the old keys."""
    need(head.roster[1] == newest or [head.revision, head.digest] in [m[3:5] for m in marks],
         "section not renewed")


def receive(get, live, digest, newest, ring, dropped=None):
    """Return the head, the save to show and the faults. Only signatures and order refuse.

    An owner goes back from the head, so a device holds it also after a broken comparison.
    dropped collects what the newest shown save no longer has.
    """
    dropped = [] if dropped is None else dropped
    head = take(get, live, digest, newest)
    if not opens(get, head, ring):
        return head, live, ["does not open"]
    shown, faults = follow(get, head, ring, live, dropped)
    if named(live, ring) and opens(get, live, ring) and opens(get, shown, ring):
        gone = item_ids(View(get, live, ring)) - item_ids(View(get, shown, ring))
        dropped.extend((iid, None) for iid in sorted(gone) if (iid, None) not in dropped)
    return head, shown, faults


def opens(get, head, ring):
    try:
        return bool(View(get, head, ring))
    except Refused:
        return False


def follow(get, head, ring, live=None, dropped=None):
    """The save to show, and the faults. Every save since the retention point is compared.

    A save that breaks a comparison is not used, and no save based on it. Damage in an earlier
    save leaves the comparison open. That is reported and closes nothing.
    It follows each base, as a check does, so a save that an owner undid is not compared.
    live is the save that a device had. Then only later saves are compared.
    """
    line, tip, shown, faults = heads_of(get, head), head, head, []
    while tip.revision > max(keep_from(head), live.revision if live else 0):
        before, back = base_of(tip, line)
        if named(before, ring) and named(tip, ring):
            if live and not back and tip.access != before.access and not opens(get, before, ring):
                break  # Whoever wrote the new list opened that save, so only this copy was false.
            try:
                transition(get, before, tip, ring, back, dropped)
            except ValueError as error:
                faults.append(str(error))
                shown = before if str(error) in COMPARED else shown
        tip = before
    return shown, faults


def named(head, ring):
    return ring[0] in {p[0] for p in head.roster[6]} | {head.owner[3]}


FIRST = object()


def chain(get, digest):
    """Save hashes, newest first. Known positions of a longer record keep their meaning."""
    hashes, seen = [], set()
    while digest is not None:
        need(digest not in seen, "save cycle")
        seen.add(digest)
        hashes.append(digest)
        digest = signed(get, digest, b"save", 7, True)[0][2]
    return hashes


def reached(hashes, pin):
    revision, saved = pin
    need(revision <= len(hashes), "older than last seen")
    need(revision > len(hashes) or revision >= 1 and hashes[-revision] == saved,
         "does not match last seen")


def trace(get, vault, sid, digest, pin=None, partly=False):
    """partly stops at the last save that this app understands."""
    need(pin is not None, "save point needed")
    hashes, head = chain(get, digest), None
    for digest in reversed(hashes):
        try:
            head = advance(get, vault, sid, digest, head)
        except Refused as error:
            if not (partly and head and str(error) == NEWER):
                raise
            break
    if pin not in (None, FIRST):
        reached(hashes, pin)
    need(head is not None, "missing save")
    return head


def additions(get, head, start):
    """A missing ancestor or receipt is an error, never an incomplete grant report."""
    current = trace(get, head.roster[0], head.sid, head.digest, (head.revision, head.digest))
    ids = {start}
    while True:
        more = {child for parent, child in current.events if parent in ids} - ids
        if not more:
            return tuple(edge for edge in current.events if edge[0] in ids)
        ids.update(more)


def validate_draft(get, live, draft, person=None):
    """Check signatures on unsent changes, independently of the keys used to open them.

    person is the joining identity. Only it can join its own work under a replaced key.
    """
    vault = live.roster[0]
    need(live.sid == draft.sid and draft.roster[0] == vault, "draft of another section")
    accepted, head = {}, None
    for digest in reversed(chain(get, live.digest)):
        head = accepted[digest] = advance(get, vault, live.sid, digest, head)
    writers = set()
    address = draft.digest
    while address not in accepted:
        need(address is not None, "draft of another chain")
        snap = trace(get, vault, live.sid, address, FIRST)
        _, key = signed(get, address, b"save", 7)
        need(snap.body[2] is not None and snap.roster[3] != snap.body[2], "access is not an edit")
        if snap.body[6] is None:  # A check in a draft is skipped.
            writers.add(next((p[0], key) for p in snap.roster[6] + snap.owner[6] if p[1] == key))
        address = snap.body[2]
    # A later re-invitation cannot validate work from a revoked grant.
    for head in accepted.values():
        if head.revision <= accepted[address].revision:
            continue
        allowed = {(p[0], p[1]) for p in head.owner[6] + [p for p in head.roster[6] if p[3] >= 2]}
        people = {p for p, _ in allowed}
        need(all(p in people for p, _ in writers), "revoked draft")
        need(all(w in allowed or w[0] == person or w[0] not in people for w in writers),
             "draft under a replaced key")
    return address


def matching(ring, signing, public):
    """The pair of a keyring, current or earlier, that a row names."""
    pair = next((p for p in [ring[1]] + ring[2]
                 if ed_pub(p[1]) == signing and xw_pair(p[0])[0] == public), None)
    need(pair is not None, "no matching keys")
    return pair


def open_keys(get, head, ring):
    """Everyone opens only its own copy. Nobody can test the copy of another holder."""
    data, root, pid = head.roster, head.owner, ring[0]
    if pid == root[3]:
        public, signing, history, address = root[5], root[4], True, None
    else:
        row = next((p for p in data[6] if p[0] == pid), None)
        need(row is not None, "no copy")
        _, signing, public, _, history, address, _ = row
    opening, seed = matching(ring, signing, public)
    wrapped = block(get, address) if address else data[5]
    need(len(wrapped) == (1257 if history else 1225) or wrapped[:1] > b"\1", "locked copy")
    raw = unwrap(opening, b"section", data[0] + data[4] + pid + u8(int(history)), wrapped)
    return raw[:32], raw[32:] or None, seed


def tops(get, sid, digest, roots, keys):
    ctx = sid + digest
    def read(label, key, address):
        edge = dec(unpad(unlock(key, label, ctx, block(get, address))))
        need(fits(edge, (None, [int, POINTER])) and (edge is None or 0 < edge[0] < 1 << 32), "list top")
        return edge
    return (read(b"current", keys[0], roots[0]),
            read(b"history", keys[1], roots[1]) if keys[1] else None)


def affected(get, before, after, ring):
    """Changed item IDs, or None if the undone save does not open."""
    try:
        old, new = View(get, before, ring), View(get, after, ring)
        return sorted(i for i, _, _ in radix.changes(old.current, new.current, 1,
                      lambda p: old.obj(1, p), lambda p: new.obj(1, p)))
    except ValueError:
        return None


def audit(get, head, ring, since=0):
    """An owner opens every save after this revision and compares each with its base.

    Current values of the newest save must open. Older ones that do not open are listed.
    Before a return, older saves themselves can also be damaged. They are listed too.
    """
    totals = {"deleted": 0, "erased": 0, "undone": [], "dropped": [], "damaged": []}
    tip, lost, left, checked, line = head, {}, False, {}, heads_of(get, head)

    def attempt(revision, act):
        try:
            return act()
        except ValueError as error:
            need(left and str(error) not in COMPARED | {NEWER}, str(error))
            totals["damaged"].append((revision, str(error)))
    View(get, head, ring, checked).inspect(lost)  # Also when nothing is new since the last check.
    if head.roster[8]:
        every_key(get, head.owner, ring)
    while tip is not None and tip.revision > since:
        if not named(tip, ring):
            break  # This owner joined later and never held a copy.
        if tip is not head:
            attempt(tip.revision, lambda: View(get, tip, ring, checked).inspect(lost, False))
        if tip.body[2] is None:
            break
        base, back = base_of(tip, line)
        if named(base, ring):
            counts = attempt(tip.revision, lambda: transition(
                get, base, tip, ring, back, totals["dropped"]))
            for name, n in (counts or {}).items():
                totals[name] += n
        if back:
            # Undone saves need not open. The owner sees each one before signing.
            before = base
            for gone in sorted((h for h in line.values() if base.revision < h.revision < tip.revision),
                               key=lambda h: h.revision):
                _, key = signed(get, gone.digest, b"save", 7)
                who = next((p[0] for p in gone.roster[6] + gone.owner[6] if p[1] == key),
                           gone.owner[3])
                totals["undone"].append((gone.revision, who, affected(get, before, gone, ring)))
                before = gone
        left = left or back
        tip = base
    totals["lost"] = sorted(lost.items())
    return totals


def confirm(report, shown):
    """Nobody signs over a loss, and nobody gives up a part, before seeing exactly what goes."""
    need(shown == report or not any(report.values()), "loss not shown")


def boxes(head):
    """Blocks that a save needs and that its signed records name: list tops and locked copies."""
    found = {*head.body[4:6]} | {p[5] for p in head.roster[6]}
    return found | ({r[1] for r in head.owner[9]} if head.roster[8] else set())


class View:
    def __init__(self, get, head, ring, checked=None):
        self.get, self.head, self.seen = get, head, boxes(head)
        self.checked = {} if checked is None else checked  # what one run has opened already
        self.opened = set()  # blocks that really open as content of this section
        keys = open_keys(get, head, ring)
        self.keys = keys[:2]
        self.current, self.past = tops(get, head.sid, head.access, head.body[4:6], self.keys)
        self.opened |= {head.body[4]} | ({head.body[5]} if self.keys[1] else set())

    def obj(self, kind, ptr):
        self.seen.add(ptr[0])  # Cleanup keeps what is left of a damaged value.
        raw = block(self.get, ptr[0])
        need(raw[:4] == b"KPV2" and len(raw) >= 300 and size(ptr[1], 32), "object frame")
        ctx = b"KPV2 object" + self.head.sid + u8(kind)
        data = aead_dec(ptr[1], raw[4:28], ctx, raw[28:])
        need(data is not None, "object tag")
        self.opened.add(ptr[0])
        return unpad(data)

    def entry(self, iid):
        return radix.lookup(self.current, iid, 1, lambda ptr: self.obj(1, ptr))

    def history(self, iid):
        need(self.keys[1] is not None, "history locked")
        row = radix.lookup(self.past, iid, 6, lambda ptr: self.obj(6, ptr))
        return self.pages(row, self.entry(iid)) if row else {1: iid, 2: [], 3: []}

    def pages(self, row, entry):
        """The history of one item. Its current row must exist and share no version ID."""
        need(entry is not None, "orphan history")
        (iid, ptr), removed, seen, earlier = row, [], set(), None
        while ptr is not None:
            need(ptr[0] not in seen, "history cycle")
            seen.add(ptr[0])
            page = dec(self.obj(7, ptr))
            need(type(page) is dict and page.keys() | {4} == {1, 2, 3, 4} and page[1] == iid
                 and fits(page[2], Many([24, (POINTER, None), (POINTER, None)]))
                 and fits(page[3], Many(24)) and fits(page.get(4), (POINTER, None))
                 and len(page[2]) <= 1016 and len(page[3]) <= 1024, "history")
            if earlier is None:
                earlier = page[2]
            else:
                need(not page[2] and page[3], "overflow page")
            removed.extend(page[3])
            ptr = page.get(4)
        ids = [v[0] for v in earlier]
        need(ids == sorted(set(ids), reverse=True), "earlier order")
        need(removed == sorted(set(removed), reverse=True), "erased order")
        need(not set(ids) & set(removed), "earlier and erased")
        need(not {v[0] for v in entry[2]} & {*ids, *removed}, "retired version")
        return {1: iid, 2: earlier, 3: removed}

    def read(self, iid, version):
        vid, s, d = version
        need(s is not None and d is not None, "deleted")
        raw = self.obj(2, s)
        summary, data = dec(raw), dec(self.obj(3, d))
        for body in (summary, data):
            need(type(body) is dict and (body.get(1), body.get(2)) == (iid, vid), "version identity")
        need(not _newer(summary, data), NEWER)
        need(well_formed(raw, summary, data), "item content")
        return summary, data

    def once(self, key, act):
        """In one run, open each value, file and piece once."""
        if key not in self.checked:
            outer, self.seen, fault = self.seen, set(), None
            try:
                act()
            except ValueError as error:
                fault = str(error)
            self.checked[key], self.seen = (self.seen, fault), outer
        seen, fault = self.checked[key]
        self.seen |= seen
        need(fault is None, fault)

    def pieces(self, fid, pointer):
        """The pointer and the exact length of each piece."""
        expected, n, pieces = shaped(dec(self.obj(4, pointer)), [16, int, Many(POINTER)])
        self.seen |= {part[0] for part in pieces}
        need(expected == fid, "file")
        need(n <= 1 << 30 and len(pieces) == (n + 262143) // 262144, "file size")
        need(len({part[0] for part in pieces}) == len(pieces), "repeated piece")
        return [(part, min(262144, n - 262144 * at)) for at, part in enumerate(pieces)]

    def piece(self, part, n):
        raw = self.obj(5, part)
        need(len(raw) == n, "piece")
        return raw

    def file(self, fid, pointer):
        return b"".join(self.piece(*x) for x in self.pieces(fid, pointer))

    def check_file(self, fid, pointer):
        for part, n in self.pieces(fid, pointer):
            self.once((*part, n), lambda: self.piece(part, n))

    def check(self, iid, version):
        """Open one version with its files."""
        for fid, _, pointer in self.read(iid, version)[1].get(4, []):
            self.once((fid, *pointer), lambda: self.check_file(fid, pointer))

    def logical(self, iid, version):
        summary, details = self.read(iid, version)
        for file in details.get(4, []):
            file[2] = self.file(file[0], file[2])
        return enc([summary, details])

    def newer(self, iid):
        """True if this app does not understand a current version of the item."""
        for v in (self.entry(iid) or {2: []})[2]:
            try:
                if v[1] is not None:
                    self.read(iid, v)
            except ValueError as error:
                if str(error) == NEWER:
                    return True
        return False

    def contents(self):
        """Every readable item. A fault hides one item or one list part, never the others."""
        items, faults = {}, []
        for iid, row in radix.walk(self.current, 1, lambda p: self.obj(1, p),
                                   lambda d, p, e: faults.append((p.hex(), str(e)))):
            items[iid] = []
            for v in row[2]:
                try:
                    if v[1] is None:
                        items[iid].append(("deleted", None, None))
                        continue
                    summary, details = self.read(iid, v)
                    files = {f[0]: self.file(f[0], f[2]) for f in details.get(4, [])}
                    items[iid].append(("live", summary, {**details, 4: files} if files else details))
                except ValueError as error:
                    state = "newer" if str(error) == NEWER else "damaged"
                    items[iid].append((state, str(error), None))
        return items, faults

    def inspect(self, lost=None, newest=True):
        """Open everything. lost collects each older value that does not open, if it is given."""
        def value(iid, v, older):
            try:
                if v[1] is not None:
                    self.once((iid, v[0], *v[1], *v[2]), lambda: self.check(iid, v))
            except ValueError as error:
                need(lost is not None and older and str(error) != NEWER, str(error))
                lost[iid, v[0]] = str(error)
        entries = dict(radix.walk(self.current, 1, lambda p: self.obj(1, p)))
        if self.keys[1]:
            for iid, row in radix.walk(self.past, 6, lambda p: self.obj(6, p)):
                for v in self.pages(row, entries.get(iid))[2]:
                    value(iid, v, True)
        for iid, row in entries.items():
            for v in row[2]:
                value(iid, v, not newest)
        return len(entries)

    def reach(self):
        """Blocks that open as content of this save, past any damage.

        An address alone can name a block of another section. Locked copies do not count.
        """
        skip = lambda *_: None
        entries = dict(radix.walk(self.current, 1, lambda p: self.obj(1, p), skip))
        rows = [(iid, v) for iid, row in entries.items() for v in row[2]]
        for iid, row in radix.walk(self.past, 6, lambda p: self.obj(6, p), skip):
            try:
                rows += [(iid, v) for v in self.pages(row, entries.get(iid))[2]]
            except ValueError:
                pass
        for iid, v in rows:
            try:
                if v[1]:
                    self.once((iid, v[0], *v[1], *v[2]), lambda: self.check(iid, v))
            except ValueError:
                pass
        return self.opened


def _ident(x):
    return size(x, 16) and any(x)


def _text(x):
    return type(x) is str and len(x.encode()) <= 4096


def _texts(x):
    return type(x) is list and 0 < len(x) <= 256 and all(map(_text, x))


def _number(x):
    return type(x) is int


def _rows(x, shape):
    """A nonempty array of fixed rows, with distinct IDs in position 1."""
    return (type(x) is list and 0 < len(x) <= 256
            and all(type(r) is list and len(r) == len(shape) and all(f(v) for f, v in zip(shape, r))
                    for r in x) and len({r[0] for r in x}) == len(x))


def _extra(x):
    return type(x) is dict and 0 < len(x) and 0 not in x and all(
        type(v) in (str, bytes, int) for v in x.values())


def _link(x):
    return (type(x) is list and len(x) == 3 and size(x[0], 32) and _ident(x[1])
            and (x[2] is None or _ident(x[2])))


def _field(f):
    return (type(f) is dict and 0 not in f and _ident(f.get(1)) and _text(f.get(2))
            and _number(f.get(3)) and f[3] <= 11
            and ((_link(f.get(6)) and 4 not in f) if f[3] == 11 else
                 (type(f.get(4)) in (str, bytes) and 6 not in f))
            and f.get(5, True) is True and all(_text(f[k]) for k in (7, 8) if k in f))


SUMMARY = {3: lambda x: _number(x) and x <= 13, 4: _text, 5: _texts, 6: _texts, 7: _texts,
           8: _ident, 9: lambda x: _rows(x, (_ident, _text, _number)), 10: lambda x: x is True,
           11: _number, 12: _number, 13: _number, 14: _number, 15: _number, 16: _ident, 17: _texts}
DETAILS = {3: lambda x: type(x) is list and 0 < len(x) <= 256 and all(map(_field, x)),
           4: lambda x: _rows(x, (_ident, _text, lambda p: type(p) is list and len(p) == 2
                                  and all(size(b, 32) for b in p))),
           5: lambda x: type(x) is str, 6: lambda x: _rows(x, (_ident, _texts)),
           7: _text, 8: _extra, 9: _ident}


def _newer(summary, details):
    """An item kind or field type above those of this app."""
    fields = details.get(3)
    return (_number(summary.get(3)) and summary[3] > 13) or (type(fields) is list and any(
        type(f) is dict and _number(f.get(3)) and f[3] > 11 for f in fields))


def well_formed(raw, summary, details):
    """Every rule of FORMAT, Items. Keys above the tables are optional data."""
    if len(raw) > 262144 or 3 not in summary:
        return False
    for body, rules in ((summary, SUMMARY), (details, DETAILS)):
        if any(k <= 17 and k not in (1, 2) and not (k in rules and rules[k](v)) for k, v in body.items()):
            return False
    if [[f[1], f[2], f[3]] for f in details.get(3, [])] != summary.get(9, []):
        return False
    kind, data = summary[3], details.get(8, {})
    if kind == 13 and not (set(data) == {1, 2, 3, 4} and all(size(data[k], 32) for k in (1, 2, 4))
                           and _number(data[3]) and data[3] > 0 and summary[1] == bookmark_id(data[2])):
        return False
    return (4 in details) == (10 in summary)


def may_bookmark(head, pid):
    """A home lists only the sections that name its own identity."""
    need(named(head, [pid]), "bookmark of another identity")
    return True


def bookmark_id(sid):
    return H(b"KPV2 bookmark" + sid)[:16]


def records(get, head):
    """Signed records of one section. They outlive the data that they signed."""
    found, save, lists = set(), head.digest, set()
    while save is not None:
        body = signed(get, save, b"save", 7)[0]
        lists.add(body[3])
        found.add(save)
        save = body[2]
    for digest in lists:
        row = signed(get, digest, b"access", 11)[0]
        if head.person:
            found |= {digest, row[7]} - {None}  # Home names identity records there.
        else:
            found |= {digest} | proofs(get, row[7], [r[0] for r in row[6]])
    return found | owner_records(get, head.roster[0], head.roster[1])


def owner_records(get, vault, digest):
    found = owner(get, vault, digest)[1]
    for h in set(found):
        row = signed(get, h, b"owner", 9)[0]
        found |= proofs(get, row[8], [r[0] for r in row[6]] if row[2] else [])
    return found


def proofs(get, address, people):
    """A receipt, and every identity record that it or a row names, with its chain."""
    if address:
        body = unseal(dec(dec(block(get, address))[0])[0], b"offer", 3)[0][0]
        people = [*people, *(x for x in body[3:5] if type(x) is bytes)]
    return ({address} - {None}).union(*(identity_chain(get, x) for x in people))


def identity_chain(get, digest):
    found = set()
    while digest is not None:
        row = signed(get, digest, b"person", 10)[0]
        found |= {digest, row[9]}
        digest = row[1]
    return found - {None}


def identity_records(get, digest):
    """All signed records and receipts, and the boxes of the newest record only."""
    card = profile(get, digest)
    return identity_chain(get, digest) | {card[5]} | {h for _, h in card[7]}


def droppable(get, heads, rings, stored, waiting=None):
    """Blocks outside the keep set of the whole file. heads holds every row of its head table.

    Each section is worked out on its own. waiting collects those that cannot be, by damage or
    by content of a newer app. Nobody can tell which blocks they need, so then only blocks that
    open in earlier saves of the other sections can go.
    """
    need(b"P" in heads, "missing identity")
    keep, waiting = identity_records(get, heads[b"P"]), [] if waiting is None else waiting
    for name, digest in heads.items():
        try:
            if name[:1] == b"O":
                keep |= owner_records(get, name[1:], digest)
                keep |= {row[1] for row in owner(get, name[1:], digest)[0][9]}
            if name[:1] in (b"S", b"D"):
                keep |= section_blocks(get, heads, name, rings)
        except ValueError:
            if name[1:] not in waiting:
                waiting.append(name[1:])
    gone = set(stored) if not waiting else set().union(
        *(earlier_blocks(get, name, digest, rings) for name, digest in heads.items()
          if name[:1] == b"S" and name[1:] not in waiting))
    return gone & set(stored) - keep


def stored_head(get, name, digest, rings):
    """The save of a head row, and every keyring that it names."""
    vault = signed(get, signed(get, digest, b"save", 7)[0][3], b"access", 11)[0][0]
    head = trace(get, vault, name[1:], digest, FIRST)
    rings = [r for r in rings if named(head, r)]
    need(rings, "no copy")
    return head, rings


def section_blocks(get, heads, name, rings):
    """What one section or draft needs."""
    head, rings = stored_head(get, name, heads[name], rings)
    if name[:1] == b"S":
        start = keep_from(head)
    else:
        live = trace(get, head.roster[0], name[1:], heads[b"S" + name[1:]], FIRST)
        start = 1
        while start < min(live.revision, head.revision) and (
                point(get, live, start + 1) == point(get, head, start + 1)):
            start += 1  # Joining needs the save from which the draft started.
    return records(get, head).union(*(reachable(get, head, ring, start) for ring in rings))


def earlier_blocks(get, name, digest, rings):
    """What opens in the saves of one section before its retention point."""
    head, rings = stored_head(get, name, digest, rings)
    found, checked = set(), {}
    for save in heads_of(get, head).values():
        for ring in rings:
            if save.revision < keep_from(head) and named(save, ring) and opens(get, save, ring):
                found |= View(get, save, ring, checked).reach()
    return found


def reachable(get, head, ring, start):
    """Blocks that a save from this revision through the head reaches, if it names this holder.

    Every older value must open too, because its damage can hide a file.
    """
    found, checked = set(), {}
    for save in heads_of(get, head).values():
        if save.revision >= start and named(save, ring):
            view = View(get, save, ring, checked)
            view.inspect()
            found |= view.seen
    return found


def remember(opened, known):
    """What the caller keeps outside the file: identity, owner records and section points.

    Only what passed replaces an entry of known. Only a section that home gave up loses its entry.
    """
    _, owners, points = [None, [], []] if known is FIRST else known
    points = {s: [s, r, h] for s, r, h in points if bookmark_id(s) not in opened.closed}
    for sid, head in opened.sections.items():
        if sid not in points or points[sid][1] < head.revision:
            points[sid] = [sid, head.revision, head.digest]
    owners = {**dict(owners), **opened.owners}
    return [opened.heads[b"P"], sorted([v, h] for v, h in owners.items()), sorted(points.values())]


@dataclass
class Opened:
    get: object
    heads: dict
    card: list
    ring: list
    sections: dict  # section ID to its newest understood head, if its signed records pass
    faults: dict    # section ID to the reason that it does not open
    warnings: dict  # section ID, b"R" or b"U" to what is wrong without closing anything
    shown: dict     # section ID to an earlier save, if the newest one breaks a comparison
    rings: dict     # section ID to the keyring that opens it
    owners: dict    # vault ID to its newest owner record, if its chain passed
    closed: set     # items of home whose current versions are all deletions

    def may_change(self, sid):
        """A section that is not renewed, or not fully understood, can only be read."""
        for reason in self.warnings.get(sid, ()):
            need(reason not in (NEWER, BROKEN, "not renewed"), reason)


def open_file(get, heads, known, password=None, file=None, answer=None, code=None, pid=None):
    """Open one private file. known is a remembered value, or FIRST by an explicit decision.

    The factors need only the unlock box. The code needs only the recovery box.
    """
    need(known is not None, "last known save needed")
    need(b"P" in heads and all(n in (b"P", b"U") or (n[:1] in (b"O", b"S", b"D", b"N")
         and len(n) == 33) for n in heads), "head name")
    identity, owners, points = [None, [], []] if known is FIRST else known
    card = profile(get, heads[b"P"], identity)
    ring = (recover(get, heads[b"P"], pid, code) if code else
            check_ring(card, password_box(heads.get(b"U"), password, file, answer)))
    return survey(get, heads, card, ring, owners, points)


def expected(marks, pins, closed):
    """Sections that must be in the file. A deleted bookmark says that the owner gave one up."""
    return set(marks) | {s for s in pins if bookmark_id(s) not in closed}


def holder(get, root, head, ring):
    """The keyring that opens a section. An owner also holds the organization's, which opens more
    than an own row. The first section is open only to the own row of each owner."""
    own = named(head, ring)
    if own and (head.owner[2] == 0 or head.roster[8]):
        return ring
    # A section that is not renewed needs only the keys of its own record.
    for record in (root, head.owner):
        try:
            found = organization_keys(get, record, ring)
            matching(found, *head.owner[4:6])
            return found
        except ValueError:
            continue
    need(own, "no copy")
    return ring


def survey(get, heads, card, ring, owners=(), points=()):
    """Open every section on its own. Damage in one place is reported and closes no other."""
    vault, home = card[8]
    pins = {s: (r, h) for s, r, h in points}
    opened = Opened(get, heads, card, ring, {}, {}, {}, {}, {}, {}, set())
    marks = {}

    def newest_owner(vid):
        record = heads.get(b"O" + vid)
        need(record is not None, "missing owner")
        root, accepted = owner(get, vid, record)
        need(all(h in accepted for v, h in owners if v == vid), "owner does not match last seen")
        opened.owners[vid] = record
        return record, root, accepted
    root = newest_owner(vault)[1]
    need(root[3] == card[0] and root[4:6] == card[2:4], "vault keys differ from identity keys")

    def warn(name, reason):
        opened.warnings.setdefault(name, []).append(reason)
    for name, test in ((b"R", lambda: recovery_box(get, card)),
                       (b"U", lambda: box_header(heads.get(b"U")))):
        try:
            test()
        except ValueError as error:
            warn(name, NEWER if str(error) == NEWER else "damaged box")

    def first_list(sid):
        return signed(get, sid, b"access", 11)[0]

    def signed_head(sid):
        """The newest save that this app understands, and what is wrong without closing it."""
        need(b"S" + sid in heads, "missing section")
        vid, digest = vault if sid == home else first_list(sid)[0], heads[b"S" + sid]
        record, owner, accepted = newest_owner(vid)
        head = trace(get, vid, sid, digest, pins.get(sid, FIRST), True)
        reason = NEWER if head.digest != digest else "not renewed"
        if head.roster[1] != record:
            # Old keys can still sign. After this owner record was seen, nothing new may use them.
            need(head.roster[1] in accepted, "section of another owner record")
            late = [vid, record] in owners and head.revision > pins.get(sid, (0,))[0]
            need(not late or reason != NEWER, NEWER)
            need(not late, "save under an old owner record")
        unnamed = sid == home and head.person != heads[b"P"] and card[1] is not None
        found = [reason] if head.roster[1] != record or unnamed or reason == NEWER else []
        if sid == home:
            home_keys(get, head)
            return head, found
        owns = card[0] in [p[0] for p in owner[6]]
        if sid in marks and not owns:
            may_bookmark(head, card[0])
        own, listed, saves = marks.get(sid, []), [], chain(get, digest)
        if (owns or not named(head, ring)) and not head.roster[8]:
            listed = directory(vid, sid)
        for mark in own:  # Each one is a lower bound, so all must hold.
            need(mark[1] == vid, "bookmark of another vault")
            reached(saves, (mark[3], mark[4]))
        found += [] if own or listed else ["not confirmed by home"]
        # Another owner can have written this one, so it only warns.
        if any(m[1] != vid or saves[-m[3]:][:1] != [m[4]] or m[3] > len(saves) for m in listed):
            found.append("bookmark does not match")
        return head, found

    def view_of(sid, head):
        """The save to show, and what its comparison says."""
        keys = holder(get, newest_owner(head.roster[0])[1], head, ring)
        View(get, head, keys)
        shown, faults = follow(get, head, keys)
        found = [BROKEN if shown is not head else "cannot be compared with the save before"]
        return keys, shown, View(get, shown, keys), found if faults else []

    def directory(vid, sid):
        """The bookmarks of a section in the first section of its organization."""
        try:
            first = next(m[2] for row in marks.values() for m in row
                         if m[1] == vid and first_list(m[2])[8])
            return bookmarks_of(view_of(first, signed_head(first)[0])[2])[0].get(sid, [])
        except (ValueError, StopIteration):
            return []

    def open_section(sid):
        head, found = signed_head(sid)
        opened.sections[sid] = head  # Signed order is good. An owner can go back from here.
        for reason in found:
            warn(sid, reason)
        need(sid != home or not head.roster[6], "home has members")
        opened.rings[sid], shown, view, found = view_of(sid, head)
        for reason in found:
            warn(sid, reason)
        if shown is not head:
            opened.shown[sid] = shown
        return view
    try:
        found, opened.closed, broken = bookmarks_of(open_section(home))
        marks.update(found)
        if broken:
            warn(home, "list of sections can be incomplete")
    except ValueError as error:
        opened.faults[home] = str(error)
    stored = {n[1:] for n in heads if n[:1] == b"S"}
    for sid in sorted((expected(marks, pins, opened.closed) | stored) - {home}):
        try:
            open_section(sid)
        except ValueError as error:
            opened.faults[sid] = str(error)
    return opened


def other_kind(view, iid, version):
    """True if the list shows that a damaged version is no bookmark."""
    try:
        raw = view.obj(2, version[1])
        body = dec(raw)
    except ValueError:
        return False
    return (type(body) is dict and (body.get(1), body.get(2)) == (iid, version[0])
            and well_formed(raw, {k: v for k, v in body.items() if k not in (9, 10)}, {})
            and all(SUMMARY[k](body[k]) for k in (9, 10) if k in body) and body[3] != 13)


def bookmarks_of(view):
    """The bookmarks by section, the items that are only deletions, and if damage can hide one."""
    marks, closed, faults = {}, set(), []
    for iid, row in radix.walk(view.current, 1, lambda p: view.obj(1, p),
                               lambda *fault: faults.append(fault)):
        if all(v[1] is None for v in row[2]):
            closed.add(iid)
        for v in (v for v in row[2] if v[1] is not None):
            try:
                summary, details = view.read(iid, v)
                if summary[3] == 13:
                    marks.setdefault(details[8][2], []).append(details[8])
            except ValueError as error:
                faults += [iid] if str(error) != NEWER and not other_kind(view, iid, v) else []
    return marks, closed, bool(faults)
