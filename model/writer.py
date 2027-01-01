"""Draft writer for invented fixtures. A Batch is private until commit succeeds."""
from dataclasses import dataclass
import sqlite3
import unicodedata

from cbor import enc
from prim import (H, LP, aead_enc, argon, ed_pub, ed_sign, hkdf, rnd, u8, u64,
                  xw_enc, xw_pair)
import radix
import reader as R

DDL = (
    "CREATE TABLE block (hash BLOB NOT NULL UNIQUE, data BLOB NOT NULL) STRICT",
    "CREATE TABLE head (name BLOB NOT NULL PRIMARY KEY, value BLOB NOT NULL) STRICT",
)


def pad(data):
    n = len(data) + 4
    size = 256 if n <= 16384 else 4096
    return LP(data).ljust(((n + size - 1) // size) * size, b"\0")


def lock(key, label, ctx, plain):
    nonce = rnd(24)
    k = hkdf(key, b"KPV2 lock " + label, 32)
    check = hkdf(key, b"KPV2 check " + label, 32)
    mark = H(b"KPV2 mark" + check + LP(ctx) + nonce)
    return mark + nonce + aead_enc(k, nonce, ctx, plain)


def wrap(public, label, ctx, plain):
    ciphertext, shared = xw_enc(public)
    return b"\x01" + ciphertext + lock(shared, label, b"\x01" + ctx + H(public), plain)


def signed(seed, label, value):
    data = enc(value)
    signature = ed_sign(seed, b"KPV2 sign " + LP(label) + H(data))
    return enc([data, ed_pub(seed), signature])


RINGS, CARDS, LEDGER = {}, {}, {}  # Identity records of the tests, as a service would give them.


def new_ring(old=None):
    pair = [rnd(32), rnd(32)]
    ring = ([H(b"KPV2 person" + ed_pub(pair[1])), pair, []] if old is None else
            [old[0], pair, [old[1]] + old[2]])
    RINGS[ed_pub(pair[1])] = ring, old
    return ring


def record(party, batch=None):
    """The newest identity record with these keys. A fixture without a home gets one here."""
    name = tuple(party[:2])
    if name not in CARDS:
        ring, old = RINGS[party[1]]
        before = record(member(old)) if old and old[0] == party[0] else None
        profile(Batch(), [party[0], *ring[1:]], R.code_public(bytes(32)), [], [bytes(32)] * 2,
                before, old[1][1] if before else None)
    if batch is not None:
        for address in R.identity_chain(LEDGER.get, CARDS[name]):
            batch.blocks.setdefault(address, LEDGER[address])
    return CARDS[name]


def password_box(ring, password=None, passes=3, kib=65536, file=None, answer=None, challenge=None):
    salt = rnd(16)
    challenge = rnd(32) if challenge is None else challenge
    if not R.size(challenge, 32):
        raise ValueError("challenge")
    header = enc([1, passes, kib, salt, challenge])
    raw = None if password is None else unicodedata.normalize("NFC", password).encode()
    parts = [raw, file, answer]
    if not any(parts) or any(x is not None and (type(x) is not bytes or not x) for x in parts):
        raise ValueError("factor")
    key = argon(H(b"KPV2 factors" + enc(parts)), salt, passes, kib)
    return b"KPB2" + LP(header) + lock(key, b"unlock", header, pad(enc(ring)))


def profile(batch, ring, code_keys, devices, home, previous=None, signer=None, receipt=None):
    """code_keys comes from R.code_public. devices is a list of (device public key, factor box)."""
    pid, (opening, signing), _ = ring
    recovery = wrap(code_keys[0], b"recovery", pid, pad(enc(ring)))
    before = R.signed(lambda h: batch.blocks.get(h) or LEDGER.get(h), previous, b"person", 10)[
        0] if previous else [None] * 8
    kept = dict(before[7]) if before[2:4] == [ed_pub(signing), xw_pair(opening)[0]] else {}
    deliveries = sorted([pk, kept.get(pk) or batch.add(wrap(pk, b"device", pid, box))]
                        for pk, box in devices)
    value = [pid, previous, ed_pub(signing), xw_pair(opening)[0], code_keys,
             batch.add(recovery), H(enc(ring)), deliveries, home, receipt]
    digest, name = batch.add(signed(signer or signing, b"person", value)), (pid, value[2])
    LEDGER.update((h, batch.blocks.get(h)) for h in (digest, receipt) if h)
    if CARDS.get(name) in (None, previous):
        CARDS[name] = digest
    return digest


class Batch:
    def __init__(self):
        self.blocks = {}

    def add(self, data):
        if len(data) > 2 << 20:
            raise ValueError("block too large")
        address = H(data)
        self.blocks[address] = data
        return address

    def obj(self, sid, kind, data):
        key, nonce = rnd(32), rnd(24)
        ctx = b"KPV2 object" + sid + u8(kind)
        raw = b"KPV2" + nonce + aead_enc(key, nonce, ctx, pad(data))
        return [self.add(raw), key]


@dataclass(frozen=True)
class Access:
    sid: bytes
    digest: bytes
    current: bytes
    history: bytes


def member(ring, role=3, history=True):
    return [ring[0], ed_pub(ring[1][1]), xw_pair(ring[1][0])[0], role, history]


def party(ring):
    return member(ring)[:3]


def double(ring, secret, label, body):
    a = signed(ring[1][1], label, body)
    return enc([a, signed(secret, label, [H(a)])])


def invite(issuer, target, scope, role, history, now, expiry):
    """A device target has the identity's ID and no record."""
    R.need(now < expiry, "invitation expires at once")
    secret, x = rnd(32), rnd(32)
    body = [*scope, record(member(issuer)), target[1:] if scope[0] == 1 else record(target),
            role, history, expiry]
    box = wrap(target[2], b"offer", H(enc(body)), x)
    return secret, double(issuer, secret, b"offer", [body, H(x), box])


def accept(target, secret, package, now):
    get = LEDGER.get
    (body, check, box), issuer, witness = R.double(package, b"offer", 3)
    R.need(witness == ed_pub(secret), "offer without this secret")
    R.profile(get, body[3])  # The issuer's ID belongs to its keys.
    sides = R.parties(get, body)
    R.need(issuer == sides[0][1] and party(target) == sides[1], "offer to another")
    R.need(now < body[7], "accepted after expiry")
    x = R.unwrap(target[1][0], b"offer", H(enc(body)), box)
    R.need(H(x) == check, "offer challenge")
    y = rnd(32)
    reply = wrap(sides[0][2], b"accept", H(package), y)
    return double(target, secret, b"accept", [H(package), x, H(y), reply])


def confirm(batch, issuer, secret, package, proof, now, used):
    for p in R.exchange(LEDGER.get, package, proof)[1]:
        if p[1] in RINGS:
            record(p, batch)
    body, sides, witness, response, box = R.exchange(batch.blocks.get, package, proof)
    R.need(witness == ed_pub(secret), "answer without this secret")
    R.need(party(issuer) == sides[0], "offer of another")
    R.need(witness not in used, "secret used before")
    R.need(now < body[7], "confirming after expiry")
    y = R.unwrap(issuer[1][0], b"accept", H(package), box)
    R.need(H(y) == response, "proof answer")
    seal = signed(issuer[1][1], b"confirm", [H(package), H(proof), y, now])
    return batch.add(enc([package, proof, seal]))


def owner(batch, ring, organization=False, previous=None, old_signer=None, owners=None,
          count=1, voters=None, receipt=None):
    pid, (opening, signing), _ = ring
    parties = sorted(map(party, owners or ()))
    if organization:  # Each owner gets its own locked copy of the organization's keys.
        parties = [[record(p, batch), batch.add(wrap(
            p[2], b"organization", pid + p[0], pad(enc(ring))))] for p in parties]
    body = [previous, rnd(32), int(organization), pid, ed_pub(signing),
            xw_pair(opening)[0], parties, count if organization else None, receipt]
    seal = signed(old_signer or signing, b"owner", body)
    digest = batch.add(seal)
    if organization:
        seeds = sorted((r[1][1] for r in voters), key=ed_pub)
        batch.blocks[b"N" + digest] = enc([signed(s, b"vote", [digest]) for s in seeds])
        ids = lambda row: {R.party(batch.blocks.get, r[0])[0] for r in row}
        if previous and {v[0] for v in voters} - ids(parties):
            staying = ids(R.signed(batch.blocks.get, previous, b"owner", 9)[0][6]) & ids(parties)
            R.need(staying <= {v[0] for v in voters}, "leaver votes before a staying owner")
        for voter in voters:
            test_copy(batch.blocks.get, digest, voter)
    return digest


def test_copy(get, digest, voter):
    """An owner who stays votes only if its own copy has the new keys. A leaver has no copy."""
    row = R.signed(get, digest, b"owner", 9)[0]
    people = [R.party(get, r[0]) for r in row[6]]
    try:
        works = (party(voter) not in people or
                 bool(R.organization_keys(get, [*row[:6], people, *row[7:], row[6]], voter)))
    except ValueError:
        works = False
    R.need(works, "vote without the new keys")


def access(batch, signer, vault, owner_hash, members=(), previous=None,
           receipt=None, control=False, source=None, limit=None):
    """The owner is a separate recipient. The first list has no section ID input."""
    nonce, current, history = rnd(32), rnd(32), rnd(32)

    def copy(pid, public, past):
        ctx = vault + nonce + pid + u8(int(past))
        return wrap(public, b"section", ctx, current + (history if past else b""))

    authority, _ = R.owner(batch.blocks.get, vault, owner_hash)
    owner_copy = copy(authority[3], authority[5], True)
    rows = [[record(p, batch), *p[3:5], batch.add(copy(p[0], p[2], p[4]))]
            for p in sorted(members)]
    parent = [previous.access, previous.digest] if previous else [None, None]
    body = [vault, owner_hash, *parent, nonce, owner_copy, rows, receipt, control, source,
            limit or (previous.roster[10] if previous else 10)]
    digest = batch.add(signed(signer, b"access", body))
    return Access(previous.sid if previous else digest, digest, current, history)


def version(batch, sid, iid, step, summary=None, details=None, vid=None):
    vid = vid or u64(step) + rnd(16)
    if summary is None:
        return [vid, None, None]
    s = {**summary, 1: iid, 2: vid}
    d = {**details, 1: iid, 2: vid}
    if 3 in d:
        s[9] = [[f[1], f[2], f[3]] for f in d[3]]
    if 4 in d:
        s[10] = True
    return [vid, batch.obj(sid, 2, enc(s)), batch.obj(sid, 3, enc(d))]


def attachment(batch, sid, fid, data):
    pieces = [batch.obj(sid, 5, data[i:i + 262144]) for i in range(0, len(data), 262144)]
    return batch.obj(sid, 4, enc([fid, len(data), pieces]))


def history_pointer(batch, sid, h):
    """Store the newest retained versions and chain long runs of erased IDs."""
    older = None
    for start in reversed(range(0, max(1, len(h[3])), 1024)):
        page = {1: h[1], 2: h[2] if start == 0 else [], 3: h[3][start:start + 1024]}
        if older is not None:
            page[4] = older
        older = batch.obj(sid, 7, enc(page))
    return older


def trees(batch, sid, current, history, entries, histories, read):
    rows = {iid: [iid, history_pointer(batch, sid, h)] for iid, h in histories.items()}
    def change(edge, kind, delta):
        return radix.update(edge, delta, kind, lambda ptr: read(kind, ptr),
                            lambda raw: batch.obj(sid, kind, raw))
    return change(current, 1, entries), change(history, 6, rows)


def tops(batch, keys, current, history):
    ctx = keys.sid + keys.digest
    a = lock(keys.current, b"current", ctx, pad(enc(current)))
    b = lock(keys.history, b"history", ctx, pad(enc(history)))
    return [batch.add(a), batch.add(b)]


def save(batch, sid, access_hash, signer, roots, previous=None, check=None):
    body = [sid, previous.revision + 1 if previous else 1,
            previous.digest if previous else None, access_hash, *roots, check]
    return batch.add(signed(signer, b"save", body))


def block_lists(sid, save, signer, added, dropped=(), limit=60000):
    """Which blocks a save brings, and which ones a check no longer needs. The save fixes both."""
    names = [(0, a) for a in sorted(added)] + [(1, d) for d in sorted(dropped)]
    parts = [names[i:i + limit] for i in range(0, max(1, len(names)), limit)]
    return [signed(signer, b"blocks", [sid, save, at, len(parts), *(
        [h for side, h in part if side == n] for n in (0, 1))]) for at, part in enumerate(parts, 1)]


def create(path):
    db = sqlite3.connect(path, isolation_level=None)
    for option in ("page_size=4096", "journal_mode=DELETE", "application_id=0x4B505632",
                   "user_version=2", "synchronous=EXTRA", "fullfsync=ON", "secure_delete=ON",
                   "temp_store=MEMORY", "trusted_schema=OFF", "cell_size_check=ON", "mmap_size=0"):
        db.execute("PRAGMA " + option)
    for stmt in DDL:
        db.execute(stmt)
    return db


def commit(db, batch, updates, verify, remove=()):
    """updates maps each head name to (expected value or None, replacement)."""
    db.execute("BEGIN IMMEDIATE")
    try:
        for name, (expected, _) in updates.items():
            row = db.execute("SELECT value FROM head WHERE name=?", (name,)).fetchone()
            if (row[0] if row else None) != expected:
                raise ValueError("changed")
        for digest, data in batch.blocks.items():
            if digest[:1] == b"N" and len(digest) == 33:  # votes beside an owner record
                db.execute("INSERT OR REPLACE INTO head VALUES(?,?)", (digest, data))
                continue
            db.execute("INSERT INTO block VALUES(?,?) ON CONFLICT(hash) DO NOTHING", (digest, data))
            if db.execute("SELECT data FROM block WHERE hash=?", (digest,)).fetchone()[0] != data:
                raise ValueError("block readback")
        db.executemany("INSERT OR REPLACE INTO head VALUES(?,?)",
                       [(name, value) for name, (_, value) in updates.items() if value is not None])
        db.executemany("DELETE FROM head WHERE name=?",
                       [(name,) for name, (_, value) in updates.items() if value is None])
        db.executemany("DELETE FROM block WHERE hash=?", [(h,) for h in remove])
        verify()
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
