"""Raw signed records and files that a hostile person can build. Each goes straight to the reader.

No step here uses a refusal of the writer. Each pair removes one check alone. Only invented data.
"""
from unittest.mock import patch

from cbor import dec, enc
from prim import H, ed_pub, rnd, u64, xw_pair
import private as P
import reader as R
import writer as W
from company import Office, Person
from fixtures import (change, checkpoint, enroll, guard, harm, invite_device, login, new_vault, one,
                      organization, publish, refuses, signing)
from sync import copied
from rules import raw_save, rows, team, two_owners, values


def receipt(b, issuer, target, scope, role=2, history=True, device=False, **false):
    """A receipt from raw seals. false replaces single parts with what an attacker prefers."""
    z, x, y = rnd(32), rnd(32), rnd(32)

    def seal(name, ring, secret, label, body):
        part = W.signed(false.get(name + "_key", signing(ring)), label, body)
        return enc([part, W.signed(false.get(name + "_secret", secret), label,
                                   [H(false.get(name + "_part", part))])])
    body = [*scope, W.record(W.party(issuer), b), W.party(target)[1:] if device else W.record(
        W.party(target), b), role, history, 10]
    package = seal("offer", issuer, z, b"offer", [
        body, H(false.get("x", x)), W.wrap(W.party(target)[2], b"offer", H(enc(body)), x)])
    proof = seal("answer", target, z, b"accept", [
        false.get("about", H(package)), x, H(y),
        W.wrap(W.party(issuer)[2], b"accept", H(package), y)])
    last = [false.get("offer", H(package)), false.get("proof", H(proof)), false.get("y", y),
            false.get("when", 3)]
    return b.add(enc([package, proof, W.signed(
        false.get("confirm_key", signing(issuer)), b"confirm", last)]))


def receipts():
    b, owner, v, head, _ = team()
    scope, eve = [0, v, head.sid], W.new_ring()
    join = lambda **false: R.View(b.blocks.get, enroll(b, head, owner, owner, eve, 2, True, receipt(
        b, owner, eve, scope, **false)), eve).keys[0] is not None
    assert join()
    for name, reason, false in (
            ("offer-proof", "proof of another part", {"offer_part": b"another"}),
            ("same-secret", "proof secret", {"answer_secret": rnd(32)}),
            ("offer-signer", "offer signer", {"offer_key": rnd(32)}),
            ("answer-signer", "answer signer", {"answer_key": rnd(32)}),
            ("offer-challenge", "offer answer", {"x": rnd(32)}),
            ("answer-names-offer", "answer to another offer", {"about": rnd(32)}),
            ("receipt-names-offer", "confirmation of another offer", {"offer": rnd(32)}),
            ("receipt-names-answer", "confirmation of another answer", {"proof": rnd(32)}),
            ("receipt-challenge", "confirmation answer", {"y": rnd(32)}),
            ("receipt-signer", "confirmation signer", {"confirm_key": rnd(32)}),
            ("receipt-expiry", "confirmed after expiry", {"when": 10})):
        guard(name, reason, lambda: join(**false))

    # Valid receipts in the wrong place.
    def enter(signer, *args):
        grant = receipt(b, *args)
        return R.View(b.blocks.get, enroll(b, head, None if signer is mia else owner, signer, eve,
                                           2, True, grant), eve).keys[0] is not None
    b, owner, v, head, (mia,) = team(3)
    guard("receipt-section", "invitation of another section",
          lambda: enter(owner, owner, eve, [0, v, rnd(32)]))
    guard("inviter-signs-list", "inviter", lambda: enter(mia, owner, eve, [0, v, head.sid]))
    later = W.new_ring(mia)
    guard("inviter-listed-before", "inviter", lambda: R.View(b.blocks.get, change(
        b, v, v, None, [W.member(later), W.member(eve, 2)], head, later,
        receipt(b, later, eve, [0, v, head.sid])), eve).keys[0] is not None)


def signatures():
    b, owner, v, head, (eve,) = team(1)
    get, iid = b.blocks.get, rnd(16)
    head = one(b, head, owner, iid, b"real")
    view = R.View(get, head, owner)
    row = {1: iid, 2: [login(b, head.sid, iid, 2, b"false")]}
    past = {1: iid, 2: view.entry(iid)[2], 3: []}
    edges = W.trees(b, head.sid, view.current, view.past, {iid: row}, {iid: past}, view.obj)
    raw = raw_save(b, head, owner, *edges)
    body, key, _ = dec(get(raw))
    forged = b.add(enc([body, key, bytes(64)]))
    guard("signature", "signature", lambda: values(
        get, R.take(get, head, forged, v, eve), eve, iid) == [b"false"])
    other = change(b, v, v, owner)
    body = [other.sid, *dec(body)[1:]]
    guard("save-section", "save of another section", lambda: R.advance(
        get, v, head.sid, b.add(W.signed(signing(owner), b"save", body)), head).revision > 1)


def person_row(who, code, place, previous=None, **false):
    """Ten positions of an identity record. Any of them can be false."""
    names = ("pid", "previous", "signing", "opening", "code", "box", "ring", "devices", "home",
             "receipt")
    row = [who[0], previous, *W.party(who)[1:], R.code_public(code), bytes(32), H(enc(who)), [],
           place, None]
    return [false.get(n, x) for n, x in zip(names, row)]


def identity_chains():
    """Who may continue a person's identity, and what a continued record must keep."""
    b, owner, v, head, (ben,) = team(2)
    get, home, code = b.blocks.get, [rnd(32), rnd(32)], rnd(32)
    eve, ids = W.new_ring(), {}

    def add(who, signer, previous=None, **false):
        return b.add(W.signed(signer, b"person", person_row(who, code, home, previous, **false)))

    def listed(ring, record):
        """A manager lists this record. Does its holder then open the section as that person?"""
        W.CARDS[ring[0], W.party(ring)[1]] = record
        W.LEDGER.update(b.blocks)
        row = W.member(ring, 2)
        joined = change(b, v, v, owner, rows(head, ben) + [row], head, receipt=None if
                        ring[0] == ben[0] else receipt(b, owner, ring, [0, v, head.sid]))
        return R.View(get, joined, ring).keys[0] is not None
    first = W.record(W.party(ben), b)
    thief = [ben[0], eve[1], []]
    guard("identity-succession", "identity succession",
          lambda: listed(thief, add(thief, signing(eve), first, home=[bytes(32)] * 2)))
    alice, mallory = W.new_ring(), W.new_ring()
    posing = [alice[0], W.new_ring()[1], []]
    start = add(mallory, signing(mallory))
    guard("identity-id-fixed", "identity ID changed",
          lambda: listed(posing, add(posing, signing(mallory), start)))
    mixed = [alice[0], [eve[1][0], alice[1][1]], []]
    guard("first-identity-signer", "first identity signer",
          lambda: listed(mixed, add(mixed, signing(eve))))

    me = W.new_ring()
    one_record = add(me, signing(me))
    guard("home-fixed", "home changed", lambda: R.profile(
        get, add(me, signing(me), one_record, home=[bytes(32)] * 2))[8] == [bytes(32)] * 2)
    second = W.new_ring(me)
    two = add(second, signing(me), one_record)
    guard("identity-keys-once", "identity keys used before",
          lambda: R.profile(get, add(me, signing(second), two))[2] == ed_pub(signing(me)))

    # Devices. Each addition has its own receipt by the keys before it.
    def with_device(ring, signer, previous, more=()):
        new = [me[0], [rnd(32), rnd(32)], []]
        W.CARDS[me[0], ed_pub(signer)] = previous
        W.LEDGER.update(b.blocks)
        place = type("Home", (), {"roster": [home[0]], "sid": home[1]})
        grant = invite_device(b, [me[0], [ring[1][0] if ring is me else me[1][0], signer], []],
                              new, place)
        devices = sorted([*more, [W.party(new)[2], rnd(32)]])
        return add(ring, signer, previous, devices=devices, receipt=grant), devices
    added, devices = with_device(me, signing(me), one_record)
    assert R.profile(get, added)[7] == devices
    changed = [[devices[0][0], rnd(32)]]
    guard("delivery-fixed", "device delivery changed", lambda: R.profile(
        get, add(me, signing(me), added, devices=changed))[7] == changed)
    guard("device-keeps-keys", "device added with a key change", lambda: R.profile(
        get, with_device(W.new_ring(me), signing(me), one_record)[0])[2] != ed_pub(signing(me)))
    guard("first-devices", "first devices", lambda: R.profile(
        get, add(me, signing(me), devices=changed))[7] == changed)

    def added_by(issuer, scope, role=0):
        new = [issuer[0], [rnd(32), rnd(32)], []]
        W.CARDS[me[0], W.party(me)[1]] = one_record
        W.LEDGER.update(b.blocks)
        grant = receipt(b, issuer, new, scope, role, False, True)
        row = [[W.party(new)[2], rnd(32)]]
        return R.profile(get, add(me, signing(me), one_record, devices=row, receipt=grant))[7] == row
    guard("device-scope", "device invitation scope", lambda: added_by(me, [0, *home]))
    guard("device-rights", "device invitation rights", lambda: added_by(me, [1, *home], 1))
    guard("device-inviter", "device inviter", lambda: added_by(W.new_ring(), [1, *home]))
    with patch.object(R, "MAX_DEVICES", 1):
        guard("device-limit", "too many devices", lambda: len(R.profile(
            get, with_device(me, signing(me), added, devices)[0])[7]) == 2)
    with patch.object(R, "MAX_RECORDS", 2):
        long = add(second, signing(second), two)
        guard("identity-chain-limit", "too many identity records",
              lambda: len(R.identity_chain(get, long)) == 3 and bool(R.profile(get, long)))

    # A stolen old key signs the next record. Its box holds a keyring that the record denies.
    def box(inside, **false):
        sealed = b.add(W.wrap(R.code_public(code)[0], b"recovery", me[0], W.pad(enc(inside))))
        record = add(me, signing(me), one_record, box=sealed, **false)
        return R.recover(get, record, me[0][:16], code)
    guard("keyring-commitment", "keyring commitment",
          lambda: box([me[0], me[1], [[rnd(32), rnd(32)]]])[2] != [])
    for name, pair in (("opening", [rnd(32), me[1][1]]), ("signing", [me[1][0], rnd(32)])):
        false = [me[0], pair, []]
        guard("keyring-" + name + "-key", "keyring keys",
              lambda: W.party(box(false, ring=H(enc(false)))) != W.party(me))
    other = [eve[0], me[1], []]
    guard("keyring-person", "keyring of another person",
          lambda: box(other, ring=H(enc(other)))[0] == eve[0])


def owner_row(ring, previous=None, kind=0, owners=(), count=None, proof=None):
    return [previous, rnd(32), kind, ring[0], *W.party(ring)[1:], list(owners), count, proof]


def owner_chains():
    b, owner, v, head, _ = team()
    get, eve, alice = b.blocks.get, W.new_ring(), W.new_ring()

    def add(seed, *row, votes=(), **more):
        digest = b.add(W.signed(seed, b"owner", owner_row(*row, **more)))
        b.blocks[b"N" + digest] = enc([W.signed(signing(r), b"vote", [digest]) for r in votes])
        return digest
    usurper = [owner[0], eve[1], []]
    guard("owner-succession", "owner succession", lambda: R.owner(
        get, v, add(signing(eve), usurper, v))[0][4] == W.party(eve)[1])
    guard("owner-id-fixed", "owner identity changed", lambda: R.owner(
        get, v, add(signing(owner), eve, v))[0][3] == eve[0])
    mixed = [alice[0], [eve[1][0], alice[1][1]], []]
    first = add(signing(eve), mixed)
    guard("first-owner-signer", "owner succession",
          lambda: R.owner(get, first, first)[0][5] == W.party(eve)[2])
    guard("owner-of-this-vault", "owner of another vault",
          lambda: R.owner(get, v, add(signing(eve), eve))[0][3] == eve[0])
    second = W.new_ring(owner)
    two = add(signing(owner), second, v)
    guard("owner-keys-once", "owner keys used before", lambda: R.owner(
        get, v, add(signing(second), owner, two))[0][4] == W.party(owner)[1])

    # Someone who knows only a public ID names it as the owner of a vault or an organization.
    posing = [alice[0], W.new_ring()[1], []]
    private = add(signing(posing), posing)
    guard("private-owner-id", "owner ID without its key",
          lambda: R.owner(get, private, private)[0][3] == alice[0])
    mallory = W.new_ring()
    copy = b.add(b"a locked copy")
    row = lambda ring: [W.record(W.party(ring), b), copy]
    company = add(signing(posing), posing, kind=1, owners=[row(mallory)], count=1, votes=[mallory])
    guard("organization-id", "owner ID without its key",
          lambda: R.owner(get, company, company)[0][3] == alice[0])
    entity = W.new_ring()
    pair = [row(r) for r in sorted((alice, mallory))]
    both = add(signing(entity), entity, kind=1, owners=pair, count=1, votes=[mallory])
    guard("one-first-owner", "first owner",
          lambda: len(R.owner(get, both, both)[0][6]) == 2)
    start = add(signing(entity), entity, kind=1, owners=[row(mallory)], count=1, votes=[mallory])
    refuses("address", R.owner, get, start, add(
        signing(entity), entity, start, kind=1, owners=pair, count=1, votes=[mallory]))
    wrong = receipt(b, mallory, alice, [0, start, rnd(32)], 3)
    guard("owner-receipt-purpose", "owner invitation", lambda: len(R.owner(get, start, add(
        signing(entity), entity, start, kind=1, owners=pair, count=1, proof=wrong,
        votes=[mallory]))[0][6]) == 2)
    rights = receipt(b, mallory, alice, [2, start, rnd(32)], 2)
    guard("owner-receipt-rights", "owner invitation rights", lambda: len(R.owner(get, start, add(
        signing(entity), entity, start, kind=1, owners=pair, count=1, proof=rights,
        votes=[mallory]))[0][6]) == 2)
    good = receipt(b, mallory, alice, [2, start, rnd(32)], 3)
    guard("owner-order", "owner order", lambda: len(R.owner(get, start, add(
        signing(entity), entity, start, kind=1, owners=pair[::-1], count=1, proof=good,
        votes=[mallory]))[0][6]) == 2)
    nobody = add(signing(entity), entity, kind=1, owners=[row(mallory)], count=0)
    guard("owner-count-zero", "owner count",
          lambda: R.owner(get, nobody, nobody)[0][7] == 0)  # No vote was necessary.
    two_people = add(signing(entity), entity, start, kind=1, owners=pair, count=1, proof=good,
                     votes=[mallory])
    later = W.new_ring(entity)
    frozen = add(signing(entity), later, two_people, kind=1, owners=[row(mallory)], count=2,
                 votes=[alice, mallory])
    guard("owner-count-above-owners", "owner count",
          lambda: R.owner(get, start, frozen)[0][7] == 2)  # One owner can never give two votes.
    guest = W.new_ring()
    for name, reason, issuer, target in (
            ("owner-inviter", "owner inviter", guest, alice),
            ("owner-invited", "owner invitation of another person", mallory, guest)):
        grant = receipt(b, issuer, target, [2, start, rnd(32)], 3)
        guard(name, reason, lambda: len(R.owner(get, start, add(
            signing(entity), entity, start, kind=1, owners=pair, count=1, proof=grant,
            votes=[mallory]))[0][6]) == 2)


def votes():
    """Three owners, two votes. One of them proposes keys that only its own copy has."""
    a, m, c = (W.new_ring() for _ in range(3))
    b, entity, v, control, both = two_owners(a, m)
    get, real, team_of = b.blocks.get, W.wrap, [a, m, c]
    grant = receipt(b, a, c, [2, v, control.sid], 3)
    three = W.owner(b, entity, True, both, signing(entity), team_of, 2, [a, m], grant)

    def alone():
        fresh = W.new_ring(entity)

        def wrong(public, label, context, plain):
            return real(public, label, context, plain if public == W.party(m)[2] else
                        W.pad(enc(W.new_ring(entity))))
        with patch.object(W, "wrap", wrong):
            bad = W.owner(b, fresh, True, three, signing(entity), team_of, 2, [a, m])
        row = R.owner(get, v, bad)[0]
        assert R.organization_keys(get, row, m) == fresh
        for honest in (a, c):
            refuses("organization keys", R.organization_keys, get, row, honest)
        # Two honest votes repair nothing: the record needs the keys that only one owner has.
        repair = W.new_ring(entity)
        body = owner_row(repair, bad, 1, dec(dec(get(three))[0])[6], 2)
        body[6] = [[W.record(p, b), b.add(real(p[2], b"organization", entity[0] + p[0],
                                               W.pad(enc(repair))))] for p in row[6]]
        fix = b.add(W.signed(signing(entity), b"owner", body))
        b.blocks[b"N" + fix] = enc([W.signed(signing(r), b"vote", [fix]) for r in (a, c)])
        refuses("owner succession", R.owner, get, v, fix)
        return True
    guard("vote-tests-own-copy", "vote without the new keys", alone)

    # The new keys alone are not enough: every other section is still under the earlier ones.
    fresh = W.new_ring(entity)
    with patch.object(W, "wrap", lambda public, label, context, plain: real(
            public, label, context, W.pad(enc([*fresh[:2], []])) if public == W.party(c)[2] else plain)):
        short = W.owner(b, fresh, True, three, signing(entity), team_of, 2, [a, m])
    row = R.owner(get, v, short)[0]
    assert R.every_key(get, row, a) == fresh
    guard("copy-has-earlier-keys", "earlier organization keys",
          lambda: R.every_key(get, row, c)[2] == [])

    def posing():
        """A member's next record names the public key of an owner."""
        liar = W.new_ring()
        later = [liar[0], [a[1][0], rnd(32)], [liar[1]]]
        W.RINGS[W.party(later)[1]] = later, liar
        section = enroll(b, change(b, v, three, entity), entity, a, liar, 2)
        head = change(b, v, three, entity, [W.member(later, 2)], section)
        return head.roster[6][0][2] == W.party(a)[2]
    guard("row-has-no-owner-key", "keys of an owner", posing)

    def leaver_first():
        """An owner who leaves cannot test a copy. Its vote replaces that of the one who can."""
        fresh = W.new_ring(entity)

        def wrong(public, label, context, plain):
            return real(public, label, context, W.pad(enc(W.new_ring(entity))) if label ==
                        b"organization" and public == W.party(m)[2] else plain)
        with patch.object(W, "wrap", wrong):
            bad = W.owner(b, fresh, True, three, signing(entity), [a, m], 2, [a, c])
        row = R.owner(get, v, bad)[0]
        refuses("organization keys", R.organization_keys, get, row, m)
        return R.organization_keys(get, row, a) == fresh
    guard("leaver-votes-last", "leaver votes before a staying owner", leaver_first)


def lists():
    b, owner, v, head, (manager, reader) = team(3, 1)
    get, sid, eve = b.blocks.get, head.sid, W.new_ring()
    view = R.View(get, head, owner)

    def send(people, signer=owner, saver=None, proof=None, edit=None, parent=head):
        """A raw list and its first save, by any signer, past every refusal of the writer."""
        keys = W.access(b, signing(signer), v, v, people, parent, proof)
        row = R.signed(get, keys.digest, b"access", 11)[0]
        if edit:
            edit(row)
            keys = W.Access(keys.sid, b.add(W.signed(signing(signer), b"access", row)),
                            keys.current, keys.history)
        edges = (view.current, view.past) if parent else (None, None)
        raw = W.save(b, keys.sid, keys.digest, signing(saver or signer), W.tops(b, keys, *edges),
                     parent)
        return R.advance(get, v, keys.sid, raw, parent)
    people = rows(head)
    guard("list-and-save-signer", "list and save signer",
          lambda: send(people, saver=reader).revision > head.revision)
    guard("list-signer", "access signer", lambda: send(
        [W.member(reader)], reader).roster[6][0][3] == 3)
    guard("first-list-signer", "first list signer", lambda: R.View(get, send(
        [], eve, parent=None), owner).keys[0] is not None)
    guard("list-vault", "wrong vault", lambda: send(
        people, edit=lambda row: row.__setitem__(0, rnd(32))).revision > head.revision)
    guard("people-once", "duplicate person", lambda: len(send(
        people + [W.member(W.new_ring(reader))]).roster[6]) == 3)
    later = W.new_ring(owner)
    guard("owner-not-a-member", "owner as a member", lambda: owner[0] in {p[0] for p in send(
        people + [W.member(later)], proof=receipt(b, owner, later, [0, v, sid], 3)).roster[6]})
    refuses("address", send, people + [W.member(eve)])
    guard("role-known", "role", lambda: any(p[3:5] == [3, False] for p in send(
        people, edit=lambda row: row[6][0].__setitem__(2, False)
        or row[6][0].__setitem__(1, 3)).roster[6]))
    guard("role-in-table", "role", lambda: any(p[3] == 4 for p in send(
        people, edit=lambda row: row[6][0].__setitem__(1, 4)).roster[6]))

    # A new identity takes over one public key of a member. One key would then open two rows.
    for at, reason in ((1, "duplicate signing key"), (0, "duplicate opening key")):
        pair = [rnd(32), rnd(32)]
        pair[at] = reader[1][at]
        twin = [R.entity_id(ed_pub(pair[1])), pair, []]
        if not at:
            W.RINGS[ed_pub(pair[1])] = twin, None
        grant = lambda: receipt(b, owner, twin, [0, v, sid])
        if at:  # The same first key gives the same ID, so only a later record can have it.
            begin = W.new_ring()
            twin = [begin[0], pair, [begin[1]]]
            first = W.record(W.party(begin), b)
            W.CARDS[twin[0], ed_pub(pair[1])] = b.add(W.signed(signing(begin), b"person", person_row(
                twin, rnd(32), [bytes(32)] * 2, first)))
            W.LEDGER.update(b.blocks)
        guard("unique-" + ("signing" if at else "opening") + "-key", reason,
              lambda: len(send(people + [W.member(twin, 2)], proof=grant()).roster[6]) == 3)


def first_section():
    """Only the owners hold the directory, each with a receipt in the owner record."""
    boss, eve = W.new_ring(), W.new_ring()
    b, entity, v, control = organization(boss)
    guard("first-section-rows", "first section rows", lambda: R.View(b.blocks.get, change(
        b, v, v, entity, [W.member(boss), W.member(eve)], control, control=True), eve).keys[0]
        is not None)
    edges = R.View(b.blocks.get, control, boss)
    row = [W.member(boss)]

    def signed_by_owner():
        keys = W.access(b, signing(boss), v, v, row, control, control=True)
        raw = W.save(b, control.sid, keys.digest, signing(boss),
                     W.tops(b, keys, edges.current, edges.past), control)
        return R.advance(b.blocks.get, v, control.sid, raw, control).revision > control.revision
    guard("first-section-signer", "first section signer", signed_by_owner)
    section = change(b, v, v, entity)
    guard("first-section-receipt", "receipt in the first section", lambda: change(
        b, v, v, entity, row, control, control=True, receipt=rnd(32)).roster[7] is not None)
    private = new_vault()
    guard("first-section-kind", "first section of an organization", lambda: change(
        private[0], private[2], private[2], private[1], control=True).roster[8])
    guard("first-section-fixed", "first section changed",
          lambda: change(b, v, v, entity, row, section, control=True).roster[8])
    b, entity, v, control = organization(boss)
    both = W.owner(b, entity, True, v, signing(entity), [boss, eve], 1, [boss],
                   receipt(b, boss, eve, [2, v, rnd(32)], 3))
    guard("owner-receipt-section", "owner invitation here", lambda: len(change(
        b, v, both, entity, [W.member(boss), W.member(eve)], control, control=True).events) == 1)

    b, entity, v, control, both = two_owners(boss, eve)
    more = W.owner(b, entity, True, both, signing(entity), [boss, eve], 2, [boss, eve])
    guard("return-keeps-owners", "return with other owners", lambda: change(
        b, v, more, entity, list(map(W.member, (boss, eve))), control, control=True,
        source=control.digest, contents=P.copied(b, control, entity, control)).roster[1] == more)


def contents():
    """Valid keys and signatures around false content."""
    b, owner, v, head, (editor,) = team(2)
    get, sid, view = b.blocks.get, head.sid, R.View(b.blocks.get, head, editor)
    one_id, two_id, fid = b"a" * 16, b"b" * 16, b"f" * 16

    def accepted(rows_, pasts=None):
        edges = W.trees(b, sid, view.current, view.past, rows_, pasts or {}, view.obj)
        raw = raw_save(b, head, editor, *edges)
        return checkpoint(b, R.take(get, head, raw, v, owner), owner).last == head.revision + 2
    text = lambda iid, step, t: W.version(b, sid, iid, step, {3: 5, 4: t}, {5: t})
    bank = text(one_id, 1, "bank")
    guard("item-identity", "version identity", lambda: accepted({two_id: {1: two_id, 2: [bank]}}))
    guard("version-once", "retired version", lambda: accepted(
        {one_id: {1: one_id, 2: [bank]}}, {one_id: {1: one_id, 2: [bank], 3: []}}))

    # Two apps must give the same answer for an unusual form of the same content.
    steps = [text(one_id, n, str(n)) for n in (1, 2, 3)]
    ids = [x[0] for x in steps]
    for name, reason, earlier, erased in (
            ("earlier-order", "earlier order", steps[:2], []),
            ("erased-order", "erased order", [], ids[:2]),
            ("earlier-or-erased", "earlier and erased", steps[1::-1], ids[:1])):
        guard(name, reason, lambda: accepted({one_id: {1: one_id, 2: steps[2:]}}, {
            one_id: {1: one_id, 2: earlier, 3: erased}}))

    def padded(change_, size=1):
        pad = W.pad
        with patch.object(W, "pad", lambda x: change_(pad(x), x)):
            odd = text(one_id, 1, "x")
            odd[2] = b.obj(sid, 3, enc({1: one_id, 2: odd[0], 5: "x" * size}))
        return accepted({one_id: {1: one_id, 2: [odd]}})
    guard("padding-too-long", "padding length", lambda: padded(lambda raw, _: raw + bytes(256)))
    guard("padding-step", "padding length", lambda: padded(
        lambda _, x: W.LP(x).ljust((len(x) + 259) // 256 * 256, b"\0"), 17000))
    guard("padding-not-zero", "padding bytes", lambda: padded(lambda raw, _: raw[:-1] + b"\1"))

    def with_file(pointer):
        return accepted({one_id: {1: one_id, 2: [W.version(
            b, sid, one_id, 1, {3: 5}, {4: [[fid, "file", pointer]]})]}})
    guard("file-identity", "file", lambda: with_file(W.attachment(b, sid, two_id, b"other")))
    short = dec(view.obj(4, W.attachment(b, sid, fid, b"12345")))
    guard("file-length", "piece", lambda: with_file(b.obj(sid, 4, enc([fid, 6, short[2]]))))

    # A few small records name one large piece many times. The check would open it each time.
    piece, count = b.obj(sid, 5, bytes(262144)), 64
    guard("file-size", "file size", lambda: with_file(b.obj(sid, 4, enc([fid, 262149, [piece]]))))
    bomb = b.obj(sid, 4, enc([fid, count * 262144, [piece] * count]))
    guard("piece-once", "repeated piece", lambda: with_file(bomb) and len(view.file(
        fid, bomb)) == count * 262144)
    shared = [W.version(b, sid, bytes([n]) * 16, 1, {3: 5}, {4: [[fid, "file", b.obj(
        sid, 4, enc([fid, 262144, [piece]]))]]}) for n in range(1, 21)]
    many = {bytes([n]) * 16: {1: bytes([n]) * 16, 2: [x]} for n, x in enumerate(shared, 1)}

    def repeated(enabled):
        """Twenty file records share the piece. One run opens it once."""
        reads, real, once = [], R.View.obj, R.View.once

        def obj(self, kind, pointer):
            reads.extend([1] if kind == 5 else [])
            return real(self, kind, pointer)
        with patch.object(R.View, "obj", obj), patch.object(
                R.View, "once", once if enabled else lambda self, key, act: act()):
            assert accepted(many)
        return len(reads) > 2
    harm("check-opens-once", repeated)


def item_of_kind(b, head, ring, iid, kind):
    """A valid item of an unknown kind, or one that does not open if kind is None."""
    view = R.View(b.blocks.get, head, ring)
    entry = view.entry(iid)
    version = W.version(b, head.sid, iid, 2 if entry else 1, {3: kind or 1}, {})
    if kind is None:
        version[2][1] = rnd(32)
    past = {iid: {1: iid, 2: entry[2], 3: []}} if entry else {}
    return publish(b, view, ring, {iid: {1: iid, 2: [version]}}, past)


def unknown_item():
    """An editor writes one item of an unknown kind. An owner goes back over it and checks."""
    b, owner, v, head, (editor,) = team(2)
    get, iid = b.blocks.get, rnd(16)
    head = checkpoint(b, one(b, head, owner, iid, b"good"), owner)
    bad = item_of_kind(b, head, editor, iid, 200)
    assert R.take(get, head, bad.digest, v, owner).digest == bad.digest
    refuses(R.NEWER, checkpoint, b, bad, owner)
    contents_ = R.View.contents

    def strict(self):
        """The rule before: nobody undoes what this app does not know."""
        items, faults = contents_(self)
        R.need(all(x[0] != "newer" for row in items.values() for x in row), R.NEWER)
        return items, faults

    def stopped(enabled):
        present = P.present

        def old_present(get, source, top, ring):
            strict(R.View(get, top, ring))
            return present(get, source, top, ring)
        with patch.object(P, "present", present if enabled else old_present):
            try:
                back = change(b, v, v, owner, rows(bad, editor), bad, source=head.digest,
                              contents=P.copied(b, head, owner, bad))
            except R.Refused as error:
                return str(error) == R.NEWER
        report = R.audit(get, back, owner, back.last)
        assert report["undone"] == [(bad.revision, editor[0], [iid])]
        return values(get, checkpoint(b, back, owner), owner, iid) != [b"good"]
    harm("back-over-unknown-kind", stopped)


def own_file(b, me):
    """A private vault with erased secrets that wait for cleanup."""
    vault = W.owner(b, me)
    home, iid = change(b, vault, vault, me), rnd(16)
    card = W.profile(b, me, R.code_public(rnd(32)), [], [vault, home.sid])
    home = one(b, change(b, vault, vault, me, [], home, limit=1), me, iid, b"erased secret")
    secret = R.View(b.blocks.get, home, me).entry(iid)[2][0][2][0]
    for value in (b"a", b"b", b"c"):
        home = one(b, home, me, iid, value)
    home = checkpoint(b, home, me)
    return {b"P": card, b"O" + vault: vault, b"S" + home.sid: home.digest}, secret, home


def old_keys_again():
    """After a renewal, the replaced keys and the earlier owner record change nothing."""
    b, owner, v, head, _ = team()
    get, new = b.blocks.get, W.new_ring(owner)
    record = W.owner(b, new, False, v, signing(owner))
    renewed = change(b, v, record, new, [], head)
    view = R.View(get, renewed, new)

    def back():
        keys = W.access(b, signing(owner), v, v, [], renewed)
        raw = W.save(b, head.sid, keys.digest, signing(owner),
                     W.tops(b, keys, view.current, view.past), renewed)
        return R.View(get, R.advance(get, v, head.sid, raw, renewed), owner).keys[0] is not None
    guard("owner-record-order", "old owner", back)

    # A check is the promise that nothing changed. It cannot bring new content.
    iid = rnd(16)
    other = one(b, renewed, new, iid, b"unseen")
    guard("check-keeps-content", "a check changes nothing", lambda: R.View(get, R.advance(
        get, v, head.sid, W.save(b, head.sid, renewed.access, signing(new), other.body[4:6],
                                 renewed, True), renewed), new).entry(iid) is not None)

    # A kit proof answers one challenge of one service.
    code, asked = rnd(32), rnd(32)
    card = R.profile(get, W.profile(b, new, R.code_public(code), [], [bytes(32)] * 2,
                                    W.record(W.party(owner), b), signing(owner)))
    seen = W.signed(R.code_secrets(code)[1], b"kit", [new[0], "sync.example", "recover", asked])
    guard("kit-proof-once", "proof for another challenge",
          lambda: R.check_kit(card, seen, "sync.example", "recover", rnd(32)))
    for name, reason, seed, pid in (
            ("kit-proof-code", "proof by another code", rnd(32), new[0]),
            ("kit-proof-person", "proof for another person", R.code_secrets(code)[1], rnd(32))):
        false = W.signed(seed, b"kit", [pid, "sync.example", "recover", asked])
        guard(name, reason, lambda: R.check_kit(card, false, "sync.example", "recover", asked))

    # Home names an identity record whose keys are not those of the vault.
    home = change(b, record_of := W.owner(b, me := W.new_ring()), record_of, me)
    first = W.profile(b, me, R.code_public(code), [], [record_of, home.sid])
    other_keys = W.profile(b, W.new_ring(me), R.code_public(code), [], [record_of, home.sid], first,
                           signing(me))
    guard("identity-keys-of-vault", "identity record with other keys", lambda: change(
        b, record_of, record_of, me, [], home, receipt=other_keys).person == other_keys)


def kept_too_long():
    """A faulty or hostile app keeps an erased value above the history limit."""
    b, owner, v, head, (editor,) = team(2)
    get, iid = b.blocks.get, rnd(16)
    head = change(b, v, v, owner, rows(head), head, limit=1)
    for value in (b"1", b"2"):
        head = one(b, head, owner, iid, value)
    view = R.View(get, head, editor)
    entry, past = view.entry(iid), view.history(iid)
    edges = W.trees(b, head.sid, view.current, view.past,
                    {iid: {1: iid, 2: [login(b, head.sid, iid, 3, b"3")]}},
                    {iid: {1: iid, 2: entry[2] + past[2], 3: []}}, view.obj)
    raw = raw_save(b, head, editor, *edges)
    guard("history-limit", "history above the limit", lambda: len(R.View(get, R.take(
        get, head, raw, v, owner), owner).history(iid)[2]) == 2)

    # An erased ID comes back with false content.
    head = change(b, v, v, owner, rows(head), one(b, head, owner, iid, b"3"), limit=10)
    view = R.View(get, head, editor)
    entry, past = view.entry(iid), view.history(iid)
    gone = past[3][0]
    false = W.version(b, head.sid, iid, None, {3: 1, 4: "Example"}, {3: [
        {1: iid, 2: "Password", 3: 1, 4: b"never there"}]}, gone)
    edges = W.trees(b, head.sid, view.current, view.past, {}, {iid: {
        1: iid, 2: sorted([*past[2], false], reverse=True), 3: []}}, view.obj)
    forged = raw_save(b, head, editor, *edges)
    guard("erased-stays-erased", "erased version returned", lambda: gone in {
        x[0] for x in R.View(get, R.take(get, head, forged, v, owner), owner).history(iid)[2]})


def home_for_one(folder):
    """Nobody else can be listed in a home."""
    v, _ = P.create(folder / "home.vault", password="synthetic password")
    with v:
        b, eve, o = v.batch(), W.new_ring(), v.opened
        head = enroll(b, o.sections[v.home], o.ring, o.ring, eve, 1)
        heads = {**o.heads, b"S" + v.home: head.digest}

        def shared():
            opened = R.open_file(b.blocks.get, heads, R.FIRST, password="synthetic password")
            if v.home in opened.faults:
                raise R.Refused(opened.faults[v.home])
            return R.View(b.blocks.get, opened.sections[v.home], eve).keys[0] is not None
        guard("home-alone", "home has members", shared)


def one_section_never_stops_another():
    """A shared section that cannot be worked out keeps its blocks. The private one is cleaned."""
    b, mallory, v = new_vault()
    me, get = W.new_ring(), b.blocks.get
    early = one(b, change(b, v, v, mallory), mallory, rnd(16), b"before I joined")
    shared = enroll(b, early, mallory, mallory, me, 1, False)
    theirs = set(b.blocks)
    mine, secret, home = own_file(b, me)

    def stuck(sid):
        def attempt(enabled):
            waiting = [] if enabled else Loud()
            try:
                gone = R.droppable(get, heads, [me], list(b.blocks), waiting)
            except R.Refused:
                return True
            assert waiting == sid and not gone & needed, waiting
            return secret not in gone
        return attempt

    class Loud(list):
        """The rule before: the first section that is not worked out stops everything."""
        def append(self, sid):
            raise R.Refused("cleanup stopped")
    for kind in (None, 200):
        before = set(b.blocks)
        bad = item_of_kind(b, shared, mallory, rnd(16), kind)
        assert R.take(get, shared, bad.digest, v, me).digest == bad.digest
        heads = {**mine, b"O" + v: v, b"S" + bad.sid: bad.digest}
        needed = set(b.blocks) - before | theirs | R.View(get, home, me).reach()
        harm("cleanup-apart-" + ("unknown" if kind else "damaged"), stuck([bad.sid]))

    # A member who joined after the retention point cannot open the saves before.
    heads = {**mine, b"O" + v: v, b"S" + shared.sid: shared.digest}
    assert R.keep_from(shared) < shared.since[mallory[0]] + 2
    needed, real = R.View(get, shared, me).reach(), R.named

    def late(enabled):
        """Without the rule, the keep set asks for what this holder never held."""
        with patch.object(R, "named", real if enabled else lambda h, r: r[0] == me[0] and (
                h.sid == shared.sid or real(h, r))):
            waiting = []
            gone = R.droppable(get, heads, [me], list(b.blocks), waiting)
        assert not gone & needed
        return waiting == [shared.sid]
    harm("late-member-cleans", late)
    print("PASS a section that cannot be worked out keeps its blocks; erased private values go")


def named_by_another_section():
    """A hostile section names blocks of a section that waits. Cleanup does not take the bait."""
    b, owner, v, left, (mallory, victim) = team(2, 2)
    get, iid, own = b.blocks.get, rnd(16), own_file(b, victim)[0]
    left = one(b, left, owner, iid, b"precious")
    right = change(b, v, v, owner)
    for ring, role in ((mallory, 3), (victim, 2)):
        right = enroll(b, right, owner, owner, ring, role)
    view = R.View(get, left, mallory)
    values_, copy = view.entry(iid)[2][0], next(
        p[5] for p in left.roster[6] if p[0] == victim[0])

    # Mallory repeats the salt and keys of the other section, so the same locked copy opens here.
    fresh, parts = W.rnd, iter((left.roster[4], *view.keys))
    with patch.object(W, "rnd", lambda n: next(parts, None) or fresh(n)):
        keys = W.access(b, signing(mallory), v, v, rows(right), right)
    row = R.signed(get, keys.digest, b"access", 11)[0]
    next(r for r in row[6] if R.party(get, r[0])[0] == victim[0])[3] = copy
    keys = W.Access(right.sid, b.add(W.signed(signing(mallory), b"access", row)), *view.keys)
    inside = R.View(get, right, mallory)
    bait = R.advance(get, v, right.sid, W.save(
        b, right.sid, keys.digest, signing(mallory), W.tops(b, keys, inside.current, inside.past),
        right), right)
    false = [u64(1) + rnd(16), *values_[1:]]
    bait = publish(b, R.View(get, bait, mallory), mallory, {iid: {1: iid, 2: [false]}}, {})
    back = change(b, v, v, owner, rows(bait), bait, source=right.digest,
                  contents=P.copied(b, right, owner, bait))
    right = checkpoint(b, back, owner)
    left = item_of_kind(b, left, mallory, rnd(16), 200)
    heads = {**own, b"O" + v: v, b"S" + left.sid: left.digest, b"S" + right.sid: right.digest}
    real = R.View.reach

    def named(self):
        """The rule before: an address in the save was enough."""
        real(self)
        return self.seen

    def lost(target, enabled):
        waiting = []
        with patch.object(R.View, "reach", real if enabled else named):
            gone = R.droppable(get, heads, [victim], list(b.blocks), waiting)
        assert waiting == [left.sid] and bait.body[4] in gone
        return target in gone
    harm("named-value-stays", lambda on: lost(values_[1][0], on))
    harm("named-copy-stays", lambda on: lost(copy, on))


def service_keeps_others():
    """One account cannot make the service delete what another account needs."""
    office, iid = Office(), rnd(16)
    alice, mallory = Person(office), Person(office)
    b, get = office.b, office.service.blocks.get
    section = office.send(change(b, alice.vault, alice.vault, alice.ring), alice.ring)
    section = office.send(one(b, section, alice.ring, iid, b"alice"), alice.ring)
    view = R.View(get, section, alice.ring)
    view.inspect()
    victims, unneeded = view.seen, type(office.service).unneeded
    lost = lambda: [a for a in victims if get(a) is None]

    def kept(enabled, act):
        """Without the count, the service deletes what one account calls unused."""
        store = dict(office.service.blocks)
        with patch.object(type(office.service), "unneeded",
                          unneeded if enabled else lambda self, addresses: addresses):
            act()
        gone = bool(lost())
        office.service.blocks.update(store)
        return gone
    base = office.service.heads[mallory.home.sid]

    def drop():
        """Mallory claims the blocks as her own in one save and drops them with a check."""
        service, head = office.service, base
        service.heads[head.sid] = head
        claim = one(b, head, mallory.ring, rnd(16), b"x")
        view = R.View(office.get, claim, mallory.ring)
        view.inspect()
        for save, added, dropped in (
                (claim, view.seen | victims | {claim.digest}, ()),
                (checkpoint(b, claim, mallory.ring), None, victims)):
            added = {save.digest} if added is None else added
            service.send(save.roster[0], save.sid, save.digest, b.blocks, W.block_lists(
                save.sid, save.digest, signing(mallory.ring), added, dropped))
    harm("drop-counts-needs", lambda on: kept(on, drop))

    def unclaimed():
        done = checkpoint(b, office.service.heads[mallory.home.sid], mallory.ring)
        before = len(office.service.needs[done.sid])
        office.send(done, mallory.ring, None, victims - office.service.needs[done.sid])
        return len(office.service.needs[done.sid]) >= before
    guard("drop-own-blocks", "drops what it never added", unclaimed)

    def boxes():
        """Mallory names a block of Alice as her recovery box. Her next record replaces it."""
        head, top = office.service.heads[mallory.home.sid], section.body[4]
        row = person_row(mallory.ring, mallory.code, [mallory.vault, head.sid], mallory.card, box=top)
        false = b.add(W.signed(signing(mallory.ring), b"person", row))
        head = office.send(change(b, mallory.vault, mallory.vault, mallory.ring, [], head,
                                  receipt=false), mallory.ring)
        mallory.card = W.profile(b, mallory.ring, R.code_public(mallory.code), [], row[8], false)
        office.send(change(b, mallory.vault, mallory.vault, mallory.ring, [], head,
                           receipt=mallory.card), mallory.ring)
    harm("box-counts-needs", lambda on: kept(on, boxes))


def old_key_as_member():
    """After a key change, no record of an old key can be listed for the first time."""
    office = Office()
    ana, ben, eve = Person(office), Person(office), W.new_ring()
    b = office.b
    section = office.send(change(b, ana.vault, ana.vault, ana.ring), ana.ring)
    listed = office.send(enroll(b, section, ana.ring, ana.ring, ben.ring, 2), ana.ring)
    stolen, first = ben.ring, ben.card
    ben.change_keys()

    def invite(ring):
        service = copied(office.service)
        service.heads[section.sid] = section
        head = enroll(b, section, ana.ring, ana.ring, ring, 2)
        office.send(head, ana.ring, service=service)
        return R.View(office.get, head, ring).keys[0] is not None
    guard("old-record-in-chain", "identity record without its save", lambda: invite(stolen))
    # The first signing key signs another first record, with an opening key of the thief.
    thief = [stolen[0], [eve[1][0], stolen[1][1]], []]
    W.CARDS[thief[0], ed_pub(stolen[1][1])] = b.add(W.signed(signing(thief), b"person", person_row(
        thief, rnd(32), [ben.vault, ben.home.sid])))
    W.LEDGER.update(b.blocks)
    guard("rival-first-record", "identity record without its save", lambda: invite(thief))

    # The thief brings a complete home of its own.
    def rival_home():
        service, box = copied(office.service), R.profile(office.get, ben.card)[5]
        vault = W.owner(b, thief)
        home, code = change(b, vault, vault, thief), R.code_public(rnd(32))
        card = W.profile(b, thief, code, [], [vault, home.sid])
        office.send(home, thief, service=service, card=card)
        return service.cards[ben.ring[0]] == card and box not in service.blocks
    guard("one-home", "another home of this identity", rival_home)
    W.CARDS[stolen[0], ed_pub(stolen[1][1])] = first
    # A first record with other keys than its home cannot become the accepted one.
    def false_first():
        maya = W.new_ring()
        vault = W.owner(b, maya)
        home = change(b, vault, vault, maya)
        card = b.add(W.signed(signing(maya), b"person", person_row(
            maya, rnd(32), [vault, home.sid], opening=W.party(eve)[2], box=box)))
        service = copied(office.service)
        office.send(home, maya, service=service, card=card)
        return service.cards[maya[0]] == card
    box = b.add(b"a recovery box")
    guard("first-record-of-home", "first record of another home", false_first)

    # A row that stays the same can name the earlier record. Ben opens it with an earlier pair.
    later = office.send(one(b, listed, ana.ring, rnd(16), b"x"), ana.ring)
    again = office.send(change(b, ana.vault, ana.vault, ana.ring, rows(later), later), ana.ring)
    assert R.View(office.get, again, ben.ring).keys[0]

    def raised():
        """The replaced key becomes that of a manager, who can add members."""
        head = change(b, ana.vault, ana.vault, ana.ring, [W.member(stolen, 3)], again)
        office.send(head, ana.ring, service=copied(office.service))
        return R.View(office.get, head, stolen).head.roster[6][0][3] == 3
    guard("role-needs-newest-record", "identity record without its save", raised)
    print("PASS an unchanged row can name an earlier record until someone renews it")


def run():
    receipts()
    signatures()
    identity_chains()
    owner_chains()
    votes()
    lists()
    first_section()
    contents()
    unknown_item()
    old_keys_again()
    kept_too_long()
    one_section_never_stops_another()
    named_by_another_section()
    service_keeps_others()
    old_key_as_member()
