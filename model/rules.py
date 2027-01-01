"""Paired tests for the rules that compare one save, owner or device with the one before."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import struct

from cbor import dec, enc
from prim import rnd
import private as P
import reader as R
import writer as W
from fixtures import (certify, change, checkpoint, enroll, guard, harm, login, new_vault, one,
                      organization, refuses, replay, signing, trial)
from joiner import history, merge, replace


def rows(head, *without):
    gone = {ring[0] for ring in without}
    return [p[:5] for p in head.roster[6] if p[0] not in gone]


def values(get, head, ring, iid):
    view = R.View(get, head, ring)
    return [view.read(iid, v)[1][3][0][4] for v in view.entry(iid)[2] if v[1]]


def raw_save(b, head, ring, current, past):
    """Any signed save that a hostile key holder can build."""
    k1, k2, seed = R.open_keys(b.blocks.get, head, ring)
    roots = W.tops(b, W.Access(head.sid, head.access, k1, k2), current, past)
    return W.save(b, head.sid, head.access, seed, roots, head)


def team(*roles):
    b, owner, v = new_vault()
    head = change(b, v, v, owner)
    rings = [W.new_ring() for _ in roles]
    for ring, role in zip(rings, roles):
        head = enroll(b, head, owner, owner, ring, role)
    return b, owner, v, head, rings


def compared_saves():
    b, owner, v, head, (editor,) = team(2)
    get, iid, sid = b.blocks.get, rnd(16), head.sid
    head = one(b, one(b, head, owner, iid, b"one"), owner, iid, b"two")
    view = R.View(get, head, editor)
    entry, past = view.entry(iid), view.history(iid)

    def accept(raw):
        """Take the save, then let the owner check it."""
        taken = R.take(get, head, raw, v, owner)
        return checkpoint(b, taken, owner)

    empty = raw_save(b, head, editor, None, None)
    guard("item-disappears", "item disappeared",
          lambda: R.View(get, accept(empty), owner).inspect() == 0)

    def edit(current, earlier):
        edges = W.trees(b, sid, view.current, view.past, {iid: current}, {iid: earlier}, view.obj)
        return raw_save(b, head, editor, *edges)

    third = login(b, sid, iid, 3, b"three")
    lost = edit({1: iid, 2: [third]}, {1: iid, 2: past[2], 3: []})
    guard("version-disappears", "version disappeared",
          lambda: entry[2][0][0] not in {v[0] for v in R.View(
              get, accept(lost), owner).history(iid)[2]})
    gone = edit({1: iid, 2: [third]},
                {1: iid, 2: entry[2], 3: [past[2][0][0]]})
    guard("early-erase", "erased within the history limit",
          lambda: len(R.View(get, accept(gone), owner).history(iid)[2]) == 1)
    false = W.version(b, sid, iid, None, {3: 1, 4: "Example"},
                      {3: [{1: iid, 2: "Password", 3: 1, 4: b"false"}]}, entry[2][0][0])
    swap = edit({1: iid, 2: [false]}, past)
    guard("same-id-new-content", "version content changed",
          lambda: values(get, accept(swap), owner, iid) == [b"false"])
    back = edit({1: iid, 2: past[2]}, {1: iid, 2: entry[2], 3: []})
    guard("old-version-returns", "replaced version returned",
          lambda: values(get, accept(back), owner, iid) == [b"one"])

    top = login(b, sid, iid, 2**64 - 1, b"frozen")
    e, h = replace(entry, past, top)
    frozen = edit(e, h)

    def no_more_edits():
        taken = accept(frozen)
        try:
            one(b, taken, owner, iid, b"next")
        except struct.error:
            return True  # No larger step exists.
    guard("version-step", "version step", no_more_edits)

    # The limit belongs to the section. A manager's list cannot change it.
    manager = W.new_ring()
    led = enroll(b, head, owner, owner, manager)
    guard("history-setting", "history setting", lambda: change(
        b, v, v, None, rows(led), led, actor=manager, limit=1).roster[10] == 1)
    short = change(b, v, v, owner, rows(led), led, limit=1)
    short = one(b, short, editor, iid, b"three")
    counts = R.transition(get, R.older(get, short, short.revision - 1), short, owner)
    assert counts == {"deleted": 0, "erased": 1}
    deleted = one(b, short, editor, iid, None)
    counts = R.transition(get, short, deleted, owner)
    assert counts == {"deleted": 1, "erased": 1}
    print("PASS a check reports one erased and one deleted item before it is signed")


def owner_confirmations():
    """Two owners. The first writes a false copy for the second in the first section."""
    first, second = W.new_ring(), W.new_ring()
    b, entity, v, control = organization(first)
    get = b.blocks.get
    secret, package = W.invite(first, W.party(second), [2, v, control.sid], 3, True, 1, 10)
    grant = W.confirm(b, first, secret, package, W.accept(second, secret, package, 2), 3,
                      control.used)
    both = W.owner(b, entity, True, v, signing(entity), [first, second], 1, [first], grant)
    people = [W.member(first), W.member(second)]
    good = change(b, v, both, entity, people, control, control=True)
    good = checkpoint(b, good, first)
    assert R.keep_from(good) == good.since[second[0]] == good.revision - 1
    good = checkpoint(b, good, second)
    saved = R.keep_from(good)
    real = W.wrap

    def false_copy(public, label, context, plain):
        return real(public, label, context, rnd(64) if public == W.party(second)[2] else plain)
    with patch.object(W, "wrap", false_copy):
        bad = change(b, v, both, entity, people, good, control=True)
    bad = checkpoint(b, bad, first)
    assert bad.checks[first[0]] > bad.checks[second[0]] and R.keep_from(bad) < bad.revision - 1
    refuses("wrong lock", R.View, get, bad, second)
    refuses("wrong lock", checkpoint, b, bad, second)
    name = b"S" + bad.sid
    card = W.profile(b, first, R.code_public(rnd(32)), [], [v, bad.sid])

    with TemporaryDirectory(dir=Path(__file__).resolve().parent) as folder:
        with closing(W.create(Path(folder) / "kept.vault")) as db:
            W.commit(db, b, {name: (None, bad.digest), b"P": (None, card)}, lambda: None)
            disk = R.sql_store(db)

            def delete(head):
                stored = [h for h, in db.execute("SELECT hash FROM block")]
                unused = R.droppable(disk, {b"P": card, name: head.digest}, [first], stored)
                db.executemany("DELETE FROM block WHERE hash=?", [(h,) for h in unused])
                return len(unused)

            def second_opens(revision):
                view = R.View(disk, R.older(disk, bad, revision), second)
                return (view.inspect() == 1
                        and R.organization_keys(disk, view.head.owner, second) == entity)

            # Before the second owner confirms, the earlier copy is that owner's only way in.
            assert second_opens(saved)

            def locked_out(enabled):
                one_is_enough = lambda head: head.last or 1
                db.execute("BEGIN")
                try:
                    with patch.object(R, "keep_from", R.keep_from if enabled else one_is_enough):
                        delete(bad)
                    for revision in range(1, bad.revision + 1):
                        try:
                            if second_opens(revision):
                                return False
                        except R.Refused as error:
                            assert str(error) in ("missing block", "wrong lock", "no copy")
                    return True
                finally:
                    db.execute("ROLLBACK")
            harm("each-owner-confirms", locked_out)
            delete(bad)
            assert second_opens(saved)

            # The second owner goes back to its own check. Then both confirm.
            source = R.older(get, bad, bad.checks[second[0]])
            old = R.View(get, source, second)
            iid, row = next(iter(R.radix.walk(old.current, 1, lambda p: old.obj(1, p))))
            summary, details = old.read(iid, row[2][0])
            fresh = W.version(b, bad.sid, iid, 2, summary, details)
            edges = W.trees(b, bad.sid, None, None, {iid: {1: iid, 2: [fresh]}},
                            {iid: history(iid, row[2])}, None)
            fixed = change(b, v, both, entity, people, bad, contents=edges, control=True,
                           source=source.digest)
            fixed = checkpoint(b, checkpoint(b, fixed, first), second)
            W.commit(db, b, {name: (bad.digest, fixed.digest)}, lambda: None)
            removed = delete(fixed)
            assert removed > 0
            tail = R.trace(disk, v, fixed.sid, fixed.digest, (fixed.revision, fixed.digest))
            assert R.View(disk, tail, second).inspect() == 1
            refuses("missing block", R.View, disk, R.older(disk, tail, saved), second)
    print("PASS", removed, "blocks deleted after both owners confirmed; the head still opens")


def retired_owner():
    b, owner, v, head, (manager,) = team(3)
    iid = rnd(16)
    good = checkpoint(b, one(b, head, owner, iid, b"good"), owner)
    bad = one(b, good, manager, iid, b"bad")
    renewed = W.new_ring(owner)
    record = W.owner(b, renewed, False, v, signing(owner))
    head = change(b, v, record, renewed, rows(bad), bad)
    assert R.keep_from(head) < bad.revision
    guard("retired-owner-check", "owner check",
          lambda: R.keep_from(certify(b, head, owner)) >= bad.revision)


def go_back():
    b, owner, v, head, (manager, editor) = team(3, 2)
    get, sid, iid, other, extra = b.blocks.get, head.sid, rnd(16), rnd(16), rnd(16)
    head = one(b, one(b, head, owner, iid, b"good"), owner, other, b"same")
    good = checkpoint(b, head, owner)
    bad = one(b, one(b, good, manager, iid, b"bad"), manager, other, b"bad too")
    honest = one(b, bad, editor, extra, b"honest and accepted")
    draft = one(b, honest, editor, iid, b"honest and unsent")
    source = R.older(get, good, good.checks[owner[0]])

    def back(fresh):
        saved, entries, past = R.View(get, source, owner), {}, {}
        for item in (iid, other):
            version = saved.entry(item)[2][0]
            summary, details = saved.read(item, version)
            entries[item] = {1: item, 2: [W.version(b, sid, item, 2, summary, details)
                                          if fresh else version]}
            past[item] = history(item, [version] if fresh else [])
        edges = W.trees(b, sid, None, None, entries, past, None)
        return change(b, v, v, owner, rows(honest), honest, contents=edges, source=source.digest)

    def replaced():
        after = back(False)
        assert values(get, after, owner, iid) == [b"good"]
        return values(get, replay(b, after, draft, editor, iid), owner, iid) == [b"honest and unsent"]
    guard("go-back-fresh-id", "restored version needs a new ID", replaced)

    after = back(True)
    joined = replay(b, after, draft, editor, iid)
    assert sorted(values(get, joined, owner, iid)) == [b"good", b"honest and unsent"]
    assert replay(b, joined, draft, editor, other) is joined
    assert values(get, joined, owner, other) == [b"same"]
    # The undone save still opens. An editor offers its value again under its own signature.
    assert R.View(get, joined, owner).entry(extra) is None
    undone = R.View(get, honest, editor)
    value = undone.read(extra, undone.entry(extra)[2][0])[1][3][0][4]
    offered = one(b, joined, editor, extra, value)
    assert values(get, offered, owner, extra) == [b"honest and accepted"]
    checkpoint(b, offered, owner)
    print("PASS going back: unsent edit clashes, untouched item stays, accepted edit is offered again")


def demotion():
    b, owner, v, head, (person,) = team(2)
    get, iid = b.blocks.get, rnd(16)
    head = one(b, head, owner, iid, b"good")
    draft = one(b, head, person, iid, b"before")
    lowered = change(b, v, v, owner, [W.member(person, 1, True)], head)
    guard("demoted-writer", "writer removed or read only",
          lambda: values(get, one(b, lowered, person, iid, b"late"), owner, iid) == [b"late"])
    guard("demoted-draft", "revoked draft", lambda: b"before" in values(
        get, replay(b, lowered, draft, owner, iid), owner, iid))


def two_devices():
    """Device A changes the password while device B has unsent work."""
    b, ring, v = new_vault()
    get, iid, code = b.blocks.get, rnd(16), R.code_public(rnd(32))
    head = one(b, change(b, v, v, ring), ring, iid, b"start")
    card = W.profile(b, ring, code, [], [v, head.sid])
    draft = one(b, head, ring, iid, b"from B")
    new = W.new_ring(ring)
    record = W.owner(b, new, False, v, signing(ring))
    renewed = change(b, v, record, new, [], head)
    short = new[:2] + [[]]
    moved = W.profile(b, short, code, [], [v, head.sid], card, signing(ring))

    def install(drafts):
        R.replace_box(get, drafts, short)
        # The old keyring is gone from this point.
        try:
            replay(b, renewed, draft, short, iid)
        except R.Refused as error:
            return str(error) == "no matching keys"
    guard("draft-before-box", "draft still needs the old box", lambda: install([draft]))
    again = replay(b, renewed, draft, short, iid, old_ring=ring)
    assert R.replace_box(get, [again], short)
    assert values(get, again, short, iid) == [b"from B"]

    # B changed the password too. A's record was accepted first.
    own = W.new_ring(ring)
    fork = W.profile(b, own, code, [], [v, head.sid], card, signing(ring))
    guard("second-password-change", "identity does not match last seen",
          lambda: R.profile(get, fork, moved)[2] == W.party(own)[1])
    assert R.profile(get, moved, card)[2] == W.party(short)[1]
    print("PASS second device locked its draft again with the new keys, then the old box could go")


def removed_device():
    b, ring, v = new_vault()
    get, iid, code = b.blocks.get, rnd(16), R.code_public(rnd(32))
    head = one(b, change(b, v, v, ring), ring, iid, b"start")
    second = change(b, v, v, ring)
    home, device = [v, head.sid], [ring[0], [rnd(32), rnd(32)], []]
    first = W.profile(b, ring, code, [], home)
    secret, package = W.invite(ring, W.party(device), [1, *home], 0, False, 1, 10)
    grant = W.confirm(b, ring, secret, package, W.accept(device, secret, package, 2), 3, set())
    card = W.profile(b, ring, code, [(W.party(device)[2], b"box")], home, first, receipt=grant)

    def still_opens(new_code):
        R.profile(get, W.profile(b, ring, new_code, [], home, card))
        later = one(b, head, ring, iid, b"after the change")
        return values(get, later, ring, iid) == [b"after the change"]
    guard("removed-device-keys", "removed device keeps the keys", lambda: still_opens(code))
    guard("replaced-code-keys", "removed device keeps the keys", lambda: R.profile(get, W.profile(
        b, ring, R.code_public(rnd(32)), [], home, first)) and still_opens(code))

    new = W.new_ring(ring)
    record = W.owner(b, new, False, v, signing(ring))
    current = R.profile(get, W.profile(b, new, code, [], home, card, signing(ring)))
    assert R.still_on_old_keys(current, [head, second]) == ([head.sid, second.sid], [])
    head = change(b, v, record, new, [], head)
    assert R.still_on_old_keys(current, [head, second]) == ([second.sid], [])
    later = one(b, head, new, iid, b"private again")
    refuses("no matching keys", R.View, get, later, ring)
    print("PASS removed device cannot open later saves; the other section is listed as outstanding")


def renewed_identity():
    b, owner, v, head, (manager, person) = team(3, 2)
    get = b.blocks.get

    def swap(new, parent=head):
        people = rows(head, person) + [W.member(new, 2)]
        return change(b, v, v, None, people, parent, actor=manager)

    def opens(new, parent=head):
        return R.View(get, swap(new, parent), new).keys[0] is not None
    # No manager can supply keys for an ID. Only the chain of its identity records can.
    refuses("identity ID without its key", opens, [person[0], W.new_ring()[1], []])
    first, rival = W.new_ring(person), W.new_ring(person)
    renewed = swap(first)
    assert R.View(get, renewed, first).keys[0]
    # Both records have the signature of the one old key. The second one does not follow the first.
    guard("one-renewal", "identity does not match last seen", lambda: opens(rival, renewed))
    later = W.new_ring(W.new_ring(first))
    assert R.View(get, swap(later, renewed), later).keys[0]
    print("PASS a row takes the newest record of its identity, also after several key changes")


def pending_invitations():
    b, owner, v, head, (manager,) = team(3)
    people, grants = [W.new_ring() for _ in range(3)], []
    for issuer, target in zip((owner, owner, manager), people):
        secret, package = W.invite(issuer, W.party(target), [0, v, head.sid], 2, True, 1, 10)
        grants.append(W.confirm(b, issuer, secret, package, W.accept(target, secret, package, 2),
                                3, head.used))
    for target, grant in zip(people[:2], grants):
        head = enroll(b, head, owner, owner, target, 2, True, grant)
    assert len(head.roster[6]) == 3
    cut = change(b, v, v, owner, rows(head, manager), head)
    guard("removed-inviter", "inviter", lambda: bool(R.View(b.blocks.get, enroll(
        b, cut, owner, owner, people[2], 2, True, grants[2]), people[2]).keys[0]))
    print("PASS two pending invitations survive an access change")


def ordered_saves():
    b, owner, v, head, (left, right) = team(2, 2)
    get, iid = b.blocks.get, rnd(16)
    a = one(b, head, left, iid, b"left")
    c = one(b, head, right, rnd(16), b"right")
    # The ordering service holds no key. It sees signatures, rights and order.
    assert R.take(get, head, a.digest, v) == a

    def second():
        taken = R.take(get, a, c.digest, v)
        return R.View(get, taken, owner).entry(iid) is None
    guard("one-successor", "out of date", second)
    other = next(iter(R.radix.walk(R.View(get, c, right).current, 1,
                                   lambda p: R.View(get, c, right).obj(1, p))))[0]
    joined = replay(b, a, c, right, other)
    assert R.View(get, joined, owner).inspect() == 2
    print("PASS the save that lost the order became a draft and joined")


def frozen_section():
    first, second = W.new_ring(), W.new_ring()
    b, entity, v, _ = organization(first)
    get = b.blocks.get
    section = change(b, v, v, entity)
    changed = W.new_ring(entity)
    newest = W.owner(b, changed, True, v, signing(entity), [first], 1, [first])
    helper = W.new_ring()
    joined = enroll(b, section, entity, first, helper)

    def accomplice():
        taken = R.take(get, section, joined.digest, newest)
        return R.View(get, taken, helper).keys[0] is not None
    guard("owner-change-freeze", "owner change pending", accomplice)
    renewed = change(b, v, newest, changed, [], section)
    refuses("no matching keys", R.View, get, renewed, entity)
    print("PASS the renewed section continues under the newest owner record")


def removed_organization_owner():
    """Everything that a removed owner can hold, against everything saved afterwards."""
    stays, leaves = W.new_ring(), W.new_ring()
    b, entity, v, control, both = two_owners(stays, leaves)
    get, iid = b.blocks.get, rnd(16)
    left, right = (one(b, change(b, v, both, entity), entity, iid, b"before", stays)
                   for _ in range(2))

    # What leaves with the owner: keys, own work code and box, a copy of the first section.
    code = rnd(32)
    card = W.profile(b, leaves, R.code_public(code), [], [v, control.sid])
    learned = R.organization_keys(get, control.owner, leaves)
    held = [leaves, R.recover(get, card, leaves[0][:16], code), learned]

    def reads(head, rings=held):
        for ring in rings:
            try:
                return values(get, head, ring, iid)
            except R.Refused as error:
                assert str(error) in ("no copy", "no matching keys")
        raise R.Refused("nothing opens")

    def same_keys():
        record = W.owner(b, entity, True, both, signing(entity), [stays], 1, [stays])
        after = one(b, change(b, v, record, entity, [], left), entity, iid, b"after", stays)
        return reads(after) == [b"after"]
    guard("removed-owner-keys", "removed owner keeps the keys", same_keys)

    # New keys: first the owner record with the first section, in one transaction.
    fresh = W.new_ring(entity)
    record = W.owner(b, fresh, True, both, signing(entity), [stays], 1, [stays])

    def first_section(opener, ring, rule, owners):
        view = R.View(get, control, opener)
        return change(b, v, rule, ring, owners, control, contents=(view.current, view.past),
                      control=True)
    first = first_section(stays, fresh, record, [W.member(stays)])
    refuses("no copy", R.View, get, first, leaves)
    refuses("no matching keys", R.View, get, first, learned)
    left = change(b, v, record, fresh, [], left)

    # Interrupted here. The right section still has the old keys.
    assert R.not_renewed([first, left, right], record) == [right.sid]
    assert reads(right) == [b"before"]

    def halfway():
        raw = one(b, right, learned, iid, b"during", stays).digest
        return reads(R.take(get, right, raw, record)) == [b"during"]
    guard("halfway-frozen", "owner change pending", halfway)

    # Any remaining owner resumes with the keys in the first section.
    keys = R.organization_keys(get, first.owner, stays)
    assert keys == fresh and keys[2] == [entity[1]]
    right = change(b, v, record, keys, [], right)
    assert not R.not_renewed([first, left, right], record)
    for head in (left, right):
        refuses("nothing opens", reads, one(b, head, keys, iid, b"after", stays))

    # The old organization key and the removed owner's vote can still make a competing record.
    thief = W.new_ring(learned)
    rival = W.owner(b, thief, True, both, signing(learned), [leaves], 1, [leaves])
    stolen = change(b, v, rival, thief, [], R.older(get, right, right.revision - 1))
    before = R.older(get, right, right.revision - 1)
    guard("competing-owner-record", "owner record without its save", lambda: reads(
        R.take(get, before, stolen.digest, rival, first=first), [thief]) == [b"before"])
    # The first section has one accepted successor, so the rival save comes too late there.
    usurped = first_section(leaves, thief, rival, [W.member(leaves)])
    refuses("old owner record", R.take, get, first, usurped.digest, rival)
    assert R.take(get, control, usurped.digest, rival).digest == usurped.digest
    print("newcomer-without-a-save-point accepts the rival expected")
    print("PASS removed owner: own code, old organization keys and old copies open nothing later")

    # Going back in the first section across the removal keeps today's organization keys.
    source = R.older(get, first, control.revision)
    back = change(b, v, record, fresh, [W.member(stays)], first, control=True,
                  contents=P.copied(b, source, stays, first), source=source.digest)
    assert R.organization_keys(get, back.owner, stays) == fresh

    # One stray signature beside enough votes changes nothing. Too few votes still refuse.
    beside, stray = b.blocks[b"N" + record], W.signed(signing(W.new_ring()), b"vote", [record])

    def stopped(enabled):
        b.blocks[b"N" + record] = enc([*dec(beside), stray, b"noise"])
        try:
            if not enabled:
                R.need(len(R.voters(get, record)) == len(dec(b.blocks[b"N" + record])), "owner vote")
            return R.owner(get, v, record)[0][6] != [W.party(stays)]
        except R.Refused:
            return True
        finally:
            b.blocks[b"N" + record] = beside
    harm("stray-vote-ignored", stopped)


def removed_owner_as_member():
    """A removed owner who is also a member loses that row in the renewal."""
    stays, leaves, other = W.new_ring(), W.new_ring(), W.new_ring()
    b, entity, v, control, both = two_owners(stays, leaves)
    get, iid = b.blocks.get, rnd(16)
    head = enroll(b, change(b, v, both, entity), entity, stays, leaves)
    head = enroll(b, head, entity, stays, other)
    fresh = W.new_ring(entity)
    record = W.owner(b, fresh, True, both, signing(entity), [stays], 1, [stays])

    def still_reads():
        after = one(b, change(b, v, record, fresh, rows(head), head), fresh, iid, b"after", stays)
        return values(get, after, leaves, iid) == [b"after"]
    guard("removed-owner-member", "removed owner is still a member", still_reads)
    after = one(b, change(b, v, record, fresh, rows(head, leaves), head), fresh, iid, b"after", stays)
    refuses("no copy", R.View, get, after, leaves)
    assert values(get, after, other, iid) == [b"after"]


def second_owner_checks():
    """After one owner's check and cleanup, another owner can still check an ordinary section."""
    present, second = W.new_ring(), W.new_ring()
    b, entity, v, _, both = two_owners(present, second)
    iid = rnd(16)
    head = one(b, change(b, v, both, entity), entity, iid, b"first", present)
    head = checkpoint(b, one(b, head, entity, iid, b"second", present), entity, present)
    keep = R.records(b.blocks.get, head)
    for revision in range(R.keep_from(head), head.revision + 1):
        view = R.View(b.blocks.get, R.older(b.blocks.get, head, revision), entity)
        view.inspect()
        keep |= view.seen
    rest = W.Batch()
    rest.blocks = {h: data for h, data in b.blocks.items() if h in keep or h[:1] == b"N"}

    def stuck(enabled):
        own = head.checks.get(second[0], 0)
        try:
            R.audit(rest.blocks.get, head, entity, R.check_from(head, second[0]) if enabled else own)
            return not checkpoint(rest, head, entity, second).last
        except R.Refused as error:
            return str(error) == "missing block"
    harm("check-from-retention", stuck)


def newer_records():
    """A newer app adds a position. This reader stops before it and says why."""
    b, owner, v, head, _ = team()
    get, iid, sid = b.blocks.get, rnd(16), head.sid
    head = one(b, head, owner, iid, b"known")
    newer = {b"save": 8, b"access": 12}

    def longer(parent, label, extra=(b"new rule",)):
        """A save, alone or with a list, as a newer app signs it."""
        seed, access, roots = signing(owner), parent.access, parent.body[4:6]
        if label == b"access":
            view, keys = R.View(get, parent, owner), W.access(b, seed, v, v, [], parent)
            row = R.signed(get, keys.digest, b"access", 11)[0]
            access = b.add(W.signed(seed, b"access", row + list(extra)))
            roots = W.tops(b, W.Access(sid, access, keys.current, keys.history),
                           view.current, view.past)
        body = [sid, parent.revision + 1, parent.digest, access, *roots, None]
        return b.add(W.signed(seed, b"save", body + (list(extra) if label == b"save" else [])))
    real = R.unseal

    def careless(raw, label, width, longer=False):
        value, key = real(raw, label, width, True)
        return value[:width], key
    for label in (b"save", b"access"):
        name = label.decode()
        digest = longer(head, label)

        def accepts(enabled):
            with patch.object(R, "unseal", real if enabled else careless):
                return R.take(get, head, digest, v, owner).digest == digest
        trial("newer-" + name, R.NEWER, accepts)
        shown = R.trace(get, v, sid, digest, (head.revision, head.digest), True)
        assert shown.digest == head.digest and values(get, shown, owner, iid) == [b"known"]
        with patch.dict(R.READS, newer):
            after = R.take(get, head, digest, v, owner)
            assert len(after.body if label == b"save" else after.roster) == newer[label]
            short = (W.save(b, sid, after.access, signing(owner), after.body[4:6], after)
                     if label == b"save" else longer(after, label, ()))
            guard("never-shorter-" + name, "shorter " + ("record" if name == "save" else "access list"),
                  lambda: R.take(get, after, short, v, owner).digest == short)


def two_owners(first, second):
    b, entity, v, control = organization(first)
    secret, package = W.invite(first, W.party(second), [2, v, control.sid], 3, True, 1, 10)
    grant = W.confirm(b, first, secret, package, W.accept(second, secret, package, 2), 3,
                      control.used)
    both = W.owner(b, entity, True, v, signing(entity), [first, second], 1, [first], grant)
    control = change(b, v, both, entity, [W.member(first), W.member(second)], control,
                     control=True)
    return b, entity, v, control, both


def ordinary_cleanup():
    """One owner's check is enough, except in the organization's first section."""
    present, absent = W.new_ring(), W.new_ring()
    b, entity, v, control, both = two_owners(present, absent)
    section = one(b, change(b, v, both, entity), entity, rnd(16), b"value", present)
    section = checkpoint(b, section, entity, present)
    control = checkpoint(b, control, present)
    assert R.keep_from(section) == section.revision and R.keep_from(control) < control.revision
    print("PASS an absent owner stops cleanup in the first section only")


def later_rules():
    """One-line rules for sync and sharing."""
    b, owner, v, head, (manager, person) = team(3, 2)
    get, iid = b.blocks.get, rnd(16)
    head = one(b, head, owner, iid, b"real")
    new = W.new_ring(person)
    live = change(b, v, v, None, rows(head, person) + [W.member(new, 2)], head, actor=manager)
    late = one(b, head, person, iid, b"thief")
    guard("replaced-key-draft", "draft under a replaced key",
          lambda: b"thief" in values(get, replay(b, live, late, owner, iid), owner, iid))
    assert values(get, replay(b, live, late, new, iid), owner, iid) == [b"thief"]

    # A manager with a lost device changes its own row in one step.
    safe = W.new_ring(manager)
    lost = change(b, v, v, None, rows(live, manager) + [W.member(safe)], live, actor=safe)
    refuses("no matching keys", R.View, get, lost, manager)
    card = [manager[0], None, *W.party(safe)[1:]]
    assert R.still_on_old_keys(card, [live, lost]) == ([live.sid], [])
    waiting = [person[0], None, *W.party(W.new_ring(person))[1:]]
    assert R.still_on_old_keys(waiting, [live]) == ([], [live.sid])

    # More clashing versions than the history limit can still be resolved.
    view, tips = R.View(get, live, owner), [login(b, live.sid, iid, 2, b"%d" % n) for n in range(11)]
    edges = W.trees(b, live.sid, view.current, view.past, {iid: {1: iid, 2: sorted(tips)}},
                    {iid: history(iid, view.entry(iid)[2])}, view.obj)
    crowd = R.take(get, live, raw_save(b, live, owner, *edges), v, owner)
    assert values(get, one(b, crowd, owner, iid, b"chosen"), owner, iid) == [b"chosen"]

    # A device that is behind takes an edit and then the renewal.
    b, owner, v = new_vault()
    get = b.blocks.get
    old = one(b, change(b, v, v, owner), owner, iid, b"a")
    edit = one(b, old, owner, iid, b"b")
    fresh = W.new_ring(owner)
    record = W.owner(b, fresh, False, v, signing(owner))
    final = change(b, v, record, fresh, [], edit)
    assert R.take(get, old, final.digest, record, fresh).digest == final.digest
    refuses("owner change pending", R.take, get, old, edit.digest, record)

    draft = one(b, checkpoint(b, old, owner), owner, iid, b"offline")
    live = one(b, old, owner, rnd(16), b"other")
    assert values(get, replay(b, live, draft, owner, iid), owner, iid) == [b"offline"]
    print("PASS own lost device, catching up across a key change, and a draft with a check")


def raised_limit():
    """An offline edit erased a version at limit 10. Meanwhile the owner raised the limit."""
    b, owner, v, head, (editor,) = team(2)
    get, iid = b.blocks.get, rnd(16)
    for n in range(11):
        head = one(b, head, owner, iid, b"%d" % n)
    draft = one(b, head, editor, iid, b"offline")
    assert len(R.View(get, draft, editor).history(iid)[3]) == 1
    live = change(b, v, v, owner, rows(head), head, limit=100)

    def refused(enabled):
        """Without the rule, the erased ID wins. Then every reader refuses the joined save."""
        real = merge

        def old(left, right, content, limit):
            (entry, past), lost = real(left, right, content, limit), set(right[1][3])
            return entry, {**past, 2: [x for x in past[2] if x[0] not in lost],
                           3: sorted({*past[3], *lost}, reverse=True)}
        with patch("fixtures.merge", real if enabled else old):
            try:
                return values(get, replay(b, live, draft, editor, iid), owner, iid) != [b"offline"]
            except R.Refused as error:
                return str(error) == "erased within the history limit"
    harm("join-after-raised-limit", refused)

    # The draft also erases versions that it made itself. They are new and already erased.
    draft = head
    for n in range(14):
        draft = one(b, draft, editor, iid, b"offline %d" % n)
    known, joined = set(ids(R.View(get, live, owner), iid)), replay(b, live, draft, editor, iid)
    view = R.View(get, joined, owner)
    inside = sorted(ids(view, iid), reverse=True)[1:101]
    assert set(view.history(iid)[3]) & set(inside) - known
    assert checkpoint(b, joined, owner).revision == joined.revision + 1
    print("PASS a joined draft brings IDs that are new and already erased")


def ids(view, iid):
    past = view.history(iid)
    return [x[0] for x in view.entry(iid)[2] + past[2]] + past[3]


def back_across_limits():
    """A return follows the limit of its own list, not the limit of its source."""
    for old, new, erased in ((20, 3, 12), (10, 100, 4)):
        b, owner, v = new_vault()
        get, iid = b.blocks.get, rnd(16)
        head = change(b, v, v, owner, [], change(b, v, v, owner), limit=old)
        for n in range(15):
            head = one(b, head, owner, iid, b"%d" % n)
        source, head = head, change(b, v, v, owner, [], head, limit=new)
        back = change(b, v, v, owner, [], head, source=source.digest,
                      contents=P.copied(b, source, owner, head))
        past = R.View(get, back, owner).history(iid)
        assert len(past[2]) == 15 - erased and len(past[3]) == erased
        assert values(get, back, owner, iid) == [b"14"]
    print("PASS an owner goes back after the history limit was lowered or raised")


def erase_last_value():
    """A deletion keeps earlier values up to the limit. More deletions push the last one out."""
    b, owner, v = new_vault()
    get, iid = b.blocks.get, rnd(16)
    head = change(b, v, v, owner, [], change(b, v, v, owner), limit=1)
    head = one(b, one(b, head, owner, iid, b"secret"), owner, iid, None)
    past = lambda: [x for x in R.View(get, head, owner).history(iid)[2] if x[1]]
    assert len(past()) == 1
    head = one(b, head, owner, iid, None)
    assert not past()
    print("PASS a second deletion pushed the last value out of a history with limit 1")


def run():
    raised_limit()
    back_across_limits()
    erase_last_value()
    removed_organization_owner()
    removed_owner_as_member()
    second_owner_checks()
    newer_records()
    ordinary_cleanup()
    later_rules()
    compared_saves()
    owner_confirmations()
    retired_owner()
    go_back()
    demotion()
    two_devices()
    removed_device()
    renewed_identity()
    pending_invitations()
    ordered_saves()
    frozen_section()
