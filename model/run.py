"""Run from any directory with python3 -B run.py. Only synthetic data, one process."""
from contextlib import closing
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory
import sqlite3
import sys
import time
import unittest
from unittest.mock import patch

from cbor import enc, dec, Bad
from prim import H, ed_pub, rnd, u64, xw_pair, xw_enc, xw_dec
import reader as R
import writer as W
import radix
import radix_test
from fixtures import (certify, change, checkpoint, enroll, guard, login, new_vault, one,
                      organization, publish, refuses, replay, signing, trial)
from joiner import history, merge, replace
import company
import hostile
import make_examples
import open_examples
import rules
import stage1
import sync


def invitation_cases():
    b, owner, v = new_vault()
    other = W.new_ring()
    h = enroll(b, change(b, v, v, owner), owner, owner, other)
    p = W.new_ring()
    target = W.party(p)
    scope = [0, v, h.sid]
    secret, offer = W.invite(owner, target, scope, 2, True, 1, 10)
    proof = W.accept(p, secret, offer, 2)
    grant = W.confirm(b, owner, secret, offer, proof, 3, h.used)
    admitted = enroll(b, h, owner, owner, p, 2, True, grant)
    assert R.View(b.blocks.get, admitted, p).keys[1]

    # Replace a complete signed offer, leaving the independent secret unchanged.
    _, swapped = W.invite(other, target, scope, 2, True, 1, 10)
    guard("offer-secret", "offer without this secret",
          lambda: bool(W.accept(p, secret, swapped, 2)))

    # Someone uses another person's ID with own keys, as the target and as the issuer.
    alice, mallory = W.new_ring(), W.new_ring()
    posing = [alice[0], mallory[1], []]
    guard("target-id", "identity ID without its key", lambda: enroll(
        b, h, owner, owner, posing).events[-1] == (owner[0], alice[0]))

    def posing_issuer():
        z, package = W.invite(posing, target, scope, 2, True, 1, 10)
        record = dec(dec(dec(W.accept(p, z, package, 2) and package)[0])[0])[0][3]
        return R.party(W.LEDGER.get, record)[0] == alice[0]
    guard("issuer-id", "identity ID without its key", posing_issuer)

    # A real recipient proves one key, but the manager lists a different key.
    def swapped_recipient():
        replacement = W.new_ring(p)
        changed = enroll(b, h, owner, owner, replacement, 2, True, grant)
        return R.View(b.blocks.get, changed, replacement).keys[0] is not None
    guard("recipient-binding", "invitation scope", swapped_recipient)
    guard("grant-rights", "invitation scope",
          lambda: any(r[0] == p[0] and r[3] == 3 for r in
                      enroll(b, h, owner, owner, p, 3, True, grant).roster[6]))
    # A used proof key must also fail on a newly signed offer for a later list.
    removed = change(b, v, v, owner, [W.member(other)], admitted)
    used = R.trace(b.blocks.get, v, h.sid, removed.digest, R.FIRST).used
    assert ed_pub(secret) in used
    with patch.object(W, "rnd", side_effect=[secret, rnd(32), rnd(24)]):
        _, repeated = W.invite(owner, target, scope, 2, True, 4, 10)
    repeated_proof = W.accept(p, secret, repeated, 5)

    def admit(parent, pkg, reply, when):
        receipt = W.confirm(b, owner, secret, pkg, reply, when, ())  # Only the reader refuses.
        added = enroll(b, parent, owner, owner, p, 2, True, receipt)
        return bool(R.View(b.blocks.get, added, p).keys[0])
    guard("one-use", "invitation used", lambda: admit(removed, repeated, repeated_proof, 6))
    refuses("confirming after expiry", admit, h, offer, proof, 10)

def member_cases():
    founder = W.new_ring()
    b, owner, v, control = organization(founder)
    assert R.View(b.blocks.get, control, founder).inspect() == 1
    get = b.blocks.get
    manager, second, third, editor = (W.new_ring() for _ in range(4))
    initial = change(b, v, v, owner)
    sid = initial.sid
    first = enroll(b, initial, owner, founder, manager)
    two = enroll(b, first, None, manager, second)
    three = enroll(b, two, None, second, third, 1, False)
    head = enroll(b, three, owner, founder, editor, 2)
    marker = rnd(16)
    head = checkpoint(b, one(b, head, editor, marker, b"checked"), owner, founder)
    source = head.digest
    snapshot = R.View(get, head, owner)
    edges = ((manager[0], second[0]), (second[0], third[0]))
    assert R.additions(get, head, manager[0]) == edges
    assert set(R.additions(get, head, founder[0])) == set(edges) | {
        (founder[0], manager[0]), (founder[0], editor[0])}

    def forged():
        fake = [founder[0], manager[1], []]
        secret, pkg = W.invite(fake, W.party(second), [0, v, sid], 3, True, 1, 10)
        with patch.object(R, "profile", lambda *_: None):  # The target helps.
            reply = W.accept(second, secret, pkg, 2)
        grant = W.confirm(b, fake, secret, pkg, reply, 3, first.used)
        result = enroll(b, first, owner, manager, second, grant=grant)
        return result.events[-1] == (founder[0], second[0])
    guard("grant-attribution", "inviter", forged)

    def hidden(enabled):
        missing = lambda a: None if a == two.roster[7] else get(a)
        if enabled:
            return not R.additions(missing, head, manager[0])
        # The last signed list alone names current members but hides the earlier edge.
        latest, signer = R.signed(missing, head.access, b"access", 11)
        return signer != W.party(manager)[1] and any(
            p[0] == W.record(W.party(third)) for p in latest[6])
    trial("grant-ancestry", "missing block", hidden)

    members = [p[:5] for p in head.roster[6]]
    keys = W.access(b, signing(manager), v, v, members, head)
    data, _ = R.signed(get, keys.digest, b"access", 11)

    def manager_list(copy):
        row = data.copy()
        row[5] = copy
        address = b.add(W.signed(signing(manager), b"access", row))
        access = W.Access(sid, address, keys.current, keys.history)
        roots = W.tops(b, access, snapshot.current, snapshot.past)
        raw = W.save(b, sid, address, signing(manager), roots, head)
        return R.advance(get, v, sid, raw, head)

    def no_owner():
        wrong = manager_list(b"")
        return not wrong.roster[5] and R.View(get, wrong, manager).keys[0] == keys.current
    guard("fixed-owner", "owner copy", no_owner)

    # A genuine manager can supply the wrong owner key without invalidating the signature.
    bad = W.wrap(W.party(owner)[2], b"section", v + data[4] + owner[0] + b"\x01", rnd(64))
    broken = manager_list(bad)
    assert R.View(get, broken, manager).keys[0] == keys.current
    broken_checks(b, owner, founder, manager, head, broken)

    iid = rnd(16)
    hidden_edit = one(b, head, manager, iid, b"removed")
    pending = one(b, head, editor, iid, b"keep")
    keep = [p for p in members if p[0] != manager[0]]
    named = [p for p in keep if p[0] != second[0]]
    cut = change(b, v, v, None, keep, head, actor=second)
    both = change(b, v, v, owner, named, head)
    assert R.additions(get, both, manager[0]) == edges
    assert R.View(get, cut, second).keys[0] and R.View(get, both, third).keys[0]
    refuses("no copy", R.View, get, both, second)
    print("PASS removal takes only the named identities; a second one stays until named")

    old = R.View(get, head, manager)
    retained = R.View(get, cut, editor)
    assert old.keys != retained.keys
    # Weak fixture drops the row but continues sealing the roots with the old keys.
    def removal(enabled):
        if enabled:
            return cut
        with patch.object(W, "rnd", side_effect=[rnd(32), *old.keys] +
                          [rnd(24) for _ in range(len(keep) + 3)]):
            return change(b, v, v, None, keep, head, actor=second)

    def reuse(enabled):
        live = removal(enabled)
        roots = R.tops(get, sid, live.access, live.body[4:6], old.keys)
        return roots == (snapshot.current, snapshot.past) and manager[0] not in {p[0] for p in live.roster[6]}
    trial("rotate-on-removal", "wrong lock", reuse)

    # Supply a valid encrypted edit but sign it with the removed person's key.
    real_edit = one(b, cut, editor, iid, b"late")
    late = W.save(b, sid, cut.access, signing(manager), real_edit.body[4:6], cut)
    def late_edit():
        accepted = R.advance(get, v, sid, late, cut)
        read = R.View(get, accepted, owner)
        return read.read(iid, read.entry(iid)[2][0])[1][3][0][4] == b"late"
    guard("late-writer", "writer removed or read only", late_edit)
    guard("draft-signer", "revoked draft",
          lambda: replay(b, cut, hidden_edit, editor, iid).revision > cut.revision)
    replayed = replay(b, cut, pending, editor, iid)
    new = R.View(get, replayed, editor)
    original = R.View(get, pending, editor).entry(iid)[2][0]
    fresh = new.entry(iid)[2][0]
    assert new.read(iid, fresh)[1][3][0][4] == b"keep"
    assert original[0] == fresh[0] and fresh[1] != original[1] and fresh[2] != original[2]
    assert replayed.body[2] == cut.digest and replayed.access == cut.access
    later = checkpoint(b, replayed, owner, founder)
    assert later.checks[founder[0]] == R.keep_from(later) == later.revision

    def expose(enabled):
        # Give the old reader the address and even a cached draft key.
        result = replayed if enabled else publish(
            b, retained, editor, {iid: {1: iid, 2: [original]}}, {})
        row = R.View(get, result, editor).entry(iid)
        pointer = row[2][0][2]
        data = dec(old.obj(3, [pointer[0], original[2][1]]))
        return data[3][0][4] == b"keep"
    trial("reseal-offline-item", "object tag", expose)

    def old_save_after_removal(enabled):
        live = removal(enabled)
        after = one(b, live, editor, iid, b"created later")
        editor_view = R.View(get, after, editor)
        assert editor_view.read(iid, editor_view.entry(iid)[2][0])[1][3][0][4] == b"created later"
        view = R.tops(get, sid, after.access, after.body[4:6], old.keys)
        picked = radix.lookup(view[0], iid, 1, lambda ptr: old.obj(1, ptr))
        return old.read(iid, picked[2][0])[1][3][0][4] == b"created later"
    trial("post-removal-save", "wrong lock", old_save_after_removal)

    # An older genuine list changes the role but still has the same signatory and people.
    elevated = change(b, v, v, owner, [p[:3]+[3, True] for p in keep], cut)
    lowered = change(b, v, v, owner, keep, elevated)
    rollback = W.save(b, sid, elevated.access, signing(owner), elevated.body[4:6], lowered)
    def restore_old_list():
        accepted = R.advance(get, v, sid, rollback, lowered)
        return bool(R.View(get, accepted, third).keys[1]) and accepted.roster == elevated.roster
    guard("list-order", "old list", restore_old_list)
    prior = (cut.revision, cut.digest)
    guard("save-hash", "does not match last seen", lambda: R.trace(
        get, v, sid, both.digest, prior).digest == both.digest)


    # Re-seal valid content for this section under an alternate first list.
    second_root = W.access(b, signing(owner), v, v)
    alternate = W.Access(sid, second_root.digest, second_root.current, second_root.history)
    roots = W.tops(b, alternate, snapshot.current, snapshot.past)
    alien = W.save(b, sid, alternate.digest, signing(owner), roots)
    def alternate_origin():
        accepted = R.advance(get, v, sid, alien)
        return accepted.access != sid and R.View(get, accepted, owner).inspect() == 1
    guard("first-list-id", "second first list", alternate_origin)

    def restore_grants():
        # A stale roster would let the old recipient decrypt the restored state.
        old_list = restore(cut, members)
        return bool(R.View(get, old_list, manager).keys[0])
    original = snapshot.entry(marker)[2][0]
    def restore(current, people=None, actor=None):
        saved = R.View(get, R.older(get, current, current.checks[founder[0]]), owner)
        summary, details = saved.read(marker, original)
        value = W.version(b, sid, marker, 2, summary, details)
        entry = {1: marker, 2: [value]}
        past = history(marker, [original], limit=current.roster[10])
        copied = W.trees(b, sid, None, None, {marker: entry}, {marker: past}, None)
        rows = people or [p[:5] for p in current.roster[6]]
        return change(b, v, v, owner, rows, current, actor, contents=copied, source=source)

    guard("restore-members", "restore grants", restore_grants)

    restored = restore(cut)
    replacement = R.View(get, restored, owner).entry(marker)[2][0]
    reopened = R.View(get, restored, owner)
    assert restored.body[2] == cut.digest and reopened.keys != retained.keys
    assert replacement[1][1] != original[1][1] and replacement[2][1] != original[2][1]
    assert reopened.read(marker, replacement)[1][3][0][4] == b"checked"
    # A failed copy does not prevent recovering the checked data with today's grants.
    repaired = restore(broken)
    assert checkpoint(b, repaired, owner, founder).last > repaired.revision
    # The same save may also leave out the manager who made the bad copy.
    both_done = change(b, v, v, owner, [p[:5] for p in broken.roster[6] if p[0] != manager[0]],
                       broken, contents=(R.View(get, repaired, owner).current,
                                         R.View(get, repaired, owner).past), source=source)
    refuses("no copy", R.View, get, both_done, manager)
    print("PASS an owner with a bad copy goes back and removes its author in one save")
    refuses("no copy", R.View, get, restored, manager)
    guard("restore-owner", "owner restore", lambda: bool(restore(head, members, manager)))


def broken_checks(b, owner, founder, manager, head, broken):
    get, sid = b.blocks.get, head.sid
    iid, fid = rnd(16), rnd(16)

    def review(bad, path, enabled):
        if enabled:
            result = checkpoint(b, bad, owner, founder)
        else:
            # Incomplete reviews sign without checking the next layer.
            if path != "section":
                view = R.View(get, bad, owner)
                entry = view.entry(iid)
                if path == "file":
                    view.read(iid, entry[2][0])
            result = certify(b, bad, founder)
        return R.keep_from(result) == result.revision > bad.revision

    trial("section-key", "wrong lock", lambda on: review(broken, "section", on))
    view = R.View(get, head, manager)
    for path in ("item", "file"):
        pointer = W.attachment(b, sid, fid, b"contents")
        if path == "file":
            pointer[1] = rnd(32)
        version = W.version(b, sid, iid, 1, {3: 5}, {4: [[fid, "fixture", pointer]]})
        if path == "item":
            version[2][1] = rnd(32)
        bad = publish(b, view, manager, {iid: {1: iid, 2: [version]}}, {})
        trial(path + "-key", "object tag", lambda on: review(bad, path, on))
        # A later clean save cannot hide this intermediate damaged version.
        # Further edits push it past the history limit.
        clean = bad
        for step in range(bad.roster[10] + 1):
            clean = one(b, clean, manager, iid, b"clean")
        assert R.View(get, clean, owner).inspect() == 2
        if path == "file":
            lost = R.audit(get, clean, owner, R.check_from(clean, founder[0]))["lost"]
            assert [where[0] for where, _ in lost] == [iid]
            guard("check-interval", "loss not shown", lambda: R.keep_from(
                checkpoint(b, clean, owner, founder, shown=None)) > clean.revision)
    assert R.View(get, head, owner).inspect() == 1


def owner_cases():
    first, second, third = W.new_ring(), W.new_ring(), W.new_ring()
    b, entity, vault, control = organization(first)
    get, sid = b.blocks.get, control.sid
    current = vault
    parties = [first]
    for incoming in (second, third):
        scope = [2, vault, sid]
        z, pkg = W.invite(first, W.party(incoming), scope, 3, True, 1, 10)
        proof = W.accept(incoming, z, pkg, 2)
        grant = W.confirm(b, first, z, pkg, proof, 3, control.used)
        parties.append(incoming)
        current = W.owner(b, entity, True, current, signing(entity), parties, 1, [first], grant)
    # Both additions before the first section names either. The report still lists both.
    control = change(b, vault, current, entity, list(map(W.member, parties)), control, control=True)
    assert R.additions(get, control, first[0]) == ((first[0], second[0]), (first[0], third[0]))

    # An entity key alone is not an individual owner's vote.
    def takeover(prior, voters):
        hostile = W.new_ring(entity)
        new = W.owner(b, hostile, True, prior, signing(entity), [second], 1, voters)
        return R.owner(get, vault, new)[0][6] == [W.party(second)]

    guard("owner-one", "more owners must sign", lambda: takeover(current, []))
    assert takeover(current, [second])
    print("one-valid-owner-at-one allowed expected")
    weak = W.owner(b, entity, True, current, signing(entity), parties, 2, [first])
    guard("raise-count", "more owners must sign", lambda: R.owner(get, vault, weak)[0][7] == 2)
    rule = W.owner(b, entity, True, current, signing(entity), parties, 2, [first, second])
    control = change(b, vault, rule, entity, list(map(W.member, parties)), control, control=True)
    guard("owner-two", "more owners must sign", lambda: takeover(rule, [second]))
    guard("lower-count", "more owners must sign", lambda: R.owner(get, vault, W.owner(
        b, entity, True, rule, signing(entity), parties, 1, [second]))[0][7] == 1)
    changed = W.new_ring(entity)
    new = W.owner(b, changed, True, rule, signing(entity), [first, third], 2, [first, third])
    old_view = R.View(get, control, first)
    renewed = change(b, vault, new, changed, [W.member(first), W.member(third)], control,
                     contents=(old_view.current, old_view.past), control=True)
    refuses("no copy", R.View, get, renewed, second)
    verified = R.trace(get, vault, sid, renewed.digest, (control.revision, control.digest))
    for ring in (first, third):
        assert R.organization_keys(get, verified.owner, ring) == changed


def move_cases():
    b, who, vault = new_vault()
    src = change(b, vault, vault, who)
    dst = change(b, vault, vault, who)
    get, old_id, new_id, fid = b.blocks.get, rnd(16), rnd(16), rnd(16)
    attachment = W.attachment(b, src.sid, fid, b"sample")
    old = W.version(b, src.sid, old_id, 1, {3: 5}, {4: [[fid, "file", attachment]]})
    source = publish(b, R.View(get, src, who), who, {old_id: {1: old_id, 2: [old]}}, {})
    view = R.View(get, source, who)

    def build_move(fresh):
        summary, details = view.read(old_id, old)
        file = details[4][0]
        file[2] = W.attachment(b, dst.sid, fid, view.file(fid, file[2]))
        if fresh:
            value = W.version(b, dst.sid, new_id, 1, summary, details)
        else:
            # Re-encode for the correct destination but incorrectly reuse both object keys.
            with patch.object(W, "rnd", side_effect=[rnd(16), old[1][1], rnd(24), old[2][1], rnd(24)]):
                value = W.version(b, dst.sid, new_id, 1, summary, details)
        dest = publish(b, R.View(get, dst, who), who, {new_id: {1: new_id, 2: [value]}}, {})
        opened = R.View(get, dest, who)
        assert opened.inspect() == 1 and attachment[1] != file[2][1]
        erased = one(b, source, who, old_id, None)
        assert R.View(get, erased, who).entry(old_id)[2][0][1] is None
        return erased, dest, value

    def move(fresh):
        _, dest, value = build_move(fresh)
        opened = R.View(get, dest, who)
        return dec(opened.obj(3, [value[2][0], old[2][1]]))[1] == new_id

    trial("move-fresh-key", "object tag", move)
    erased, dest, _ = build_move(True)
    left, right = b"S" + src.sid, b"S" + dst.sid
    original = {left: source.digest, right: dst.digest}
    changes = {left: (source.digest, erased.digest), right: (dst.digest, dest.digest)}

    def interrupted(atomic):
        def fail():
            raise OSError("simulated failure before commit")

        with TemporaryDirectory(dir=Path(__file__).resolve().parent) as folder:
            path = Path(folder) / "move.vault"
            with closing(W.create(path)) as db:
                W.commit(db, b, {k: (None, h) for k, h in original.items()}, lambda: None)
                if not atomic:
                    W.commit(db, W.Batch(), {right: changes[right]}, lambda: None)
                try:
                    W.commit(db, W.Batch(), changes if atomic else {left: changes[left]}, fail)
                except OSError as exc:
                    assert str(exc) == "simulated failure before commit"
                else:
                    raise AssertionError("interruption did not run")
            with closing(sqlite3.connect(path)) as db:
                stored = dict(db.execute("SELECT name,value FROM head"))
                assert stored[left] == source.digest
                if stored == original:
                    raise R.Refused("partial move rejected")
                return stored[right] == dest.digest
    trial("file-transaction", "partial move rejected", interrupted)


def attacks():
    print("switch on off")
    invitation_cases()
    member_cases()
    owner_cases()
    move_cases()
    rules.run()
    sync.run()
    company.run()
    hostile.run()


def factors():
    ring = W.new_ring()
    lengths = set()
    values = ["e\u0301", b"file\x00bytes", rnd(20)]
    for mask in range(1, 8):
        password, file, answer = choices = [
            val if mask & (1 << i) else None for i, val in enumerate(values)]
        challenge = rnd(32)
        box = W.password_box(ring, password, file=file, answer=answer, challenge=challenge)
        header = dec(box[8:8 + int.from_bytes(box[4:8], "big")])
        assert header[:3] == [1, 3, 65536] and header[-1] == challenge and len(header) == 5
        lengths.add(len(box))
        assert R.password_box(box, "é" if password else None, file, answer) == ring
        for i, value in enumerate(choices):
            wrong = choices.copy()
            wrong[i] = None if value is not None else values[i]
            refuses("wrong lock" if any(wrong) else "factor", R.password_box, box, *wrong)
    assert len(lengths) == 1
    print("PASS seven factor sets, 21 omissions or additions, uniform box size")


def person_checks(directory):
    b, ring, vault = new_vault()
    get = b.blocks.get
    root = change(b, vault, vault, ring)
    home = [vault, root.sid]
    root = one(b, root, ring, rnd(16), b"fixture")
    code, device = rnd(32), rnd(32)
    recipient = R.code_public(code)
    password = "synthetic password"
    portable = W.password_box(ring, password)
    devices = [(xw_pair(device)[0], portable)]
    first = W.profile(b, ring, recipient, [], home)
    new_device = [ring[0], [device, rnd(32)], []]
    scope = [1, *home]
    secret, package = W.invite(ring, W.party(new_device), scope, 0, False, 1, 10)
    proof = W.accept(new_device, secret, package, 2)
    approved = W.confirm(b, ring, secret, package, proof, 3, set())
    card = W.profile(b, ring, recipient, devices, home, first, receipt=approved)
    current = R.profile(get, card)
    packet = R.block(get, current[7][0][1])
    assert R.unwrap(device, b"device", ring[0], packet) == portable

    def bad_device(token, when, seed):
        answer = W.accept(new_device, token, package, 2)
        addr = W.confirm(b, ring, secret, package, answer, when, set())
        delivery = [(xw_pair(seed)[0], portable)]
        record = W.profile(b, ring, recipient, delivery, home, first, receipt=addr)
        target = R.profile(get, record)[7][0][1]
        return R.unwrap(seed, b"device", ring[0], R.block(get, target)) == portable
    refuses("confirming after expiry", bad_device, secret, 10, device)
    guard("device-secret", "offer without this secret",
          lambda: bool(W.accept(new_device, rnd(32), package, 2)))
    guard("device-binding", "device grant", lambda: bad_device(secret, 3, rnd(32)))
    # A personal predecessor remains a source of spent proof keys after device removal.
    later = W.new_ring(ring)
    dropped = W.profile(b, later, recipient, [], home, card, signing(ring))
    with patch.object(W, "rnd", side_effect=[secret, rnd(32), rnd(24)]):
        _, repeat = W.invite(later, W.party(new_device), [1, *home], 0, False, 5, 12)
    replayed = W.accept(new_device, secret, repeat, 6)
    duplicate = W.confirm(b, later, secret, repeat, replayed, 7, set())
    repeated = W.profile(b, later, recipient, devices, home, dropped, receipt=duplicate)
    guard("device-one-use", "device invitation used", lambda: R.profile(get, repeated)[7][0][0] == devices[0][0])
    refuses("unlock box", R.password_box, packet, password)
    assert R.recover(get, card, ring[0][:16], code) == ring
    refuses("different person", R.recover, get, card, rnd(16), code)
    refuses("incorrect or replaced code", R.recover, get, card, ring[0][:16], rnd(32))
    forged = W.wrap(recipient[0], b"recovery", ring[0], W.pad(enc(W.new_ring(ring))))
    substituted = lambda address: forged if address == current[5] else get(address)
    assert R.profile(substituted, card) == current  # Damage there closes only the code's way in.
    refuses("different person", R.recover, substituted, card, rnd(16), code)
    refuses("incorrect or replaced code", R.recover, substituted, card, ring[0][:16], rnd(32))
    refuses("damaged block", R.recover, substituted, card, ring[0][:16], code)

    bad = current.copy()
    bad[1], bad[5], bad[9] = card, b.add(forged), None
    wrong = b.add(W.signed(signing(ring), b"person", bad))
    def false_box(enabled):
        if enabled:
            return R.recover(get, wrong, ring[0][:16], code) != ring
        # The signature and ID alone do not prove the recovered keys.
        record = R.profile(get, wrong)
        alternative = dec(R.unpad(R.unwrap(R.code_secrets(code)[0], b"recovery", ring[0], get(record[5]))))
        return alternative[0] == record[0] and alternative[1] != ring[1]
    trial("recovery-binding", "keyring commitment", false_box)
    # Follow the signed predecessor without using the untrusted box's contents.
    archived = R.signed(get, wrong, b"person", 10)[0][1]
    retained = R.recover(get, archived, ring[0][:16], code)
    assert R.View(get, root, retained).inspect() == 1
    print("PASS false recovery box refused; an older copy of the file still opens with the code")
    print("PASS device envelope requires its device key")

    renewed = W.new_ring(ring)
    box = W.password_box(renewed, "new synthetic password")
    next_card = W.profile(b, renewed, recipient, [(xw_pair(device)[0], box)], home, card, signing(ring))
    recovered = R.recover(get, next_card, ring[0][:16], code)
    assert recovered == renewed and R.View(get, root, recovered).inspect() == 1
    new_owner = W.owner(b, renewed, False, vault, signing(ring))
    new_home = change(b, vault, new_owner, recovered, [], root)
    assert R.View(get, new_home, renewed[:2] + [[]]).inspect() == 1
    refuses("no matching keys", R.View, get, new_home, ring)
    print("PASS password change kept keys until home moved, then old pair was unnecessary")

    root = checkpoint(b, root, ring)
    work = directory / "local.vault"
    backup = directory / "portable.vault"
    name = b"S" + root.sid
    with closing(W.create(work)) as db:
        W.commit(db, b, {name: (None, root.digest), b"P": (None, card),
                         b"U": (None, packet)}, lambda: None)
        with closing(sqlite3.connect(backup)) as cp:
            db.backup(cp)
            cp.execute("UPDATE head SET value=? WHERE name=?", (portable, b"U"))
            cp.commit()
    with closing(sqlite3.connect(backup, isolation_level=None)) as cp:
        lookup = R.sql_store(cp)
        heads = dict(cp.execute("SELECT name,value FROM head"))
        record = R.profile(lookup, heads[b"P"])
        restored = R.check_ring(record, R.password_box(heads[b"U"], password))
        vault_id, sid = record[8]
        latest = R.trace(lookup, vault_id, sid, heads[b"S" + sid], R.FIRST)
        assert R.View(lookup, latest, restored).inspect() == 1
        newer = one(b, root, ring, rnd(16), b"newer")
        pin = (newer.revision, newer.digest)

        def open_earlier(point):
            heads = dict(cp.execute("SELECT name,value FROM head"))
            card = R.profile(lookup, heads[b"P"])
            unlock = R.check_ring(card, R.password_box(heads[b"U"], password))
            snapshot = R.trace(lookup, vault_id, sid, heads[b"S" + sid], point)
            return R.View(lookup, snapshot, unlock).inspect() == 1

        guard("remembered-save", "older than last seen", lambda: open_earlier(pin))
        guard("explicit-first-use", "save point needed", lambda: open_earlier(None))
        assert open_earlier(R.FIRST)
        print("explicit-first-use-without-pin opens expected")
        refuses("wrong lock", R.password_box, heads[b"U"], "incorrect")
        upgraded = W.password_box(restored, password, 4)
        W.commit(cp, W.Batch(), {b"U": (portable, upgraded)},
                 lambda: R.check_ring(record, R.password_box(upgraded, password)))
        refuses("changed", W.commit, cp, W.Batch(), {b"U": (portable, portable)}, lambda: None)
    print("PASS portable backup opens from password alone and cost upgrade reopens")


def offline_checks():
    b, owner, vault = new_vault()
    get = b.blocks.get
    base = change(b, vault, vault, owner)
    iid = rnd(16)
    start = one(b, base, owner, iid, b"first")
    edits = [one(b, start, owner, iid, value) for value in (b"A", b"B", None)]
    reader = W.new_ring()
    side = enroll(b, start, owner, owner, reader, 1, False)
    live = replay(b, side, edits[0], owner, iid)
    assert live.body[2] == side.digest and live.access == side.access
    assert R.trace(get, vault, start.sid, live.digest, R.FIRST).digest == live.digest
    view = R.View(get, live, reader)
    assert view.read(iid, view.entry(iid)[2][0])[1][3][0][4] == b"A"
    refuses("history locked", view.history, iid)
    old = R.View(get, edits[0], owner).entry(iid)[2][0]
    new = view.entry(iid)[2][0]
    assert old[0] == new[0] and old[1] != new[1]
    print("PASS offline edit replayed after key change with fresh keys and one parent")

    def opened(head):
        view = R.View(get, head, owner)
        return view.entry(iid), view.history(iid)

    def canonical(head):
        v = R.View(get, head, owner)
        entry, past = opened(head)
        def body(x):
            return [x[0], v.logical(iid, x) if x[1] else None]
        return enc([[body(x) for x in row[2]] for row in (entry, past)] + [past[3]])

    results = set()
    for order in permutations(edits):
        head = side
        for branch in order:
            head = replay(b, head, branch, owner, iid)
        results.add(canonical(head))
    assert len(results) == 1
    tips = opened(head)[0][2]
    assert len(tips) == 3 and sum(v[1] is None for v in tips) == 1
    resolved = one(b, head, owner, iid, b"chosen")
    joined = replay(b, resolved, head, owner, iid)
    assert canonical(joined) == canonical(resolved)
    print("PASS all 6 orders agree; 2 edits and deletion kept; resolution survives")

    branches = [opened(one(b, h, owner, iid, b"next")) for h in edits]
    def join(a, b):
        return merge(a, b, lambda version: view.logical(iid, version), limit=1)
    limited = set()
    for a, b2, c in permutations(branches):
        limited.add(enc(join(join(a, b2), c)))
        limited.add(enc(join(a, join(b2, c))))
    assert len(limited) == 1
    kept, past = dec(limited.pop())
    assert len(kept[2]) == 3 and len(past[2]) == 1 and len(past[3]) == 3
    false = W.version(b, start.sid, iid, None, {3: 1}, {5: "different"}, old[0])
    refuses("different content for one version", join, opened(edits[0]),
            ({1: iid, 2: [false]}, opened(edits[0])[1]))
    print("PASS pruning agreed in all 12 joins; unequal data for one ID refused")

    current, past = opened(joined)
    smaller = change(b, vault, vault, owner, [p[:5] for p in joined.roster[6]], joined, limit=1)
    pruned = history(iid, past[2], limit=1)
    trimmed = publish(b, R.View(get, smaller, owner), owner, {}, {iid: pruned})
    revisited = replay(b, trimmed, start, owner, iid)
    assert canonical(revisited) == canonical(trimmed)
    assert opened(start)[0][2][0][0] in opened(revisited)[1][3]
    # More than a thousand edits remain possible. Exercise a second erase page.
    e, h = opened(revisited)
    for step in range(4, 1033):
        e, h = replace(e, h, [u64(step)+rnd(16), None, None], limit=1)
    chosen = opened(revisited)[0][2][0]  # Current until this save, so it stays once more.
    h = history(iid, h[2] + [chosen], set(h[3]) - {chosen[0]}, 1, [chosen[0]])
    filled = publish(b, R.View(get, revisited, owner), owner, {iid: e}, {iid: h})
    assert len(h[3]) > 1024 and opened(filled) == (e, h)
    print("PASS erased version stays erased after stale merge and history overflow")


def primitives():
    seed = bytes(range(32))
    public, secret = xw_pair(seed)
    ct, key = xw_enc(public, bytes(range(64)))
    assert key == xw_dec(ct, secret)
    assert H(public).hex() == "c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b"
    assert H(ct).hex() == "351ec305905fa2cd88554c7e1d6a61b8f3c6fdbfdc5ac27568a4c9499e137124"
    assert H(key).hex() == "2346ac22902583e940637aae3e669a9f754a63fe7cf2c2b39c1c52c21f94de28"
    for wire in (b"\x18\x17", b"\x9f\xff", b"\x01\x00", b"\x81"*17+b"\x00",
                 b"\x61\xff", b"\xa2\x01\x02\x01\x03", b"\x20"):
        try:
            dec(wire)
        except Bad:
            continue
        raise AssertionError("invalid CBOR")
    suite = unittest.defaultTestLoader.loadTestsFromModule(radix_test)
    result = unittest.TestResult()
    suite.run(result)
    assert result.wasSuccessful(), (result.errors, result.failures)
    print("PASS X-Wing fixture, CBOR and", result.testsRun, "tree checks")



def item_id(i):
    return H(u64(i))[:16]


def rows(b, sid, ids):
    current, past = {}, {}
    for iid in ids:
        current[iid] = {1: iid, 2: [login(b, sid, iid, 2)]}
        past[iid] = history(iid, [login(b, sid, iid, 1, b"previous")])
    return current, past


def page_hashes(path):
    with path.open("rb") as f:
        return [H(page) for page in iter(lambda: f.read(4096), b"")]


def measure(directory, n):
    # Construct both generations of each login from real protected objects.
    b, owner, vault = new_vault()
    keys = W.access(b, signing(owner), vault, vault)
    sid = keys.sid
    current, past = rows(b, sid, map(item_id, range(n)))
    edges = W.trees(b, sid, None, None, current, past, None)
    roots = W.tops(b, keys, *edges)
    seed = signing(owner)
    password = "example only"
    portable = W.password_box(owner, password)
    profile = W.profile(b, owner, R.code_public(rnd(32)), [], [vault, sid])
    initial = W.save(b, sid, keys.digest, seed, roots)
    first = R.advance(b.blocks.get, vault, sid, initial)
    R.audit(b.blocks.get, first, owner)
    name, path = b"S" + sid, directory / (str(n) + ".vault")
    with closing(W.create(path)) as db:
        def check():
            source = R.sql_store(db)
            head = R.trace(source, vault, sid, initial, R.FIRST)
            assert R.View(source, head, owner).current[0] == n
        W.commit(db, b, {name: (None, initial), b"P": (None, profile),
                         b"U": (None, portable)}, check)
    del b, current, past
    before = page_hashes(path)
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("PRAGMA synchronous=EXTRA")
        db.execute("PRAGMA fullfsync=ON")
        db.execute("PRAGMA secure_delete=ON")
        get = R.sql_store(db)
        heads = dict(db.execute("SELECT name,value FROM head"))
        record = R.profile(get, heads[b"P"])
        assert record[8] == [vault, sid]
        owner = R.check_ring(record, R.password_box(heads[b"U"], password))
        head = R.trace(get, vault, sid, heads[name], (1, initial))
        view = R.View(get, head, owner)
        iid = item_id(0)
        delta = W.Batch()
        combined = lambda h: delta.blocks[h] if h in delta.blocks else get(h)
        new = login(delta, sid, iid, 3, b"changed")
        e, h = replace(view.entry(iid), view.history(iid), new)
        edges = W.trees(delta, sid, view.current, view.past, {iid: e}, {iid: h}, view.obj)
        signed = W.save(delta, sid, keys.digest, signing(owner), W.tops(delta, keys, *edges), head)
        result = R.advance(combined, vault, sid, signed, head)

        def verify():
            updated = R.View(get, R.advance(get, vault, sid, signed, head), owner)
            assert updated.entry(iid) == e and updated.history(iid) == h
            for v in e[2] + h[2]:
                updated.read(iid, v)
        W.commit(db, delta, {name: (initial, signed)}, verify)
        if n == 100:
            live = R.View(get, result, owner)
            node = dec(live.obj(1, live.current[1]))
            child = node[4][H(iid)[0] >> 4]
            damaged = child[1][0]
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE block SET data=? WHERE hash=?", (b"damaged", damaged))
            faults = []
            def bad(depth, prefix, exc):
                faults.append((depth, prefix, str(exc)))
            good = dict(radix.walk(live.current, 1, lambda ptr: live.obj(1, ptr), bad))
            assert faults == [(1, bytes([H(iid)[0] & 240]), "damaged block")]
            assert len(good) == n - child[0] and iid not in good
            survivor = next(iter(good))
            live.read(survivor, good[survivor][2][0])
            def accept_damaged(enabled):
                if enabled:
                    live.entry(iid)
                return R.trace(get, vault, sid, signed, (1, initial)).digest == signed
            trial("list-path", "damaged block", accept_damaged)
            db.execute("ROLLBACK")
            verify()
            print("PASS damaged list part located by prefix; sibling item opens")
    # Compare images only while both handles are closed.
    after = page_hashes(path)
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        get = R.sql_store(db)
        assert db.execute("SELECT value FROM head WHERE name=?", (name,)).fetchone() == (signed,)
        verify()
    changed = max(len(before), len(after)) - sum(a == b for a, b in zip(before, after))
    return len(delta.blocks), sum(map(len, delta.blocks.values())), changed * 4096


def main():
    start = time.monotonic()
    primitives()
    attacks()
    offline_checks()
    factors()
    with TemporaryDirectory(dir=Path(__file__).resolve().parent) as folder:
        path = Path(folder)
        person_checks(path)
        stage1.run(path)
        sync.two_bookmarks(path)
        open_examples.main()
        make_examples.make(path / "examples")
        for made in sorted((path / "examples").glob("*.vault")):
            with closing(sqlite3.connect(made)) as a, \
                    closing(sqlite3.connect(make_examples.FOLDER / made.name)) as c:
                for table in ("block", "head"):
                    query = "SELECT * FROM " + table + " ORDER BY 1"
                    assert a.execute(query).fetchall() == c.execute(query).fetchall(), made.name
        print("PASS the script makes the same example blocks again")
        large = [100000] if "--large" in sys.argv else []
        print("items new_blocks new_block_bytes changed_SQLite_page_bytes")
        for n in [100, 1000, 10000] + large:
            print(n, *measure(path, n), flush=True)
    print("elapsed %.2f s, one process" % (time.monotonic() - start))


if __name__ == "__main__":
    main()
