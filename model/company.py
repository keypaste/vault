"""Stages 3 and 4: sharing and one organization, from its first owner on. Only invented data."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cbor import dec, enc
from prim import rnd
import private as P
import reader as R
import writer as W
from fixtures import (change, checkpoint, enroll, guard, harm, organization, one,
                      publish, refuses, replay, signing)
from rules import raw_save, rows, team, two_owners, values
from service import Service
from sync import copied as copy_of


class Person:
    """An identity with its own home, accepted by the service. An app has one too."""
    def __init__(self, office):
        self.office, self.ring, self.code = office, W.new_ring(), rnd(32)
        b = office.b
        self.vault = self.record = W.owner(b, self.ring)
        self.home = change(b, self.vault, self.vault, self.ring)
        self.card = W.profile(b, self.ring, R.code_public(self.code), [],
                              [self.vault, self.home.sid])
        office.send(self.home, self.ring, card=self.card)

    def successor(self, old):
        """New keys, signed by the old ones. Nothing is sent."""
        b, new = self.office.b, W.new_ring(old)
        card = W.profile(b, new, R.code_public(self.code), [], [self.vault, self.home.sid],
                         self.card, signing(old))
        record = W.owner(b, new, False, self.record, signing(old))
        return new, card, record, change(b, self.vault, record, new, [], self.home, receipt=card)

    def change_keys(self, old=None):
        self.ring, self.card, self.record, self.home = self.successor(old or self.ring)
        self.office.send(self.home, self.ring)


class Office:
    """One store of blocks for everyone, and one service. Keys stay with each person."""
    def __init__(self):
        self.b, self.service = W.Batch(), Service()

    @property
    def get(self):
        return self.b.blocks.get

    def send(self, head, opener, signer=None, dropped=(), service=None, card=None, others=None):
        """Upload one save. opener is the keyring that opens it, signer the one that signed it."""
        service = service or self.service
        view = R.View(self.get, head, opener)
        view.inspect()
        needed = R.records(self.get, head) | view.seen
        lists = W.block_lists(head.sid, head.digest, signing(signer or opener),
                              needed - service.needs.get(head.sid, set()), dropped)
        service.send(head.roster[0], head.sid, head.digest, self.b.blocks, lists, card,
                     {s: h.digest for s, h in service.heads.items()} if others is None else others)
        return head

    def check(self, head, opener, owner):
        """An owner checks. Then the service deletes what nobody needs."""
        done = checkpoint(self.b, head, owner if head.roster[8] else opener, owner)
        before = R.reachable(self.get, done, opener, R.keep_from(head))
        after = R.reachable(self.get, done, opener, R.keep_from(done))
        return self.send(done, opener, owner, before - after)

    def newest(self, head):
        return self.service.heads[head.sid]


def opened(get, head, ring, iid):
    """The values that this keyring reads, or an empty list if it opens nothing."""
    try:
        return values(get, head, ring, iid)
    except R.Refused as error:
        assert str(error) in ("no copy", "no matching keys", "missing block"), error
        return []


def false_copy():
    """A manager gives one member a false copy. The owner's check cannot see it."""
    b, owner, v, head, (manager, member) = team(3, 2)
    get, iid, real = b.blocks.get, rnd(16), W.wrap
    head = one(b, head, owner, iid, b"before")

    def wrong(public, label, context, plain):
        return real(public, label, context, rnd(64) if public == W.party(member)[2] else plain)
    with patch.object(W, "wrap", wrong):
        bad = change(b, v, v, None, rows(head), head, actor=manager)
    checkpoint(b, bad, owner)
    refuses("wrong lock", R.take, get, head, bad.digest, v, member)
    # The list is signed, so the member sees who made it. Any manager or owner writes a good one.
    assert R.signed(get, bad.access, b"access", 11)[1] == W.party(manager)[1]
    good = one(b, change(b, v, v, owner, rows(bad), bad), owner, iid, b"after")

    def locked_out(enabled):
        with patch.object(R, "opens", R.opens if enabled else lambda *_: True):
            try:
                taken = R.take(get, head, good.digest, v, member)
                return values(get, taken, member, iid) != [b"after"]
            except R.Refused as error:
                return str(error) == "wrong lock"
    harm("false-copy-repaired", locked_out)
    # An editor blocks the section with one bad save. After the owner goes back, all continue.
    b, owner, v, head, (editor, member) = team(2, 2)
    head, get = one(b, head, owner, iid, b"good"), b.blocks.get
    spoiled = R.advance(get, v, head.sid, raw_save(b, head, editor, None, None), head)
    refuses("item disappeared", R.take, get, head, spoiled.digest, v, member)
    back = change(b, v, v, owner, rows(spoiled, editor), spoiled, source=head.digest,
                  contents=P.copied(b, head, owner, spoiled))

    def still_blocked(enabled):
        """Without the rule, a member also compares the save that the owner undid."""
        real, plain = R.base_of, lambda h, line: (line[h.body[2]], False)
        with patch.object(R, "base_of", real if enabled else plain):
            try:
                taken = R.take(get, head, back.digest, v, member)
                return values(get, taken, member, iid) != [b"good"]
            except R.Refused:
                return True
    harm("undone-save-skipped", still_blocked)
    print("PASS a false copy names its author; the next good list lets the member continue")


def list_size():
    b, owner, v, head, _ = team()
    people = [W.member(W.new_ring(), 2) for _ in range(256)]
    keys = W.access(b, signing(owner), v, v, people, head)
    size = len(b.blocks[keys.digest])
    assert size < 32768
    print("PASS a list with 256 members has", size, "bytes; each member loads its own copy")


def linked_files():
    """One touch for both files shares a challenge. A person can choose separate ones."""
    private, work, answers = W.new_ring(), W.new_ring(), {}

    def key(challenge):
        return answers.setdefault(challenge, rnd(20))

    def asked(raw):
        """Anyone with the file reads its challenge."""
        return dec(R.box_header(raw)[0])[4]

    def linked(separate):
        answers.clear()
        first = rnd(32)
        second = rnd(32) if separate else first
        files = [W.password_box(ring, "same", answer=key(c), challenge=c)
                 for ring, c in ((private, first), (work, second))]
        for ring, raw in zip((private, work), files):
            found = asked(raw)
            assert R.password_box(raw, "same", answer=key(found)) == ring
        assert len(answers) == (2 if separate else 1)  # The cost is one more touch.
        return asked(files[0]) == asked(files[1])
    harm("separate-challenges", linked)


def organization_keys():
    """The keys do not depend on the content of the first section."""
    first, second = W.new_ring(), W.new_ring()
    b, entity, v, control, both = two_owners(first, second)
    get, iid = b.blocks.get, rnd(16)
    section = one(b, change(b, v, both, entity), entity, iid, b"kept", first)
    for revision in range(1, control.revision + 1):
        for address in R.older(get, control, revision).body[4:6]:
            b.blocks[address] = b"\0"
    refuses("damaged block", R.View, get, control, first)
    # Another owner's copy is damaged as well. One good copy is enough.
    b.blocks[control.owner[9][[p[0] for p in control.owner[6]].index(second[0])][1]] = b"\0"
    refuses("damaged block", R.organization_keys, get, control.owner, second)
    keys = R.organization_keys(get, control.owner, first)
    people = list(map(W.member, (first, second)))
    empty = change(b, v, both, keys, people, control, contents=(None, None), control=True,
                   source=control.digest)
    fresh = W.new_ring(keys)
    record = W.owner(b, fresh, True, both, signing(keys), [first, second], 1, [first])
    renewed = change(b, v, record, fresh, people, empty, control=True)
    section = change(b, v, record, fresh, [], section)
    assert opened(get, section, R.organization_keys(get, renewed.owner, second), iid) == [b"kept"]

    # An owner gives another one a false copy. That owner does not sign a check over it.
    real = W.wrap

    def wrong(public, label, context, plain):
        other = label == b"organization" and public == W.party(second)[2]
        return real(public, label, context, W.pad(enc(W.new_ring(fresh))) if other else plain)
    with patch.object(W, "wrap", wrong):
        bad = W.owner(b, fresh, True, record, signing(fresh), [first, second], 1, [first])
    after = change(b, v, bad, fresh, people, renewed, control=True)
    checkpoint(b, after, first)
    guard("organization-keys-match", "organization keys", lambda: R.keep_from(
        checkpoint(b, checkpoint(b, after, first), second)) > after.revision)
    print("PASS the first section is lost; one owner's copy of the keys renews every section")


def false_bookmark():
    """One owner can write anything in the first section. It closes nothing for another owner."""
    with TemporaryDirectory() as folder:
        v, _ = P.create(Path(folder) / "owner.vault", password="invented password")
        with v:
            b, me, entity = v.batch(), v.opened.ring, W.new_ring()
            vault = W.owner(b, entity, True, owners=[me], voters=[me])
            control = change(b, vault, vault, entity, [W.member(me)], control=True)
            section = change(b, vault, vault, entity)

            def listed(target, saved, revision, where):
                body = {1: vault, 2: target.sid, 3: revision, 4: saved}
                return v.edit(b, where.sid, {R.bookmark_id(target.sid): ({3: 13}, {8: body})}, where)
            home = listed(control, control.digest, 1, v.opened.sections[v.home])
            control = listed(section, rnd(32), 10**6, control)
            heads = {b"O" + vault: vault, **{b"S" + h.sid: h.digest for h in (home, control, section)}}
            v.commit(b, heads)

            def closed(enabled):
                faults = dict(v.opened.faults)
                found = v.opened.warnings[section.sid]
                assert found == ["bookmark does not match"]
                if not enabled:  # The rule before: each bookmark is a lower bound.
                    faults[section.sid] = "older than last seen"
                return section.sid in faults
            harm("false-bookmark-only-warns", closed)
    print("PASS a false bookmark of another owner closes no section")


def one_first_section():
    """Order decides which section is first, and which owner and identity records count."""
    office = Office()
    ana, ben = Person(office), Person(office)
    b, entity, v, control = organization(ana.ring)
    b.blocks.update(office.b.blocks)
    office.b = b
    office.send(control, entity)
    section = office.send(change(b, v, v, entity), entity)

    def rival():
        """With two, nobody can tell which directory and which owners are the right ones."""
        other = copy_of(office.service)
        keys = W.access(b, signing(entity), v, v, [W.member(ana.ring)], control=True)
        raw = W.save(b, keys.sid, keys.digest, signing(entity), W.tops(b, keys, None, None))
        office.send(R.advance(office.get, v, keys.sid, raw), entity, service=other)
        return sum(h.roster[8] for h in other.heads.values()) == 2
    guard("one-first-section", "second first section", rival)

    new = W.new_ring(entity)
    record = W.owner(b, new, True, v, signing(entity), [ana.ring], 1, [ana.ring])
    control = change(b, v, record, new, [W.member(ana.ring)], control, control=True)
    # Without the names of these saves, an owner who missed one never gets it.
    guard("owner-change-names-saves", "another save of a section", lambda: office.send(
        control, new, service=copy_of(office.service), others={}) == control)
    office.send(control, new)
    late = one(b, section, entity, rnd(16), b"old keys", ana.ring)
    guard("service-owner-order", "owner record behind the first section", lambda: office.send(
        late, entity, ana.ring, service=copy_of(office.service)) == late)
    section = office.send(change(b, v, record, new, [], section), new)

    # Ben's key is stolen. A manager is given the thief's record, before and after Ben's change.
    section = office.send(enroll(b, section, new, ana.ring, ben.ring, 2), new, ana.ring)
    stolen, _, _, _ = ben.successor(ben.ring)

    def thief():
        head = change(b, v, record, new, [W.member(stolen, 2)], section)
        office.send(head, new, service=copy_of(office.service))
        return R.View(office.get, head, stolen).keys[0] is not None
    guard("member-record-unknown", "identity record without its save", thief)
    ben.change_keys()
    guard("member-record-order", "identity record without its save", thief)
    assert office.service.cards[ben.ring[0]] == ben.card
    section = office.send(change(b, v, record, new, [W.member(ben.ring, 2)], section), new)
    assert R.View(office.get, section, ben.ring).keys[0]
    print("PASS one section orders owner records; a home orders the records that lists may name")


def found_company(office):
    """Two owners. Each has checked its own copy of the first section."""
    ana, ben = Person(office), Person(office)
    b, entity, v, control = organization(ana.ring)
    b.blocks.update(office.b.blocks)
    office.b = b
    office.send(control, entity)
    z, package = W.invite(ana.ring, W.party(ben.ring), [2, v, control.sid], 3, True, 1, 10)
    grant = W.confirm(b, ana.ring, z, package, W.accept(ben.ring, z, package, 2), 3, control.used)
    both = W.owner(b, entity, True, v, signing(entity), [ana.ring, ben.ring], 1, [ana.ring], grant)
    people = [W.member(ana.ring), W.member(ben.ring)]
    control = office.send(change(b, v, both, entity, people, control, control=True), entity)
    for owner in (ana, ben):
        control = office.check(control, entity, owner.ring)
    return ana, ben, entity, v, both, control


def bookmark(office, control, section, entity, owner):
    """The first section lists the other sections of the organization."""
    b, iid = office.b, R.bookmark_id(section.sid)
    body = {1: section.roster[0], 2: section.sid, 3: section.revision, 4: section.digest}
    row = {iid: {1: iid, 2: [W.version(b, control.sid, iid, 1, {3: 13}, {8: body})]}}
    head = publish(b, R.View(office.get, control, entity), entity, row, {}, signer=owner.ring)
    return office.send(head, entity, owner.ring)


def whole_life():
    office = Office()
    ana, ben, entity, v, rule, control = found_company(office)
    b, get, send = office.b, office.get, office.send
    iid, other = rnd(16), rnd(16)
    sections = []
    for name in (b"first", b"second"):
        head = one(b, change(b, v, rule, entity), entity, iid, name, ana.ring)
        for step in range(1, head.revision):
            send(R.older(get, head, step), entity)
        sections.append(send(head, entity, ana.ring))
        control = bookmark(office, control, head, entity, ana)
    left, right = sections

    # Add: an owner adds a manager, the manager adds an editor and a reader, an owner adds an app.
    mia, ed, rae, app = (Person(office) for _ in range(4))
    left = send(enroll(b, left, entity, ana.ring, mia.ring, 3), entity, ana.ring)
    left = send(enroll(b, left, None, mia.ring, ed.ring, 2), mia.ring)
    left = send(enroll(b, left, None, mia.ring, rae.ring, 1, False), mia.ring)
    left = send(enroll(b, left, entity, ben.ring, app.ring, 1, False), entity, ben.ring)
    right = send(enroll(b, right, entity, ana.ring, ben.ring, 2), entity, ana.ring)
    left = send(one(b, left, ed.ring, iid, b"edited"), ed.ring)
    for who in (mia, ed, rae, app):
        assert opened(get, left, who.ring, iid) == [b"edited"]
    refuses("history locked", R.View(get, left, rae.ring).history, iid)
    signed = W.save(b, left.sid, left.access, signing(app.ring), left.body[4:6], left)
    refuses("writer removed or read only", R.advance, get, v, left.sid, signed, left)

    # Change a role. The new right starts with the new list.
    raised = [p[:3] + ([2, True] if p[0] == rae.ring[0] else p[3:5]) for p in left.roster[6]]
    left = send(change(b, v, rule, None, raised, left, actor=mia.ring), mia.ring)
    assert R.View(get, left, rae.ring).history(iid)[2]

    # The manager loses a device and changes all keys. An owner lists the new record.
    mia.change_keys()
    assert R.still_on_old_keys(R.profile(get, mia.card), [left, right]) == ([left.sid], [])
    people = rows(left, mia.ring) + [W.member(mia.ring)]
    left = send(change(b, v, rule, entity, people, left), entity)

    # Two people work offline. Then the manager leaves with one of the people it added.
    kept_copy, known = dict(b.blocks), left
    leaving = one(b, left, ed.ring, iid, b"sent after leaving")
    staying = one(b, left, rae.ring, other, b"written offline")
    added = R.additions(get, left, mia.ring[0])
    assert {child for _, child in added} == {ed.ring[0], rae.ring[0]}
    left = send(change(b, v, rule, entity, rows(left, mia.ring, ed.ring), left), entity)
    guard("leaver-offline-edit", "revoked draft", lambda: b"sent after leaving" in values(
        get, replay(b, left, leaving, rae.ring, iid), rae.ring, iid))
    refuses("out of date", send, leaving, ed.ring)
    left = send(replay(b, left, staying, rae.ring, other), rae.ring)
    left = send(one(b, left, rae.ring, iid, b"after both left"), rae.ring)
    assert opened(kept_copy.get, known, ed.ring, iid) == [b"edited"]
    for who in (mia, ed):
        assert opened(get, left, who.ring, iid) == []
    assert opened(get, left, app.ring, iid) == [b"after both left"]

    # Remove an owner. It stops after the first section and one other section.
    before, fresh = R.organization_keys(get, control.owner, ben.ring), W.new_ring(entity)
    rule = W.owner(b, fresh, True, rule, signing(entity), [ana.ring], 1, [ana.ring])
    control = send(change(b, v, rule, fresh, [W.member(ana.ring)], control, control=True,
                          contents=contents(get, control, entity)), fresh)
    left = send(change(b, v, rule, fresh, rows(left), left), fresh)
    assert R.not_renewed([left, right], rule) == [right.sid]
    halfway = one(b, right, ben.ring, iid, b"from a removed owner")
    guard("removed-owner-halfway", "owner record behind the first section", lambda: opened(get, send(
        halfway, ben.ring, service=copy_of(office.service)), ben.ring, iid) != [])

    # Another day, only with the service and the own keys: continue where it stopped.
    control = office.newest(control)
    keys = R.organization_keys(office.service.blocks.get, control.owner, ana.ring)
    marks = [d[8][2] for (_, s, d), in R.View(get, control, ana.ring).contents()[0].values()
             if s[3] == 13]
    assert sorted(marks) == sorted([left.sid, right.sid])
    for sid in R.not_renewed([office.service.heads[s] for s in marks], rule):
        found = office.service.heads[sid]
        right = send(change(b, v, rule, keys, rows(found, ben.ring), found), keys)
    assert R.not_renewed([left, right], rule) == []
    for head in (left, right):
        after = one(b, head, keys, iid, b"later", ana.ring)
        assert not any(opened(get, after, ring, iid) for ring in (ben.ring, before))

    # A new owner never comes back to check. Only the first section waits.
    cleo = Person(office)
    z, package = W.invite(ana.ring, W.party(cleo.ring), [2, v, control.sid], 3, True, 1, 10)
    grant = W.confirm(b, ana.ring, z, package, W.accept(cleo.ring, z, package, 2), 3, control.used)
    rule = W.owner(b, keys, True, rule, signing(keys), [ana.ring, cleo.ring], 1, [ana.ring], grant)
    people = [W.member(ana.ring), W.member(cleo.ring)]
    control = send(change(b, v, rule, keys, people, control, control=True), keys)
    joined = control.revision
    left = send(change(b, v, rule, keys, rows(left), left), keys)
    right = send(change(b, v, rule, keys, rows(right), right), keys)
    stored = len(office.service.blocks)
    control, left = (office.check(h, keys, ana.ring) for h in (control, left))
    assert len(office.service.blocks) < stored and R.keep_from(control) == joined < control.revision
    assert R.keep_from(left) == left.revision
    # Locked copies of earlier lists are gone. The signed lists stay.
    gone = R.older(get, left, left.revision - 3)
    assert gone.access != left.access and gone.access in office.service.blocks
    assert gone.roster[6] and not any(p[5] in office.service.blocks for p in gone.roster[6])

    # An owner lost every device and file. The own code and the service are enough.
    lost, asked = ana.ring, rnd(32)
    source = office.service.blocks.get
    card = office.service.cards[ana.ring[0]]
    assert R.check_kit(R.profile(get, card), W.signed(R.code_secrets(ana.code)[1], b"kit", [
        lost[0], "sync.example", "recover", asked]), "sync.example", "recover", asked)
    back = R.recover(get, card, lost[0][:16], ana.code)
    ana.change_keys(back)
    keys = R.organization_keys(source, office.newest(control).owner, back)
    newer = W.new_ring(keys)
    rule = W.owner(b, newer, True, rule, signing(keys), [ana.ring, cleo.ring], 1, [back])
    people = [W.member(ana.ring), W.member(cleo.ring)]
    control = send(change(b, v, rule, newer, people, control, control=True,
                          contents=contents(get, control, back)), newer)
    left = send(change(b, v, rule, newer, rows(left), left), newer)
    right = send(change(b, v, rule, newer, rows(right), right), newer)
    left = send(one(b, left, newer, iid, b"last", ana.ring), newer, ana.ring)
    for ring in (lost, keys, ben.ring, mia.ring, ed.ring):
        assert opened(get, left, ring, iid) == [] == opened(get, right, ring, iid)
    assert opened(get, left, app.ring, iid) == [b"last"]
    assert opened(get, left, rae.ring, other) == [b"written offline"]
    for ring in (ana.ring, cleo.ring):
        keys = R.organization_keys(source, control.owner, ring)
        assert opened(get, right, keys, iid) == [b"second"]

    # Everything that the service still holds opens, and both owners can finish the cleanup.
    for owner in (ana, cleo):
        control = office.check(control, newer, owner.ring)
    left, right = (office.check(h, newer, owner.ring) for h in (left, right))
    for head in (control, left, right):
        assert R.keep_from(head) == head.revision or head is control
        tail = R.trace(source, v, head.sid, head.digest, (head.revision, head.digest))
        assert R.View(source, tail, newer).inspect() > 0
    print("PASS one organization from two owners to its last check;",
          len(office.service.heads), "sections,", len(office.service.blocks), "blocks")


def contents(get, head, ring):
    view = R.View(get, head, ring)
    return view.current, view.past


def run():
    false_copy()
    list_size()
    linked_files()
    organization_keys()
    false_bookmark()
    one_first_section()
    whole_life()
