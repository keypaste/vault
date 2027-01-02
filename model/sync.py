"""Stage 2: devices of one person and a pretend ordering service. Only invented data."""
from unittest.mock import patch

from prim import rnd
import private as P
import reader as R
import writer as W
from fixtures import (change, checkpoint, guard, harm, invite_device, new_vault, one, refuses,
                      replay, signing)
from joiner import history
from rules import raw_save, values
from service import Service


class Device:
    """Its own blocks, its accepted save and its unsent work. Blocks come from the service."""
    def __init__(self, service, vault, head, ring, blocks):
        self.service, self.vault, self.head, self.ring = service, vault, head, ring
        self.b, self.draft = W.Batch(), head
        self.b.blocks = P.Overlay(service.blocks.get)
        self.b.blocks.update(blocks)

    @property
    def get(self):
        return self.b.blocks.get

    def edit(self, iid, value):
        self.draft = one(self.b, self.draft, self.ring, iid, value)

    def lists(self, save=None, dropped=()):
        save = save or self.draft
        return W.block_lists(save.sid, save.digest, signing(self.ring), self.added(save), dropped)

    def added(self, save):
        needed = R.records(self.get, save) | reach(self.get, save, self.ring)
        return needed - set(self.service.blocks)

    def send(self, lists=None, card=None):
        answer = self.service.send(self.vault, self.head.sid, self.draft.digest,
                                   dict(self.b.blocks), lists or self.lists(), card)
        self.head = self.draft
        return answer

    def fetch(self, dropped=None):
        """Take the accepted saves. Unsent work that was not accepted stays as a draft."""
        newest = self.service.heads[self.head.sid]
        mine = self.draft
        self.head, self.shown, self.faults = R.receive(
            self.get, self.head, newest.digest, newest.roster[1], self.ring, dropped)
        taken = R.chain(self.get, self.head.digest)
        content = R.View(self.get, self.head, self.ring).reach()
        for address in content | R.boxes(self.head) | R.records(self.get, self.head):
            self.b.blocks[address] = self.get(address)
        self.draft = self.head
        return None if mine.digest in taken else mine

    def join(self, draft, *items):
        for iid in items:
            self.draft = replay(self.b, self.draft, draft, self.ring, iid)

    def check(self):
        """Sign a check. Its list names what the section no longer needs."""
        done = checkpoint(self.b, self.head, self.ring)
        before = R.reachable(self.get, done, self.ring, R.keep_from(self.head))
        after = R.reachable(self.get, done, self.ring, R.keep_from(done))
        self.draft = done
        return before - after


def copied(service):
    """A second service in the same state, for an attempt that must leave no trace."""
    other = Service()
    for name in ("blocks", "heads", "needs", "first", "cards", "owned"):
        setattr(other, name, type(getattr(service, name))(getattr(service, name)))
    return other


def reach(get, head, ring):
    view = R.View(get, head, ring)
    view.inspect()
    return view.seen


def home_of(b, ring, vault, head):
    """The first identity record, which makes this section its home."""
    return W.profile(b, ring, R.code_public(rnd(32)), [], [vault, head.sid])


def started(count=2):
    b, ring, vault = new_vault()
    head, service = change(b, vault, vault, ring), Service()
    first = Device(service, vault, head, ring, b.blocks)
    assert first.send(card=home_of(first.b, ring, vault, head)) == "accepted"
    return service, [first] + [Device(service, vault, head, ring, b.blocks)
                               for _ in range(count - 1)]


def order_and_lost_reply():
    service, (a, b) = started()
    iid, other = rnd(16), rnd(16)
    a.edit(iid, b"from A")
    b.edit(other, b"from B")
    upload = a.lists()

    def incomplete():
        """A save without one of its blocks would be accepted and then open for nobody."""
        whole, lost = dict(a.b.blocks), R.View(a.get, a.draft, a.ring).current[1][0]
        trial_service = copied(service)
        whole.pop(lost)
        trial_service.send(a.vault, a.head.sid, a.draft.digest, whole, upload)
        try:
            R.View(trial_service.blocks.get, a.draft, a.ring).inspect()
        except R.Refused as error:
            return str(error) == "missing block"
    guard("upload-complete", "upload not complete", incomplete)

    # The service accepts A's save. The reply is lost, and B continues.
    mine = a.draft
    service.send(a.vault, a.head.sid, mine.digest, dict(a.b.blocks), upload)
    refuses("out of date", b.send)
    left = b.fetch()
    b.join(left, other)
    assert b.send() == "accepted" and values(b.get, b.head, b.ring, iid) == [b"from A"]
    # A sends the same bytes again, then takes the chain and finds its own save in it.
    assert a.send(upload) == "accepted" and service.heads[a.head.sid] == b.head
    a.head = R.older(a.get, mine, mine.revision - 1)
    assert a.fetch() is None and a.head.digest == b.head.digest
    # A dishonest service shows A another successor. A has seen its own save there, so it stops.
    other_order = one(b.b, R.older(b.get, b.head, mine.revision - 1), b.ring, rnd(16), b"hidden")
    refuses("out of date", R.take, b.get, mine, other_order.digest, a.vault, a.ring)
    print("PASS the service kept one order; a lost reply made no second save and no clash")


def two_offline():
    service, (a, b) = started()
    iid = rnd(16)
    a.edit(iid, b"start")
    a.send()
    b.fetch()
    for n in range(12):
        a.edit(iid, b"A%d" % n)
        a.send()
    b.edit(iid, b"B")  # Written offline on the first value, twelve edits behind.
    left = b.fetch()
    b.join(left, iid)
    b.send()
    a.fetch()
    assert sorted(values(a.get, a.head, a.ring, iid)) == [b"A11", b"B"]
    low = min(v[0] for v in R.View(a.get, a.head, a.ring).entry(iid)[2])

    def choose(keep):
        made = W.Batch()
        made.blocks = P.Overlay(a.get)
        real = history
        with patch("joiner.history", real if keep else
                   lambda iid, earlier, removed=(), limit=10, _=(): real(iid, earlier, removed, limit)):
            return made, one(made, a.head, a.ring, iid, b"chosen")

    def erased():
        made, head = choose(False)
        return low in R.View(made.blocks.get, head, a.ring).history(iid)[3]
    guard("choice-keeps-both", "current value erased at once", erased)
    made, head = choose(True)
    past = R.View(made.blocks.get, head, a.ring).history(iid)
    assert low in {v[0] for v in past[2]} and len(past[2]) == 11
    head = one(made, head, a.ring, iid, b"next")
    assert low in R.View(made.blocks.get, head, a.ring).history(iid)[3]
    print("PASS two devices offline: both values stay, and the one not chosen stays one save more")


def many_offline_edits():
    """More offline edits of one item than the history limit still join."""
    service, (a, b) = started()
    iid = rnd(16)
    a.edit(iid, b"shared")
    a.send()
    b.fetch()
    for n in range(12):
        b.edit(iid, b"B%d" % n)
    a.edit(rnd(16), b"another item")
    a.send()
    left = b.fetch()
    shared = R.View(b.get, b.head, b.ring).entry(iid)[2][0]
    b.join(left, iid)
    assert b.send() == "accepted" and values(b.get, b.head, b.ring, iid) == [b"B11"]
    assert shared in R.View(b.get, b.head, b.ring).history(iid)[2]
    print("PASS twelve offline edits of one item joined; the accepted value stays one change more")


def far_behind():
    service, (a, late) = started()
    iid, kept = rnd(16), rnd(16)
    a.edit(kept, b"kept")
    a.send()
    late.fetch()
    for n in range(15):
        a.edit(iid, b"%d" % n)
        a.send()
    gone = a.check()
    size = len(service.blocks)
    edit = one(a.b, a.head, a.ring, iid, b"not checked")

    def early():
        """A list beside an ordinary save removes what the owner may still go back to."""
        copy = copied(service)
        copy.send(a.vault, edit.sid, edit.digest, dict(a.b.blocks), a.lists(edit, gone))
        try:
            R.View(copy.blocks.get, R.older(copy.blocks.get, edit, 5), a.ring).inspect()
        except R.Refused as error:
            return str(error) == "missing block"
    guard("only-a-check-drops", "only a check drops blocks", early)

    def missing(signer, dropped, act):
        """Send the check with a false list. Then try what people still need."""
        copy, done = copied(service), a.draft
        lists = W.block_lists(done.sid, done.digest, signer, a.added(done), dropped)
        copy.send(a.vault, done.sid, done.digest, dict(a.b.blocks), lists)
        try:
            act(copy.blocks.get, done)
        except R.Refused as error:
            return str(error) == "missing block"
    first = R.older(a.get, a.head, 1).digest
    guard("signed-records-stay", "signed records stay", lambda: missing(
        signing(a.ring), gone | {first},
        lambda get, done: R.trace(get, a.vault, done.sid, done.digest, R.FIRST)))
    guard("list-names-its-signer", "block list", lambda: missing(
        rnd(32), reach(a.get, a.head, a.ring) - set(a.head.body[4:6]),
        lambda get, done: R.View(get, done, a.ring).inspect()))

    def sent(added, dropped):
        """One save has one form of its lists. So a repeat gives the same bytes."""
        done, raw = a.draft, W.signed(signing(a.ring), b"blocks", [
            a.draft.sid, a.draft.digest, 1, 1, added, dropped])
        return copied(service).send(a.vault, done.sid, done.digest, dict(a.b.blocks), [raw]) == "accepted"
    added = sorted(a.added(a.draft))
    assert sent(added, sorted(gone))
    guard("block-list-order", "block order", lambda: sent(added, sorted(gone, reverse=True)))
    guard("added-or-dropped", "block both added and dropped",
          lambda: sent(sorted([*added, min(gone)]), sorted(gone)))
    a.send(a.lists(None, gone))
    assert len(service.blocks) < size
    left = reach(service.blocks.get, a.head, a.ring) | R.records(service.blocks.get, a.head)
    assert service.needs[a.head.sid] == left and left <= set(service.blocks)
    a.edit(iid, b"after the check")
    a.send()

    start, rule = late.head, R.keep_from

    def stuck(enabled):
        late.head = late.draft = start
        # Without the rule, the device compares each save since its own.
        with patch.object(R, "keep_from", rule if enabled else lambda head: 1):
            late.fetch()
            return "missing block" in late.faults
    harm("far-behind-continues", stuck)
    late.head = late.draft = start
    late.fetch()
    assert values(late.get, late.head, late.ring, iid) == [b"after the check"]

    # Its own unsent edit joins, although the blocks between are gone.
    late.head = late.draft = start
    late.edit(kept, b"offline for long")
    lost = []
    left = late.fetch(lost)
    late.join(left, kept)
    assert late.send() == "accepted" and lost == []
    assert values(late.get, late.head, late.ring, kept) == [b"offline for long"]

    # What the other device gave up in between is listed from the late device's own copy.
    late.head, given = start, a.head
    a.fetch()
    source = R.View(a.get, a.head, a.ring)
    bare = {iid: {1: iid, 2: [W.version(a.b, a.head.sid, iid, 99)]}}
    step = max(int.from_bytes(v[0][:8], "big") for v in source.entry(iid)[2]) + 1
    bare[iid][2] = [W.version(a.b, a.head.sid, iid, step)]
    edges = W.trees(a.b, a.head.sid, None, None, bare, {}, None)
    a.draft = change(a.b, a.vault, a.vault, a.ring, [], a.head, contents=edges,
                     source=a.head.digest)
    a.send()
    a.draft = checkpoint(a.b, a.head, a.ring)
    a.send()
    late.draft, lost = late.head, []
    late.fetch(lost)
    assert (kept, None) in lost and values(late.get, start, late.ring, kept) == [b"kept"]
    print("PASS a device far behind continued from the newest check and listed what is gone")


def broken_save_arrives():
    """A device takes a bad accepted save, shows the one before it and goes back."""
    for roots, shows_head, fault in ((None, False, "item disappeared"),
                                     ([1, [bytes(32)] * 2], True, "missing block")):
        service, (a, b) = started()
        iid = rnd(16)
        a.edit(iid, b"good")
        a.send()
        b.fetch()
        good, view = b.head, R.View(a.get, a.head, a.ring)
        bad = R.advance(a.get, a.vault, a.head.sid, raw_save(
            a.b, a.head, a.ring, roots and view.current, roots), a.head)
        lists = W.block_lists(bad.sid, bad.digest, signing(a.ring), R.boxes(bad) | {bad.digest})
        service.send(a.vault, bad.sid, bad.digest, dict(a.b.blocks), lists)
        b.fetch()
        assert b.head.digest == bad.digest and b.faults == [fault]
        assert b.shown.digest == (bad if shows_head else good).digest

        def stays_broken(takes_head):
            """A device that keeps its own save instead has no accepted predecessor."""
            last, b.service = bad if takes_head else good, copied(service)
            b.draft = change(b.b, b.vault, b.vault, b.ring, [], last, source=good.digest,
                             contents=P.copied(b.b, good, b.ring, last))
            try:
                return b.send() != "accepted"
            except R.Refused as error:
                return str(error) == "out of date"
        harm("broken-save-is-taken", stays_broken)
        assert not stays_broken(True)
        a = Device(b.service, a.vault, good, a.ring, a.b.blocks)
        a.fetch()
        assert values(a.get, a.head, a.ring, iid) == [b"good"] and not a.faults
    print("PASS a device took a broken save and went back from it")


def late_start():
    """A vault that was used and cleaned before it had a service starts with its newest save."""
    b, ring, vault = new_vault()
    head, iid = change(b, vault, vault, ring), rnd(16)
    for n in range(12):
        head = one(b, head, ring, iid, b"%d" % n)
    head = one(b, checkpoint(b, head, ring), ring, iid, b"newest")
    kept = R.reachable(b.blocks.get, head, ring, R.keep_from(head)) | R.records(b.blocks.get, head)
    blocks = {a: b.blocks.get(a) for a in kept}  # The cleanup removed everything else.
    card = home_of(made := W.Batch(), ring, vault, head)
    blocks.update(made.blocks)

    def start(added):
        service = Service()
        lists = W.block_lists(head.sid, head.digest, signing(ring), added)
        return service, service.send(vault, head.sid, head.digest, blocks, lists, card)
    service, answer = start(kept)
    assert answer == "accepted" and not R.follow(service.blocks.get, head, ring)[1]
    assert values(service.blocks.get, head, ring, iid) == [b"newest"]
    refuses("block list not complete", start, kept - {R.older(blocks.get, head, 1).digest})
    device = Device(service, vault, head, ring, {})
    device.edit(iid, b"goes on")
    assert device.send() == "accepted"
    print("PASS a vault with a cleaned past starts with its newest save")


def behind_a_check():
    """A service that lost newer saves goes on from the check, because cleanup removed the rest."""
    service, (a, late) = started()
    iid = rnd(16)
    a.edit(iid, b"0")
    a.send()
    old = copied(service)
    for n in range(12):
        a.edit(iid, b"%d" % n)
        a.send()
    gone = a.check()
    a.send(a.lists(None, gone))
    done, get = a.head, service.blocks.get
    kept = R.reachable(get, done, a.ring, done.revision) | R.records(get, done)
    blocks = {h: get(h) for h in kept}

    def go_on(head):
        trial, lists = copied(old), W.block_lists(head.sid, head.digest, signing(a.ring), kept)
        return trial.send(a.vault, head.sid, head.digest, dict(a.b.blocks), lists) and trial
    trial = go_on(done)
    assert trial.needs[done.sid] == kept and not R.follow(blocks.get, done, a.ring)[1]
    assert values(trial.blocks.get, done, a.ring, iid) == [b"11"]
    refuses("out of date", go_on, R.older(a.get, done, done.revision - 1))
    print("PASS a service behind a cleanup goes on from the check")


def rules_of_the_service():
    """What the service refuses without a key."""
    b, ring, vault = new_vault()
    home, side = change(b, vault, vault, ring), change(b, vault, vault, ring)
    card = home_of(b, ring, vault, home)

    def send(service, head, key=ring, lists=None, **more):
        named = reach(b.blocks.get, head, key) | R.records(b.blocks.get, head)
        named -= service.needs.get(head.sid, set())
        lists = lists or W.block_lists(head.sid, head.digest, signing(key), named)
        return service.send(vault, head.sid, head.digest, b.blocks, lists, **more)

    def side_first():
        """Then no key change in home would ever be accepted."""
        service = Service()
        send(service, side)
        send(service, home, card=card)
        new = W.new_ring(ring)
        later = W.profile(b, new, R.code_public(rnd(32)), [], [vault, home.sid], card, signing(ring))
        record = W.owner(b, new, False, vault, signing(ring))
        try:
            send(service, change(b, vault, record, new, [], home, receipt=later), new,
                 others={side.sid: side.digest})
        except R.Refused as error:
            return str(error) == "owner record behind the first section"
    guard("home-comes-first", "a vault starts with its home", side_first)

    service = Service()
    send(service, home, card=card)
    send(service, side)

    # A thief with the present keys signs other owner keys alone. Each honest device then stops.
    new, get = W.new_ring(ring), b.blocks.get
    record = W.owner(b, new, False, vault, signing(ring))
    alone = change(b, vault, record, new, [], home)
    guard("owner-keys-with-identity", "owner keys without an identity record", lambda: send(
        copied(service), alone, new, others={side.sid: side.digest}) == "accepted")

    # A save just before the key change would be refused by everyone after it.
    later = W.profile(b, new, R.code_public(rnd(32)), [], [vault, home.sid], card, signing(ring))
    moved, iid = change(b, vault, record, new, [], home, receipt=later), rnd(16)
    last = one(b, side, ring, iid, b"just before")
    marks = [[13, vault, side.sid, side.revision, side.digest]]

    def left_behind():
        trial = copied(service)
        send(trial, last)
        send(trial, moved, new, others={side.sid: side.digest})
        try:
            R.last_of_old_keys(trial.heads[side.sid], record, marks)
        except R.Refused as error:
            return str(error) == "section not renewed"
    guard("key-change-knows-all", "another save of a section", left_behind)
    R.last_of_old_keys(side, record, marks)
    guard("nothing-after-the-bookmark", "section not renewed",
          lambda: R.last_of_old_keys(last, record, marks) is None
          and values(get, last, ring, iid) == [b"just before"])

    check = checkpoint(b, side, ring)

    def drops_own_top():
        trial, top = copied(service), check.body[4]
        send(trial, check, lists=W.block_lists(check.sid, check.digest, signing(ring),
                                               {check.digest}, {top}))
        return trial.blocks.get(top) is None
    guard("check-keeps-its-tops", "drops what it needs", drops_own_top)

    # One save has one form of its lists.
    names = sorted(reach(get, last, ring) | {last.digest})
    names = [h for h in names if h not in service.needs[side.sid]]

    def split(*parts):
        raw = [W.signed(signing(ring), b"blocks", [last.sid, last.digest, at, len(parts), *part])
               for at, part in enumerate(parts, 1)]
        return send(copied(service), last, lists=raw) == "accepted"
    assert split([names, []])
    guard("full-parts", "block list size", lambda: split([names[:1], []], [names[1:], []]))
    print("PASS the service refuses a start without home, a late key change and other list forms")


def rival_identity():
    """A stolen key signs a second successor of the identity record. Order decides."""
    b, ring, vault = new_vault()
    get, secret = b.blocks.get, rnd(32)
    code = R.code_public(secret)
    home = change(b, vault, vault, ring)
    first = W.profile(b, ring, code, [], [vault, home.sid])
    service = Service()

    def key_change(new):
        card = W.profile(b, new, code, [], [vault, home.sid], first, signing(ring))
        record = W.owner(b, new, False, vault, signing(ring))
        return card, record, change(b, vault, record, new, [], home, receipt=card)
    mine, thief = W.new_ring(ring), W.new_ring(ring)
    card, record, saved = key_change(mine)
    false, _, late = key_change(thief)
    old_box = R.profile(get, first)[5]
    for head, key in ((home, ring), (saved, mine)):
        lists = W.block_lists(home.sid, head.digest, signing(key),
                              reach(get, head, key) | R.records(get, head))
        assert service.send(vault, home.sid, head.digest, b.blocks, lists, first, {}) == "accepted"
        assert old_box in service.blocks or head is saved
    refuses("out of date", service.send, vault, home.sid, late.digest, b.blocks, [])
    newest = service.heads[home.sid]
    assert old_box not in service.blocks and R.profile(get, card)[5] in service.blocks
    assert R.accepted_identity(get, newest, card)[2] == W.party(mine)[1]
    # The reply was lost and the device stopped. The accepted record still gives the new keys.
    assert R.recover(service.blocks.get, newest.person, ring[0][:16], secret) == mine

    def new_device():
        """The rival is a valid record. Without the order, a new device takes it."""
        assert R.profile(get, false)[1] == first
        with patch.object(R, "profile", lambda g, h, known=None: PROFILE(g, h)):
            return R.accepted_identity(get, newest, false)[2] == W.party(thief)[1]
    guard("identity-record-order", "identity record that home does not name", new_device)

    # Adding a device keeps the keys. Home names that record too, so two additions have an order.
    def added():
        device = [ring[0], [rnd(32), rnd(32)], []]
        grant = invite_device(b, mine, device, newest)
        return W.profile(b, mine, code, [(W.party(device)[2], b"box")], [vault, home.sid], card,
                         receipt=grant)
    one_device, other = added(), added()
    after = change(b, vault, record, mine, [], newest, receipt=one_device)
    assert R.accepted_identity(get, after, one_device)[7]
    refuses("identity does not match last seen", R.accepted_identity, get, after, other)
    refuses("identity does not match last seen", change, b, vault, record, mine, [], after, None, other)
    # A record of another home cannot be named here.
    away = W.profile(b, ring, code, [], [vault, rnd(32)])
    guard("identity-of-this-home", "identity record of another home", lambda: change(
        b, vault, vault, ring, [], home, receipt=away).person == away)
    print("PASS one accepted home save orders identity records, with and without new keys")


PROFILE = R.profile


def two_bookmarks(folder):
    """Each bookmark is a lower bound, so two of them need no choice."""
    from stage1 import PASSWORD, item, value
    v, _ = P.create(folder / "two-marks.vault", **PASSWORD)
    with v:
        iid, home, side = rnd(16), v.home, v.create_section()
        states = []
        for n in range(2):
            v.save(side, {iid: item(b"%d" % n)})
            states.append(v.opened.sections[side])
        b, base = v.batch(), v.opened.sections[home]
        low, high = (v.mark(b, head) for head in states)
        joined = replay(b, low, high, v.opened.ring, R.bookmark_id(side))
        v.commit(b, {b"S" + home: joined.digest})
        assert len(v.view(home).entry(R.bookmark_id(side))[2]) == 2 and not v.opened.faults
        old = {**v.opened.heads, b"S" + side: states[0].digest}

        def unseen(enabled):
            """An older section passes if only the lower bookmark counts."""
            real = R.reached
            only = lambda hashes, pin: real(hashes, pin if enabled else min(
                pin, (states[0].revision, states[0].digest)))
            with patch.object(R, "reached", only):
                return side not in R.open_file(v.get, old, R.FIRST, **PASSWORD).faults
        harm("every-bookmark-counts", unseen)

        # A section that one device gave up and another one still uses stays expected.
        b, now = v.batch(), v.opened.sections[home]
        gone = v.edit(b, home, {R.bookmark_id(side): None})
        raised = v.mark(b, states[1])
        both = replay(b, gone, raised, v.opened.ring, R.bookmark_id(side))
        v.commit(b, {b"S" + home: both.digest})
        cut = {n: x for n, x in v.opened.heads.items() if n != b"S" + side}
        assert R.open_file(v.get, cut, R.FIRST, **PASSWORD).faults == {side: "missing section"}
        v.check(side)
        assert len(v.view(home).entry(R.bookmark_id(side))[2]) == 1

        # A bookmark of a save that loses the order would close the section for everyone.
        b, head = v.batch(), v.opened.sections[side]
        loser = v.edit(b, side, {iid: item(b"loser")})
        v.save(side, {iid: item(b"accepted")})

        def closed(waits):
            made = v.batch()
            made.blocks.update(b.blocks)
            mark = v.mark(made, v.opened.sections[side] if waits else loser)
            heads = {**v.opened.heads, b"S" + home: mark.digest}
            return side in R.open_file(made.blocks.get, heads, R.FIRST, **PASSWORD).faults
        harm("bookmark-after-acceptance", closed)
        assert value(v, side, iid) == b"accepted"
    print("PASS two bookmarks need no choice; the next one replaces both")


def separate_moves():
    """Two sections, two orders. The destination is accepted before the source is deleted."""
    b, ring, vault = new_vault()
    get, iid, new = b.blocks.get, rnd(16), rnd(16)
    source = one(b, change(b, vault, vault, ring), ring, iid, b"moved")
    target = change(b, vault, vault, ring)

    def stopped(destination_first):
        """The second half never arrives, for example because that save is refused."""
        left, right = source, target
        if destination_first:
            right = one(b, target, ring, new, b"moved")
        else:
            left = one(b, source, ring, iid, None)
        found = values(get, left, ring, iid)
        found += values(get, right, ring, new) if R.View(get, right, ring).entry(new) else []
        return b"moved" not in found
    harm("destination-first", stopped)

    # Someone changes the source in between. The deletion becomes a clash, never a loss.
    landed = one(b, target, ring, new, b"moved")
    deletion = one(b, source, ring, iid, None)
    edited = one(b, source, ring, iid, b"newer")
    after = replay(b, edited, deletion, ring, iid)
    tips = R.View(get, after, ring).entry(iid)[2]
    assert len(tips) == 2 and values(get, after, ring, iid) == [b"newer"]
    assert values(get, landed, ring, new) == [b"moved"]
    print("PASS a move in two steps can leave two copies, never none")


def run():
    order_and_lost_reply()
    two_offline()
    many_offline_edits()
    far_behind()
    broken_save_arrives()
    late_start()
    behind_a_check()
    rules_of_the_service()
    rival_identity()
    separate_moves()
