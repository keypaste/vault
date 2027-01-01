"""Paired tests of stage 1: a private vault in one file. Only invented data."""
from pathlib import Path
from unittest.mock import patch

from cbor import dec, enc
from prim import H, ed_ok, ed_pub, ed_sign, rnd
import hostile
from make_examples import signature_examples
import private as P
import reader as R
import writer as W
from fixtures import change, guard, harm, refuses, signing, trial

PASSWORD = {"password": "synthetic password"}


def item(value, title="Example"):
    return ({3: 1, 4: title}, {3: [{1: H(b"field")[:16], 2: "Password", 3: 1, 4: value, 5: True}]})


def value(v, sid, iid):
    view = v.view(sid)
    row = view.entry(iid)
    return view.read(iid, row[2][0])[1][3][0][4] if row and row[2][0][1] else None


def reopened(get, heads, sid, known=R.FIRST):
    """Open the file from given head rows. A fault in the named section is a refusal."""
    opened = R.open_file(get, heads, known, **PASSWORD)
    if sid in opened.faults:
        raise R.Refused(opened.faults[sid])
    return opened


def code_rules(folder):
    v, old = P.create(folder / "code.vault", **PASSWORD)
    with v:
        iid, home = rnd(16), v.home
        v.save(home, {iid: item(b"bank")})
        pid, first = P.typed(old)
        assert P.typed(old.lower()) == (pid, first)
        before, new, wrong = v.opened.heads[b"P"], rnd(32), P.printed(pid, rnd(32))
        b, updates, _ = v.prepare(new, **PASSWORD)

        def unproven(enabled):
            if enabled:
                v.change_keys(new, wrong, **PASSWORD)
            # Installed without the proof, neither the noted code nor the old one opens.
            for code in (P.typed(wrong)[1], first):
                refuses("incorrect or replaced code", R.recover, b.blocks.get, updates[b"P"],
                        pid, code)
            return True
        trial("new-code-proven", "incorrect or replaced code", unproven)
        assert v.opened.heads[b"P"] == before and R.recover(v.get, before, pid, first)
        remove = R.superseded(b.blocks.get, updates[b"P"])

        def old_code(enabled):
            seen = []

            def verify():
                try:
                    view = R.View(v.get, v.opened.sections[home],
                                  R.recover(v.get, before, pid, first))
                    seen.append(view.read(iid, view.entry(iid)[2][0])[1][3][0][4])
                except R.Refused as error:
                    seen.append(error)
                raise InterruptedError  # Roll back, so that both trials start equal.
            try:
                W.commit(v.db, b, {n: (v.opened.heads.get(n), x) for n, x in updates.items()},
                         verify, remove if enabled else ())
            except InterruptedError:
                pass
            if isinstance(seen[0], R.Refused):
                raise seen[0]
            return seen == [b"bank"]
        trial("old-recovery-box", "missing block", old_code)
        v.change_keys(new, P.printed(pid, new), password="changed")
        assert R.recover(v.get, v.opened.heads[b"P"], pid, new) == v.opened.ring
        asked = rnd(32)
        proof = W.signed(R.code_secrets(new)[1], b"kit",
                         [v.opened.ring[0], "false.example", "recover", asked])
        # The false service passed on a challenge that it got from the real one.
        guard("proof-names-service", "proof for another service", lambda: R.check_kit(
            v.opened.card, proof, "sync.example", "recover", asked))
        assert R.check_kit(v.opened.card, proof, "false.example", "recover", asked)
        half = [v.opened.card[4][0], R.code_public(rnd(32))[1]]
        b, ring = v.batch(), W.new_ring(v.opened.ring)
        guard("code-replaces-both", "half a new code", lambda: R.profile(b.blocks.get, W.profile(
            b, ring, half, [], v.opened.card[8], v.opened.heads[b"P"],
            signing(v.opened.ring)))[4] == half)


def first_code(folder):
    """A noted code that is wrong must not become the only way in."""
    path = folder / "first.vault"
    wrong = lambda text: P.printed(P.typed(text)[0], rnd(32))

    def unproven(enabled):
        with patch.object(R, "prove_code", R.prove_code if enabled else lambda *_: True):
            v, text = P.create(path, entered=wrong, **PASSWORD)
        with v:
            refuses("incorrect or replaced code", R.recover, v.get, v.opened.heads[b"P"],
                    *P.typed(wrong(text)))
        return True
    trial("first-code-proven", "incorrect or replaced code", unproven)
    path.unlink()
    try:
        P.create(path, entered=wrong, **PASSWORD)
    except R.Refused:
        assert not path.exists()
    print("PASS a first code that is typed wrongly leaves no file")


def give_up_section(folder):
    """A section that never opens stops cleanup, until the owner gives it up."""
    path = folder / "lost.vault"
    v, _ = P.create(path, **PASSWORD)
    with v:
        iid, home, side, good = rnd(16), v.home, v.create_section(), v.create_section()
        for sid in (side, good):
            v.save(sid, {iid: item(b"value")})
            v.check(sid)
        v.save(home, {iid: item(b"old password")})
        v.check(home)
        v.clean()
        before = v.opened.sections[home].revision
        refuses("nothing to give up", v.loss, good)
        for digest in v.opened.sections[side].body[4:6]:
            spoil(v, digest)
        pin = v.remember()
        v.opened = R.open_file(v.get, v.opened.heads, pin, **PASSWORD)
        v.clean()
        assert v.waiting == [side]
        loss = v.loss(side)
        assert loss == {"section": side, "reason": "damaged block"}

        def unseen():
            v.give_up(side, None)
            return side not in v.opened.heads and side not in v.opened.faults
        guard("loss-shown-first", "loss not shown", lambda: rolled_back(v, unseen))
        v.give_up(side, loss)
        assert v.clean() > 0 and not v.opened.faults and value(v, good, iid) == b"value"
        # The deleted bookmark is signed. It tells a given up section from a lost one.
        now = R.open_file(v.get, v.opened.heads, pin, **PASSWORD)
        assert side not in now.faults
        cut = {n: x for n, x in v.opened.heads.items() if n != b"S" + good}
        assert R.open_file(v.get, cut, pin, **PASSWORD).faults == {good: "missing section"}
        v.go_back(home, before)
        assert not v.opened.faults and value(v, home, iid) == b"old password"
        assert v.view(home).entry(R.bookmark_id(side))[2][0][1] is None
    print("PASS a section was given up; cleanup runs, the loss stays signed, going back keeps it")


def rolled_back(v, act):
    """Run a change for its result only. The file and the open vault stay as they were."""
    before = v.opened
    v.db.execute("SAVEPOINT test")
    with patch.object(W, "commit", same_transaction):
        try:
            return act()
        finally:
            v.db.execute("ROLLBACK TO test")
            v.db.execute("RELEASE test")
            v.opened = before


def same_transaction(db, batch, updates, verify, remove=()):
    """W.commit inside a test that rolls everything back."""
    class Inner:
        in_transaction = False

        def execute(self, sql, *args):
            return None if sql in ("BEGIN IMMEDIATE", "COMMIT") else db.execute(sql, *args)
        executemany = staticmethod(db.executemany)
    return COMMIT(Inner(), batch, updates, verify, remove)


COMMIT = W.commit


def nodes(view, kind):
    """Addresses of list nodes by prefix: the leaf for each item."""
    edge = view.current if kind == 1 else view.past
    found = {}

    def visit(edge, path):
        node = dec(view.obj(kind, edge[1]))
        for row in node.get(3, []):
            found[row[0]] = (edge[1][0], path)
        for child in node.get(4, []):
            if child:
                visit(child, path + [edge[1][0]])
    visit(edge, [])
    return found


def give_up_parts(folder):
    """Damage in every kept save: a list part, a history page, a value. The rest stays."""
    v, _ = P.create(folder / "parts.vault", **PASSWORD)
    with v:
        home, ids = v.home, [H(b"item %d" % n)[:16] for n in range(90)]
        v.save(home, {i: item(b"first", "x" * 100) for i in ids})
        v.save(home, {i: item(b"second") for i in ids[:4]})
        v.check(home)
        v.clean()
        view = v.view(home)
        leaves = nodes(view, 1)
        leaf = leaves[ids[0]][0]
        under = sorted(i for i in ids if leaves[i][0] == leaf)
        other = [i for i in ids[1:4] if i not in under]
        page, worn = other[0], other[1]
        past = R.radix.lookup(view.past, page, 6, lambda p: view.obj(6, p))[1][0]
        spoil(v, leaf)
        spoil(v, past)
        spoil(v, view.entry(worn)[2][0][2][0])
        v.opened = R.open_file(v.get, v.opened.heads, v.remember(), **PASSWORD)
        refuses("damaged block", v.check, home)
        refuses("damaged block", v.go_back, home, v.opened.sections[home].revision)
        loss = v.loss(home)
        assert loss == {"unnamed": len(under), "older": [worn], "lost": [], "histories": [page],
                        "versions": [], "saves": []}
        v.give_up(home, loss)
        assert value(v, home, page) == b"second" and value(v, home, worn) == b"first"
        assert len(v.view(home).contents()[0]) == len(ids) - len(under)
        top = v.opened.sections[home]
        report = R.audit(v.get, top, v.opened.ring, top.last)
        assert (None, len(under)) in report["dropped"] and (page, None) in report["dropped"]

        guard("dropped-listed", "loss not shown", lambda: rolled_back(
            v, lambda: v.check(home) and v.opened.sections[home].last > top.revision))
        v.check(home, report)
        assert v.clean() > 0 and not v.opened.faults
        assert R.audit(v.get, v.opened.sections[home], v.opened.ring, 0)["damaged"]

        # An ordinary save over a damaged part cannot hide what was there.
        view = v.view(home)
        rest = [i for i in ids if i not in under]
        b, leaf = v.batch(), nodes(view, 1)[rest[0]][0]
        edges = W.trees(b, home, None, None, {page: view.entry(page)}, {}, None)
        bare = W.tops(b, W.Access(home, view.head.access, *view.keys), edges[0], view.past)
        raw = W.save(b, home, view.head.access, signing(v.opened.ring), bare, view.head)
        guard("only-a-return-drops", "item disappeared", lambda: R.take(
            b.blocks.get, view.head, raw, view.head.roster[1], v.opened.ring).digest == raw)

        # A later save exists, so an earlier kept save still has the part: nothing is lost.
        v.save(home, {rest[1]: item(b"third")})
        fresh = nodes(v.view(home), 1)[rest[1]][0]
        spoil(v, fresh)
        v.opened = R.open_file(v.get, v.opened.heads, v.remember(), **PASSWORD)
        loss = v.loss(home)
        assert loss["unnamed"] == 0 and rest[1] in loss["older"] and not loss["lost"]
        v.give_up(home, loss)
        assert value(v, home, rest[1]) is not None and len(v.view(home).contents()[0]) == len(rest)

        # Home itself: no kept save opens. An empty home follows, and sections stay.
        side = v.create_section()
        v.save(side, {page: item(b"side")})
        v.check(home, v.review(home))
        v.clean()
        for digest in v.opened.sections[home].body[4:6]:
            spoil(v, digest)
        v.opened = R.open_file(v.get, v.opened.heads, v.remember(), **PASSWORD)
        assert v.change_keys(password="next") == [home]
        loss = v.loss(home)
        assert loss["unnamed"] is None
        v.give_up(home, loss)
        assert v.opened.warnings == {side: ["not confirmed by home"]}
        assert v.opened.sections[home].person == v.opened.heads[b"P"]
        v.check(home, v.review(home))
        v.save(side, {page: item(b"again")})
        assert v.clean() > 0 and not v.opened.warnings and value(v, side, page) == b"again"

        # The newest save opens, but an earlier kept one does not. That also stops a check.
        v.save(side, {page: item(b"once")})
        v.save(side, {page: item(b"more")})
        top = v.opened.sections[side]
        spoil(v, R.older(v.get, top, top.revision - 1).body[4])
        refuses("damaged block", v.check, side)
        loss = v.loss(side)
        assert loss == {**P.NO_LOSS, "saves": [top.revision - 1]}
        v.give_up(side, loss)
        v.check(side, v.review(side))
        assert v.clean() > 0 and value(v, side, page) == b"more"
    print("PASS giving up kept everything that opens in any kept save and listed the rest")


def undone_stays_undone(folder):
    """Damage after a return brings no value back that the owner undid."""
    v, _ = P.create(folder / "undone.vault", **PASSWORD)
    with v:
        home, iid, planted = v.home, rnd(16), rnd(16)
        v.save(home, {iid: item(b"good")})
        good = v.opened.sections[home].revision
        v.save(home, {iid: item(b"attacker"), planted: item(b"planted")})
        v.go_back(home, good)
        refuses("nothing to give up", v.loss, home)
        for damage in (lambda view: view.entry(iid)[2][0][2][0], lambda view: view.current[1][0]):
            spoil(v, damage(v.view(home)))
            v.opened = R.open_file(v.get, v.opened.heads, v.remember(), **PASSWORD)
            way = P.on_the_way

            def returns(enabled):
                every = {r: R.older(v.get, v.opened.sections[home], r)
                         for r in range(1, v.opened.sections[home].revision + 1)}
                with patch.object(P, "on_the_way", way if enabled else lambda *_: every):
                    items, _ = P.salvage(v.get, v.opened.sections[home], v.opened.ring, True)
                bodies = [x[1][3][0][4] for one in items.values() for x in one["bodies"]]
                return b"attacker" in bodies or planted in items
            harm("undone-stays-undone", returns)
            v.give_up(home, v.loss(home))
            assert value(v, home, iid) == b"good" and v.view(home).entry(planted) is None

        # A section that was made on the undone save stays known.
        good = v.opened.sections[home].revision
        side = v.create_section()
        v.go_back(home, good)
        spoil(v, v.view(home).entry(R.bookmark_id(side))[2][0][2][0])
        v.opened = R.open_file(v.get, v.opened.heads, v.remember(), **PASSWORD)
        loss = v.loss(home)
        assert not loss["lost"] and R.bookmark_id(side) in loss["older"]
        v.give_up(home, loss)
        assert side not in v.opened.warnings
    print("PASS giving up brought back nothing that a return had undone")


def lost_head_waits(folder):
    """A missing or older newest save can come back, so cleanup keeps what it needs."""
    v, _ = P.create(folder / "head.vault", **PASSWORD)
    with v:
        iid, home, side = rnd(16), v.home, v.create_section()
        v.save(side, {iid: item(b"one")})
        older = v.opened.sections[side].digest
        v.save(side, {iid: item(b"two")})
        heads, known = v.opened.heads, v.remember()
        for name, digest in ((b"S" + side, None), (b"S" + side, older), (b"S" + home, None)):
            rows = {n: x for n, x in {**heads, name: digest}.items() if x}
            v.opened = R.open_file(v.get, rows, known, **PASSWORD)
            v.db.execute("DELETE FROM head WHERE name=?", (name,))
            if digest:
                v.db.execute("INSERT INTO head VALUES (?,?)", (name, digest))
            assert v.clean() == 0 and v.waiting == [name[1:]]
            v.db.execute("INSERT OR REPLACE INTO head VALUES (?,?)", (name, heads[name]))
            v.opened = R.open_file(v.get, heads, known, **PASSWORD)
        v.clean()
        assert v.waiting == [] and value(v, side, iid) == b"two"
    print("PASS cleanup waited for a section whose newest save was missing or older")


def later_signature(folder):
    """A pretend second signature beside the first. It stands for a method of a later app."""
    v, _ = P.create(folder / "method.vault", **PASSWORD)

    def both(message, first, second, proof):
        R.need(ed_ok(second, b"later" + message, proof), "second signature")
        return H(first + second)

    def sealed(seed, label, body, extra):
        raw = dec(W.signed(seed, label, body))
        message = b"KPV2 sign " + W.LP(label) + H(raw[0])
        return enc([*raw, ed_pub(extra), ed_sign(extra, b"later" + message)])
    with v:
        o, b, ring, extra = v.opened, v.batch(), W.new_ring(v.opened.ring), rnd(32)
        get, vault, card = b.blocks.get, o.card[8][0], o.card
        name = H(ed_pub(signing(ring)) + ed_pub(extra))
        opening = W.party(ring)[2]
        # The old key signs the first record that names the new key. Each name has 32 bytes.
        person = b.add(W.signed(signing(o.ring), b"person", [
            card[0], o.heads[b"P"], name, opening, *card[4:6], H(enc(ring)), [], card[8], None]))
        owner = b.add(W.signed(signing(o.ring), b"owner", [
            o.heads[b"O" + vault], rnd(32), 0, card[0], name, opening, [], None, None]))
        head = o.sections[v.home]
        list_body = R.signed(get, W.access(b, signing(ring), vault, o.heads[b"O" + vault], [],
                                           head).digest, b"access", 11)[0]
        list_body[1], list_body[7] = owner, person

        def next_save(second, plain=False):
            def seal(label, body):
                return b.add(W.signed(signing(ring), label, body) if plain else
                             sealed(signing(ring), label, body, second))
            access = seal(b"access", list_body)
            return seal(b"save", [v.home, head.revision + 1, head.digest, access,
                                  *head.body[4:6], None])
        good, false = next_save(extra), next_save(rnd(32))

        def careless():
            with patch.object(R, "need", lambda ok, why: ok or why == R.NEWER or NEED(ok, why)):
                R.signed(get, false, b"save", 7)
            return True

        def old_reader(enabled):
            if enabled:
                return R.take(get, head, good, owner)
            return careless()
        trial("later-method-stops", R.NEWER, old_reader)
        with patch.dict(R.SEALS, {5: both}):
            assert R.take(get, head, good, owner).person == person
            refuses("access signer", R.take, get, head, false, owner)
            # The first signature alone names another key, so nobody can go back to it.
            guard("no-weaker-method", "access signer", lambda: R.take(
                get, head, next_save(extra, True), owner).person == person)
    print("PASS a pretend later method continued the same chain in the same file")


NEED = R.need


def whole_file(folder):
    v, _ = P.create(folder / "two.vault", **PASSWORD)
    with v:
        one, two = rnd(16), rnd(16)
        side = v.create_section()
        v.save(v.home, {one: item(b"one")})
        v.save(side, {two: item(b"two")})
        v.check(side)
        v.check(v.home)
        stored = [h for h, in v.db.execute("SELECT hash FROM block")]
        heads, name = v.opened.heads, b"S" + side

        def lost_section(enabled):
            rows = heads if enabled else {n: x for n, x in heads.items() if n != name}
            gone = R.droppable(v.get, rows, [v.opened.ring], stored)
            return side in R.open_file(lambda h: None if h in gone else v.get(h), heads, R.FIRST,
                                       **PASSWORD).faults
        harm("keep-whole-file", lost_section)
        kept = set(stored) - R.droppable(v.get, heads, [v.opened.ring], stored)
        assert {heads[b"P"], v.opened.card[5], heads[b"O" + v.opened.card[8][0]]} <= kept
        refuses("missing identity", R.droppable, v.get, {name: heads[name]}, [v.opened.ring], stored)
        assert v.clean() > 0
        assert (value(v, v.home, one), value(v, side, two)) == (b"one", b"two")

        older, remembered = dict(heads), v.remember()
        copy = dict(v.db.execute("SELECT hash,data FROM block"))
        v.change_keys(**PASSWORD)
        assert (value(v, v.home, one), value(v, side, two)) == (b"one", b"two")
        now = v.remember()
        # An older identity is a fault even if no section point is supplied.
        guard("remembered-identity", "identity does not match last seen", lambda: reopened(
            copy.get, older, side, [now[0], [], []]).card[2] != v.opened.card[2])
        assert reopened(v.get, v.opened.heads, side, remembered).sections

        rows = {n: x for n, x in v.opened.heads.items() if n != name}

        def lost(enabled):
            with patch.object(R, "expected", R.expected if enabled else lambda *_: set()):
                reopened(v.get, rows, side)
            return True
        trial("missing-section", "missing section", lost)

        new = v.move(two, side, v.home)
        assert value(v, v.home, new) == b"two" and value(v, side, two) is None
        print("PASS key change renewed both sections; a move changed both in one transaction")


def going_back(folder):
    v, _ = P.create(folder / "back.vault", **PASSWORD)
    with v:
        iid, extra, home = rnd(16), rnd(16), v.home
        v.save(home, {iid: item(b"good")})
        good = v.opened.sections[home]
        # A faulty program saves an empty section before any check exists.
        b = v.batch()
        view = R.View(b.blocks.get, good, v.opened.ring)
        raw = W.save(b, home, good.access, signing(v.opened.ring),
                     W.tops(b, W.Access(home, good.access, *view.keys), None, None), good)
        W.commit(v.db, b, {b"S" + home: (good.digest, raw)}, lambda: None)
        v.opened = R.open_file(v.get, P.read_heads(v.db), R.FIRST, **PASSWORD)
        refuses("item disappeared", v.review, home)
        refuses(R.BROKEN, v.check, home)
        v.go_back(home, good.revision)
        assert value(v, home, iid) == b"good"
        report = v.check(home, v.review(home))
        assert report["undone"] == [(good.revision + 1, v.opened.ring[0], [iid])]
        head = v.opened.sections[home]
        assert R.keep_from(head) == head.revision
        print("PASS before a first check the owner went back; the check covers itself")

        v.save(home, {extra: item(b"before")})
        b = v.batch()
        guard("go-back-kept", "not a kept save", lambda: R.View(b.blocks.get, v.returned(
            b, home, good.revision), v.opened.ring).entry(extra) is None)
        v.save(home, {extra: item(b"again")})
        v.go_back(home, v.opened.sections[home].revision - 1)
        top = v.opened.sections[home]
        report = R.audit(v.get, top, v.opened.ring, top.last)

        assert report["deleted"] == report["erased"] == 0

        def unseen():
            return rolled_back(v, lambda: v.check(home) and v.opened.sections[home].last > top.revision)
        guard("undone-listed", "loss not shown", unseen)
        assert report["undone"] == [(top.revision - 1, v.opened.ring[0], [extra])]

        # What a return leaves out excuses no other fault.
        b, new, ring = v.batch(), rnd(16), v.opened.ring
        view = R.View(b.blocks.get, top, ring)
        row = lambda step: {1: new, 2: [W.version(b, home, new, step, {3: 5}, {})]}

        def jump(step):
            contents = W.trees(b, home, None, None, {new: row(step)}, {}, None)
            return change(b, top.roster[0], top.roster[1], ring, [], top,
                          contents=contents, source=top.digest)
        report = R.audit(b.blocks.get, jump(1), ring, top.revision)
        assert sorted(report["dropped"]) == sorted((i, None) for i, _ in R.radix.walk(
            view.current, 1, lambda p: view.obj(1, p)))
        guard("return-version-step", "version step", lambda: bool(jump(2**64 - 1)))

        # A list top has an edge or null.
        for edge in ([1, None], [1, [b"short", bytes(32)]], [0, [bytes(32)] * 2], [1, 2]):
            raw = W.save(b, home, top.access, signing(ring), W.tops(
                b, W.Access(home, top.access, *view.keys), view.current, edge), top)
            heads = {**v.opened.heads, b"S" + home: raw}
            opened = R.open_file(b.blocks.get, heads, R.FIRST, **PASSWORD)
            assert opened.faults == {home: "list top"}


def refused_is_not_remembered(folder):
    """A file that was refused or lost a part is refused again the next time."""
    v, _ = P.create(folder / "again.vault", **PASSWORD)
    with v:
        iid, home, side = rnd(16), v.home, v.create_section()
        v.save(home, {iid: item(b"one")})
        older, known = v.opened.sections[home], v.remember()
        v.save(home, {iid: item(b"two")})
        pin, b = v.remember(), v.batch()
        rival = v.edit(b, home, {iid: item(b"rival")}, older)
        for name, digest in ((b"S" + home, older.digest), (b"S" + home, rival.digest),
                             (b"S" + side, None), (b"S" + side, older.digest)):
            heads = {n: x for n, x in {**v.opened.heads, name: digest}.items() if x}
            opened = R.open_file(b.blocks.get, heads, pin, **PASSWORD)
            assert name[1:] in opened.faults and R.remember(opened, pin) == pin
        assert R.remember(v.opened, known) == pin
    print("PASS what was refused or missing keeps its remembered point")


def old_value_with_a_file(folder):
    """A damaged older value still names its file. Giving the value up lets cleanup go on."""
    v, _ = P.create(folder / "old-file.vault", **PASSWORD)
    with v:
        iid, home, b = rnd(16), v.home, v.batch()
        pointer = W.attachment(b, home, b"example file 003", b"contents")
        named = {3: 5}, {4: [[b"example file 003", "a.txt", pointer]]}
        v.commit(b, {b"S" + home: v.edit(b, home, {iid: named}).digest})
        v.save(home, {iid: item(b"next")})
        v.check(home)
        old = v.view(home).history(iid)[2][0]
        spoil(v, old[2][0])
        stored = [h for h, in v.db.execute("SELECT hash FROM block")]
        inspect = R.View.inspect

        def file_lost(enabled):
            with patch.object(R.View, "inspect", inspect if enabled else
                              lambda self: inspect(self, {}, False)):
                return pointer[0] in R.droppable(v.get, v.opened.heads, [v.opened.ring], stored)
        harm("old-damage-keeps-file", file_lost)
        v.clean()
        assert v.waiting == [home]
        loss = v.loss(home)
        assert loss == {**P.NO_LOSS, "versions": [(iid, old[0])]}
        v.give_up(home, loss)
        assert (iid, old[0]) in v.check(home, v.review(home))["dropped"]
        assert v.clean() > 0 and v.waiting == [] and v.get(pointer[0]) is None
        assert value(v, home, iid) == b"next"
    print("PASS a damaged older value kept its file until the owner gave the value up")


BAD_CONTENT = {
    "title": ({3: 1, 4: "x" * 4097}, {}),
    "reserved": ({3: 1}, {10: 1}), "empty-array": ({3: 1, 5: []}, {}),
    "imported-key-zero": ({3: 1}, {8: {0: b"b", 1: "a"}}),
    "time": ({3: 1, 11: "now"}, {}), "notes": ({3: 1}, {5: b"bytes"}),
    "same-field": ({3: 1}, {3: [{1: b"f" * 16, 2: "f", 3: 0, 4: "v"}] * 2}),
    "link-value": ({3: 1}, {3: [{1: b"f" * 16, 2: "f", 3: 11, 4: "v"}]}),
    "bookmark": ({3: 13}, {8: {1: bytes(32), 2: bytes(32), 3: 1, 4: bytes(32)}}),
}


def invalid_content(folder):
    v, _ = P.create(folder / "content.vault", **PASSWORD)
    with v:
        good, bad, home = rnd(16), rnd(16), v.home
        v.save(home, {good: item(b"good")})
        start = dict(v.opened.heads)
        newer = {3: 1}, {3: [{1: b"f" * 16, 2: "f", 3: 12, 4: "v"}]}
        newer_content(folder, {"kind": ({3: 14}, {}), "field-type": newer})
        for name, body in BAD_CONTENT.items():
            b = v.batch()
            head = v.edit(b, home, {bad: body})
            guard("content-" + name, "item content",
                  lambda: R.audit(b.blocks.get, head, v.opened.ring)["undone"] == [])
            items, faults = R.View(b.blocks.get, head, v.opened.ring).contents()
            assert items[bad][0][:2] == ("damaged", "item content") and not faults
            assert items[good][0][0] == "live"
        # Another item can still change. Replacing the bad version repairs the item.
        v.save(home, {bad: BAD_CONTENT["title"]})
        v.save(home, {good: item(b"next")})
        refuses("item content", v.check, home)
        v.save(home, {bad: item(b"repaired")})
        assert value(v, home, bad) == b"repaired" and start != v.opened.heads
        assert [where[0] for where, _ in v.check(home, v.review(home))["lost"]] == [bad]
        print("PASS a damaged item hides no other item; once replaced, a check lists the old value")
        later = W.version(b, home, bad, 9, {3: 1, 40: b"new"}, {41: [1]})
        assert R.View(b.blocks.get, head, v.opened.ring).read(bad, later)[1][41] == [1]


def restored(folder):
    work, backup, target = (folder / n for n in ("work.vault", "backup.vault", "restored.vault"))
    v, _ = P.create(work, **PASSWORD)
    with v:
        iid, home = rnd(16), v.home
        v.save(home, {iid: item(b"old")})
        P.back_up(v, backup, **PASSWORD)
        v.save(home, {iid: item(b"new")})
        v.change_keys(password="later password")
        pin = v.remember()

        def older(enabled):
            with P.Vault(backup, pin if enabled else R.FIRST, **PASSWORD) as old:
                return value(old, home, iid) == b"old"
        trial("restore-by-choice", "identity does not match last seen", older)
        refuses("destination exists", lambda: P.restore(backup, work, pin, **PASSWORD))

        def blocked(enabled):
            """A wrong password must not leave a file in the way of the next attempt."""
            with patch.object(P.os, "remove", P.os.remove if enabled else lambda _: None):
                refuses("wrong lock", lambda: P.restore(backup, target, pin, password="wrong"))
            return target.exists()
        harm("failed-restore-leaves-nothing", blocked)
        target.unlink()
        assert P.restore(backup, target, pin, **PASSWORD) == [home]
        with P.Vault(target, R.FIRST, **PASSWORD) as old:
            assert value(old, home, iid) == b"old"
        assert value(v, home, iid) == b"new"
        # Damage in home leaves the signed order, so the owner can still go back.
        top = v.opened.sections[home].body[4]
        v.db.execute("UPDATE block SET data=x'00' WHERE hash=?", (top,))
        broken = R.open_file(v.get, v.opened.heads, pin, password="later password")
        assert broken.faults == {home: "damaged block"}
        v.go_back(home, v.opened.sections[home].revision - 1)
        assert value(v, home, iid) == b"new"
    print("PASS restore made a separate file with the earlier password; the newer file is intact")


def work_box():
    """Two identities of one person. Each has its own factor box, code and file."""
    private, work = W.new_ring(), W.new_ring()
    code, work_code, challenge, answer = rnd(32), rnd(32), rnd(32), rnd(20)
    factors = {**PASSWORD, "answer": answer, "challenge": challenge}
    mine, theirs = W.Batch(), W.Batch()
    card = W.profile(mine, private, R.code_public(code), [], [rnd(32), rnd(32)])
    other = W.profile(theirs, work, R.code_public(work_code), [], [rnd(32), rnd(32)])
    assert R.recover(mine.blocks.get, card, private[0][:16], code) == private
    strong = W.password_box(work, **factors)
    weak = W.wrap(W.party(private)[2], b"device", work[0], W.pad(enc(work)))
    assert R.password_box(strong, PASSWORD["password"], answer=answer) == work
    secrets = [code, *R.code_secrets(code), *private[1], enc(private), private[0], challenge]

    def attack(box):
        """Use the private code, every private key and every stored block."""
        recovery = theirs.blocks[R.signed(theirs.blocks.get, other, b"person", 10)[0][5]]
        tries = [lambda s=s, n=n, raw=raw: dec(R.unpad(R.unwrap(s, n, work[0], raw)))
                 for s in secrets if len(s) == 32 for raw in (box, recovery)
                 for n in (b"device", b"recovery")]
        if box[:4] == b"KPB2":
            end = 8 + int.from_bytes(box[4:8], "big")
            tries += [lambda s=s: dec(R.unpad(R.unlock(s, b"unlock", box[8:end], box[end:])))
                      for s in secrets]
            tries += [lambda s=s: R.password_box(box, file=s) for s in secrets]
        for attempt in tries:
            try:
                return attempt() == work
            except R.Refused:
                pass
        raise R.Refused("the work box needs the factors")
    trial("work-box", "the work box needs the factors",
          lambda enabled: attack(strong if enabled else weak))

    # The one factor set that the private vault must not hold by itself.
    assert R.password_box(W.password_box(work, file=private[0]), file=private[0]) == work
    print("work-box-whose-only-key-file-is-in-the-private-vault opens expected")

    b, company = W.Batch(), W.new_ring()
    vault = W.owner(b, company)
    section = change(b, vault, vault, company)
    guard("home-bookmark", "bookmark of another identity",
          lambda: R.may_bookmark(section, private[0]))
    assert R.may_bookmark(section, company[0])


def two_boxes(folder):
    """A factor change covers both files of a person, or names the one that is not done."""
    first, _ = P.create(folder / "private.vault", **PASSWORD)
    second, _ = P.create(folder / "company.vault", **PASSWORD)
    with first, second:
        second.db.execute("PRAGMA query_only=ON")
        pid = second.opened.ring[0]
        assert P.change_factors([first, second], password="next") == [pid]
        refuses("wrong lock", R.password_box, first.opened.heads[b"U"], PASSWORD["password"])
        assert R.password_box(second.opened.heads[b"U"], PASSWORD["password"])
        second.db.execute("PRAGMA query_only=OFF")
        assert P.change_factors([second], password="next") == []
        assert R.password_box(second.opened.heads[b"U"], "next")
    print("PASS a factor change names the identity that is not done, then finishes it")


def newer_content(folder, kinds):
    """An item from a newer app is not damage. Nobody replaces, checks or undoes it here."""
    for name, body in kinds.items():
        v, _ = P.create(folder / (name + ".vault"), **PASSWORD)
        with v:
            iid, other, home = rnd(16), rnd(16), v.home
            v.save(home, {other: item(b"one")})
            v.save(home, {iid: body})
            assert v.view(home).contents()[0][iid][0][:2] == ("newer", R.NEWER)

            def replaced(enabled):
                with patch.object(R, "_newer", R._newer if enabled else lambda *_: False):
                    b = v.batch()
                    return R.View(b.blocks.get, v.edit(b, home, {iid: item(b"lost")}),
                                  v.opened.ring).contents()[0][iid][0][0] == "live"
            trial("newer-" + name, R.NEWER, replaced)
            v.save(home, {other: item(b"two")})
            refuses(R.NEWER, v.check, home)
            v.clean()
            assert v.waiting == [home] and value(v, home, other) == b"two"
            assert v.change_keys(**PASSWORD) == [] and value(v, home, other) == b"two"


def newer_save(folder):
    """The file holds a save from a newer app. This app shows the one before, and only reads."""
    path = folder / "newer.vault"
    v, _ = P.create(path, **PASSWORD)
    with v:
        iid, other = rnd(16), rnd(16)
        side = v.create_section()
        v.save(side, {iid: item(b"known")})
        v.save(v.home, {other: item(b"home")})
        head, b = v.opened.sections[side], v.batch()
        body = [side, head.revision + 1, head.digest, *head.body[3:6], None, "new rule"]
        digest = b.add(W.signed(signing(v.opened.ring), b"save", body))
        W.commit(v.db, b, {b"S" + side: (head.digest, digest)}, lambda: None)
        pin = v.remember()
        # The newer app on this device has seen the longer save.
        pin[2] = [[s, r + 1, digest] if s == side else [s, r, h] for s, r, h in pin[2]]
    with P.Vault(path, pin, **PASSWORD) as v:
        assert not v.opened.faults and v.opened.warnings == {side: [R.NEWER]}
        assert value(v, side, iid) == b"known" and v.opened.sections[side].digest == head.digest
        for act in (lambda: v.save(side, {iid: item(b"x")}), lambda: v.check(side),
                    lambda: v.go_back(side, 1)):
            refuses(R.NEWER, act)
        v.clean()
        assert v.waiting == [side] and value(v, side, iid) == b"known"
        v.save(v.home, {other: item(b"still changes")})
        # A longer identity or owner record closes the file, with the same answer.
        for name, label, width in ((b"P", b"person", 10), (b"O" + v.opened.card[8][0], b"owner", 9)):
            b, row = v.batch(), R.signed(v.get, v.opened.heads[name], label, width)[0]
            longer = b.add(W.signed(signing(v.opened.ring), label, row + ["new rule"]))
            refuses(R.NEWER, R.open_file, b.blocks.get, {**v.opened.heads, name: longer}, R.FIRST,
                    PASSWORD["password"])
        assert v.change_keys(**PASSWORD) == [side]
        assert v.opened.heads[b"S" + side] == digest
    print("PASS a save from a newer app stays; its section is read only and the rest continues")


def spoil(v, digest, data=b"\0"):
    """Change one stored block. Return its bytes."""
    good = v.get(digest)
    v.db.execute("UPDATE block SET data=? WHERE hash=?", (data, digest))
    return good


def damage_stays_in_place(folder):
    """One rule: damage in one place is reported and never blocks another."""
    path, code = folder / "ways.vault", rnd(32)
    v, text = P.create(path, code=code, **PASSWORD)
    pid, strict = P.typed(text)[0], R.profile
    with v:
        spoil(v, v.opened.card[5])

    def needs_both(get, digest, known=None):
        card = strict(get, digest, known)
        R.block(get, card[5])
        return card

    def shut_out(enabled):
        with patch.object(R, "profile", strict if enabled else needs_both):
            try:
                with P.Vault(path, R.FIRST, **PASSWORD) as v:
                    return v.opened.warnings != {b"R": ["damaged box"]}
            except R.Refused as error:
                return str(error) == "damaged block"
    harm("own-box-only", shut_out)
    with P.Vault(path, R.FIRST, **PASSWORD) as v:
        v.change_keys(**PASSWORD)
        assert not v.opened.warnings
        v.db.execute("UPDATE head SET value=x'00' WHERE name=?", (b"U",))
    with P.Vault(path, R.FIRST, code=code, pid=pid) as v:
        assert v.opened.warnings == {b"U": ["damaged box"]}
        v.change_keys(**PASSWORD)
        assert not v.opened.warnings
    print("PASS each way in needs only its own box; a key change replaces the damaged one")


def bookmarks(folder):
    v, _ = P.create(folder / "marks.vault", **PASSWORD)
    with v:
        home, iid, note = v.home, rnd(16), rnd(16)
        v.save(home, {note: item(b"x")})
        before = v.opened.sections[home].revision
        side = v.create_section()
        v.save(side, {iid: item(b"side")})
        start = P.read_heads(v.db)
        contents = P.present

        def loss_unseen(enabled):
            b = v.batch()
            with patch.object(P, "present", contents if enabled else lambda *_: {}):
                back = v.returned(b, home, before)
            heads = {n: x for n, x in start.items() if n != b"S" + side}
            opened = R.open_file(b.blocks.get, {**heads, b"S" + home: back.digest}, R.FIRST,
                                 **PASSWORD)
            return side not in opened.faults
        harm("back-keeps-bookmarks", loss_unseen)
        v.go_back(home, before)
        assert not v.opened.warnings and not v.opened.faults
        v.check(home, v.review(home))

        mark = v.view(home).entry(R.bookmark_id(side))[2][0]
        spoil(v, mark[2][0])

        def hidden(enabled):
            opened = R.open_file(v.get, v.opened.heads, R.FIRST, **PASSWORD)
            assert opened.warnings[side] == ["not confirmed by home"] and home in opened.warnings
            if not enabled and side in opened.warnings:  # The rule before: no bookmark, no section.
                opened.faults[side] = "section without bookmark"
            return side in opened.faults
        harm("missing-bookmark-warns", hidden)
        v.opened = R.open_file(v.get, v.opened.heads, R.FIRST, **PASSWORD)
        assert value(v, side, iid) == b"side"
        v.save(side, {iid: item(b"next")})
        assert not v.opened.warnings and value(v, side, iid) == b"next"
    print("PASS the next save of the section wrote its bookmark again")


def damaged_old_value(folder):
    v, _ = P.create(folder / "old.vault", **PASSWORD)
    with v:
        iid, other, home = rnd(16), rnd(16), v.home
        v.save(home, {iid: item(b"one"), other: item(b"other")})
        v.check(home)
        v.clean()
        bad = v.view(home).entry(iid)[2][0]
        spoil(v, bad[2][0])
        refuses("damaged block", v.check, home)  # A current value must be replaced first.
        v.save(home, {iid: item(b"two")})
        old = v.view(home).entry(iid)[2][0]
        for n in range(12):
            v.save(home, {iid: item(b"%d" % n)})
        inspect = R.View.inspect

        def stuck(enabled):
            with patch.object(R.View, "inspect", inspect if enabled else
                              lambda self, *_: inspect(self)):
                try:
                    report = R.audit(v.get, v.opened.sections[home], v.opened.ring,
                                     v.opened.sections[home].last)
                    return report["lost"] != [((iid, bad[0]), "damaged block")]
                except R.Refused as error:
                    return str(error) == "damaged block"
        harm("old-damage-listed", stuck)
        assert v.check(home, v.review(home))["lost"] and v.clean() > 0 and v.get(old[2][0]) is None
        assert v.check(home, v.review(home))["lost"] == [] and value(v, home, iid) == b"11"
    print("PASS after the check, cleanup erased the old values again")


def section_not_done(folder):
    path = folder / "part.vault"
    v, _ = P.create(path, **PASSWORD)
    with v:
        iid, home, side = rnd(16), v.home, v.create_section()
        v.save(side, {iid: item(b"side")})
        v.check(side)
        v.clean()
        top = v.opened.sections[side].body[4]
        good = spoil(v, top)

    def keeps_old_password(enabled):
        with P.Vault(path, R.FIRST, **PASSWORD) as v:
            _, updates, _ = v.prepare(password="changed")
            assert v.left == [side]
            return not enabled and bool(v.left) or b"U" not in updates
    harm("section-not-done", keeps_old_password)
    with P.Vault(path, R.FIRST, **PASSWORD) as v:
        former = v.opened.ring
        assert v.change_keys(password="changed") == [side] and side in v.opened.faults
        spoil(v, top, good)
        pin = v.remember()
    with P.Vault(path, pin, password="changed") as v:
        assert not v.opened.faults and v.opened.warnings == {side: ["not renewed"]}
        assert value(v, side, iid) == b"side"
        for act in (lambda: v.save(side, {iid: item(b"x")}), lambda: v.check(side)):
            refuses("not renewed", act)
        head, b = v.opened.sections[side], v.batch()
        late = v.edit(b, side, {iid: item(b"thief")}, ring=former)
        heads = {**v.opened.heads, b"S" + side: late.digest}

        def old_key_save():
            opened = R.open_file(b.blocks.get, heads, pin, password="changed")
            if side in opened.faults:
                raise R.Refused(opened.faults[side])
            view = R.View(b.blocks.get, opened.sections[side], opened.ring)
            return view.read(iid, view.entry(iid)[2][0])[1][3][0][4] == b"thief"
        guard("old-keys-after-change", "save under an old owner record", old_key_save)
        v.go_back(side, head.revision)
        assert not v.opened.warnings and value(v, side, iid) == b"side"
        v.save(side, {iid: item(b"again")})
        # The same for home: its newest list is damaged, the save before it opens.
        v.save(home, {iid: item(b"home")})
        spoil(v, v.opened.sections[home].body[4])
        v.opened = R.open_file(v.get, v.opened.heads, R.FIRST, password="changed")
        assert v.change_keys(password="later") == [home] and value(v, side, iid) == b"again"
        v.go_back(home, v.opened.sections[home].revision - 1)
        assert not v.opened.faults and not v.opened.warnings
    print("PASS a section that was not done is read only, then going back renews it")


def same_keys(folder):
    v, _ = P.create(folder / "keys.vault", **PASSWORD)
    with v:
        b, o, ring = v.batch(), v.opened, W.new_ring(v.opened.ring)
        card = W.profile(b, ring, o.card[4], [], o.card[8], o.heads[b"P"], signing(o.ring))
        heads = {**o.heads, b"P": card, b"U": W.password_box(ring, **PASSWORD)}

        def old_keys_used():
            opened = R.open_file(b.blocks.get, heads, R.FIRST, **PASSWORD)
            head = opened.sections[v.home]
            return head.owner[4:6] != opened.card[2:4]  # Saves still accept the replaced keys.
        guard("vault-keys-are-identity-keys", "vault keys differ from identity keys", old_keys_used)


JUNK = [None, True, 0, 1, 2**63, b"", bytes(16), bytes(33), "t", [], [1], [None], [[]], {}, {1: 1},
        [bytes(32)] * 2, [[1, 2, 3]], [[b"a" * 16] * 6]]


def malformed(folder):
    """Every signed record with one position replaced. The answer is a refusal, never a crash."""
    v, _ = P.create(folder / "shape.vault", **PASSWORD)
    with v:
        side, o = v.create_section(), v.opened
        ring, vault, home = o.ring, o.card[8][0], o.sections[v.home]
        b, parent = v.batch(), R.older(v.get, home, home.revision - 1)
        get, following = b.blocks.get, change(b, vault, vault, ring, [], home)
        cases = {b"person": (o.heads[b"P"], 10, lambda h: R.profile(get, h)),
                 b"owner": (vault, 9, lambda h: R.owner(get, h, h)),
                 b"save": (home.digest, 7, lambda h: R.advance(get, vault, v.home, h, parent)),
                 b"access": (following.access, 11, lambda h: R.roster(
                     get, vault, v.home, h, ed_pub(signing(ring)), home))}

        def crashes(enabled):
            count = {"refused": 0, "crash": 0, "accepted": []}
            with patch.object(R, "fits", R.fits if enabled else lambda *_: True):
                for label, (digest, width, read) in cases.items():
                    row = R.signed(get, digest, label, width)[0]
                    for place in range(width):
                        for junk in JUNK:
                            if type(junk) is type(row[place]) and junk == row[place]:
                                continue
                            new = row[:place] + [junk] + row[place + 1:]
                            try:
                                read(b.add(W.signed(signing(ring), label, new)))
                                count["accepted"].append((label, place + 1, junk))
                            except ValueError:
                                count["refused"] += 1
                            except (TypeError, IndexError, KeyError, AttributeError):
                                count["crash"] += 1
            crashes.seen = count
            return count["crash"] > 0
        assert not crashes(True), crashes.seen
        # Two values are valid: any home in a first identity record, and a history limit of 1.
        assert [x[:2] for x in crashes.seen["accepted"]] == [(b"person", 9), (b"access", 11)]
        print("PASS", crashes.seen["refused"], "malformed signed records refused")
        harm("malformed-record", crashes)

        head = o.sections[side]
        row = R.signed(get, head.access, b"access", 11)[0]
        row[2:4], row[6] = [head.access, head.digest], [5]
        access = b.add(W.signed(signing(ring), b"access", row))
        save = b.add(W.signed(signing(ring), b"save", [side, 2, head.digest, access,
                                                       *head.body[4:6], None]))
        opened = R.open_file(get, {**o.heads, b"S" + side: save}, R.FIRST, **PASSWORD)
        assert opened.faults == {side: "malformed record"} and v.home in opened.sections


def broken_comparison(folder):
    """A faulty save drops an item. A later save on it looks correct. Neither is used."""
    path = folder / "broken.vault"
    v, _ = P.create(path, **PASSWORD)
    with v:
        iid, other, home = rnd(16), rnd(16), v.home
        v.save(home, {iid: item(b"good")})
        good, b = v.opened.sections[home], v.batch()
        keys = W.Access(home, good.access, *v.view(home).keys)
        raw = W.save(b, home, good.access, signing(v.opened.ring), W.tops(b, keys, None, None), good)
        bad = R.advance(b.blocks.get, v.opened.card[8][0], home, raw, good)
        bad = v.edit(b, home, {other: item(b"later")}, bad)
        W.commit(v.db, b, {b"S" + home: (good.digest, bad.digest)}, lambda: None)

    def hidden(enabled):
        """A reader that compares nothing, or only the head, shows the later save."""
        with patch.object(R, "follow", R.follow if enabled else lambda get, head, ring: (head, [])):
            with P.Vault(path, R.FIRST, **PASSWORD) as v:
                return iid not in v.view(home).contents()[0]
    harm("compare-on-opening", hidden)
    with P.Vault(path, R.FIRST, **PASSWORD) as v:
        assert v.opened.warnings == {home: [R.BROKEN]} and value(v, home, iid) == b"good"
        for act in (lambda: v.save(home, {iid: item(b"x")}), lambda: v.check(home)):
            refuses(R.BROKEN, act)
        v.go_back(home, good.revision)
        assert not v.opened.warnings and value(v, home, iid) == b"good"
        v.check(home, v.review(home))
    print("PASS the reader showed the save before a broken one, until the owner went back")


def later_numbers(folder):
    """A higher number in the file, the unlock header or a wrap is not damage."""
    path = folder / "numbers.vault"
    v, _ = P.create(path, **PASSWORD)
    with v:
        o = v.opened
        header = dec(R.box_header(o.heads[b"U"])[0])
        later = enc([2, *header[1:], b"later"])
        refuses(R.NEWER, R.password_box, b"KPB2" + W.LP(later) + bytes(72), **PASSWORD)
        refuses(R.NEWER, R.unwrap, o.ring[1][0], b"section", b"", b"\2" + bytes(1256))
        v.db.execute("PRAGMA user_version=3")
    refuses(R.NEWER, P.Vault, path, R.FIRST, **PASSWORD)


def signature_rules():
    """What crypto_sign_verify_detached of libsodium 1.0.22 refuses, and its equation."""
    order = 2**252 + 27742317777372353535851937790883648493
    seed, message = bytes(32), b"example"
    public, good = ed_pub(seed), ed_sign(seed, message)
    assert ed_ok(public, message, good)
    large = (int.from_bytes(good[32:], "little") + order).to_bytes(32, "little")
    assert not ed_ok(public, message, good[:32] + large)
    small = [bytes([1]) + bytes(31), bytes(32), (2**255 - 18).to_bytes(32, "little"), bytes.fromhex(
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")]
    zero = bytes(32)
    for key in small:
        assert not any(ed_ok(key, bytes([i]), small[0] + zero) for i in range(16))
    results = {test["case"]: test["valid"] for test in signature_examples()}
    assert results == {"ordinary": True, "first half with a small-order part": False,
                       "public key with a small-order part": True,
                       "changed message": False, "second half not below the group order": False,
                       "small-order public key": False, "noncanonical public key": False,
                       "small-order first half": False}
    print("PASS signatures: large S, small-order keys and a noncanonical key are refused")


def run(folder):
    folder = Path(folder)
    code_rules(folder)
    first_code(folder)
    give_up_section(folder)
    give_up_parts(folder)
    undone_stays_undone(folder)
    lost_head_waits(folder)
    later_signature(folder)
    whole_file(folder)
    going_back(folder)
    refused_is_not_remembered(folder)
    old_value_with_a_file(folder)
    invalid_content(folder)
    restored(folder)
    work_box()
    two_boxes(folder)
    newer_save(folder)
    damage_stays_in_place(folder)
    bookmarks(folder)
    damaged_old_value(folder)
    section_not_done(folder)
    same_keys(folder)
    malformed(folder)
    broken_comparison(folder)
    later_numbers(folder)
    hostile.home_for_one(folder)
    signature_rules()
