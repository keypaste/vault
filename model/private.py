"""Stage 1 commands: one person, one computer, one file. Each change is one transaction."""
import base64
from contextlib import closing
import os
import sqlite3

from prim import rnd
import reader as R
import writer as W
from fixtures import change, checkpoint, publish, signing
from joiner import history, replace
import radix


class Overlay(dict):
    """New blocks first, then the file."""
    def __init__(self, get):
        super().__init__()
        self.below = get

    def get(self, digest, default=None):
        return self[digest] if digest in self else self.below(digest)


def printed(pid, code):
    """The first 16 bytes of the ID find the record. Only the 32-byte code proves anything."""
    return " ".join(base64.b32encode(x).decode().rstrip("=") for x in (pid[:16], code))


def typed(text):
    parts = text.split(" ")
    R.need([len(p) for p in parts] == [26, 52], "incorrect or replaced code")
    try:
        pid, code = (base64.b32decode(p.upper() + "=" * (-len(p) % 8)) for p in parts)
    except ValueError:
        raise R.Refused("incorrect or replaced code") from None
    R.need(printed(pid, code) == text.upper(), "incorrect or replaced code")
    return pid, code


def read_heads(db):
    return {n: v for n, v in db.execute("SELECT name,value FROM head")}


class Vault:
    def __init__(self, path, known, new=False, **secrets):
        self.path, self.known = path, known
        self.db = W.create(path) if new else sqlite3.connect(path, isolation_level=None)
        if not new:
            self.db.execute("PRAGMA secure_delete=ON")
            self.get = R.sql_store(self.db)
            self.opened = R.open_file(self.get, read_heads(self.db), known, **secrets)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def batch(self):
        b = W.Batch()
        b.blocks = Overlay(self.get)
        return b

    def commit(self, b, updates, remove=(), ring=None):
        """Every changed section must open. Earlier damage elsewhere does not stop the change."""
        heads, was = read_heads(self.db), self.opened
        found = []

        def verify():
            now, keys = read_heads(self.db), ring or was.ring
            card = R.profile(self.get, now[b"P"], was.heads[b"P"])
            R.check_ring(card, keys)
            result = R.survey(self.get, now, card, keys)
            changed = {n[1:] for n in updates if n[:1] == b"S"}
            for sid, reason in result.faults.items():
                R.need(sid in was.faults and sid not in changed, reason)
            for sid in changed:
                result.may_change(sid)
            R.need(b"P" not in updates or not {b"R", b"U"} & result.warnings.keys(), "damaged box")
            found.append(result)
        W.commit(self.db, b, {n: (heads.get(n), v) for n, v in updates.items()}, verify, remove)
        self.opened = found[0]

    @property
    def home(self):
        return self.opened.card[8][1]

    @property
    def owner(self):
        return self.opened.heads[b"O" + self.opened.card[8][0]]

    def view(self, sid, get=None):
        head = self.opened.shown.get(sid) or self.opened.sections[sid]
        return R.View(get or self.get, head, self.opened.ring)

    def edit(self, b, sid, edits, head=None, ring=None):
        """edits maps an item ID to (summary, details), or None to delete."""
        view = R.View(b.blocks.get, head or self.opened.sections[sid], ring or self.opened.ring)
        rows, pasts = {}, {}
        for iid, body in edits.items():
            R.need(not view.newer(iid), R.NEWER)
            entry, past = view.entry(iid), view.history(iid)
            step = 1 + max([int.from_bytes(v[0][:8], "big") for v in entry[2]] if entry else [0])
            version = W.version(b, sid, iid, step, *(body or ()))
            if entry is None:
                rows[iid] = {1: iid, 2: [version]}
            else:
                rows[iid], pasts[iid] = replace(entry, past, version, view.head.roster[10])
        return publish(b, view, ring or self.opened.ring, rows, pasts)

    def save(self, sid, edits):
        self.opened.may_change(sid)
        b = self.batch()
        head = self.edit(b, sid, edits)
        updates = {b"S" + sid: head.digest}
        if "not confirmed by home" in self.opened.warnings.get(sid, ()):
            self.confirm(b, updates, head)
        self.commit(b, updates)

    def confirm(self, b, updates, head):
        """Write the bookmark. If home cannot take it, the section keeps its warning."""
        try:
            self.opened.may_change(self.home)
            updates[b"S" + self.home] = self.mark(b, head).digest
        except (ValueError, KeyError):
            pass

    def mark(self, b, head):
        """The home bookmark of a section: a lower bound for its head."""
        vault, sid = self.opened.card[8][0], head.sid
        body = {1: vault, 2: sid, 3: head.revision, 4: head.digest}
        return self.edit(b, self.home, {R.bookmark_id(sid): ({3: 13}, {8: body})})

    def create_section(self):
        b = self.batch()
        head = change(b, self.opened.card[8][0], self.owner, self.opened.ring)
        home = self.mark(b, head)
        self.commit(b, {b"S" + head.sid: head.digest, b"S" + self.home: home.digest})
        return head.sid

    def review(self, sid):
        """What a check accepts. The owner sees it first."""
        head = self.opened.sections[sid]
        return R.audit(self.get, head, self.opened.ring, head.last)

    def check(self, sid, shown=None):
        """Sign what the owner saw, and raise the bookmark in the same change."""
        self.opened.may_change(sid)
        b, head = self.batch(), self.opened.sections[sid]
        report = self.review(sid)
        R.confirm(report, shown)
        done = checkpoint(b, head, self.opened.ring)
        updates = {b"S" + sid: done.digest}
        if sid != self.home:
            self.confirm(b, updates, done)
        self.commit(b, updates)
        return report

    def go_back(self, sid, revision):
        b = self.batch()
        self.commit(b, {b"S" + sid: self.returned(b, sid, revision).digest})

    def returned(self, b, sid, revision):
        head = self.opened.sections[sid]
        R.need(R.NEWER not in self.opened.warnings.get(sid, ()), R.NEWER)
        source = R.older(b.blocks.get, head, revision)
        contents = copied(b, source, self.opened.ring, head)
        return self.reissue(b, head, contents, source.digest)

    def reissue(self, b, head, contents, source):
        """A return also renews the section. In home it names a record that is not named yet."""
        name = self.opened.heads[b"P"]
        fresh = head.sid == self.home and name != head.person and self.opened.card[1] is not None
        return change(b, self.opened.card[8][0], self.owner, self.opened.ring, [], head,
                      receipt=name if fresh else None, contents=contents, source=source)

    def loss(self, sid):
        """What giving up would drop. Nothing is written. A good copy of a block comes first."""
        R.need(sid in self.opened.sections or sid in self.opened.faults, "missing section")
        fault = self.opened.faults.get(sid)
        R.need(fault != R.NEWER and R.NEWER not in self.opened.warnings.get(sid, ()), R.NEWER)
        head = self.opened.sections.get(sid)
        found = head and salvage(self.get, head, self.opened.ring, sid == self.home)
        if sid != self.home and not (found and found[0]):
            return {"section": sid, "reason": fault}
        # Without a readable order of saves, only a backup helps home.
        R.need(head and found[1] != NO_LOSS, "nothing to give up")
        return found[1]

    def give_up(self, sid, shown):
        """Drop exactly the loss that the owner was shown."""
        loss, b = self.loss(sid), self.batch()
        R.confirm(loss, shown)
        if "section" in loss:
            self.opened.may_change(self.home)
            home = self.edit(b, self.home, {R.bookmark_id(sid): None})
            self.commit(b, {b"S" + self.home: home.digest, b"S" + sid: None, b"D" + sid: None})
            return
        head = self.opened.sections[sid]
        contents = rebuilt(b, head, salvage(b.blocks.get, head, self.opened.ring, sid == self.home)[0])
        self.commit(b, {b"S" + sid: self.reissue(b, head, contents, head.digest).digest})

    def move(self, iid, source, target):
        """Both sections change in one transaction. The new item has new keys."""
        b, view, new = self.batch(), self.view(source), rnd(16)
        entry = view.entry(iid)
        R.need(len(entry[2]) == 1, "clash")
        summary, details = view.read(iid, entry[2][0])
        for f in details.get(4, []):
            f[2] = W.attachment(b, target, f[0], view.file(f[0], f[2]))
        landed = self.edit(b, target, {new: (summary, details)})
        gone = self.edit(b, source, {iid: None})
        self.commit(b, {b"S" + target: landed.digest, b"S" + source: gone.digest})
        return new

    def prepare(self, code=None, **secrets):
        """Stage new keys, boxes and every section that opens. Nothing is written."""
        b, o, self.left = self.batch(), self.opened, []
        ring = W.new_ring(o.ring)
        vault = o.card[8][0]
        record = W.owner(b, ring, False, self.owner, signing(o.ring))
        updates = {b"O" + vault: record, b"U": W.password_box(ring, **secrets)}
        keys = R.code_public(code) if code else o.card[4]
        person = W.profile(b, ring, keys, [], o.card[8], o.heads[b"P"], signing(o.ring))
        updates[b"P"] = person
        for sid in sorted(n[1:] for n in o.heads if n[:1] == b"S"):
            try:
                R.need(sid in o.sections, "missing section")
                R.need(R.NEWER not in o.warnings.get(sid, ()), R.NEWER)
                updates[b"S" + sid] = change(
                    b, vault, record, ring, [], o.sections[sid],
                    receipt=person if sid == self.home else None).digest
            except ValueError:
                self.left.append(sid)
        return b, updates, ring

    def change_keys(self, code=None, prove=None, **secrets):
        """Return the sections that are not done. A new code is typed back and proven first."""
        b, updates, ring = self.prepare(code, **secrets)
        if code:
            pid, entered = typed(prove)
            R.prove_code(b.blocks.get, updates[b"P"], pid, entered)
        self.commit(b, updates, R.superseded(b.blocks.get, updates[b"P"]), ring)
        return self.left

    def clean(self):
        stored = [h for h, in self.db.execute("SELECT hash FROM block")]
        # Sections that keep their unused blocks: an owner must act there first. One whose newest
        # save is missing or refused can still have its blocks here.
        self.waiting = sorted(set(self.opened.faults) - set(self.opened.sections))
        gone = R.droppable(self.get, self.opened.heads, [self.opened.ring], stored, self.waiting)
        self.commit(self.batch(), {}, gone)
        return len(gone)

    def remember(self):
        self.known = R.remember(self.opened, self.known)
        return self.known


def change_factors(vaults, **secrets):
    """Lock each identity's box again. Return the identities and sections that are not done."""
    waiting = []
    for v in vaults:
        try:
            waiting += v.change_keys(**secrets)
        except (ValueError, sqlite3.Error):
            waiting.append(v.opened.ring[0])
    return waiting


def present(get, source, head, ring):
    """Bookmarks of the newest save that still opens them.

    An item of an unknown kind is not a bookmark here. The check lists it as undone.
    """
    kept = {}
    for revision in range(head.revision, source.revision, -1):
        try:
            items, damage = R.View(get, R.older(get, head, revision), ring).contents()
        except ValueError:
            continue
        for iid, versions in items.items():
            damage += [v for v in versions if v[0] in ("damaged", "newer")]
            if all(v[0] == "live" and v[1][3] == 13 for v in versions):
                kept.setdefault(iid, [v[1:] for v in versions])
            elif all(v[0] == "deleted" for v in versions):
                kept.setdefault(iid, [()])  # A section that was given up stays given up.
        if not damage:
            break
    return kept


def copied(b, source, ring, head):
    """The content of a save as new versions with new keys. Old IDs go to history."""
    view, rows, pasts = R.View(b.blocks.get, source, ring), {}, {}
    kept = present(b.blocks.get, source, head, ring)
    for iid, bodies in kept.items():
        if view.entry(iid) is None and bodies != [()]:
            rows[iid] = {1: iid, 2: sorted(W.version(b, source.sid, iid, 1, *x) for x in bodies)}
    for iid, row in R.radix.walk(view.current, 1, lambda p: view.obj(1, p)):
        past = view.history(iid)
        step = 1 + max(int.from_bytes(v[0][:8], "big") for v in row[2])
        bodies = [view.read(iid, v) if v[1] else () for v in row[2]]
        if iid in kept and (kept[iid] != [()] or any(x and x[0][3] == 13 for x in bodies)):
            bodies = kept[iid]
        fresh = [W.version(b, source.sid, iid, step, *x) for x in bodies]
        rows[iid] = {1: iid, 2: sorted(fresh)}
        pasts[iid] = history(iid, row[2] + past[2], past[3], head.roster[10],
                             [v[0] for v in row[2]])
    return W.trees(b, source.sid, None, None, rows, pasts, None)


NO_LOSS = {"unnamed": 0, "older": [], "lost": [], "histories": [], "versions": [], "saves": []}


def on_the_way(get, head):
    """The newest save, its base and so on, by revision. A return undid every other save."""
    line, found = R.heads_of(get, head), {head.revision: head}
    while head.revision > 1:
        head = R.base_of(head, line)[0]
        found[head.revision] = head
    return found


def can_hide(view, iid):
    """True if a damaged part of this list can name the item."""
    try:
        view.entry(iid)
    except ValueError:
        return True
    return False


def is_bookmark(view, source, row):
    """True if an undone save changed a bookmark. Its deletion shows that only in the source."""
    try:
        if not any(v[1] for v in row[2]):
            row = source().entry(row[1]) or {2: [(None, None)]}
        return all(v[1] and view.read(row[1], v)[0][3] == 13 for v in row[2])
    except ValueError:
        return False


def salvage(get, head, ring, is_home):
    """Take each item from the newest kept save that opens it. An undone save gives only bookmarks.

    Return None or {item ID: (IDs to retire, content, history)}, and the loss:
    unnamed: items that no save names. None if the newest list top does not open.
    older: items whose content comes from an earlier save or version. lost: no content opens.
    histories: items whose history does not open. versions: earlier ones that do not open.
    saves: earlier kept saves with a damaged list.
    """
    items, loss, opened = {}, {**{k: [] for k in NO_LOSS}, "unnamed": None}, False
    way, lists = on_the_way(get, head), []
    for revision in range(head.revision, R.keep_from(head) - 1, -1):
        try:
            view = R.View(get, R.older(get, head, revision), ring)
        except ValueError as error:
            R.need(str(error) != R.NEWER, R.NEWER)
            loss["saves"] += [revision] if revision != head.revision else []
            continue
        try:
            view.inspect({}, False)
        except ValueError:
            loss["saves"] += [revision] if revision != head.revision else []
        rows = dict(radix.walk(view.current, 1, lambda p: view.obj(1, p), lambda *_: None))
        # What a whole part of a later list does not name is not there any more.
        rows = {i: row for i, row in rows.items() if i in items or all(can_hide(x, i) for x in lists)}
        undone = revision not in way
        if undone:
            source = way[max(r for r in way if r < revision)]
            rows = {i: row for i, row in rows.items() if is_home and is_bookmark(
                view, lambda: R.View(get, source, ring), row)}
        else:
            lists.append(view)
        if revision == head.revision:
            loss["unnamed"] = view.current[0] if view.current else 0
        opened = True
        for iid, row in rows.items():
            known = items.setdefault(iid, {"retire": row[2], "bodies": None, "past": None,
                                           "from": revision})
            if not known["bodies"]:
                known["bodies"] = contents_of(view, iid, row[2])
                known["whole"] = (revision == head.revision
                                  and len(known["bodies"]) == len(row[2]))
            if known["past"] is None and not undone:
                try:
                    past = view.history(iid)
                    known["past"] = {**past, 2: past[2] + row[2]}
                    if known["from"] == head.revision != revision:
                        loss["histories"].append(iid)
                except ValueError:
                    pass
    for iid, x in sorted(items.items()):
        if x["past"] is None:
            loss["histories"].append(iid)
            x["past"] = {1: iid, 2: [], 3: []}
        now = {v[0] for v in x["retire"]}
        x["gone"] = {v[0] for v in x["past"][2] + x["retire"] if v[1] and not whole(view, iid, v)}
        loss["versions"] += [(iid, v) for v in sorted(x["gone"] - now)]
        if not x["bodies"]:
            for v in x["past"][2]:
                x["bodies"] = x["bodies"] or (v[1] and contents_of(view, iid, [v]))
        if not x["bodies"]:
            loss["lost"].append(iid)
            x["bodies"] = [()]
        elif not x.get("whole"):
            loss["older"].append(iid)
    if loss["unnamed"] is not None:
        loss["unnamed"] = max(0, loss["unnamed"] - len(items))
    loss["histories"].sort()
    return (items if opened else None), loss


def whole(view, iid, version):
    """False if damage hides this version or a file of it. Newer content is not damage."""
    try:
        return bool(view.logical(iid, version))
    except ValueError as error:
        return str(error) == R.NEWER


def contents_of(view, iid, versions):
    """The versions that open, with their files."""
    found = []
    for v in versions:
        try:
            if v[1]:
                view.logical(iid, v)
            found.append(view.read(iid, v) if v[1] else ())
        except ValueError as error:
            R.need(str(error) != R.NEWER, R.NEWER)
    return found


def rebuilt(b, head, items):
    rows, pasts = {}, {}
    for iid, x in (items or {}).items():
        earlier = {v[0]: v for v in x["past"][2] + x["retire"]}
        step = 1 + max(int.from_bytes(v[:8], "big") for v in earlier)
        rows[iid] = {1: iid, 2: sorted(W.version(b, head.sid, iid, step, *c) for c in x["bodies"])}
        kept = [v for v in earlier.values() if v[0] not in x["gone"]]
        pasts[iid] = history(iid, kept, x["past"][3], head.roster[10],
                             [v[0] for v in x["retire"]])
    return W.trees(b, head.sid, None, None, rows, pasts, None)


def create(path, code=None, entered=None, **secrets):
    """Return the open vault and its printed code.

    The person types the first code back before the file exists. entered is a function that
    gets the printed code and returns what was typed. Without one, the test types it correctly.
    """
    R.need(not os.path.exists(path), "destination exists")
    b, code = W.Batch(), code or rnd(32)
    ring = W.new_ring()
    vault = W.owner(b, ring)
    home = change(b, vault, vault, ring)
    card = W.profile(b, ring, R.code_public(code), [], [vault, home.sid])
    heads = {b"P": card, b"U": W.password_box(ring, **secrets), b"O" + vault: vault,
             b"S" + home.sid: home.digest}
    text = printed(ring[0], code)
    R.prove_code(b.blocks.get, card, *typed(entered(text) if entered else text))
    v = Vault(path, R.FIRST, new=True)
    v.get = R.sql_store(v.db)

    def verify():
        v.opened = R.open_file(v.get, read_heads(v.db), R.FIRST, **secrets)
    W.commit(v.db, b, {n: (None, x) for n, x in heads.items()}, verify)
    return v, text


def opened_copy(target, known, secrets):
    """A copy that does not open does not stay."""
    try:
        return Vault(target, known, **secrets)
    except ValueError:
        os.remove(target)
        raise


def back_up(vault, target, **secrets):
    """A complete closed copy, opened again before it counts. Return what does not open."""
    R.need(not os.path.exists(target), "destination exists")
    with closing(sqlite3.connect(target)) as copy:
        vault.db.backup(copy)
    with opened_copy(target, vault.remember(), secrets) as check:
        return check.opened.faults


def restore(backup, target, known, **secrets):
    """A backup opens as a separate file. Return what is older, missing or does not open."""
    R.need(not os.path.exists(target), "destination exists")
    with closing(sqlite3.connect(backup)) as old, closing(sqlite3.connect(target)) as new:
        old.backup(new)
    with opened_copy(target, R.FIRST, secrets) as v:
        now = {s: (r, h) for s, r, h in v.remember()[2] if s not in v.opened.faults}
        return sorted(s for s, r, h in known[2] if s not in now or now[s][0] < r)
