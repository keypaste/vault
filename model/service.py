"""A pretend ordering service for tests. It holds no key and opens nothing."""
import reader as R

LIMIT = 60000  # Addresses in each part of a block list except the last.


class Service:
    def __init__(self):
        self.blocks, self.heads, self.needs = {}, {}, {}
        self.first = {}  # vault to the section that was accepted first: it orders owner records
        self.cards = {}  # identity ID to the record that its accepted home save names
        self.owned = {}  # identity ID to its signed records and the boxes of the newest

    def send(self, vault, sid, digest, blocks, lists, card=None, others=None):
        """Accept one successor, or say again that this save was accepted.

        blocks maps addresses to bytes. lists are the signed block lists of this save.
        card is the first identity record. It comes with the first save of its home.
        others names the accepted save of each other section. A key change in home needs it.
        """
        live = self.heads.get(sid)
        if live and digest in R.chain(self.blocks.get, live.digest):
            return "accepted"
        new = {R.H(data): data for data in blocks.values()}
        votes = {k: v for k, v in blocks.items() if k[:1] == b"N" and len(k) == 33}
        new.update(votes)  # They are beside the owner record, not in a block list.

        def get(address):
            return new.get(address) or self.blocks.get(address)
        # A section can start here with a later save, or go on with a later check. Then the lists
        # name its whole chain and everything that its kept saves need.
        whole = not live or self.skips(get, live, digest)
        head = (R.trace(get, vault, sid, digest, R.FIRST) if whole else
                R.advance(get, vault, sid, digest, live))
        self.one_order(vault, head, live, get)
        if live and head.owner[2] == 0 and sid == self.first[vault] and head.roster[1] != live.roster[1]:
            R.need(all((others or {}).get(s) == h.digest for s, h in self.heads.items()
                       if h.roster[0] == vault and s != sid), "another save of a section")
        author = R.signed(get, digest, b"save", 7)[1]
        added, dropped = self.read_lists(sid, digest, author, lists)
        old = self.needs.get(sid, set())
        before = set() if whole else old
        needs, signed = before | added, R.records(get, head)
        R.need(R.boxes(head) | signed <= needs, "block list not complete")
        R.need(not dropped or head.last == head.revision, "only a check drops blocks")
        R.need(dropped <= before, "drops what it never added")
        R.need(not dropped & signed, "signed records stay")
        R.need(not dropped & set(head.body[4:6]), "drops what it needs")
        pid, person, mine = head.owner[3], head.person, set()
        if card and not live and not head.owner[2]:
            found = R.profile(get, card)
            R.need(found[1] is None and found[8] == [vault, sid]
                   and [found[0], *found[2:4]] == head.owner[3:6], "first record of another home")
            person = card
        if head.owner[2] == 0 and self.first.get(vault, sid) == sid:
            R.need(live or person, "a vault starts with its home")
            R.home_keys(get, head)
        named = self.cards.get(pid)
        R.need(not person or not named or R.signed(get, named, b"person", 10)[0][8] == [vault, sid],
               "another home of this identity")
        if person:  # The record names its boxes, so the service can replace them itself.
            mine = R.identity_records(get, person)
        R.need(all(get(a) for a in added | mine), "upload not complete")
        self.blocks.update((a, get(a)) for a in added | mine)
        self.blocks.update((b"N" + a, get(b"N" + a)) for a in signed if b"N" + a in new)
        unused = dropped | old - needs
        if person:
            unused |= self.owned.get(pid, set()) - mine
            self.cards[pid], self.owned[pid] = person, mine
        self.needs[sid], self.heads[sid] = needs - dropped, head
        self.first.setdefault(vault, sid)
        for address in self.unneeded(unused):
            self.blocks.pop(address, None)
        return "accepted"

    @staticmethod
    def skips(get, live, digest):
        body = R.signed(get, digest, b"save", 7)[0]
        return body[2] != live.digest and body[6] is not None and live.digest in R.chain(get, digest)

    def unneeded(self, addresses):
        """One section or identity never decides for another. A block goes when nobody needs it."""
        return addresses - set().union(*self.needs.values(), *self.owned.values())

    def one_order(self, vault, head, live, get):
        """Owner and identity records count only through the one section that orders each.

        A row changes with its record, role or history flag. A new locked copy changes nothing.
        """
        first = self.first.get(vault, head.sid)
        R.need(head.roster[8] == (head.owner[2] == 1 and head.sid == first), "second first section")
        R.need(head.sid == first or head.roster[1] == self.heads[first].roster[1],
               "owner record behind the first section")

        def rows(h):
            owners = [(p[0], r[0]) for p, r in zip(h.owner[6], h.owner[9])] if h.roster[8] else []
            return owners + [(p[0], p[6], *p[3:5]) for p in h.roster[6]]
        for pid, record, *_ in set(rows(head)) - set(rows(live) if live else ()):
            counts = self.cards.get(pid)
            R.need(record == counts if counts else
                   R.signed(get, record, b"person", 10)[0][1] is None, "identity record without its save")

    @staticmethod
    def read_lists(sid, digest, author, lists):
        """The save fixes both sets, so a repeat gives the same parts. A missing part shows."""
        added, dropped = [], []
        for at, raw in enumerate(lists, 1):
            (section, save, part, parts, more, less), signer = R.unseal(raw, b"blocks", 6)
            R.need([section, save, signer, part, parts] == [sid, digest, author, at, len(lists)],
                   "block list")
            size = len(more) + len(less)
            R.need(size == LIMIT or at == len(lists) and (0 < size < LIMIT or at == 1 and not size),
                   "block list size")
            R.need(not (dropped and more), "added before dropped")
            added += more
            dropped += less
        R.need(all(x == sorted(set(x)) for x in (added, dropped)), "block order")
        R.need(not set(added) & set(dropped), "block both added and dropped")
        return set(added), set(dropped)
