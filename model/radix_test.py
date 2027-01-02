"""Self-checks with a byte store in place of the object layer. Run with python3 -B."""
import unittest

import cbor
import radix
from prim import H


def ident(n):
    return n.to_bytes(16, "big")


PTR = [bytes(32), b"k" * 32]
LIVE = [bytes([1]) * 24, PTR, PTR]
DELETED = [bytes([2]) * 24, None, None]


class RadixTest(unittest.TestCase):
    def setUp(self):
        self.objects = {}
        self.reads = []

    def put(self, raw):
        address = (len(self.objects) + 1).to_bytes(32, "big")
        self.objects[address] = raw
        return [address, bytes(32)]

    def read(self, ptr):
        self.reads.append(ptr[0])
        return self.objects[ptr[0]]

    def test_split_and_edit(self):
        self.assertIsNone(radix.update(None, {}, 1, self.read, self.put))
        for kind, limit in ((1, 61), (6, 64)):
            ids = [ident(i) for i in range(1, limit + 2)]
            rows = {i: {1: i, 2: [LIVE]} if kind == 1 else [i, PTR] for i in reversed(ids)}
            extra = ids.pop()
            leaf = radix.update(None, {i: rows[i] for i in ids}, kind, self.read, self.put)
            self.assertIn(3, cbor.dec(self.read(leaf[1])))
            root = radix.update(leaf, {extra: rows[extra]}, kind, self.read, self.put)
            self.assertEqual(dict(radix.walk(root, kind, self.read)), rows)
            self.assertIsNone(radix.lookup(leaf, extra, kind, self.read))
            before = cbor.dec(self.read(root[1]))[4]
            self.reads.clear()
            size = len(self.objects)
            change = {1: extra, 2: [DELETED]} if kind == 1 else [extra, root[1]]
            edited = radix.update(root, {extra: change}, kind, self.read, self.put)
            side = H(extra)[0] >> 4
            self.assertEqual(self.reads, [root[1][0], before[side][1][0]])
            self.assertEqual(len(self.objects) - size, 2)
            after = cbor.dec(self.read(edited[1]))[4]
            self.assertEqual(after[:side] + after[side + 1:], before[:side] + before[side + 1:])
            self.assertEqual([c[0] for c in radix.changes(root, edited, kind, self.read, self.read)],
                             [extra])
            self.assertEqual(len(list(radix.changes(leaf, root, kind, self.read, self.read))), 1)
            self.assertEqual(radix.lookup(edited, extra, kind, self.read), change)
            self.assertEqual(radix.lookup(root, extra, kind, self.read), rows[extra])

    def test_conflict_and_closed_rows(self):
        i = ident(1)
        row = {1: i, 2: [LIVE, DELETED]}
        root = [1, self.put(cbor.enc({1: 0, 2: b"", 3: [radix._wire(row)]}))]
        self.assertEqual(radix.lookup(root, i, 1, self.read), row)
        edited = radix.update(root, {i: {1: i, 2: [DELETED]}}, 1, self.read, self.put)
        self.assertEqual(radix.lookup(edited, i, 1, self.read), {**row, 2: [DELETED]})
        for bad in ({91: b"x"}, {2: []}, {3: 1}, {4: True}, {2: [DELETED, LIVE]}, {2: [LIVE, LIVE]},
                    {2: [[i, None, PTR]]}, {2: [[i, PTR, None]]}, {2: [[bytes(16), PTR, PTR]]}):
            invalid = {**row, **bad}
            with self.assertRaises(radix.Invalid):
                radix.update(None, {i: invalid}, 1, self.read, self.put)
            edge = [1, self.put(cbor.enc({1: 0, 2: b"", 3: [radix._wire(invalid)]}))]
            with self.assertRaises(radix.Invalid):
                radix.lookup(edge, i, 1, self.read)

    def test_damaged_nodes(self):
        a, b = [ident(1), PTR], [ident(2), PTR]
        leaf = {1: 0, 2: b"", 3: [a, b]}
        for bad in ({1: False}, {2: b"x"}, {3: [a]}, {3: [b, a]}, {3: [a, a]},
                    {4: [None] * 16}, {90: 1}, {90: bytes(11264)}):
            edge = [2, self.put(cbor.enc({**leaf, **bad}))]
            with self.assertRaises(radix.Invalid):
                list(radix.walk(edge, 6, self.read))
        for edge in ([True, PTR], [1 << 32, PTR], [1, [b"", b""]],
                     [2, self.put(cbor.enc({1: 0, 2: b"", 4: [None] * 15 + [[1, PTR]]}))]):
            with self.assertRaises(radix.Invalid):
                list(radix.walk(edge, 6, self.read))

    def test_deep_path(self):
        i = ident(9)
        row = {1: i, 2: [LIVE]}
        path = H(i).hex()
        edge = [1, self.put(cbor.enc({1: 16, 2: H(i)[:8], 3: [radix._wire(row)]}))]
        for depth in reversed(range(16)):
            children = [None] * 16
            children[int(path[depth], 16)] = edge
            prefix = bytes.fromhex(path[:depth] + "0" * (depth % 2))
            edge = [1, self.put(cbor.enc({1: depth, 2: prefix, 4: children}))]
        self.assertEqual(radix.lookup(edge, i, 1, self.read), row)
        self.assertEqual(len(self.reads), 17)
        self.objects[self.reads[16]] = cbor.enc({1: 16, 2: H(i)[:8], 4: [[1, PTR]] + [None] * 15})
        with self.assertRaises(radix.Invalid):
            radix.lookup(edge, i, 1, self.read)


if __name__ == "__main__":
    unittest.main()
