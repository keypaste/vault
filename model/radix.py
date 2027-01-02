"""Encrypted list indexes. The caller opens and seals objects of the chosen kind.

The writer and reader implement the layout independently, except for the form of a
row. Both use deterministic CBOR and the hash primitive. A count includes deletion marks.
"""
import cbor
from prim import H


class Invalid(ValueError):
    """A list object or a proposed edit is malformed."""


class Oversize(Invalid):
    """The list cannot be represented within a format limit."""


# Writer

LIMIT = 11264  # one size limit for every node, before padding


def _route(iid, depth):
    """The first depth half-bytes of the hashed item ID."""
    return int.from_bytes(H(iid)[:8], "big") >> (64 - 4 * depth)


def _header(depth, route):
    prefix = (route << (4 * (depth % 2))).to_bytes((depth + 1) // 2, "big")
    return {1: depth, 2: prefix}


def _pointer(value):
    return (isinstance(value, list) and len(value) == 2
            and all(isinstance(x, bytes) and len(x) == 32 for x in value))


def _count(edge):
    if edge is None:
        return 0
    if not (isinstance(edge, list) and len(edge) == 2 and _pointer(edge[1])
            and type(edge[0]) is int and edge[0] > 0):
        raise Invalid("list edge")
    if edge[0] >= 1 << 32:
        raise Oversize("list count")
    return edge[0]


def _identifier(value):
    return isinstance(value, bytes) and len(value) == 16 and value != bytes(16)


def _row_id(kind, row):
    if kind == 6:
        if not (isinstance(row, list) and len(row) == 2
                and _identifier(row[0]) and _pointer(row[1])):
            raise Invalid("history row")
        return row[0]
    if not (isinstance(row, dict) and _identifier(row.get(1)) and isinstance(row.get(2), list)):
        raise Invalid("current row")
    if set(row) != {1, 2} or not row[2]:
        raise Invalid("current row members")
    if len(row[2]) > 16:
        raise Oversize("versions")
    previous = b""
    for version in row[2]:
        if not (isinstance(version, list) and len(version) == 3
                and type(version[0]) is bytes and len(version[0]) == 24
                and any(version[0][:8]) and version[0] > previous):
            raise Invalid("version")
        if version[1:] != [None, None] and not (_pointer(version[1]) and _pointer(version[2])):
            raise Invalid("version pointers")
        previous = version[0]
    return row[1]


def _check_changes(kind, changes):
    if type(kind) is not int or kind not in (1, 6):
        raise Invalid("list kind")
    for iid, row in changes.items():
        if _row_id(kind, row) != iid:
            raise Invalid("change ID")


def _wire(row):
    """A current row is [item ID, versions] in a node, like a history row."""
    return [row[1], row[2]] if type(row) is dict and row.keys() == {1, 2} else row


def _rows(values, kind):
    """The rows of a node in the form that the callers use."""
    return [{1: v[0], 2: v[1]} if kind == 1 and type(v) is list and len(v) == 2 else
            v if kind == 6 else None for v in values]


def _emit(count, raw, put):
    if count >= 1 << 32:
        raise Oversize("list count")
    ptr = put(raw)
    if not _pointer(ptr):
        raise Invalid("written pointer")
    return [count, ptr]


def _leaf(header, rows, put):
    if len(rows) <= 64:
        raw = cbor.enc({**header, 3: [_wire(rows[i]) for i in sorted(rows)]})
        if len(raw) <= LIMIT:
            return _emit(len(rows), raw, put)
    if len(rows) == 1 or header[1] == 16:
        raise Oversize("list leaf")
    return None


def _branch(header, children, put):
    raw = cbor.enc({**header, 4: children})
    if len(raw) > LIMIT:
        raise Oversize("list branch")
    return _emit(sum(map(_count, children)), raw, put)


def _load(edge, header, read, kind, route):
    """Validate what will be rewritten."""
    raw = read(edge[1])
    depth = header[1]
    if len(raw) > LIMIT:
        raise Oversize("list node")
    try:
        node = cbor.dec(raw)
    except cbor.Bad as exc:
        raise Invalid("list CBOR") from exc
    if not (isinstance(node, dict) and type(node.get(1)) is int and node[1] == depth
            and node.get(2) == header[2] and set(node) in ({1, 2, 3}, {1, 2, 4})):
        raise Invalid("list path or shape")
    if 4 in node:
        children = node.pop(4)
        if not (depth < 16 and isinstance(children, list) and len(children) == 16
                and sum(map(_count, children)) == edge[0]):
            raise Invalid("branch depth or count")
        return node, children, None
    values = node.pop(3)
    if not isinstance(values, list) or len(values) != edge[0]:
        raise Invalid("leaf count")
    if len(values) > 64:
        raise Oversize("leaf rows")
    rows = {}
    previous = b""
    for row in _rows(values, kind):
        iid = _row_id(kind, row)
        if iid <= previous or _route(iid, depth) != route:
            raise Invalid("leaf order or path")
        rows[iid] = row
        previous = iid
    return node, None, rows


def update(root, changes, kind, read, put):
    """Apply ID -> row replacements once per affected node. Stage puts until success."""
    _check_changes(kind, changes)
    _count(root)

    def rewrite(edge, pending, depth, route):
        if not pending:
            return edge
        header = _header(depth, route)
        children = None
        if edge is not None:
            header, children, old = _load(edge, header, read, kind, route)
            if old is not None:
                pending = {**old, **pending}
        if children is None:
            result = _leaf(header, pending, put)
            if result is not None:
                return result
            children = [None] * 16
        parts = [{} for _ in range(16)]
        for iid, row in pending.items():
            parts[_route(iid, depth + 1) & 15][iid] = row
        for side in range(16):
            children[side] = rewrite(children[side], parts[side], depth + 1, 16 * route + side)
        return _branch(header, children, put)

    return rewrite(root, changes, 0, 0)


# Reader

def _valid_id(x):
    return type(x) is bytes and len(x) == 16 and any(x)


def _valid_ptr(p):
    return type(p) is list and len(p) == 2 and all(type(b) is bytes and len(b) == 32 for b in p)


def _edge_size(edge):
    if edge is None:
        return 0
    if type(edge) is not list or len(edge) != 2 or not _valid_ptr(edge[1]):
        raise Invalid("list pointer")
    n = edge[0]
    if type(n) is not int or n <= 0:
        raise Invalid("nonpositive list count")
    if n > 0xffffffff:
        raise Oversize("list count")
    return n


def _read_id(row, kind):
    if kind == 6:
        if type(row) is not list or len(row) != 2 or not _valid_id(row[0]) or not _valid_ptr(row[1]):
            raise Invalid("history entry")
        return row[0]
    if type(row) is not dict or not _valid_id(row.get(1)) or type(row.get(2)) is not list:
        raise Invalid("current entry")
    if not row[2] or len(row) != 2:
        raise Invalid("current entry members")
    if len(row[2]) > 16:
        raise Oversize("versions")
    ids = []
    for v in row[2]:
        if (type(v) is not list or len(v) != 3 or type(v[0]) is not bytes
                or len(v[0]) != 24 or v[0][:8] == bytes(8)):
            raise Invalid("version ID or shape")
        if not (v[1] is None and v[2] is None) and not all(map(_valid_ptr, v[1:])):
            raise Invalid("version pointers")
        ids.append(v[0])
    if ids != sorted(set(ids)):
        raise Invalid("version order")
    return row[1]


def _read_node(raw, count, kind, depth, prefix):
    if len(raw) > LIMIT:
        raise Oversize("node bytes")
    try:
        node = cbor.dec(raw)
    except cbor.Bad as exc:
        raise Invalid("list CBOR") from exc
    if type(node) is not dict or type(node.get(1)) is not int or node[1] != depth or node.get(2) != prefix:
        raise Invalid("wrong list depth or prefix")
    if len(node) != 3:
        raise Invalid("unknown node data")
    if 3 in node:
        rows = node[3]
        if type(rows) is not list or len(rows) != count:
            raise Invalid("leaf shape or count")
        if count > 64:
            raise Oversize("leaf rows")
        pairs = []
        for row in _rows(rows, kind):
            iid = _read_id(row, kind)
            if pairs and iid <= pairs[-1][0]:
                raise Invalid("item order")
            if depth:
                if H(iid).hex()[:depth] != prefix.hex()[:depth]:
                    raise Invalid("misplaced item")
            pairs.append((iid, row))
        return pairs, None
    children = node.get(4)
    if depth == 16 or type(children) is not list or len(children) != 16:
        raise Invalid("branch depth or shape")
    if sum(map(_edge_size, children)) != count:
        raise Invalid("child counts")
    return None, children


def _extend(prefix, depth, side):
    return prefix[:-1] + bytes([prefix[-1] | side]) if depth % 2 else prefix + bytes([side << 4])


def _visit(root, kind, read, target, on_error):
    if type(kind) is not int or kind not in (1, 6):
        raise Invalid("list kind")

    def visit(edge, depth, prefix):
        if edge is None:
            return
        try:
            count = _edge_size(edge)
            pairs, children = _read_node(read(edge[1]), count, kind, depth, prefix)
        except Exception as exc:
            if on_error is None:
                raise
            on_error(depth, prefix, exc)
            return
        if pairs is not None:
            yield from pairs
            return
        for side, child in enumerate(children):
            if target is None or int(target.hex()[depth], 16) == side:
                yield from visit(child, depth + 1, _extend(prefix, depth, side))

    yield from visit(root, 0, b"")


def walk(root, kind, read, on_error=None):
    """Yield (ID, row). Optional on_error(depth, prefix, error) skips a failed subtree."""
    yield from _visit(root, kind, read, None, on_error)


def lookup(root, iid, kind, read):
    """Validate one path and its complete leaf, then return the row or None."""
    if not _valid_id(iid):
        raise Invalid("lookup ID")
    for key, row in _visit(root, kind, read, H(iid), None):
        if key == iid:
            return row
    return None


def changes(old, new, kind, read_old, read_new):
    """Yield (ID, old row, new row) for rows that differ. Equal pointers need no reading."""
    def rows(edge, depth, prefix, read):
        if edge is None:
            return {}, None
        pairs, children = _read_node(read(edge[1]), _edge_size(edge), kind, depth, prefix)
        return dict(pairs or ()), children

    def every(edge, depth, prefix, read):
        found, children = rows(edge, depth, prefix, read)
        for side, child in enumerate(children or ()):
            found.update(every(child, depth + 1, _extend(prefix, depth, side), read))
        return found

    def compare(a, b, depth, prefix):
        if a == b:
            return
        left, right = rows(a, depth, prefix, read_old), rows(b, depth, prefix, read_new)
        if left[1] and right[1]:
            for side in range(16):
                yield from compare(left[1][side], right[1][side], depth + 1,
                                   _extend(prefix, depth, side))
            return
        before, after = every(a, depth, prefix, read_old), every(b, depth, prefix, read_new)
        for iid in sorted(before.keys() | after.keys()):
            if before.get(iid) != after.get(iid):
                yield iid, before.get(iid), after.get(iid)

    yield from compare(old, new, 0, b"")
