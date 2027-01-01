"""Deterministic CBOR subset. Schema checks belong to the caller."""
MAXD = 16


class Bad(ValueError):
    pass


def _h(major, n):
    if type(n) is not int or not 0 <= n < 1 << 64:
        raise Bad("unsigned number")
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in enumerate((1, 2, 4, 8), 24):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")


def enc(value, depth=0):
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return _h(0, value)
    if isinstance(value, bytes):
        return _h(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _h(3, len(raw)) + raw
    if depth >= MAXD:
        raise Bad("depth")
    if isinstance(value, (list, tuple)):
        return _h(4, len(value)) + b"".join(enc(x, depth + 1) for x in value)
    if not isinstance(value, dict):
        raise Bad("type")
    return _h(5, len(value)) + b"".join(
        _h(0, k) + enc(value[k], depth + 1) for k in sorted(value))


def dec(data):
    value, end = _decode(data, 0, 0)
    if end != len(data):
        raise Bad("trailing bytes")
    return value


def _number(data, pos):
    if pos >= len(data):
        raise Bad("short")
    mt, info = data[pos] >> 5, data[pos] & 31
    pos += 1
    if mt == 7:
        if info not in (20, 21, 22):
            raise Bad("simple")
        return mt, info, pos
    if info < 24:
        return mt, info, pos
    if info > 27:
        raise Bad("indefinite")
    size = 1 << (info - 24)
    if pos + size > len(data):
        raise Bad("short")
    n = int.from_bytes(data[pos:pos + size], "big")
    if n < (24 if size == 1 else 1 << (4 * size)):
        raise Bad("not shortest")
    return mt, n, pos + size


def _decode(data, pos, depth):
    mt, n, pos = _number(data, pos)
    if mt == 0:
        return n, pos
    if mt == 7:
        return (False, True, None)[n - 20], pos
    if n > len(data) - pos:
        raise Bad("short")
    if mt in (2, 3):
        raw = data[pos:pos + n]
        if mt == 2:
            return raw, pos + n
        try:
            return raw.decode("utf-8"), pos + n
        except UnicodeDecodeError as exc:
            raise Bad("utf-8") from exc
    if mt not in (4, 5):
        raise Bad("major type")
    if depth >= MAXD:
        raise Bad("depth")
    if mt == 4:
        items = []
        for _ in range(n):
            value, pos = _decode(data, pos, depth + 1)
            items.append(value)
        return items, pos
    result, last = {}, -1
    for _ in range(n):
        key_type, k, pos = _number(data, pos)
        if key_type or k <= last:
            raise Bad("map key")
        last = k
        result[k], pos = _decode(data, pos, depth + 1)
    return result, pos
