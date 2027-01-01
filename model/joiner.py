"""Join one item and its opened history. All inputs remain intact on refusal."""
from cbor import enc


def history(iid, earlier, removed=(), limit=10, keep=()):
    """A slot for an erased ID still counts. A later merge cannot fill that slot.

    keep holds the IDs that were current until now. They stay for one more change.
    """
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("history limit")
    erased = set(removed)
    bodies = {v[0]: v for v in earlier}
    order = sorted(bodies.keys() | erased, reverse=True)
    erased.update(set(order[limit:]) - set(keep))
    return {1: iid, 2: [bodies[k] for k in order if k not in erased],
            3: sorted(erased, reverse=True)}


def replace(entry, past, version, limit=10):
    """Ordinary edits and explicit resolutions replace all reviewed tips."""
    iid = entry[1]
    if version[0][:8] <= max(v[0][:8] for v in entry[2]):
        raise ValueError("version order")
    return ({**entry, 2: [version]},
            history(iid, entry[2] + past[2], past[3], limit, [v[0] for v in entry[2]]))


def merge(left, right, content, limit=10):
    """Each side is (current entry, history) or None for an absent item."""
    sides = [v for v in (left, right) if v is not None]
    if not sides:
        raise ValueError("missing item")
    extra = [{k: val for k, val in e.items() if k != 2} for e, _ in sides]
    if enc(extra[0]) != enc(extra[-1]):
        raise ValueError("different item IDs or unknown metadata")
    iid = extra[0][1]
    erased, replaced, versions = set(), set(), {}
    for entry, past in sides:
        if past[1] != iid:
            raise ValueError("wrong history")
        erased.update(past[3])
        replaced.update(v[0] for v in past[2])
        for v in entry[2] + past[2]:
            old = versions.setdefault(v[0], v)
            if old != v:
                if old[1] is None or v[1] is None or content(old) != content(v):
                    raise ValueError("different content for one version")
                # Keep the left (already accepted) representation.
    # A version that the accepted save still shows stays once more, even if a draft erased it.
    current = {v[0] for v in left[0][2]} & (replaced | erased) if left else set()
    erased -= current
    # What only the draft erased stays, if the accepted save has it. The limit of that save decides.
    erased -= {v[0] for v in left[1][2]} if left else set()
    replaced |= current
    tips = sorted(versions.keys() - replaced - erased)
    if not tips or len(tips) > 16:
        raise ValueError("review both copies before saving")
    return ({**extra[0], 2: [versions[k] for k in tips]},
            history(iid, [versions[k] for k in replaced], erased, limit, current))
