"""Shared steps and the paired-test helpers. Only invented data."""
import ast
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from prim import H, rnd
import reader as R
import writer as W
from joiner import merge, replace


def refuses(reason, func, *args, **named):
    try:
        func(*args, **named)
    except ValueError as exc:
        if str(exc) != reason:
            raise
        return
    raise AssertionError("Expected refusal: " + reason)


def signing(ring):
    return ring[1][1]


def new_vault(organization=False, founder=None):
    batch, ring = W.Batch(), W.new_ring()
    owners = [founder] if organization else None
    vault = W.owner(batch, ring, organization, owners=owners, voters=owners)
    return batch, ring, vault


def change(b, vault, owner_hash, owner, people=(), previous=None, actor=None,
           receipt=None, contents=None, control=False, source=None, limit=None):
    """Changes take effect without a preliminary owner check. An actor who is a listed
    individual owner opens the section with the organization's keys."""
    actor = actor or owner
    seed = signing(actor)
    opener = owner if previous and W.party(actor) in previous.owner[6] else actor
    if contents is None:
        before = R.View(b.blocks.get, previous, opener) if previous else None
        contents = (before.current, before.past) if before else (None, None)
    keys = W.access(b, seed, vault, owner_hash, people, previous, receipt, control, source, limit)
    roots = W.tops(b, keys, *contents)
    result = W.save(b, keys.sid, keys.digest, seed, roots, previous)
    if previous is None:
        return R.advance(b.blocks.get, vault, keys.sid, result, None, owner_hash)
    return R.take(b.blocks.get, previous, result, owner_hash, opener)


def enroll(b, prior, owner, actor, target, role=3, history=True, grant=None):
    party = W.member(target, role, history)
    scope = [0, prior.roster[0], prior.sid]
    if grant is None:
        secret, package = W.invite(actor, party[:3], scope, role, history, 1, 10)
        proof = W.accept(target, secret, package, 2)
        grant = W.confirm(b, actor, secret, package, proof, 3, prior.used)
    members = [p[:5] for p in prior.roster[6]] + [party]
    return change(b, scope[1], prior.roster[1], owner, members, prior, actor, grant)


def invite_device(b, ring, device, home):
    """The receipt for one new device. device has the identity's ID and its own keys."""
    scope = [1, home.roster[0], home.sid]
    secret, package = W.invite(ring, W.party(device), scope, 0, False, 1, 10)
    return W.confirm(b, ring, secret, package, W.accept(device, secret, package, 2), 3, set())


SEEN = object()


def checkpoint(b, head, ring, signer=None, shown=SEEN):
    """The next save says that this owner opened everything through the present one."""
    signer = signer or ring
    report = R.audit(b.blocks.get, head, ring, R.check_from(head, signer[0]))
    R.confirm(report, report if shown is SEEN else shown)
    return certify(b, head, signer)


def certify(b, head, signer):
    raw = W.save(b, head.sid, head.access, signing(signer), head.body[4:6], head, True)
    return R.take(b.blocks.get, head, raw, head.roster[1])


def publish(b, view, ring, entries, histories, newest=None, signer=None):
    parent = view.head
    k1, k2, seed = R.open_keys(view.get, parent, ring)
    seed = signing(signer) if signer else seed
    keys = W.Access(parent.sid, parent.access, k1, k2)
    edges = W.trees(b, parent.sid, view.current, view.past, entries, histories, view.obj)
    roots = W.tops(b, keys, *edges)
    h = W.save(b, parent.sid, parent.access, seed, roots, parent)
    return R.take(view.get, parent, h, newest or parent.roster[1], ring)


def login(b, sid, iid, step, secret=b"synthetic"):
    field = {1: H(iid)[:16], 2: "Password", 3: 1, 4: secret, 5: True}
    return W.version(b, sid, iid, step, {3: 1, 4: "Example"}, {3: [field]})


def one(b, head, ring, iid, value, signer=None):
    """signer is the individual owner who opened the section with the organization's keys."""
    view = R.View(b.blocks.get, head, ring)
    entry, past = view.entry(iid), view.history(iid)
    if entry is None:
        changes = {1: iid, 2: [login(b, head.sid, iid, 1, value)]}
        return publish(b, view, ring, {iid: changes}, {}, signer=signer)
    step = max(int.from_bytes(v[0][:8], "big") for v in entry[2]) + 1
    v = (login(b, head.sid, iid, step, value) if value is not None
         else W.version(b, head.sid, iid, step))
    entry, past = replace(entry, past, v, head.roster[10])
    return publish(b, view, ring, {iid: entry}, {iid: past}, signer=signer)


def trial(switch, reason, attempt):
    """Only the negative fixture may omit a check. Require an observable adverse result."""
    try:
        attempt(True)
    except R.Refused as err:
        if str(err) != reason:
            raise
    else:
        raise AssertionError(switch + ": protection failed")
    if attempt(False) is not True:
        raise AssertionError(switch + ": no adverse outcome, test proves nothing")
    print(switch, "refused succeeded")


def harm(switch, attempt):
    """A pair for a rule that keeps something usable: the harm is absent, then present."""
    for enabled in (True, False):
        if attempt(enabled) is enabled:
            raise AssertionError(switch + ": " + ("protection failed" if enabled else "no harm"))
    print(switch, "refused succeeded")


def sites():
    """How many checks give each reason. A reason of one check removes that check alone."""
    found = Counter()
    for name in ("reader.py", "writer.py", "service.py"):
        for node in ast.walk(ast.parse((Path(__file__).parent / name).read_text())):
            if isinstance(node, ast.Call) and ast.unparse(node.func) in ("need", "R.need"):
                found[getattr(node.args[1], "value", None)] += 1
    return found


SITES = sites()


def guard(switch, reason, attempt):
    """Remove just the one check with this reason inside this test, never a crypto primitive."""
    assert SITES[reason] == 1, (reason, SITES[reason])

    def run(enabled):
        if enabled:
            return attempt()
        check = R.need
        seen = []

        def without(condition, error):
            if not condition and error == reason:
                seen.append(error)
            else:
                check(condition, error)

        with patch.object(R, "need", without):
            result = attempt()
        assert seen and set(seen) == {reason}, (switch, seen)
        return result
    trial(switch, reason, run)


DIRECTORY = b"invented folder."


def organization(first):
    b, entity, vault = new_vault(True, first)
    get = b.blocks.get
    keys = W.access(b, signing(entity), vault, vault, [W.member(first)], control=True)
    sid = keys.sid
    item = W.version(b, sid, DIRECTORY, 1, {3: 9, 4: "Directory"}, {})
    edges = W.trees(b, sid, None, None, {DIRECTORY: {1: DIRECTORY, 2: [item]}}, {}, None)
    digest = W.save(b, sid, keys.digest, signing(entity), W.tops(b, keys, *edges))
    return b, entity, vault, R.advance(get, vault, sid, digest)


def replay(b, live, local, ring, iid, old_ring=None):
    """Reissue foreign versions with fresh keys. Only the accepted head is a parent."""
    get, old_ring = b.blocks.get, old_ring or ring
    fork = R.validate_draft(get, live, local, ring[0])
    target, source = R.View(get, live, ring), R.View(get, local, old_ring)
    base = R.View(get, R.trace(get, live.roster[0], live.sid, fork, R.FIRST), old_ring)
    if base.entry(iid) == source.entry(iid) and base.history(iid) == source.history(iid):
        return live  # The draft did not change this item.
    left = (target.entry(iid), target.history(iid)) if target.entry(iid) else None
    right = (source.entry(iid), source.history(iid)) if source.entry(iid) else None
    entry, past = merge(left, right, lambda v: source.logical(iid, v), live.roster[10])
    accepted = {v[0]: v for v in left[0][2] + left[1][2]} if left else {}

    def fresh(v):
        if v[0] in accepted:
            return accepted[v[0]]
        if v[1] is None:
            return v
        summary, details = source.read(iid, v)
        for f in details.get(4, []):
            f[2] = W.attachment(b, live.sid, f[0], source.file(f[0], f[2]))
        new = W.version(b, live.sid, iid, None, summary, details, vid=v[0])
        assert new[1] != v[1] and new[2] != v[2]
        return new

    entry[2] = [fresh(v) for v in entry[2]]
    past[2] = [fresh(v) for v in past[2]]
    return publish(b, target, ring, {iid: entry}, {iid: past})
