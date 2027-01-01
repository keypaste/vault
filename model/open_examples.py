"""Open the example files with the reader only. Compare with examples/expected.json."""
import base64
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from prim import H, ed_ok
import reader as R

FOLDER = Path(__file__).resolve().parent / "examples"


def value(x):
    if isinstance(x, str) and x.startswith("hex:"):
        return bytes.fromhex(x[4:])
    return [value(v) for v in x] if isinstance(x, list) else x


WORDS = ("needs newer app", "older than last seen", "does not match last seen", "not renewed",
         "not confirmed by home", "list of sections can be incomplete", R.BROKEN,
         "cannot be compared with the save before")


def word(reason):
    """The result for a person. The reasons of this reader are more exact."""
    if reason == "history locked":
        return "not allowed"
    return next((w for w in WORDS if reason.endswith(w)),
                "missing" if reason.startswith("missing") else "damaged")


def text(x):
    """JSON form. A long value is given by its length and SHA-256."""
    raw = x.encode() if isinstance(x, str) else x
    if isinstance(raw, bytes) and len(raw) > 1024:
        return {"length": len(raw), "sha256": H(raw).hex()}
    if isinstance(x, bytes):
        return "hex:" + x.hex()
    if isinstance(x, dict):
        return {text(k) if isinstance(k, bytes) else str(k): text(v) for k, v in x.items()}
    return [text(v) for v in x] if isinstance(x, (list, tuple)) else x


def report(opened):
    """Everything that a reader can show: each section, item, version and fault."""
    result = {"identity": text(opened.card[0]), "sections": {}, "faults": {
        k.hex(): word(v) for k, v in opened.faults.items()}, "warnings": {
        {b"R": "recovery box", b"U": "unlock box"}.get(k, k.hex()): [word(x) for x in v]
        for k, v in opened.warnings.items()}}
    for sid, head in opened.sections.items():
        if sid in opened.faults:
            continue
        head = opened.shown.get(sid, head)
        view = R.View(opened.get, head, opened.rings[sid])
        items, faults = view.contents()
        result["sections"][sid.hex()] = {
            "revision": head.revision, "last_check": head.last, "list_faults": [[p, word(e)] for p, e in faults],
            "items": {i.hex(): {"current": [text([v[0], word(v[1]) if type(v[1]) is str else v[1], v[2]])
                                            for v in row], **past(view, i)}
                      for i, row in sorted(items.items())}}
    return result


def past(view, iid):
    try:
        h = view.history(iid)
        return {"earlier": [text(x[0]) for x in h[2]], "erased": text(h[3])}
    except ValueError as error:
        return {"history": word(str(error))}


def describe(folder, test):
    """The opened content, or the error that refuses the file."""
    with closing(sqlite3.connect(f"file:{folder / test['file']}?mode=ro", uri=True)) as db:
        get = R.sql_store(db)
        heads = dict(db.execute("SELECT name,value FROM head"))
        known = R.FIRST if test["remembered"] is None else value(test["remembered"])
        secrets = {k: value(v) for k, v in test["open"].items()}
        try:
            opened = R.open_file(get, heads, known, **secrets)
            if test["code"]:
                pid, code = (base64.b32decode(p + "=" * (-len(p) % 8)) for p in test["code"].split())
                other = R.open_file(get, heads, known, code=code, pid=pid)
                assert other.ring == opened.ring
            return json.loads(json.dumps(report(opened)))
        except R.Refused as error:
            return {"error": word(str(error))}


def main(folder=FOLDER):
    """Another folder holds vaults of the engine, with the results that the engine gives."""
    tests = json.loads((folder / "expected.json").read_text())
    for test in tests:
        found = describe(folder, test)
        assert found == test["expected"], test["file"]
    for test in json.loads((FOLDER / "signatures.json").read_text()):
        parts = (bytes.fromhex(test[k]) for k in ("public", "message", "signature"))
        assert ed_ok(*parts) is test["valid"], test["case"]
    assert __name__ != "__main__" or "writer" not in sys.modules
    print("PASS", len(tests), "example files opened by the reader alone with the expected result")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
