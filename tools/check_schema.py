"""Check public paged CBOR examples against their CDDL with cddl-verifier 1.5.3."""

import json
from pathlib import Path

from cddl_verifier import Validator


VECTORS = Path(__file__).resolve().parents[1] / "vectors"
SCHEMA = Validator("\n".join((VECTORS / path).read_text(encoding="utf-8") for path in (
    "scoped5/scoped.cddl", "compact/records.cddl")))


def decode(rule, data):
    result = SCHEMA.validate(data, root_type=rule, require_deterministic=True)
    if not result.valid:
        raise ValueError(f"CDDL mismatch for {rule}: {result.diagnostics[0]}")
    return result.data


def check():
    count = 0
    for path, rules in (
        ("scoped4/index.json", {"root", "current", "history"}),
        ("scoped5/examples.json", {"record", "current5", "history5", "catalog"}),
        ("compact/examples.json", {"compact-login", "typed-login"}),
    ):
        cases = json.loads((VECTORS / path).read_text(encoding="utf-8"))
        if set(cases) != rules:
            raise ValueError(f"Missing or unexpected example in {path}")
        for name, value in cases.items():
            data = bytes.fromhex(value)
            decode(name, data)
            count += 1
            if name in ("record", "compact-login", "typed-login"):
                decode("compact-record", data)
            if name in ("compact-login", "typed-login") and SCHEMA.validate(data, root_type="record").valid:
                raise ValueError("Scoped 5 accepted a compact login")
            if name in ("current5", "history5") and SCHEMA.validate(
                    data, root_type=name[:-1]).valid:
                raise ValueError(f"An older schema accepted indexed writers in {name}")
    print(f"Validated {count} deterministic CBOR examples. "
          "Older layouts rejected indexed writers and compact logins.")


if __name__ == "__main__":
    check()
