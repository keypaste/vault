"""Exercise only the synthetic Shop example. The parser in peer.py has no knowledge of Shop."""
import argparse
import base64
import copy
from pathlib import Path
import secrets
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from peer import InvalidVault, MAX_FILE, binary, read_snapshot, require, resolve, validate, write_snapshot

PASSWORD = b"public-test-only-vault-01"


def one(items):
    items = list(items)
    require(len(items) == 1, "Expected one fixture match")
    return items[0]


def record(doc, name):
    return one(r for r in doc["records"] if r["current"]["title"] == name)


def content(doc, row):
    ref = one(row["attachments"])
    require(ref["name"] == "runbook.bin", "Unexpected file label")
    return binary(one(b["data"] for b in doc["blobs"] if b["id"] == ref["blob"]))


def verify(doc, phase):
    project = one(doc["projects"])

    def setting(owner, name):
        return binary(one(entry["data"] for entry in owner["extras"] if entry["name"] == name))

    require(setting(project, "org.example.project") == b"preserve these settings" and
            setting(doc, "org.example.optional") == b"unknown to the other editor", "Lost optional settings")

    def source(stage, name="PAYMENTS_KEY"):
        return resolve(doc, project["id"], stage, name)

    status, test = source("dev")
    require(source("staging") == (status, test), "Mismatch between shared stages")
    token = record(doc, "Payments test")
    if phase != "initial":
        require(setting(project, "org.example.peer-setting") == b"peer project option",
                "Lost a project setting added by the second editor")
        prior_id = one({f["id"] for revision in token["history"]
                        for f in revision["fields"] if f["kind"] == "secret"})
        current = one(f for f in token["current"]["fields"] if f["kind"] == "secret")
        for stage in ("dev", "staging"):
            link = one(b for b in project["bindings"] if b["stage"] == stage and b["variable"] == "PAYMENTS_KEY")
            require(link["owner"] == token["id"] and link["field_id"] == prior_id,
                    "An editor silently retargeted the original binding")
        require(current["label"] == "Sandbox token" and (current["id"] != prior_id) == (phase == "replace"),
                "Field identity did not distinguish a rename from a replacement")
    if phase == "replace":
        require(status == "broken_field" and test is None, "Silent reassignment")
    else:
        expected = "Gateway token" if phase == "initial" else "Sandbox token"
        require(status == "resolved" and test["label"] == expected and
                test["value"] == "synthetic-shared-token", "Wrong shared token")
    require(source("prod")[1]["value"] == "synthetic-production-token", "Production changed")
    require(source("prod", "DB_HOST")[1]["value"] == "orders.example.invalid", "Wrong database host")
    require(source("dev", "MAIL_FROM")[1]["value"] == "" and
            source("prod", "MAIL_FROM") == ("missing_binding", None), "Blank and missing conflated")
    note = record(doc, "Handover")
    current = note["current"]
    restored = phase == "restored"
    expected_note = "Reviewed note · versión A" if restored else "Current note · versión B"
    expected_file = b"\0A\n\xff" if restored else b"\0B\n\xff"
    require(one(current["fields"])["value"] == expected_note and content(doc, current) == expected_file,
            "Note and attachment did not travel together")
    if phase == "initial":
        require(content(doc, one(note["history"])) == b"\0A\n\xff", "Missing original file")
    if restored:
        require(note["history"][0]["fields"][0]["value"] == "Current note · versión B" and
                content(doc, note["history"][0]) == b"\0B\n\xff", "Destination was overwritten")
        prior = one(r for r in note["history"] if r["fields"][0]["value"] == "Reviewed note · versión A")
        require(current["id"] != prior["id"] and current["attachments"] == prior["attachments"] and
                current["fields"] == prior["fields"], "Restore lost identity or rewrote the source")
        require(any(e["name"] == "org.example.peer" and binary(e["data"]) == b"preserved" for e in note["extras"]),
                "Peer setting dropped during restore")


def edit(doc, replace, *, label="Sandbox token", replacement_id=None):
    token = record(doc, "Payments test")
    token["history"].insert(0, copy.deepcopy(token["current"]))
    token["current"]["id"] = secrets.token_hex(16)
    _, field = resolve(doc, one(doc["projects"])["id"], "dev", "PAYMENTS_KEY")
    if replace:
        field["id"] = secrets.token_hex(16) if replacement_id is None else replacement_id
        field["value"] = "different-synthetic-token"
        return
    field["label"] = label
    one(doc["projects"])["extras"].append(
        {"name": "org.example.peer-setting", "data": base64.b64encode(b"peer project option").decode("ascii")})
    note = record(doc, "Handover")
    decoy = copy.deepcopy(one(note["history"]))
    decoy["id"] = secrets.token_hex(16)
    decoy["fields"][0]["value"] = "Other version at the same second"
    blob = {"id": secrets.token_hex(16), "data": base64.b64encode(b"\0C\n\xff").decode("ascii")}
    doc["blobs"].insert(0, blob)
    decoy["attachments"][0]["blob"] = blob["id"]
    note["history"].insert(0, decoy)
    note["extras"].append({"name": "org.example.peer", "data": "cHJlc2VydmVk"})


def check_rejections(raw, doc):
    def refused(action):
        try:
            action()
        except InvalidVault:
            return
        raise InvalidVault("Peer accepted an invalid example")

    for offset in (6, 7, 8, 24, 48, -1):
        changed = bytearray(raw)
        changed[offset] ^= 1
        refused(lambda: read_snapshot(bytes(changed), PASSWORD))
    refused(lambda: read_snapshot(raw[:-1], PASSWORD))
    refused(lambda: read_snapshot(raw, b"wrong password"))
    refused(lambda: validate(dict(doc, required=["unknown"])))
    refused(lambda: validate(dict(doc, records=doc["records"] * 2)))
    refused(lambda: validate(dict(doc, blobs=[])))
    invalid = copy.deepcopy(doc)
    invalid["projects"][0]["bindings"] *= 2
    refused(lambda: validate(invalid))
    print("7  Python rejected altered files, incorrect unlock data and inconsistent records.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="inspect",
                        choices=("inspect", "rename", "replace", "restored", "check", "fixture"))
    action = parser.parse_args().action
    if action == "inspect":
        with (HERE / "example" / "Shop.vault").open("rb") as handle:
            raw = handle.read(MAX_FILE + 1)
    else:
        raw = sys.stdin.buffer.read(MAX_FILE + 1)
    doc = read_snapshot(raw, PASSWORD)
    before = {"inspect": "initial", "fixture": "initial", "rename": "initial", "replace": "rename",
              "restored": "restored", "check": "initial"}[action]
    verify(doc, before)
    if action in ("rename", "replace"):
        edit(doc, action == "replace")
        output = write_snapshot(doc, PASSWORD)
        reopened = read_snapshot(output, PASSWORD)
        require(reopened == doc and output[8:24] != raw[8:24] and output[24:48] != raw[24:48],
                "Peer failed to reseal its changes with new salt and nonce")
        verify(reopened, action)
        sys.stdout.buffer.write(output)
    elif action == "restored":
        print("4  Python verified note A, its exact binary bytes, retained note B and unrelated settings.")
    elif action == "check":
        check_rejections(raw, doc)
    elif action == "inspect":
        print("Shop · synthetic vault · independent Python reader")
        for item in doc["records"]:
            state = item["current"]
            details = ", ".join(field["label"] for field in state["fields"])
            print(f"  {state['title']} · {details}")
            for file in state["attachments"]:
                versions = {a["blob"] for r in [state, *item["history"]]
                            for a in r["attachments"] if a["id"] == file["id"]}
                print(f"    {file['name']} · {len(versions)} file versions")
        print("Project bindings")
        for project in doc["projects"]:
            for link in project["bindings"]:
                state, field = resolve(doc, project["id"], link["stage"], link["variable"])
                owner = next((r["current"]["title"] for r in doc["records"] if r["id"] == link["owner"]), "")
                target = f"{owner} / {field['label']}" if field else state
                print(f"  {link['stage']}/{link['variable']} → {target}")


if __name__ == "__main__":
    try:
        main()
    except (InvalidVault, OSError, KeyError, TypeError, IndexError) as error:
        print("Second reader stopped.", error if isinstance(error, InvalidVault) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
