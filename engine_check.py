"""Interoperability tests. Each operation starts a new process for the selected engine."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from peer import (InvalidVault, MAX_FILE, PREFIX, read_snapshot, require, resolve, transform,
                  unique_members, write_snapshot)
from peer_demo import PASSWORD, check_rejections, content, edit, one, record, verify


def read(path):
    return read_snapshot(path.read_bytes(), PASSWORD)


def require_fresh_header(before, after):
    require(before[8:24] != after[8:24] and before[24:48] != after[24:48], "Reused salt or nonce")


def target(doc, name):
    item = record(doc, name)
    return doc["id"], item["id"], item["current"]["id"]


def command(program, *args, data=b"", error=None):
    result = subprocess.run([program, *args], input=data, capture_output=True, timeout=8)
    expected = (1, error + "\n") if error else (0, "")
    observed = (result.returncode, result.stderr.decode())
    require(observed == expected, f"{args[0]} expected {expected}, got {observed}")
    if not error and args[0] in ("inspect", "lookup"):
        return json.loads(result.stdout, object_pairs_hook=unique_members)
    require(not result.stdout, "Unexpected output from " + args[0])


def peer_must_reject(data):
    try:
        read_snapshot(data, PASSWORD)
    except InvalidVault:
        return
    raise InvalidVault("Independent reader accepted a nonconforming file")


def check_vectors(program, folder):
    vectors = HERE / "vectors"
    valid = vectors / "valid.vault"
    raw = valid.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == "0ab6b675834994799f65ce9d6664e93cdf3350824c6e14d6aae25ee5109dd9d4",
            "Known-answer file changed")
    doc = read_snapshot(raw, PASSWORD)
    require(one(doc["records"])["current"]["title"] == "Café" and one(doc["blobs"])["data"] == "AP8=",
            "Wrong known-answer content")
    fresh = folder / "Vector.vault"
    command(program, "copy", valid, fresh)
    require(read(fresh) == doc, "Known-answer rewrite mismatch")
    require_fresh_header(raw, fresh.read_bytes())
    for name, reason in (("duplicate", "invalid_data"), ("missing-blob", "invalid_data"),
                         ("required", "unsupported_format_or_limit"), ("damaged", "authentication_or_crypto_failed")):
        source = vectors / (name + ".vault")
        peer_must_reject(source.read_bytes())
        command(program, "inspect", source, error=reason)
    print("Both readers agree on the five version 1 test vectors.", flush=True)


def check_copy(program, folder, initial, doc):
    verify(doc, "initial")
    saved = HERE / "example" / "Shop.vault"
    baseline = saved.read_bytes()
    copied = folder / "Copy.vault"
    command(program, "copy", saved, copied)
    raw = copied.read_bytes()
    require(saved.read_bytes() == baseline and read(copied) == read_snapshot(baseline, PASSWORD),
            "Copy changed the input or its decoded content")
    require_fresh_header(baseline, raw)
    require(b"synthetic-shared-token" not in raw and b"runbook.bin" not in raw, "Exposed plaintext")
    require(copied.stat().st_mode & 0o777 == 0o600, "Unexpected file permissions")
    command(program, "copy", initial, copied, error="output_exists")
    command(program, "copy", HERE / "vectors" / "missing-blob.vault", copied, error="invalid_data")
    require(copied.read_bytes() == raw, "Overwrote another output")
    command(program, "copy", initial, initial, error="output_exists")
    link = folder / "Alias.vault"
    link.symlink_to(initial)
    command(program, "inspect", link, error="io_error")
    view = command(program, "inspect", initial)
    expected = copy.deepcopy(doc)
    for key in ("required", "blobs", "extras"):
        del expected[key]
    expected["vault"] = expected.pop("id")
    for project in expected["projects"]:
        del project["extras"]
    for item in expected["records"]:
        del item["extras"]
        for row in [item["current"], *item["history"]]:
            for field in row["fields"]:
                del field["value"]
    require(view == expected, "Inspection changed metadata or exposed private content")
    bounds = copy.deepcopy(doc)
    note = record(bounds, "Handover")
    note["current"]["modified"] = 253402300799
    note["history"][0]["modified"] = 0
    note["current"]["title"] = "引き継ぎ"
    bounds["blobs"][0]["data"] = ""
    bounds["extras"][0]["data"] = ""
    boundary = folder / "Boundary.vault"
    boundary.write_bytes(write_snapshot(bounds, PASSWORD))
    rewritten = folder / "Rewritten.vault"
    command(program, "copy", boundary, rewritten)
    require(read(rewritten) == bounds, "Lost empty binary data, Unicode or a valid timestamp")
    print("1  The engine and the independent reader agree on new and saved snapshots.", flush=True)


def check_edits(program, folder, initial, doc):
    project = one(doc["projects"])["id"]
    owner = "Payments test"
    original = target(doc, owner)
    token = resolve(doc, project, "dev", "PAYMENTS_KEY")[1]
    field_id = token["id"]
    prod = command(program, "lookup", initial, project, "prod", "PAYMENTS_KEY")
    command(program, "lookup", initial, project, "prod", "MAIL_FROM", error="missing_binding")
    blank = command(program, "lookup", initial, project, "dev", "MAIL_FROM")
    require(blank["field_id"] == resolve(doc, project, "dev", "MAIL_FROM")[1]["id"], "Empty value lost")
    renamed = folder / "Renamed.vault"
    command(program, "rename", initial, renamed, *original, field_id, "Sandbox token")
    changed = read(renamed)
    item = record(changed, owner)
    expected = copy.deepcopy(doc)
    prior = record(expected, owner)
    prior["history"].insert(0, copy.deepcopy(prior["current"]))
    prior["current"].update({key: item["current"][key] for key in ("id", "modified")})
    resolve(expected, project, "dev", "PAYMENTS_KEY")[1]["label"] = "Sandbox token"
    require(expected == changed and item["current"]["id"] != original[2], "Rename damaged unrelated state")
    for stage in ("dev", "staging"):
        plan = command(program, "lookup", renamed, project, stage, "PAYMENTS_KEY")
        require(plan["field_id"] == field_id and plan["after"] == "Sandbox token", "Lost rename")
    refused = folder / "Refused.vault"
    command(program, "rename", renamed, refused, *original, field_id, "Stale", error="stale_edit")
    command(program, "rename", initial, refused, *original, field_id, "Issuer", error="name_conflict")
    command(program, "rotate", initial, refused, *original, field_id, data=b"\xff", error="invalid_data")
    full = copy.deepcopy(doc)
    history = record(full, owner)
    history["history"] = [dict(history["current"], id=secrets.token_hex(16)) for _ in range(256)]
    limit = folder / "Full.vault"
    limit.write_bytes(write_snapshot(full, PASSWORD))
    command(program, "delete", limit, refused, *original, field_id, error="history_full")
    require(read(limit) == full, "Edit discarded retained history at the limit")

    rotated = folder / "Rotated.vault"
    value = "synthetic · 🌱\0rotated\n"
    command(program, "rotate", renamed, rotated, *target(changed, owner), field_id, data=value.encode())
    rotated_doc = read(rotated)
    updated = resolve(rotated_doc, project, "dev", "PAYMENTS_KEY")[1]
    require(updated == dict(token, label="Sandbox token", value=value) and
            record(rotated_doc, owner)["history"][0] == item["current"], "Rotation lost data or identity")
    for action in ("replace", "delete"):
        output = folder / (action + ".vault")
        command(program, action, rotated, output, *target(rotated_doc, owner), field_id,
                data=b"synthetic-other" if action == "replace" else b"")
        result = read(output)
        row = record(result, owner)
        require(row["history"][0] == record(rotated_doc, owner)["current"], "Displaced version missing")
        fields = [f for f in row["current"]["fields"] if f["kind"] == "secret"]
        if action == "replace":
            fresh = one(fields)
            require(fresh["id"] != field_id and fresh["label"] == "Sandbox token"
                    and fresh["value"] == "synthetic-other", "Replacement reused identity or changed the label")
        else:
            require(not fields, "Deletion kept the old field")
        for stage in ("dev", "staging"):
            command(program, "lookup", output, project, stage, "PAYMENTS_KEY", error="broken_field")
            require(resolve(result, project, stage, "PAYMENTS_KEY") == ("broken_field", None), "Retargeted link")
        require(command(program, "lookup", output, project, "prod", "PAYMENTS_KEY") == prod,
                "Test edit affected production")
        command(program, "review", output, refused, *target(result, owner), row["history"][0]["id"],
                error="identity_change")
    require(not refused.exists(), "A rejected edit created output")
    print("2  Renames and rotations kept identity. Replacement and deletion stopped both old links.", flush=True)


def check_restore(program, folder, initial, doc):
    note = record(doc, "Handover")
    selected = one(note["history"])
    original = target(doc, "Handover")
    ticket = folder / "Local.review"
    command(program, "review", initial, ticket, *original, selected["id"])
    proof = ticket.read_bytes()
    require(proof[:8] == b"VLTREV\x01\x01" and selected["id"].encode() not in proof
            and ticket.stat().st_mode & 0o777 == 0o600, "Missing protected review receipt")
    command(program, "inspect", ticket, error="unsupported_format_or_limit")
    peer = copy.deepcopy(doc)
    edit(peer, False)
    peer["blobs"].reverse()
    changed = folder / "Peer.vault"
    changed.write_bytes(write_snapshot(peer, PASSWORD))
    verify(read(changed), "rename")
    output = folder / "Restored.vault"
    command(program, "restore", changed, ticket, output)
    result = read(output)
    verify(result, "restored")
    restored = record(result, "Handover")
    expected = copy.deepcopy(peer)
    item = record(expected, "Handover")
    item["history"].insert(0, item["current"])
    item["current"] = dict(selected, id=restored["current"]["id"], modified=restored["current"]["modified"])
    require(result == expected and read(changed) == peer, "Restore changed unrelated state")
    refused = folder / "Refused.vault"
    command(program, "restore", output, ticket, refused, error="review_again")
    command(program, "restore", initial, folder / "missing", refused, error="review_again")
    bad_ticket = folder / "Bad.review"
    bad_ticket.write_bytes(proof[:-1] + bytes([proof[-1] ^ 1]))
    command(program, "restore", initial, bad_ticket, refused, error="review_again")

    def cannot_resume(changed_doc, reason="review_again"):
        other = folder / "Revised.vault"
        other.write_bytes(write_snapshot(changed_doc, PASSWORD))
        command(program, "restore", other, ticket, refused, error=reason)

    cannot_resume(dict(doc, id=secrets.token_hex(16)), "wrong_vault")
    for current in (True, False):
        modified = copy.deepcopy(doc)
        item = record(modified, "Handover")
        row = item["current"] if current else one(item["history"])
        row["fields"][0]["value"] = "changed under the same ID"
        cannot_resume(modified)
        row["fields"][0]["value"] = (note["current"] if current else selected)["fields"][0]["value"]
        blob = one(row["attachments"])["blob"]
        one(b for b in modified["blobs"] if b["id"] == blob)["data"] = "AEMK/w=="
        cannot_resume(modified)
    pruned = copy.deepcopy(peer)
    record(pruned, "Handover")["history"].remove(selected)
    pruned["blobs"] = [b for b in pruned["blobs"] if b["id"] != one(selected["attachments"])["blob"]]
    cannot_resume(pruned)
    require(not refused.exists() and ticket.read_bytes() == proof, "A rejected restore changed files")
    print("3  A separate editor inserted a same-time revision. The engine restored exactly the reviewed note and file.",
          flush=True)
    print("4  Changed source or destination bytes, missing evidence and replay all stopped the restore.", flush=True)


def fill_blobs(doc, count):
    # Keep every added blob reachable, using at most 256 attachments per revision.
    while len(doc["blobs"]) < count:
        files = []
        for i in range(min(256, count - len(doc["blobs"]))):
            blob = secrets.token_hex(16)
            files.append(dict(id=secrets.token_hex(16), name=str(i), blob=blob))
            doc["blobs"].append(dict(id=blob, data=""))
        row = dict(id=secrets.token_hex(16), title="Extra files", modified=0, fields=[], attachments=files)
        doc["records"].append(dict(id=secrets.token_hex(16), current=row, history=[], extras=[]))


def check_file_edit(program, folder, initial, doc):
    note = record(doc, "Handover")
    file = one(note["current"]["attachments"])
    replaced = folder / "File.vault"
    raw = b"\0synthetic\n\xff\0"
    command(program, "file", initial, replaced, *target(doc, "Handover"), file["id"], data=raw)
    result = read(replaced)
    item = record(result, "Handover")
    updated = one(item["current"]["attachments"])
    require(updated["id"] == file["id"] and updated["blob"] != file["blob"]
            and content(result, item["current"]) == raw and result["blobs"][:-1] == doc["blobs"]
            and item["history"] == [note["current"], *note["history"]], "Lost file identity or history")
    refused = folder / "Refused.vault"
    command(program, "file", replaced, refused, *target(doc, "Handover"), file["id"], error="stale_edit")
    command(program, "file", initial, refused, *target(doc, "Handover"), secrets.token_hex(16), error="broken_file")
    require(not refused.exists(), "A rejected attachment write created output")
    near = copy.deepcopy(doc)
    fill_blobs(near, 4095)
    last = folder / "LastSlot.vault"
    full = folder / "FullTable.vault"
    last.write_bytes(write_snapshot(near, PASSWORD))
    command(program, "file", last, full, *target(near, "Handover"), file["id"], data=b"")
    before = full.read_bytes()
    packed = read_snapshot(before, PASSWORD)
    require(len(packed["blobs"]) == 4096 and packed["blobs"][:-1] == near["blobs"],
            "The final free slot must preserve all previous data")
    limit = "unsupported_format_or_limit"
    command(program, "file", full, refused, *target(packed, "Handover"), file["id"], error=limit)
    command(program, "file", full, full, *target(packed, "Handover"), file["id"], error=limit)
    require(full.read_bytes() == before and read(last) == near, "File limit refusal changed a snapshot")
    oversized = bytes(6 * 1024 * 1024 - 2)
    command(program, "file", initial, refused, *target(doc, "Handover"), file["id"], data=oversized, error=limit)
    command(program, "file", initial, replaced, *target(doc, "Handover"), file["id"],
            data=oversized, error="output_exists")
    require(not refused.exists() and read(replaced) == result, "Oversized input produced or replaced output")
    print("5  A file edit kept its identity and history. Full and oversized writes left no output.", flush=True)


def check_inputs(program, folder, raw, doc):
    rejected = folder / "Malformed.vault"
    output = folder / "Refused.vault"

    def refuse(data, error="invalid_data"):
        rejected.write_bytes(data)
        command(program, "copy", rejected, output, error=error)
        require(not output.exists(), "The engine republished invalid input")

    def sealed(plaintext, error="invalid_data"):
        header = PREFIX + secrets.token_bytes(40)
        data = header + transform(header, plaintext, PASSWORD, True)
        peer_must_reject(data)
        refuse(data, error)

    unsupported = "unsupported_format_or_limit"
    crypto = "authentication_or_crypto_failed"
    for offset in (6, 7, 8, 24, 48, -1):
        damaged = bytearray(raw)
        damaged[offset] ^= 1
        refuse(damaged, unsupported if offset in (6, 7) else crypto)
    refuse(raw[:-1], crypto)
    refuse(write_snapshot(doc, b"different synthetic password"), crypto)
    refuse(raw[:64], unsupported)
    with rejected.open("wb") as stream:
        stream.truncate(MAX_FILE + 1)
    command(program, "inspect", rejected, error="io_error")
    body = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()
    sealed(body + b"{}")
    sealed(b'["00000000000000000000000000000000",[],[],[],[],[]]')
    sealed(body.replace(b"Example", b"\xff"))
    sealed(body.replace(b"Example", br"\ud800"))
    sealed(body.replace(b'"value":"Example"', b'"value":"Example","value":""'))
    sealed(body.replace(b'"value":"Example"', b'"value":null'))
    sealed(body.replace(b'"value":"Example"', b'"value":"Example","future":true'))
    sealed(body.replace(b'"required":[]', b'"required":["future"]'), unsupported)
    sealed(body.replace(b'"modified":1768046400', b'"modified":true', 1))
    sealed(body.replace(b'"modified":1768046400', b'"modified":-0', 1))
    sealed(body.replace(b'"label":"Issuer"', b'"label":"Gateway token"'))
    sealed(body.replace(b'"label":"Issuer"', b'"label":"\\u0000"'))
    sealed(body.replace(b'"data":"AEEK/w=="', b'"data":"AEEK/x=="'))
    for invalid in (dict(doc, records=doc["records"] * 2), dict(doc, blobs=[]),
                    dict(doc, projects=[dict(doc["projects"][0], bindings=doc["projects"][0]["bindings"] * 2)])):
        sealed(json.dumps(invalid).encode())
    print("6  The engine rejected damaged envelopes, incorrect unlock data and malformed authenticated documents.",
          flush=True)
    check_rejections(raw, doc)


def check_exchange(writer, reader, initial, folder):
    # Preserve a real handoff across processes, including compact JSON escaping in the receipt.
    first = folder / "Other.vault"
    command(reader, "copy", initial, first)
    require(read(first) == read(initial), "Reopening the copy changed the document")
    doc = read(first)
    note = record(doc, "Handover")
    chosen = one(note["history"])
    chosen["fields"][0]["value"] = 'Café "old" \\ / 🦀\u2028' + "".join(map(chr, range(32)))
    # Exercise a full encoder block plus a padded tail in the receipt digest.
    previous = one(chosen["attachments"])["blob"]
    blob = one([b for b in doc["blobs"] if b["id"] == previous])
    blob["data"] = base64.b64encode(bytes(range(256)) * 12 + b"\x00\xff").decode("ascii")
    source = folder / "Escaped.vault"
    source.write_bytes(write_snapshot(doc, PASSWORD))
    ticket = folder / "Cross.review"
    command(writer, "review", source, ticket, *target(doc, "Handover"), chosen["id"])
    doc["blobs"].reverse()
    reordered = folder / "Reordered.vault"
    reordered.write_bytes(write_snapshot(doc, PASSWORD))
    result = folder / "Across.vault"
    command(reader, "restore", reordered, ticket, result)
    updated = read(result)
    row = record(updated, "Handover")["current"]
    note["history"].insert(0, note["current"])
    note["current"] = dict(chosen, id=row["id"], modified=row["modified"])
    require(doc == updated and row["id"] not in {r["id"] for r in note["history"]},
            "Restored a different revision or damaged history")
    refused = folder / "CrossRefused.vault"
    command(reader, "restore", result, ticket, refused, error="review_again")
    require(not refused.exists(), "Receipt replay produced a file")
    print("8  A fresh process restored the exact reviewed content, including escaped characters.", flush=True)


def exercise(program, initial, folder, other=None):
    raw = initial.read_bytes()
    doc = read_snapshot(raw, PASSWORD)
    check_vectors(program, folder)
    check_copy(program, folder, initial, doc)
    check_edits(program, folder, initial, doc)
    check_restore(program, folder, initial, doc)
    check_file_edit(program, folder, initial, doc)
    check_inputs(program, folder, raw, doc)
    check_exchange(program, other or program, initial, folder)
    if other:
        reverse = folder / "reverse"
        reverse.mkdir()
        check_exchange(other, program, initial, reverse)
    require(initial.read_bytes() == raw and not list(folder.glob("*.pending")), "Input changed or temporary file left")
    print("Engine file operations and independent reader checks passed.")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="vault-interop-") as temporary:
            other = Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else None
            exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(temporary), other)
    except (InvalidVault, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("Engine check stopped.", error if isinstance(error, InvalidVault) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
