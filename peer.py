"""Independent reader and writer for the experimental single-file profile."""
import base64
import binascii
import ctypes as c
import json
import os
from pathlib import Path
import re
import secrets

PREFIX = b"VLTEXP\x01\x01"
MAX_FILE = 8 * 1024 * 1024 + 64


class InvalidVault(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise InvalidVault(reason)


def library():
    path = Path(os.environ.get("VAULT_SODIUM", "/opt/homebrew/lib/libsodium.dylib"))
    require(path.is_absolute(), "Expected an absolute library location")
    sodium = c.CDLL(str(path))
    sodium.sodium_init.argtypes = []
    require(sodium.sodium_init() >= 0, "Library initialization failed")
    pointer, data, length = c.c_void_p, c.c_char_p, c.c_ulonglong
    sodium.crypto_pwhash.argtypes = [pointer, length, data, length, data, length, c.c_size_t, c.c_int]
    sodium.crypto_aead_xchacha20poly1305_ietf_encrypt.argtypes = [
        pointer, c.POINTER(length), data, length, data, length, pointer, data, pointer]
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt.argtypes = [
        pointer, c.POINTER(length), pointer, data, length, data, length, data, pointer]
    sodium.sodium_memzero.argtypes = [pointer, c.c_size_t]
    sodium.sodium_memzero.restype = None
    return sodium


def transform(header, body, password, encrypt):
    require(len(header) == 48 and header.startswith(PREFIX) and type(password) is bytes, "Invalid input")
    require(0 < len(body) - (0 if encrypt else 16) <= MAX_FILE - 64, "Invalid message size")
    sodium = library()
    key = c.create_string_buffer(32)
    output = c.create_string_buffer(len(body) + (16 if encrypt else -16))
    written = c.c_ulonglong()
    try:
        result = sodium.crypto_pwhash(key, 32, password, len(password), header[8:24], 2, 67108864, 2)
        require(result == 0, "Key derivation failed")
        if encrypt:
            result = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                output, c.byref(written), body, len(body), header, len(header), None, header[24:], key)
        else:
            result = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                output, c.byref(written), None, body, len(body), header, len(header), header[24:], key)
        require(result == 0 and written.value == len(output), "Cannot authenticate snapshot")
        return output.raw
    finally:
        sodium.sodium_memzero(key, len(key))
        sodium.sodium_memzero(output, len(output))


def unique_members(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate property")
    return result


def unsigned_time(token):
    # Time is the only JSON integer in v1. Check the spelling before int() turns -0 into 0.
    require(not token.startswith("-") and len(token) <= 12, "Invalid time")
    return int(token)


def read_snapshot(data, password):
    require(64 < len(data) <= MAX_FILE and data[:8] == PREFIX, "Unknown file, version, profile or size")
    clear = transform(data[:48], data[48:], password, False)
    try:
        result = json.loads(clear.decode("utf-8"), object_pairs_hook=unique_members, parse_int=unsigned_time)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise InvalidVault("Invalid JSON") from error
    validate(result)
    return result


def write_snapshot(vault, password):
    validate(vault)
    clear = json.dumps(vault, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(0 < len(clear) <= MAX_FILE - 64, "Oversized document")
    header = PREFIX + secrets.token_bytes(40)
    return header + transform(header, clear, password, True)


def shape(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), "Unexpected or missing property")


def members(items, limit):
    require(type(items) is list and len(items) <= limit, "Invalid collection")
    return items


def identifier(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{32}", value), "Invalid ID")


def text(value, allow_empty=False):
    require(type(value) is str, "Expected text")
    try:
        value.encode("utf-8")
    except UnicodeError as error:
        raise InvalidVault("Invalid Unicode") from error
    if not allow_empty:
        require(value.strip() and not re.search(r"[\x00-\x1f\x7f]", value), "Invalid label or title")


def binary(value):
    require(type(value) is str, "Expected base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise InvalidVault("Invalid base64") from error
    require(base64.b64encode(decoded).decode("ascii") == value, "Noncanonical base64")
    return decoded


def claim(seen, key):
    require(key not in seen, "Duplicate identity or label")
    seen.add(key)


def extras(obj):
    keys = set()
    for entry in members(obj["extras"], 64):
        shape(entry, "name data")
        text(entry["name"])
        claim(keys, entry["name"])
        binary(entry["data"])


def revision(row, ids, kinds, used):
    shape(row, "id modified title fields attachments")
    identifier(row["id"])
    claim(ids, row["id"])
    text(row["title"])
    require(type(row["modified"]) is int and 0 <= row["modified"] <= 253402300799, "Invalid time")
    fields, labels = set(), set()
    for field in members(row["fields"], 256):
        shape(field, "id label kind value")
        identifier(field["id"])
        text(field["label"])
        text(field["value"], allow_empty=True)
        claim(fields, field["id"])
        claim(labels, field["label"])
        require(field["kind"] in ("secret", "text", "note") and
                kinds.setdefault(field["id"], field["kind"]) == field["kind"], "Invalid or changed kind")
    files, names = set(), set()
    for attachment in members(row["attachments"], 256):
        shape(attachment, "id name blob")
        identifier(attachment["id"])
        identifier(attachment["blob"])
        text(attachment["name"])
        claim(files, attachment["id"])
        claim(names, attachment["name"])
        used.add(attachment["blob"])


def validate(vault):
    shape(vault, "id required records projects blobs extras")
    identifier(vault["id"])
    require(vault["required"] == [], "Unsupported required feature")
    extras(vault)
    owners, used, stored = set(), set(), set()
    for item in members(vault["records"], 4096):
        shape(item, "id current history extras")
        identifier(item["id"])
        claim(owners, item["id"])
        extras(item)
        ids, kinds = set(), {}
        revision(item["current"], ids, kinds, used)
        for old in members(item["history"], 256):
            revision(old, ids, kinds, used)
    for project in members(vault["projects"], 4096):
        shape(project, "id title bindings extras")
        identifier(project["id"])
        claim(owners, project["id"])
        text(project["title"])
        extras(project)
        assignments = set()
        for binding in members(project["bindings"], 4096):
            shape(binding, "stage variable owner field_id kind")
            text(binding["stage"])
            text(binding["variable"])
            identifier(binding["owner"])
            identifier(binding["field_id"])
            require(binding["kind"] in ("secret", "note", "text"), "Unsupported binding kind")
            claim(assignments, (binding["stage"], binding["variable"]))
    for blob in members(vault["blobs"], 4096):
        shape(blob, "id data")
        identifier(blob["id"])
        claim(stored, blob["id"])
        binary(blob["data"])
    require(used == stored, "Missing or unreferenced attachment data")


def resolve(vault, project_id, stage, variable):
    """Return a status and a field from an already validated snapshot."""
    project = next((p for p in vault["projects"] if p["id"] == project_id), None)
    link = next((b for b in project["bindings"]
                 if b["stage"] == stage and b["variable"] == variable), None) if project else None
    if link is None:
        return "missing_binding", None
    owner = next((r for r in vault["records"] if r["id"] == link["owner"]), None)
    if owner is None:
        return "broken_item", None
    field = next((f for f in owner["current"]["fields"] if f["id"] == link["field_id"]), None)
    if field is None:
        return "broken_field", None
    if field["kind"] != link["kind"]:
        return "wrong_type", None
    return "resolved", field
