"""Build and check synthetic KeePassXC databases in the driver's private environment."""

from datetime import datetime, timedelta
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET


fixture = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scoped_fixture.py"))
UNLIMITED = -1


def _source(rows, prior, identities):
    root = ET.Element("KeePassFile")
    meta = ET.SubElement(root, "Meta")
    # The default ten-version limit would silently discard older passwords on edit.
    ET.SubElement(meta, "HistoryMaxItems").text = str(UNLIMITED)
    ET.SubElement(meta, "HistoryMaxSize").text = str(UNLIMITED)
    group = fixture["group"](ET.SubElement(root, "Root"), 1, "Synthetic")
    entry = fixture["entry"]
    for position, (title, user, secret) in enumerate(rows):
        number = int(identities[title][0], 16)
        current = entry(group, number, title, user=user, password=secret)
        if position == 0 and prior:
            history = ET.SubElement(current, "History")
            start = datetime.strptime(fixture["CREATED"], "%Y-%m-%dT%H:%M:%SZ")
            for index, previous in enumerate(prior):
                modified = start + timedelta(seconds=index)
                entry(history, number, title, user=user, password=previous,
                      modified=modified.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return ET.ElementTree(root)


def _run(cli, env, *args, data=b""):
    return subprocess.run([cli, *args], input=data, capture_output=True, check=True,
                          env=env, timeout=30).stdout


def _settings(cli, db, password, env):
    version = _run(cli, env, "--version").decode().strip()
    info = _run(cli, env, "db-info", "-q", db, data=password + b"\n").decode()
    details = dict(line.split(": ", 1) for line in info.splitlines() if ": " in line)
    with db.open("rb") as stream:
        signature, minor, major = struct.unpack("<8sHH", stream.read(12))
        if signature != bytes.fromhex("03d9a29a67fb4bb5") or major != 3:
            raise ValueError("Expected a KDBX 3 header from KeePassXC import")
        fields = {}
        while True:
            tag, size = struct.unpack("<BH", stream.read(3))
            if tag == 0:
                break
            fields[tag] = stream.read(size)
    compression, = struct.unpack("<I", fields[3])
    rounds, = struct.unpack("<Q", fields[6])
    if details["KDF"] != f"AES ({rounds} rounds)":
        raise ValueError("KeePassXC db-info and the KDBX header disagree on key derivation")
    return dict(version=version, kdbx=f"{major}.{minor}", cipher=details["Cipher"],
                compression={0: "none", 1: "gzip"}[compression], kdf="AES", rounds=rounds,
                history_max_items=UNLIMITED, history_max_size=UNLIMITED)


def prepare(cli, db, rows, prior, password, env, identities):
    with tempfile.NamedTemporaryFile(dir=db.parent, suffix=".xml") as source:
        _source(rows, prior, identities).write(source, encoding="utf-8", xml_declaration=True)
        source.flush()
        _run(cli, env, "import", "-q", "-p", source.name, db, data=(password + b"\n") * 2)
    verify(cli, db, rows, prior, password, env, identities)
    return _settings(cli, db, password, env)


def command(cli, db, action, title, password, replacement):
    data = password + b"\n"
    if action == "read":
        return [str(cli), "show", "-q", "-s", "-a", "Password", str(db), title], data
    if action == "edit":
        return [str(cli), "edit", "-q", "-p", str(db), title], data + replacement.encode() + b"\n"
    raise ValueError(f"Unsupported KeePassXC action {action}")


def _login(node):
    return tuple(node.findtext(f'String[Key="{key}"]/Value')
                 for key in ("Title", "UserName", "Password"))


def verify(cli, db, rows, prior, password, env, identities):
    xml = _run(cli, env, "export", "-q", "-f", "xml", db, data=password + b"\n")
    root = ET.fromstring(xml)
    for key in ("HistoryMaxItems", "HistoryMaxSize"):
        if root.findtext(f"Meta/{key}") != str(UNLIMITED):
            raise ValueError("KeePassXC changed the synthetic history limits")
    current = {node.findtext("UUID"): node for node in root.findall("Root/Group/Entry")}
    if len(current) != len(rows) or len(root.findall(".//Entry")) != len(rows) + len(prior):
        raise ValueError("Unexpected KeePassXC entry or history count")
    for position, row in enumerate(rows):
        uid = fixture["uuid"](int(identities[row[0]][0], 16))
        if uid not in current or _login(current[uid]) != row:
            raise ValueError("KeePassXC current login mismatch")
        history = current[uid].findall("History/Entry")
        expected = prior if position == 0 else []
        if len(history) != len(expected):
            raise ValueError("Unexpected KeePassXC history length")
        for node, previous in zip(history, expected):
            if node.findtext("UUID") != uid or _login(node) != (row[0], row[1], previous):
                raise ValueError("KeePassXC historical login mismatch")
