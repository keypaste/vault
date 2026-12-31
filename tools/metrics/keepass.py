"""Build and check synthetic KeePassXC databases in the driver's private environment."""

from datetime import datetime, timedelta
import hashlib
from io import BytesIO
from pathlib import Path
import runpy
import shutil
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


def _check_argon2id(raw):
    # db-info omits parallelism and the Argon2 version. Check the typed KDBX 4 dictionary.
    data = BytesIO(raw)
    if data.read(2) != b"\x00\x01":
        raise ValueError("Unknown KDBX 4 parameter dictionary")

    def block():
        size, = struct.unpack("<I", data.read(4))
        return data.read(size)

    fields = {}
    while (kind := data.read(1)) != b"\x00":
        key = block()
        if key in fields:
            raise ValueError("Duplicate KDBX 4 parameter")
        fields[key] = (kind, block())
    expected = {
        b"$UUID": (b"\x42", bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")),
        b"V": (b"\x04", struct.pack("<I", 19)),
        b"M": (b"\x05", struct.pack("<Q", 64 * 1024**2)),
        b"I": (b"\x05", struct.pack("<Q", 2)),
        b"P": (b"\x04", struct.pack("<I", 1)),
    }
    kind, salt = fields.pop(b"S", (None, b""))
    if data.read() or kind != b"\x42" or len(salt) != 32 or fields != expected:
        raise ValueError("Expected Argon2id v19, 64 MiB, two iterations and one lane")


def profile(db):
    with db.open("rb") as stream:
        signature, minor, major = struct.unpack("<8sHH", stream.read(12))
        if signature != bytes.fromhex("03d9a29a67fb4bb5") or major not in (3, 4):
            raise ValueError("Unknown KDBX header")
        field = struct.Struct("<BH" if major == 3 else "<BI")
        fields = {}
        while True:
            tag, size = field.unpack(stream.read(field.size))
            value = stream.read(size)
            if len(value) != size or tag in fields:
                raise ValueError("Incomplete or duplicate KDBX header field")
            if tag == 0:
                break
            fields[tag] = value
        if major == 4:
            length = stream.tell()
            stored = stream.read(32)
            stream.seek(0)
            if hashlib.sha256(stream.read(length)).digest() != stored:
                raise ValueError("Bad KDBX 4 header digest")
    compression, = struct.unpack("<I", fields[3])
    result = dict(kdbx=f"{major}.{minor}", compression={0: "none", 1: "gzip"}[compression])
    if major == 3:
        rounds, = struct.unpack("<Q", fields[6])
        return dict(result, kdf="AES", rounds=rounds)
    if fields[2] != bytes.fromhex("31c1f2e6bf714350be5805216afc5aff"):
        raise ValueError("Expected AES-256 for KDBX 4")
    _check_argon2id(fields[11])
    return dict(result, kdf="Argon2id", kdf_version=19, memory_bytes=64 * 1024**2,
                rounds=2, parallelism=1)


def _settings(cli, db, password, env, compression):
    version = _run(cli, env, "--version").decode().strip()
    info = _run(cli, env, "db-info", "-q", db, data=password + b"\n").decode()
    details = dict(line.split(": ", 1) for line in info.splitlines() if ": " in line)
    header = profile(db)
    if compression is None:
        if header["kdf"] != "AES":
            raise ValueError("Expected a KDBX 3 header from KeePassXC import")
        expected = f"AES ({header['rounds']} rounds)"
    else:
        if header["kdf"] != "Argon2id" or header["compression"] != compression:
            raise ValueError("Converter did not produce the requested KDBX 4 profile")
        expected = "Argon2id (2 rounds, 65536 KB)"
    if details["KDF"] != expected:
        raise ValueError("KeePassXC db-info and the KDBX header disagree on key derivation")
    return dict(header, version=version, cipher=details["Cipher"],
                history_max_items=UNLIMITED, history_max_size=UNLIMITED)


def prepare(cli, db, rows, prior, password, env, identities, library=None, compression=None):
    with tempfile.TemporaryDirectory(dir=db.parent) as scratch:
        source = Path(scratch) / "logins.xml"
        _source(rows, prior, identities).write(source, encoding="utf-8", xml_declaration=True)
        imported = Path(scratch) / "import.kdbx" if library else db
        _run(cli, env, "import", "-q", "-p", source, imported, data=(password + b"\n") * 2)
        if library:
            pwsh = shutil.which("pwsh")
            if not pwsh:
                raise ValueError("KDBX 4 fixture setup needs pwsh")
            setup = dict(env, POWERSHELL_TELEMETRY_OPTOUT="1", POWERSHELL_UPDATECHECK="Off",
                         DOTNET_CLI_TELEMETRY_OPTOUT="1")
            script = Path(__file__).resolve().with_name("kdbx4.ps1")
            _run(pwsh, setup, "-NoProfile", "-NonInteractive", "-File", script, library,
                 imported, db, compression, data=password + b"\n")
            # Ask the measured program to serialize its own input before any trials.
            _run(cli, env, "db-edit", "-q", "-p", db, data=(password + b"\n") * 3)
    settings = _settings(cli, db, password, env, compression)
    verify(cli, db, rows, prior, password, env, identities)
    return settings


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
