"""Check the scoped exchange example against KeePassXC using only the synthetic fixture."""

from base64 import b64decode
import gzip
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

fixture = runpy.run_path(str(Path(__file__).with_name("scoped_fixture.py")))["fixture"]


CLI = os.environ.get("KEEPASSXC_CLI", "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli")
PASSWORD = b"public-synthetic-exchange-only\n"


def snapshot(root):
    binaries = {}
    used = set()
    for blob in root.findall("Meta/Binaries/Binary"):
        key = blob.attrib["ID"]
        if key in binaries:
            raise ValueError("duplicate binary ID")
        data = b64decode("".join((blob.text or "").split()), validate=True)
        binaries[key] = gzip.decompress(data) if blob.get("Compressed") == "True" else data

    groups = {}
    parents = {}
    records = {}

    def record(node, location):
        fields = []
        for item in node.findall("String"):
            value = item.find("Value")
            fields.append((item.findtext("Key"), value.text or "", value.get("ProtectInMemory", "False")))
        files = []
        for item in node.findall("Binary"):
            ref = item.find("Value").attrib["Ref"]
            used.add(ref)
            files.append((item.findtext("Key"), binaries[ref]))

        # KeePassXC supplies a variable date even when expiry is disabled.
        expires = node.findtext("Times/Expires")
        expiry = node.findtext("Times/ExpiryTime") if expires == "True" else None
        tags = node.findtext("Tags", "").replace(";", ",").split(",")
        records[location] = {
            "entry UUID": node.findtext("UUID"),
            "fields and protection": sorted(fields),
            "attachments": sorted(files),
            "expiry": (expires, expiry),
            "tags": set(tags) - {""},
            "creation time": node.findtext("Times/CreationTime"),
            "modification time": node.findtext("Times/LastModificationTime"),
        }
        for index, prior in enumerate(node.findall("History/Entry")):
            record(prior, (*location, index))

    def group(node, parent):
        uid = node.findtext("UUID")
        if uid in groups:
            raise ValueError("duplicate group UUID")
        groups[uid] = (parent, node.findtext("Name"), node.findtext("Notes", ""))
        for entry in node.findall("Entry"):
            key = entry.findtext("UUID")
            if key in parents:
                raise ValueError("duplicate current entry UUID")
            parents[key] = uid
            record(entry, (key,))
        for child in node.findall("Group"):
            group(child, uid)

    for home in root.findall("Root/Group"):
        group(home, None)
    if len(records) != len(root.findall(".//Entry")) or used != binaries.keys():
        raise ValueError("unexpected entry or unreferenced binary")
    return {
        "recycle bin": (root.findtext("Meta/RecycleBinEnabled"), root.findtext("Meta/RecycleBinUUID")),
        "group structure": groups,
        "current entries and parents": parents,
        "records": records,
    }


def compare(expected, actual, stage):
    for category in ("recycle bin", "group structure", "current entries and parents"):
        if expected[category] != actual[category]:
            raise ValueError(f"{stage} changed {category}")
    if expected["records"].keys() != actual["records"].keys():
        raise ValueError(f"{stage} changed history membership")
    for location, record in expected["records"].items():
        for category, value in record.items():
            if value != actual["records"][location][category]:
                kind = "history" if len(location) > 1 else "current"
                raise ValueError(f"{stage} changed {kind} {category}")


def execute(argv, data=b""):
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as child:
        try:
            out, err = child.communicate(input=data, timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate()
            raise ValueError("exchange timed out") from None
        return subprocess.CompletedProcess(argv, child.returncode, out, err)


def run(program, action, *args, stdin=b""):
    result = execute([program, action, *args], stdin)
    if result.returncode:
        raise ValueError(f"{action} failed ({result.returncode})")
    return result.stdout


def keepass(source, database):
    run(CLI, "import", "-q", "-p", source, database, stdin=PASSWORD * 2)
    return run(CLI, "export", "-q", database, stdin=PASSWORD)


def check_report(data, heading, protected):
    if any(value in data for value in protected):
        raise ValueError("differences report exposed protected content")
    lines = data.decode("utf-8").splitlines()
    if len(lines) < 2 or lines[0] != heading:
        raise ValueError("missing differences report or category")
    required = (["Database name", "revision IDs", "original editors", "application-private"]
                if heading == "Import differences" else ["Device signatures", "XML exposes"])
    if any(term not in data.decode("utf-8") for term in required):
        raise ValueError("missing material loss category")
    for line in lines[1:]:
        if not line.startswith("- ") or not line[2:].strip() or not line.isprintable():
            raise ValueError("invalid differences category")


def check(directory, example):
    source = directory / "fixture.xml"
    tree = fixture()
    tree.write(source, encoding="utf-8", xml_declaration=True)
    first = keepass(source, directory / "first.kdbx")
    expected = snapshot(ET.fromstring(first))
    compare(snapshot(tree.getroot()), expected, "initial KeePassXC import")
    protected = [node.text.encode("utf-8") for node in
                 tree.iterfind(".//String/Value[@ProtectInMemory='True']") if node.text]

    exchange = directory / "exchange"
    exchange.mkdir()
    original = exchange / "first.kdbx"
    output = exchange / "output.kdbx"
    (directory / "first.kdbx").rename(original)
    before = original.read_bytes()
    preview = run(example, "preview", CLI, original)
    check_report(preview, "Import differences", protected)
    if set(exchange.iterdir()) != {original} or original.read_bytes() != before:
        raise ValueError("preview changed the exchange files")
    report = run(example, "roundtrip", CLI, original, output)
    if not report.startswith(preview):
        raise ValueError("roundtrip disagrees with the import preview")
    check_report(report[len(preview):], "Export differences", protected)
    if set(exchange.iterdir()) != {original, output} or original.read_bytes() != before:
        raise ValueError("roundtrip changed unexpected files")

    second = run(CLI, "export", "-q", "-f", "xml", output, stdin=PASSWORD)
    frozen = output.read_bytes()
    refusal = execute([example, "roundtrip", CLI, original, output])
    if (refusal.returncode == 0 or refusal.stderr.strip() != b"destination_exists"
            or output.read_bytes() != frozen):
        raise ValueError("existing destination was not safely refused")
    compare(expected, snapshot(ET.fromstring(second)), "roundtrip through KeePassXC")
    current = len(expected["current entries and parents"])
    history = len(expected["records"]) - current
    print(f"KeePassXC exchange passed ({current} current entries, {history} historical)")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 tools/check_scoped_exchange.py EXAMPLE")
    if os.name != "posix" or not Path(CLI).is_absolute():
        raise SystemExit("requires Unix and an absolute KEEPASSXC_CLI path")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="vault-exchange-") as directory:
        os.environ.update(HOME=directory, TMPDIR=directory, XDG_CONFIG_HOME=directory,
                          LC_ALL="C", QT_QPA_PLATFORM="offscreen")
        check(Path(directory), sys.argv[1])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ET.ParseError, KeyError, AttributeError, TypeError, UnicodeError, EOFError):
        raise SystemExit("exchange failed to run or produced invalid data") from None
    except ValueError as error:
        raise SystemExit(str(error)) from None
