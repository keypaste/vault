"""Write deterministic, synthetic KeePass XML to stdout. All values are public."""

from base64 import b64encode
import sys
import xml.etree.ElementTree as ET


LOGIN = 11
TRASH = 5
CREATED = "2024-01-01T00:00:00Z"
UPDATED = "2025-02-03T04:05:06Z"


def uuid(number):
    return b64encode(number.to_bytes(16, "big")).decode("ascii")


def group(parent, number, name):
    node = ET.SubElement(parent, "Group")
    ET.SubElement(node, "UUID").text = uuid(number)
    ET.SubElement(node, "Name").text = name
    return node


def field(node, name, value, protected=False):
    item = ET.SubElement(node, "String")
    ET.SubElement(item, "Key").text = name
    content = ET.SubElement(item, "Value")
    if protected:
        content.set("ProtectInMemory", "True")
    content.text = value


def entry(parent, number, title, *, user="", password="", url="", notes="",
          tags="", expires=None, modified=UPDATED):
    node = ET.SubElement(parent, "Entry")
    ET.SubElement(node, "UUID").text = uuid(number)
    ET.SubElement(node, "Tags").text = tags
    times = ET.SubElement(node, "Times")
    ET.SubElement(times, "CreationTime").text = CREATED
    ET.SubElement(times, "LastModificationTime").text = modified
    ET.SubElement(times, "Expires").text = str(expires is not None)
    if expires:
        ET.SubElement(times, "ExpiryTime").text = expires
    field(node, "Title", title)
    field(node, "UserName", user)
    field(node, "Password", password, protected=True)
    field(node, "URL", url)
    field(node, "Notes", notes)
    return node


def fixture():
    root = ET.Element("KeePassFile")
    meta = ET.SubElement(root, "Meta")
    ET.SubElement(meta, "RecycleBinEnabled").text = "True"
    ET.SubElement(meta, "RecycleBinUUID").text = uuid(TRASH)
    binaries = ET.SubElement(meta, "Binaries")
    binary = ET.SubElement(binaries, "Binary", ID="0", Compressed="False")
    binary.text = b64encode(b"\x00\xffsynthetic\r\n").decode("ascii")

    home = group(ET.SubElement(root, "Root"), 1, "Synthetic")
    work = group(home, 2, "Work")
    systems = group(work, 3, "Systems")
    group(work, 4, "Empty")
    trash = group(home, TRASH, "Trash")

    item = entry(home, 10, "Unclassified")
    field(item, "Text", "Café & tea <sample>")
    field(item, "Empty", "")

    account = dict(user="demo", url="https://example.invalid/", tags="work;demo")
    login = entry(work, LOGIN, "Login", password="public-current", **account)
    field(login, "OTP setup", "otpauth://totp/Example:demo?secret=JBSWY3DPEHPK3PXP&issuer=Example",
          protected=True)
    field(login, "Passkey", "placeholder only", protected=True)
    history = ET.SubElement(login, "History")
    entry(history, LOGIN, "Login", password="public-previous", modified=CREATED, **account)

    api = entry(systems, 12, "API key", expires="2031-01-01T00:00:00Z")
    field(api, "Secret", "public-api-placeholder", protected=True)
    field(api, "Website URL", "https://api.example.invalid/?a=1&b=2")
    entry(systems, 13, "Database", user="reader", password="public-db", url="db.example.invalid")
    server = entry(systems, 14, "Server", url="ssh://host.example.invalid")
    field(server, "Reference", f"{{REF:U@I:{LOGIN:032X}}}")
    note = entry(home, 15, "Secure note", notes="First line\nSecond line")
    field(note, "Note", "Private line\nAnother line", protected=True)
    card = entry(home, 16, "Card")
    field(card, "Date", "2030-09-30")
    field(card, "Card number", "0000 0000 0000 0000", protected=True)
    identity = entry(home, 17, "Identity")
    field(identity, "Email", "demo@example.invalid")
    ssh = entry(systems, 18, "SSH key")
    field(ssh, "Private key", "synthetic key placeholder", protected=True)
    field(ssh, "Certificate", "synthetic certificate placeholder")
    entry(home, 19, "Wi-Fi", user="Demo network", password="public-wireless")

    project = entry(work, 20, "Project", tags="work")
    field(project, "Checkbox", "true")
    field(project, "File", "sample.bin")
    attachment = ET.SubElement(project, "Binary")
    ET.SubElement(attachment, "Key").text = "sample.bin"
    ET.SubElement(attachment, "Value", Ref="0")
    entry(trash, 21, "Discarded & archived", notes="In the recycle bin")
    return ET.ElementTree(root)


if __name__ == "__main__":
    tree = fixture()
    ET.indent(tree)
    tree.write(sys.stdout.buffer, encoding="utf-8", xml_declaration=True)
