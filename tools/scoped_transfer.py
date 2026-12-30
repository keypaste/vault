"""Reproduce and receive the scoped device transfer using only public test bytes."""

import ctypes
import runpy
import subprocess
import tempfile
import sys
from pathlib import Path
from struct import pack
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
VECTOR = HERE.parent / "vectors/scoped/transfer.bin"
ref = SimpleNamespace(**runpy.run_path(str(HERE / "scoped_reference.py")))

HEAD = bytes(range(0x20))
OWNER = bytes(range(0x20, 0x30))
VAULT = bytes(range(0x30, 0x40))
GROUP = bytes(range(0x40, 0x50))
GENERATION = 0x0102030405060708
RECEIVER_SEED = bytes(range(0x50, 0x70))
WRITER_SEED = bytes(range(0x70, 0x90))
APPROVER_SEED = bytes(range(0x90, 0xb0))
GROUP_KEY = bytes(range(0xb0, 0xd0))
NONCE = bytes(range(0xd0, 0xe8))
ENCAPSULATION_SEED = bytes(range(64))
HEADER = b"VLTXFR\x01\x01" + pack(">III", 1120, 72, 64)


def xwing():
    lib = ref.sodium()
    sizes = (
        (lib.crypto_kem_xwing_seedbytes, 32),
        (lib.crypto_kem_xwing_publickeybytes, 1216),
        (lib.crypto_kem_xwing_secretkeybytes, 32),
        (lib.crypto_kem_xwing_ciphertextbytes, 1120),
        (lib.crypto_kem_xwing_sharedsecretbytes, 32),
    )
    for query, expected in sizes:
        query.argtypes = ()
        query.restype = ctypes.c_size_t
        ref.require(query() == expected, "unexpected libsodium size for " + query.__name__)

    for function, count in ((lib.crypto_kem_xwing_seed_keypair, 3),
                            (lib.crypto_kem_xwing_enc_deterministic, 4),
                            (lib.crypto_kem_xwing_dec, 3)):
        function.argtypes = (ctypes.c_void_p,) * count
        function.restype = ctypes.c_int
    return lib


def recipient(lib):
    ref.require(len(RECEIVER_SEED) == 32, "wrong X-Wing receiving seed size")
    secret = ctypes.create_string_buffer(32)
    public = ref.output(lib.crypto_kem_xwing_seed_keypair, 1216, secret, RECEIVER_SEED)
    return public, secret.raw


def fixed_group():
    writer, _ = ref.keypair(WRITER_SEED)
    return ref.Group(OWNER, VAULT, GROUP, writer, GENERATION)


def context(group, head, public, approver):
    return group.prefix(6) + public + head.encode("ascii") + group.writer + approver


def generate():
    lib = xwing()
    public, _ = recipient(lib)
    approver, signing_key = ref.keypair(APPROVER_SEED)
    # The deterministic encapsulation API takes exactly 64 bytes, unlike key generation.
    ref.require(len(ENCAPSULATION_SEED) == 64, "wrong X-Wing encapsulation seed size")
    shared = ctypes.create_string_buffer(32)
    ciphertext = ref.output(lib.crypto_kem_xwing_enc_deterministic, 1120,
                            shared, public, ENCAPSULATION_SEED)
    aad = context(fixed_group(), HEAD.hex(), public, approver) + HEADER + ciphertext
    sealed = ref.seal(shared.raw, aad, GROUP_KEY, NONCE)
    return HEADER + ciphertext + sealed + ref.sign(signing_key, aad + sealed)


def receive(packet, group, head, approver):
    ref.require(len(packet) == 1276 and packet.startswith(HEADER), "invalid transfer frame")
    ciphertext, sealed, signature = packet[20:1140], packet[1140:1212], packet[1212:]
    lib = xwing()
    public, secret = recipient(lib)
    aad = context(group, head, public, approver) + HEADER + ciphertext
    ref.verify(approver, aad + sealed, signature)
    shared = ref.output(lib.crypto_kem_xwing_dec, 32, ciphertext, secret)
    return ref.unseal(shared, aad, sealed)


def check_sender(binary):
    public, _ = recipient(xwing())
    with tempfile.TemporaryDirectory(prefix="scoped-transfer-") as tmp:
        path = Path(tmp) / "rotation"
        subprocess.run([binary, "transfer", path], input=public, check=True, timeout=60)
        group, head = ref.read_identity(path, generation=2)
        store = path / "store"
        ref.require(ref.read(store / (group.group.hex() + ".head"), 64) == head.encode("ascii"),
                    "wrong group checkpoint")
        approver = ref.read(path / "approver.bin", 32)
        ref.require(len(approver) == 32 and approver != group.writer, "expected separate approver")
        packet = ref.read(path / "transfer.bin", 1276)
        key = receive(packet, group, head, approver)
        ref.require(any(key), "invalid group key")
        index, _, _ = ref.check_group(group, store, key, head)
        ref.require(index["previous"] is None and index["merged"] is None,
                    "rotation retained prior ancestry")
    print("Received a fresh transfer and verified both revisions and files after rotation.")


if __name__ == "__main__":
    try:
        ref.require(len(sys.argv) in (1, 2), "expected an optional path to the Rust example")
        packet = ref.read(VECTOR, 1276)
        approver, _ = ref.keypair(APPROVER_SEED)
        key = receive(packet, fixed_group(), HEAD.hex(), approver)
        ref.require(key == GROUP_KEY, "unexpected transferred group key")
        ref.require(generate() == packet, "device transfer differs from committed bytes")
        print("Fixed device transfer received and regenerated byte for byte.")
        if len(sys.argv) == 2:
            check_sender(Path(sys.argv[1]).resolve(strict=True))
    except (AttributeError, IndexError, KeyError, OSError, subprocess.SubprocessError,
            TypeError, ValueError) as error:
        sys.exit(f"Scoped device transfer failed ({error})")
