"""Reproduce and receive the scoped device transfer using only public test bytes."""

import ctypes
import runpy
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


def context(public, approver):
    writer, _ = ref.keypair(WRITER_SEED)
    scope = b"VLTSCP\x01\x01\x06" + OWNER + VAULT + GROUP + pack(">Q", GENERATION)
    return scope + public + HEAD.hex().encode("ascii") + writer + approver


def generate():
    lib = xwing()
    public, _ = recipient(lib)
    approver, signing_key = ref.keypair(APPROVER_SEED)
    # The deterministic encapsulation API takes exactly 64 bytes, unlike key generation.
    ref.require(len(ENCAPSULATION_SEED) == 64, "wrong X-Wing encapsulation seed size")
    shared = ctypes.create_string_buffer(32)
    ciphertext = ref.output(lib.crypto_kem_xwing_enc_deterministic, 1120,
                            shared, public, ENCAPSULATION_SEED)
    aad = context(public, approver) + HEADER + ciphertext
    sealed = ref.seal(shared.raw, aad, GROUP_KEY, NONCE)
    return HEADER + ciphertext + sealed + ref.sign(signing_key, aad + sealed)


def receive(packet):
    ref.require(len(packet) == 1276 and packet.startswith(HEADER), "invalid transfer frame")
    ciphertext, sealed, signature = packet[20:1140], packet[1140:1212], packet[1212:]
    lib = xwing()
    public, secret = recipient(lib)
    approver, _ = ref.keypair(APPROVER_SEED)
    aad = context(public, approver) + HEADER + ciphertext
    ref.verify(approver, aad + sealed, signature)
    shared = ref.output(lib.crypto_kem_xwing_dec, 32, ciphertext, secret)
    return ref.unseal(shared, aad, sealed)


if __name__ == "__main__":
    try:
        ref.require(len(sys.argv) == 1, "expected no arguments")
        packet = ref.read(VECTOR, 1276)
        ref.require(receive(packet) == GROUP_KEY, "unexpected transferred group key")
        ref.require(generate() == packet, "device transfer differs from committed bytes")
    except (AttributeError, OSError, TypeError, ValueError) as error:
        sys.exit(f"Scoped device transfer failed ({error})")
