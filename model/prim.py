"""Small bindings for the synthetic examples. No key storage or memory erasure."""
import ctypes as c
import hashlib
import hmac
import os
import struct
import sys

if sys.flags.optimize:
    raise RuntimeError("Run the model with Python assertions enabled.")

default = "/opt/homebrew/lib/libsodium.dylib" if sys.platform == "darwin" else "libsodium.so"
lib = c.CDLL(os.environ.get("SODIUM_LIBRARY", default))
buf = c.create_string_buffer
length = c.c_size_t
ull = c.c_ulonglong


def ok(result):
    if result != 0:
        raise RuntimeError("Library operation failed")


if lib.sodium_init() < 0:
    raise RuntimeError("Cannot initialize libsodium")
for symbol, expected in (("publickey", 1216), ("secretkey", 32), ("sharedsecret", 32),
                         ("ciphertext", 1120), ("seed", 32)):
    if getattr(lib, "crypto_kem_xwing_" + symbol + "bytes")() != expected:
        raise RuntimeError("Unexpected X-Wing profile")


def H(data):
    return hashlib.sha256(data).digest()


def u8(number):
    return struct.pack(">B", number)


def u32(number):
    return struct.pack(">I", number)


def u64(number):
    return struct.pack(">Q", number)


def LP(data):
    return u32(len(data)) + data


def rnd(size):
    return os.urandom(size)


def same(a, b):
    return hmac.compare_digest(a, b)


def fixed(value, size):
    if not isinstance(value, bytes) or len(value) != size:
        raise ValueError("Wrong library input length")
    return value


def hkdf(key, info, size):
    prk, out = buf(32), buf(size)
    ok(lib.crypto_kdf_hkdf_sha256_extract(prk, None, length(0), key, length(len(key))))
    ok(lib.crypto_kdf_hkdf_sha256_expand(out, length(size), info, length(len(info)), prk))
    return out.raw


def aead_enc(key, nonce, context, plain):
    out, size = buf(len(plain) + 16), ull()
    ok(lib.crypto_aead_xchacha20poly1305_ietf_encrypt(
        out, c.byref(size), plain, ull(len(plain)), context, ull(len(context)),
        None, fixed(nonce, 24), fixed(key, 32)))
    return out.raw[:size.value]


def aead_dec(key, nonce, context, data):
    if len(data) < 16:
        return None
    out, size = buf(max(1, len(data) - 16)), ull()
    if lib.crypto_aead_xchacha20poly1305_ietf_decrypt(
            out, c.byref(size), None, data, ull(len(data)), context, ull(len(context)),
            fixed(nonce, 24), fixed(key, 32)):
        return None
    return out.raw[:size.value]


def ed_pair(seed):
    public, secret = buf(32), buf(64)
    ok(lib.crypto_sign_seed_keypair(public, secret, fixed(seed, 32)))
    return public.raw, secret.raw


def ed_pub(seed):
    return ed_pair(seed)[0]


def ed_sign(seed, message):
    signature = buf(64)
    ok(lib.crypto_sign_detached(signature, None, message, ull(len(message)), ed_pair(seed)[1]))
    return signature.raw


def ed_ok(public, message, signature):
    return lib.crypto_sign_verify_detached(
        fixed(signature, 64), message, ull(len(message)), fixed(public, 32)) == 0


def xw_pair(seed):
    public, secret = buf(1216), buf(32)
    ok(lib.crypto_kem_xwing_seed_keypair(public, secret, fixed(seed, 32)))
    return public.raw, secret.raw


def xw_enc(public, coins=None):
    ciphertext, secret = buf(1120), buf(32)
    if coins is None:
        ok(lib.crypto_kem_xwing_enc(ciphertext, secret, fixed(public, 1216)))
    else:
        ok(lib.crypto_kem_xwing_enc_deterministic(
            ciphertext, secret, fixed(public, 1216), fixed(coins, 64)))
    return ciphertext.raw, secret.raw


def xw_dec(ciphertext, private):
    secret = buf(32)
    if lib.crypto_kem_xwing_dec(secret, fixed(ciphertext, 1120), fixed(private, 32)):
        return None
    return secret.raw


def argon(password, salt, passes, kib):
    if not (3 <= passes <= 16 and 65536 <= kib <= 1048576):
        raise ValueError("Argon2id cost")
    out = buf(32)
    ok(lib.crypto_pwhash(out, ull(32), password, ull(len(password)), fixed(salt, 16),
                         ull(passes), length(kib * 1024), 2))
    return out.raw
