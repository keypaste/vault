# Keypaste Vault

**An encrypted vault format, and its Rust engine, that gives access to identities and not to one shared password.**

A KeePass file (KDBX) gives access to anyone who knows one shared secret. This format gives access to identities. An identity is a person, an app or a build runner, and each has its own keys. So you can give, limit, trace and remove access for each one.

> **Not yet for real data.** Use invented data only. [Limits](docs/ARCHITECTURE.md#limits) says what is not proven.

## Why a new format

In KDBX, the password, key file and hardware answer make one key, and that key opens the whole database. The file does not know who opened it. All holders are equal, and nothing proves who made a change. To remove one person, you change the secret for everyone.

| | KDBX | This format |
|---|---|---|
| Who can open it | Anyone with the shared secret | Each listed identity, with its own keys |
| What opens | The whole database | Only the sections that the identity was given |
| Who made a change | Not recorded in a way that can be proved | Each save is signed |
| Remove one person | New secret for everyone | New section keys. Items are not encrypted again |
| A company as owner | No | Yes, with its own keys and a set number of owner votes |

## How it works

- **An identity has two key pairs.** One receives keys: X-Wing, which combines X25519 and ML-KEM-768. One signs: Ed25519.
- **A vault has sections.** Each section has its own random keys: one for current items and one for history.
- **A signed access list gives each identity its own locked copy of those keys,** and a role: reader, editor or manager.
- **Each save is signed and names the save before it.** A reader checks that the signer was allowed to make the change.
- **Each item has its own key.** So to remove an identity, the engine replaces the section keys and keeps the items as they are.
- **A password, key file, hardware key or recovery code opens only the identity's own keys.** To change a password does not involve other people.

## What it does not do

- A removed identity keeps what it could already open. Only later saves are safe from it.
- Keys prove that an identity is the same one. They do not prove which person it is. For that, an invitation uses a one-time secret that you send yourself.
- The locked copies of keys resist quantum computers. The signatures do not yet.
- No human expert has reviewed the format or the engine.

## Read more

- [FORMAT.md](FORMAT.md) defines every byte, so that you can write your own version.
- [model/](model) is a second implementation in Python. It has a test for each attack.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) lists the commands and the limits.

[MIT license](LICENSE)
