# Verifying Scoped version 3

A stable [wire format](scoped-format.md) gives another author a fixed target for reading and writing a vault. A compatible reader can rely on the same packet identifiers, byte rules and meanings. A change that would reinterpret valid stored data needs a different identifier. The Rust API, native interface and host integration have their own lifetimes. **Use synthetic data pending independent security review.**

For the separate Scoped 4 draft, see [plaintext fixtures](paged-format.md#evidence) and [local checks](scoped.md#trying-scoped-4). The platform and cross-language results below apply to version 3.

## What to check

| Change or claim | Evidence to require | What it can reveal |
| --- | --- | --- |
| Bytes, schema, limits or key handling | [Fixed files](../vectors/scoped/README.md), two-way Python and Rust exchange, signed input cases and Rust boundary tests | An implementation that can only open its own output, accidental changes to encoding, or acceptance of contradictory data |
| IDs, history, edits or merge | Save, reopen and inspect all retained versions, conflict choices and attachments. Merge independently saved copies and repeat after a portable copy | Lost revisions, a reference silently following a replacement, or a merge requiring an unavailable side branch |
| Unlock or rotation | Exchange all seven local factor combinations, verify the independent transfer packet, and exercise selected disclosure and full rotation in Rust | A mismatched factor slot, key wrapper, recipient, checkpoint or disclosed revision |
| Publication, filesystem or operating system | [Restart tests](#recovery), competing writers, backup checks and a portable copy on each target | A partial publication, loss of the prior checkpoint or platform-specific file behavior |
| Language boundary | [C and .NET probes](../bindings/c/tests/check.py) with fresh data and an [earlier writer](../vectors/scoped/README.md#earlier-rust-writer) | Changed byte ordering, group selection, journal behavior or handle lifetime |
| Snapshot or exchange compatibility | Default v1 tests and byte vectors, then the [optional KeePassXC round trip](scoped.md#keepass-exchange) on Linux | A regression outside the scoped reader or a difference in the converted sample |

The [independent Python implementation](../tools/scoped_reference.py) writes and checks a restricted sample with one private group, including record history, search metadata, binary values and attachments. It uses the published layout and calls libsodium directly. It checks the compact JSON emitted by a writer, including member order, default omission and escaping. It never loads Rust. The [Rust example](../examples/scoped_conformance.rs) uses the public engine API. Each reads the other's fresh output. Python also reopens a Rust edit of a Python vault and checks the earlier tickets, parent checkpoint, backup address and all original object bytes. The [transfer checker](../tools/scoped_transfer.py) reconstructs a separate device packet and checks the recovered key. It also receives a fresh Rust transfer after full rotation and uses that key to open the new group, both revisions and both file versions. Both languages share libsodium. These tests exercise independent format logic. The native probes both call Rust.

The Python checker expects the documented fixture contents. It covers a subset of valid vaults. Full offline merge, multi-writer groups, selective rotation and publication recovery have Rust tests. The signed environment and concurrent version samples check reader acceptance and content validation. Application behavior for those records is outside this suite. A passing sample cannot establish compatibility for features an implementation has yet to exercise.

## Running the checks

From the repository root use a Rust toolchain with Clippy and rustfmt, Python 3.9 or newer and a trusted shared libsodium build with X-Wing. The native probes also need a C11 compiler and .NET 10. The [workflow](../.github/workflows/conformance.yml) supplies pinned libsodium 1.0.23 archives and records the compiler and SDK versions.

Set `SODIUM_LIB_DIR` to the library directory for Rust if needed and `SODIUM_LIBRARY` to the absolute shared library path for Python. Ensure the runtime loader finds the same build. On Windows use the matching x64 or ARM64 MSVC import library, place the DLL directory on `PATH`, use `python` for Python 3 and append `.exe` to the example path below. The Windows C probe uses Clang. The commands assume Cargo's default target directory. Fetch locked dependencies once with `cargo fetch --locked` if the cache is empty.

```sh
cargo fmt --all -- --check
cargo clippy --frozen --release --workspace --all-features --all-targets -- -D warnings
cargo build --frozen --release --features scoped --example scoped_conformance
python3 -I -B tools/check_scoped.py target/release/examples/scoped_conformance
python3 -I -B tools/scoped_transfer.py target/release/examples/scoped_conformance
cargo test --frozen --release --workspace --all-features -- --test-threads=1
python3 -I -B bindings/c/tests/check.py --release
```

The [hosted checks](https://github.com/keypaste/vault/actions/workflows/conformance.yml) also build the legacy feature alias, check documentation and lint the default setup. Linux x86-64 runs the default v1 suite and actual KeePassXC exchange. Match the checked commit to the revision you intend to use. A later run on a different commit cannot verify that revision.

### Platform coverage

Run the workflow manually for the commit under review or push the test branch listed in the workflow. Require a successful job for each target you claim. A missing or skipped job gives no evidence for that target.

| Job | Targets | What a passing run demonstrates |
| --- | --- | --- |
| Native | Ubuntu 24.04 and macOS 15 on x86-64 and ARM64, Windows Server 2025 on x86-64 and Windows 11 on ARM64 | The desktop suite above runs on each architecture. The runner, Python process and Rust binary must agree on the architecture. |
| Receive | Each native desktop reads files from the other five | Thirty directed exchanges of both formats across operating systems and processors |
| Emulate | Linux i686 and ARMv7 at 32 bits, RISC-V 64 and big-endian s390x at 64 bits | QEMU executes the target Rust binaries and libsodium. The v1 vector and host tests run. The guest opens the fixed Scoped 3 sample, creates a vault and edits it. Host Python verifies the results. The Linux kernel and filesystem belong to the host. |
| Link | Android ARM64, ARMv7, x86-64 and x86 at API 24. iOS ARM64 device and ARM64 and x86-64 simulator targets | The target library links with libsodium and exports `vlt_open`. No application or device runs. |
| Compile | FreeBSD x86-64, ARM64 and i686 | The Rust library with `scoped` builds. Native linkage and runtime behavior remain untested. |

The [desktop exchange](../tools/check_portability.py) uploads only invented files for one day. Each sender replaces a binary attachment in the [v1 vector](../vectors/README.md) and creates a fresh Scoped 3 vault. Each recipient restores the earlier v1 attachment in memory and edits a copy of the Scoped 3 vault. Python verifies the new revision, both earlier revisions, files and backup address. A fresh Rust process reopens the backup with the sender's original checkpoint. Test identities travel alongside the examples solely for this check. An application must protect its accepted checkpoints separately.

### Testing another implementation

The [exchange driver](../tools/check_scoped.py) and [transfer checker](../tools/scoped_transfer.py) each take one executable path. Use an adapter for these commands with the [fixture inputs](../vectors/scoped/README.md). All paths refer to disposable local directories. Never give it a real vault.

| Command | Expected behavior |
| --- | --- |
| `write DIR [MASK]` | Create a fresh sample and test identity. Refuse an existing directory without changing it. The default decimal factor mask is 1. |
| `check DIR [MASK]` | Verify the complete sample, including field and attachment identities, version history, signatures and exact bytes. |
| `write-multipart DIR` and `check-multipart DIR` | Use the three-part file in the transient exchange. |
| `transfer DIR` | Read the 1,216-byte test public key from standard input. Issue a [fresh transfer](../vectors/scoped/README.md#device-transfer) for a generation-2 direct group. |
| `validate DIR` | Check complete saved contents, including history and files, without requiring the original sample values. |
| `edit SOURCE DESTINATION` | Copy the accepted vault into a new private directory, save the specified edit, retain the prior root as backup and update the destination's test identity. Leave the source unchanged. |

Success exits zero with empty standard error. For this adapter, failure exits one with only the expected error code on standard error. The driver's `cases()` function lists each expected result. It changes the synthetic document before signing so a parsing case reaches the intended check. Error spelling is a test interface detail, independent of the stored bytes.

## Recovery

The [interruption tests](../src/scoped/crash.rs) stop a child writer at each of 42 points during a save and six points during a password change across two groups. Each operation has an uninterrupted control. Unix uses SIGKILL. Windows exits without running Rust destructors. The parent reopens the published state and backup against the expected checkpoints. For rotation it checks the group generations, which password works, retained revisions and file bytes. A separate reader opens a portable copy after removal of the source store.

The [directory tests](../src/scoped/owned/reliability.rs) inject write refusals, read errors and short reads at the store interface. They check that the original stays usable and the same edit can be retried. A lost reply before or after publication must block another save until the engine confirms which exact checkpoint is on disk.

Two editors also stage competing changes to the same field and file. Only one may publish. After both sessions close, the test reconstructs the refused proposal in an isolated store from its independently retained checkpoint and the still-present encrypted objects. The merge must report both revisions and preserve them after explicit resolution. This depends on retaining the journal, common base and staged objects. The engine does not automatically save or recover discarded drafts.

These tests cover process interruption on the tested local filesystems. They cannot simulate power loss or an actual full disk, prove hardware flush behavior, verify a real hardware token or establish the safety of an application's protected checkpoint storage. The reversing hardware callback is a public test double. See [review before deployment](../SECURITY.md#review-before-deployment) for the remaining work.
