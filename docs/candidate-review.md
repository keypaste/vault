# Review the scoped CBOR candidate

**Review status.** The [CompactLogin byte contract](compact-login.md) and [two encrypted examples](../vectors/compact/README.md) define the candidate. The existing profile identifiers, stable Scoped 3 readers and default constructors stay in place. Use invented data. An independent production assessment is still required.

## What to review

The engine stores records, references, signatures, retained history and encrypted file parts. A host protects its latest accepted checkpoint and writer list. It authenticates the caller and decides whether to use or reveal a value. One record key opens every field in that version. Anyone holding the group's key can read that generation's contents. The [example host](scoped-workflow.md) runs a fixed local job with scripted permissions. It does not isolate an untrusted process.

| Question | Evidence | Limit |
| --- | --- | --- |
| Can another implementation preserve the bytes? | [Python and Rust exchange](scoped-conformance.md#checking-the-paged-drafts) covers both short forms, full records, edits, mixed history and attachments. | Python implements specific fixtures. Both implementations use libsodium. |
| Does an approved field keep its identity? | [Two writers](scoped-workflow.md) edit separate stores, restart, merge, resolve, redirect, rename, replace, restore and rotate. | A successful lookup grants no permission. The host must approve the revision and intended operation. |
| Can an owner convert safely? | [Conversion](scoped.md#converting-an-owned-vault-to-compactlogin) from four profiles is tested with retained versions, conflicts, Trash, files and refusal paths. | The destination starts a new lineage. Only owned private catalogs can convert. Keep the original, reconcile peers first and verify the new checkpoint. |
| Who signed an earlier version? | [Full renewal](scoped.md#keeping-writer-evidence) exposes original and replacement tickets. The earlier archive can identify the original writer. | The host binds each pair to confirmed checkpoints. A signature covers one ticket. A selective rotation can omit earlier content. |
| How much survives a smaller copy? | [Package measurements](package-format.md#measuring-and-reducing-growth) compare a current copy with a copy retaining merge ancestry. | Both retain all reachable record versions. Only the second carries the selected earlier base. Neither replaces the source or keeps its predecessor slot. |
| Can a native host edit the same stores? | The [C and .NET probes](native-candidate.md) open one password-protected group in a file or directory and recheck field identity. | Both call the Rust implementation. Migration, merge, rotation and history management still require Rust. |

## Check a desktop build

Use the [platform matrix](scoped-conformance.md#platform-coverage) to match the release build to the source revision. Check both publishing and receiving jobs. Require the separate Linux [storage exhaustion test](scoped-conformance.md#recovery) as well as the ordinary workspace suite. Each sender supplies a new file and a directory. The other five desktops must read, edit and reopen each copy.

## Repeat the local checks

Record the source revision, [dependency lockfile](../Cargo.lock), toolchain, platform and actual native libraries. Use a trusted local filesystem and the [build prerequisites](scoped-conformance.md#running-the-checks). These commands assume cached dependencies, a Unix shell and Cargo's default target directory. Run from the repository root.

```sh
export CARGO_BUILD_JOBS=1
cargo fmt --all -- --check
cargo clippy --frozen --workspace --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --frozen --workspace --all-features --no-deps
cargo test --frozen --workspace --all-features -- --test-threads=1
cargo build --frozen --features scoped --example scoped_conformance
reader=target/debug/examples/scoped_conformance
python3 -I -B tools/check_scoped.py "$reader"
python3 -I -B tools/scoped_transfer.py "$reader"
python3 -I -B tools/check_paged.py "$reader"
python3 -I -B bindings/c/tests/check.py
cargo run --frozen --features scoped --example scoped_repack
```

The workspace suite includes the workflow example, [dependency checks](architecture.md#check-a-change), [restarts](../tests/paged_restart.rs) and [recovery](scoped-conformance.md#recovery). The larger repack run above measures a separate 1,000-login workload. The [schema check](scoped-conformance.md#checking-the-paged-drafts) needs a separate validator. The optional comparison with earlier readers needs separately built executables. Report missing checks explicitly.

## Before deployment

Review the [engine and the actual host](../SECURITY.md#review-before-deployment) separately. Assess enrollment, key handling, record preservation, authorized use, recovery and failure outcomes on each supported platform. Record the exact build, expected and observed behavior, remaining limitations and evidence for any fixes. A successful restart test cannot establish power-loss durability. Historical platform results for Scoped 3 do not qualify this candidate.

The single-writer collection, dependent history frames and compressed-page study are [separate experiments](size-lab.md). Cloud services, billing, agent policy, account settings and application activity logs are outside this format.
