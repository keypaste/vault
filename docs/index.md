# Repeated lookups

Use direct calls for occasional queries. For many reads of one unlocked snapshot, build an index once and reuse it. Opening, editing and saving a vault never build either index. Both borrow the vault and confer no permission to read values. Finish using an index and its borrowed results before editing or locking. Rebuild after an edit.

## Find records by title

Use `vault.record_by_title(title)` for a single query. Both that call and an existing index select a unique current title. Matching preserves case, whitespace and Unicode representation. The search ignores historical titles. It returns `missing_title` for no match and `ambiguous_title` for duplicates. Use the record ID if you already know which duplicate you mean.

```rust
use vault::{Result, Target, Vault};

fn select(vault: &Vault, titles: &[&str]) -> Result<Vec<Target>> {
    let index = vault.title_index();
    titles.iter().map(|title| {
        let (target, _fields) = index.record_by_title(title)?;
        Ok(target)
    }).collect()
}
```

The index sorts one reference per record by title. It leaves the vault in stored order and copies no titles or field values. A query returns an owned target and an iterator over field metadata in stored order. The iterator borrows the vault and can outlive the index. Retain the target and field ID for subsequent operations. A title can change or become ambiguous.

## Resolve project variables

Use `vault.lookup(project, stage, variable)` for occasional reads and `vault.binding_index()` for repeated queries.

```rust
use vault::{Lookup, Result, Vault};

fn resolve_all<'a>(
    vault: &'a Vault,
    project: &str,
    stage: &str,
    variables: &[&str],
) -> Result<Vec<Lookup<'a>>> {
    let index = vault.binding_index();
    variables.iter().map(|name| index.lookup(project, stage, name)).collect()
}
```

Each query returns the same metadata or error as direct lookup. The key is the exact project ID, stage and variable. A broken assignment keeps its own error. Other keys remain usable. The example collects results until the first error.

The index borrows keys and resolved targets. Results borrow the vault and can outlive the index. Dropping the index releases its table.

## Measure a read session

Run `cargo bench --frozen --bench lookup` with the locked dependencies cached. The benchmark uses synthetic in-memory data. Each pair below compares direct and indexed sessions, including one index build and drop per indexed session. Times are medians of five samples in microseconds on Apple Silicon with Rust 1.99.1. Heap figures are additional bytes requested from the Rust allocator while holding the index and at peak during construction. They exclude allocator overhead and the vault itself.

### Title sessions

The benchmark creates distinct ten-byte titles with one text field each. Insertion and query orders differ. Each successful lookup selects the target and creates a field iterator. Timing excludes iterating over fields, reading values and opening the vault.

| Records | Build + drop (µs) | Held / peak (bytes) | 1 hit (µs) | 8 hits (µs) | 32 hits (µs) | 1,024 hits (µs) |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 0.08 | 80 / 80 | 0.06 / 0.13 | 0.50 / 0.58 | 2.04 / 2.02 | 65.92 / 63.02 |
| 1,000 | 23.88 | 8,000 / 8,000 | 1.62 / 21.52 | 13.52 / 22.22 | 54.31 / 24.75 | 1,886.12 / 135.42 |

At 1,000 records, scanning won at eight queries and indexing won at 32. With ten records, even 1,024 queries saved only about three microseconds. Measure the expected titles and query mix before choosing an index.

### Binding sessions

Each record starts with one field. One quarter of the assignments point to a field deleted from the first record. A miss uses an unknown variable in an existing project. In the shared case, all successful assignments target one field.

| Case (records / projects / bindings) | Build + drop (µs) | Held / peak (bytes) | 8 hits (µs) | 1,024 hits (µs) | 1,024 misses (µs) | 1,024 broken (µs) |
|---|---:|---:|---:|---:|---:|---:|
| Small (4 / 1 / 8) | 0.15 | 1,176 / 1,176 | 0.22 / 0.30 | 27.77 / 19.88 | 39.59 / 15.86 | 30.19 / 18.62 |
| Large (512 / 8 / 1,024) | 29.73 | 149,512 / 175,120 | 4.05 / 29.74 | 589.17 / 54.56 | 499.04 / 47.76 | 258.58 / 50.85 |
| Sparse (512 / 1 / 8) | 1.53 | 1,176 / 1,176 | 2.07 / 1.46 | 266.71 / 20.99 | 36.88 / 16.83 | 34.34 / 20.09 |
| Shared (512 / 8 / 1,024) | 27.71 | 149,512 / 175,120 | 4.21 / 27.96 | 574.21 / 51.27 | 476.21 / 45.39 | 263.21 / 49.01 |

To estimate when indexing pays off, divide build and drop time by the time saved per lookup with an existing index. The large case broke even at roughly 54 hits, 64 misses or 128 broken assignments. Small cases varied enough for direct lookup to win even at 1,024 hits on another run. Measure the expected query mix, field counts and key lengths on the host.

Up to eight bindings, construction scans records directly. With more bindings, a temporary table maps record IDs to records. The scan kept the sparse case's peak at 1,176 bytes. Building the temporary table for that case used 26,784 bytes at peak in a separate comparison.
