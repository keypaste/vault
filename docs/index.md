# Repeated binding lookups

Use `vault.lookup(project, stage, variable)` for occasional reads. For many queries against one unchanged snapshot, build a `vault.binding_index()` once and reuse it. Opening, editing and saving a vault never build an index.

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

The index borrows keys and resolved targets. It copies no field values and conveys no permission to read them. Results borrow the vault and can outlive the index. Finish using both before editing or locking. Build another index after edits to see the new revisions. Dropping the index releases its table.

## Measure a read session

Run `cargo bench --frozen --bench lookup` with the locked dependencies cached. The benchmark uses synthetic in-memory data. Each record starts with one field. One quarter of the assignments point to a field deleted from the first record. A miss uses an unknown variable in an existing project. In the shared case, all successful assignments target one field.

The table shows one run on Apple Silicon with Rust 1.99.1. Times are medians of five samples in microseconds. Each pair compares direct and indexed sessions, including one index build and drop per indexed session. Heap figures are additional bytes requested from the Rust allocator while holding the index and at peak during construction. They exclude allocator overhead and the vault itself.

| Case (records / projects / bindings) | Build + drop (µs) | Held / peak (bytes) | 8 hits (µs) | 1,024 hits (µs) | 1,024 misses (µs) | 1,024 broken (µs) |
|---|---:|---:|---:|---:|---:|---:|
| Small (4 / 1 / 8) | 0.15 | 1,176 / 1,176 | 0.22 / 0.30 | 27.77 / 19.88 | 39.59 / 15.86 | 30.19 / 18.62 |
| Large (512 / 8 / 1,024) | 29.73 | 149,512 / 175,120 | 4.05 / 29.74 | 589.17 / 54.56 | 499.04 / 47.76 | 258.58 / 50.85 |
| Sparse (512 / 1 / 8) | 1.53 | 1,176 / 1,176 | 2.07 / 1.46 | 266.71 / 20.99 | 36.88 / 16.83 | 34.34 / 20.09 |
| Shared (512 / 8 / 1,024) | 27.71 | 149,512 / 175,120 | 4.21 / 27.96 | 574.21 / 51.27 | 476.21 / 45.39 | 263.21 / 49.01 |

To estimate when indexing pays off, divide build and drop time by the time saved per lookup with an existing index. The large case broke even at roughly 54 hits, 64 misses or 128 broken assignments. Small cases varied enough for direct lookup to win even at 1,024 hits on another run. Measure the expected query mix, field counts and key lengths on the host.

Up to eight bindings, construction scans records directly. With more bindings, a temporary table maps record IDs to records. The scan kept the sparse case's peak at 1,176 bytes. Building the temporary table for that case used 26,784 bytes at peak in a separate comparison.
