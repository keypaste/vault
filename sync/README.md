# Optional sync client

This Rust client sends encrypted group changes to a service and reads them back. It runs on the person's device. Local reads, saves and backups work with this directory removed.

**Use synthetic data only.** The client is experimental and has had no independent security review. The service it was tested with is not part of this repository.

| Part | Responsibility |
| --- | --- |
| [Rust engine](../docs/indexed.md) | Sign each version, open records, check changes and keep conflicting revisions. |
| [Client](client/src/client.rs) | Copy verified changes and keep an exclusive local [receipt journal](client/src/journal.rs). |
| [Recovery](client/identity.md) | Replace a lost device with a separate owner kit. |
| Host application | Identify the person, authorize each action, protect the device's keys and keep independent checkpoints. |

The client verifies every change after upload and before it accepts a download. A head reported by a service is an observation. Use an independently trusted receipt for the first restore.

## Run the checks

```sh
cargo test --locked --manifest-path sync/client/Cargo.toml -- --test-threads=1
```

The `lifecycle`, `offline` and `scale` examples need a compatible service and do not run from this repository alone.
