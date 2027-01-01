# Measuring a durable field edit

Open the [offline report](../../../docs/save-report.html) to compare all recorded operations or export the summaries as CSV. The local test uses only the Vault library. The optional network test adds a separate copy of the encrypted data, a client and a disposable server.

Run from the Vault root on macOS or Linux with Python 3 and the [scoped build prerequisites](../../../README.md#build-this-branch). The driver creates synthetic data in a private temporary directory and removes it on exit. It accepts no vault or credential input. Choose a local temporary volume with room for the log, staging and a working copy.

```sh
umask 077
cargo build --frozen --release --features scoped --example indexed_metrics --example indexed_allocations
python3 -I -B tools/metrics/indexed/run.py --fields 1,1000 --samples 2 --allocations
```

For a custom Cargo target directory add `--binary "$CARGO_TARGET_DIR/release/examples/indexed_metrics"`. The optional allocation worker lives beside it. The following runs can take substantial time and space. Redirect each JSON Lines stream to a separate results file.

```sh
python3 -I -B tools/metrics/indexed/run.py --fields 1,1000,10000,100000,1000000,10000000 --samples 101 --allocations
python3 -I -B tools/metrics/indexed/run.py --fields 1,1000,10000,100000,1000000,10000000 --target-fields 1 --samples 101 --allocations
python3 -I -B tools/metrics/indexed/run.py --fields 1000 --history 0,1,10,100 --samples 101 --allocations
```

## What varies

Each record holds up to `--density` real fields (default 100) with distinct 24-byte synthetic values. The first record contains the edited field. Its width defaults to the density, capped by the field total. The first run therefore changes target width between 1 and 1,000 fields. The second keeps the target at one field while adding unrelated records. The output distinguishes unchanged siblings in the target record from fields in other records.

Each history level starts with the requested number of earlier revisions of the same record. Only `grow` advances the baseline between levels. Every trial starts with identical bytes and identities for its level. On supported macOS volumes `clonefile` makes a fresh copy on write. The portable path copies the log once per level, then truncates the private copy and restores the [two commit slot regions](../../../docs/log-store.md#bytes-on-disk) before reuse. Use `--portable` to exercise that path. Recheck the reset logic if the log format changes.

## Compare sizes and sync

Follow the [loopback prerequisites](../../../sync/README.md#run-the-checks) and build the two measurement binaries above. The following example uses the standard Cargo target location. Set the two binary paths explicitly for another target directory. Run these checks one at a time.

```sh
cargo build --release --locked --manifest-path sync/client/Cargo.toml --example scale
sync_worker=sync/client/target/release/examples/scale
python3 -I -B tools/metrics/indexed/run.py --portable --target-fields 1 --samples 101 --allocations --fields 1,1000,10000,100000,1000000 --sync-worker "$sync_worker" > ordered.jsonl
python3 -I -B tools/metrics/indexed/run.py --portable --target-fields 1 --samples 101 --allocations --fields 1,1000,10000,100000,1000000,10000000 --interleave 1701 --sync-worker "$sync_worker" --sync-fields 10000000 > sizes.jsonl
python3 -I -B tools/metrics/indexed/run.py --portable --target-fields 1 --samples 101 --allocations --fields 1000 --history 0,1,10,64,256,257 > history.jsonl
for width in 1 10 100 256
do
  python3 -I -B tools/metrics/indexed/run.py --portable --fields 1000 --target-fields "$width" --samples 101 --allocations > "width-$width.jsonl"
done
python3 -I -B tools/metrics/indexed/report.py --size sizes.jsonl --sequence ordered.jsonl --history history.jsonl \
  --width width-1.jsonl --width width-10.jsonl --width width-100.jsonl --width width-256.jsonl --csv > results.csv
```

`--interleave` creates all starting logs first. Each local round uses a reproducibly shuffled order. The seed fixes the order. Record IDs and encryption stay random. `difference` subtracts the one-field save in the same round. Each size uses one target in a fixed starting vault. Repeat entire runs to sample other paths. The ordered run shows how machine load can affect sequential tests. Use the interleaved cases for the local comparison.

The sync measurements need a separate service controller that is not in this repository.

After local testing, `--sync-worker` measures the selected sizes sequentially, first exporting the exact verified starting snapshot. The controller imports encrypted packets directly into a disposable PostgreSQL fixture and checks every address. This bypasses the initial upload. The fixture must fit one parentless group publication and a framed export up to 1 GiB. It uses larger explicit budgets of 33,554,432 packets and 64 GiB per test group and staging session.

The controller uses the same one-CPU PostgreSQL profile for every size. It registers one synthetic owner and starts a direct HTTPS listener. A new process edits the old copy and syncs with a fresh TLS connection, including request proofs, independent journal writes and signed readback. A second fresh process starts from the original encrypted copy and downloads the change. The controller verifies the exact database head, payload digests and counts, then removes only the new rows. Clients use the same synthetic identity. The origin, database, caches and indexes stay warm across trials. The [other fixtures](../../../sync/README.md) check distinct writers and loss of all devices.

- `sender` measures the local edit with the handles left open. `send` measures the additional sync. `paired` adds these times **within each trial**. `pull` measures the receiver applying the change and verifying publication. Receiver setup and the final value comparison are outside that timer.
- `server` measures Node CPU during request handling, Node process memory, database round-trip time and cluster-wide write-ahead log growth. These overlap client time. HTTP bytes include headers. JSON bytes exclude headers. Both omit TLS framing. The database runs on memory-backed storage. These figures cannot establish durable cloud latency, total database CPU or internet performance.
- `seed` records the encrypted capture, server relation size including indexes and setup time. Setup and full checks are separate from edit latency.

## Recorded run

The [report](../../../docs/save-report.html) contains the summaries of the runs above on an Apple M5 Pro running macOS 26.6 with Rust 1.99.1 and Node 24.21.0. The size runs used the implementation captured in `19b2b30`. The ordered run preceded the addition of separate publication and checkpoint timers in the network worker. The page shows those component times only where collected. The 10-million-field network result comes from the shuffled run's fixture. The other network results come from the ordered run. The network trials themselves were sequential.

Later changes allowed a receiver to read unchanged history pages from its own saved copy and a sender to settle a lost rotation reply after a peer edit. The size and network tests start with no prior edits and use no rotation. The history and width runs include the history change. Short offline and loopback runs verified the later build. The full size series was not repeated on that build.

The [aggregation script](report.py) checks completed streams, trial numbers, successful publication, final record and revision counts, and scan coverage. Use `--csv` for a table. To refresh a **copy** of the report, replace `--csv > results.csv` with `--html path/to/copy.html`. This replaces the numeric data only. Check the fixture sizes, hardware and measurement descriptions before sharing new results. No raw vault bytes or individual observations are embedded in the page.

## Reading the results

- `create` builds and publishes actual records in batches of up to 101,000. `unlock` derives the personal key and opens the two protected keys. `reopen` reads the independent checkpoint journal and opens the log and signed group. `known_read` reads the target by record and field ID.
- `edit` rereads the target, changes one value, calls `put` and `save_with`, and closes the handles. Before publication the host writes both possible checkpoints to a fresh file, synchronizes it, replaces the journal and synchronizes its directory. `verify` reads back both checkpoints, reopens the signed group and checks the new revision, field identities and all target values. `edit_verified` adds those two timed phases within each trial.
- The final trial at each level checks history, runs `inspect_log` over the committed storage and runs `check_all` over the authenticated records and revisions. `checked` gives the verified counts. `verify_values` checks every current field value and count against the generator, including the single changed value. The scans run once per fixture and level. Increase `--fixtures` for independent creations and scans.
- Every phase reports elapsed and process CPU milliseconds. Fixture transfer, trial resets and process launches are outside the timers. `unlock_read` adds unlock, reopen and known read in the same trial. Each trial uses a fresh process. Filesystem caches may be warm. Every edit follows a known read.
- `checkpoint_write_ms` and `publication_ms` are components of the local edit. `recover` reopens a fresh handle after a successful publication, treats the acknowledgement as lost and confirms the durable result. Failed writes and torn slots have separate [correctness tests](../../../crates/scoped/src/store/log/tests.rs).
- The OS accounts for disk reads and writes with macOS process resource counters or Linux `/proc/self/io`. These include temporary files and can reflect caches or delayed writes. They are distinct from logical payload sizes, net file growth and hardware traffic.
- RSS and macOS physical footprint are live snapshots before and after each phase. Process peak RSS is cumulative and can include password derivation. `--allocations` uses a separate copy and binary for one extra trial per level. Its peak is the maximum extra live Rust heap requested above each phase's starting level. It excludes native allocations, allocator overhead and resize overlap. Allocation trial timings are discarded.
- `gets` and `published_gets` count disjoint successful Store calls. Add `get_bytes` and `published_bytes` for total object payload read, including repeats. `put_bytes` counts staged payload. Journal and head operations are separate. Storage internals such as page reads in `inspect_log` bypass these counters. File lengths, allocated blocks and their changes cannot establish device traffic or unique space used by a clone.
- Each `summary` gives sample count, median and nearest-rank p95 and p99 per phase. With few samples a tail percentile can equal the maximum. A single creation or scan gives one observation. A complete stream ends with a `complete` event.
