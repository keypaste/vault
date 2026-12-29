//! Synthetic, single-threaded, in-memory comparison of repeated exact lookups.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use vault::{BindingKey, Edit, FieldKind, Lookup, Result, Vault};

#[global_allocator]
static ALLOCATOR: Meter = Meter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Meter;

// SAFETY: Forward the exact pointer and layout to System. Counters never access payloads.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let bytes = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(bytes, Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
}

fn heap(vault: &Vault) -> (usize, usize) {
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let index = black_box(vault.binding_index());
    let kept = LIVE.load(Relaxed) - before;
    let peak = PEAK.load(Relaxed) - before;
    drop(index);
    assert_eq!(LIVE.load(Relaxed), before);
    (kept, peak)
}

type Queries = Vec<(String, String)>;

fn fixture(
    records: usize,
    projects: usize,
    per_project: usize,
    shared: bool,
) -> Result<(Vault, [Queries; 3])> {
    let mut vault = Vault::new()?;
    let mut targets = Vec::new();
    for _ in 0..records {
        let record = vault.create_record("Synthetic")?;
        let field = vault.add_field(&record, FieldKind::Text, "Field", "")?;
        targets.push((vault.target(&record.owner)?, field));
    }
    let mut hits = Vec::new();
    let mut misses = Vec::new();
    let mut broken = Vec::new();
    for p in 0..projects {
        let project = vault.create_project("Example")?;
        for i in 0..per_project {
            let variable = format!("K{i:04}");
            let removed = i % 4 == 3;
            let owner = if removed {
                0
            } else if shared {
                records / 2
            } else {
                1 + (p * per_project + i) * (records - 1) / (projects * per_project)
            };
            let (target, field) = &targets[owner];
            let key = BindingKey {
                vault: &target.vault,
                project: &project,
                stage: "dev",
                variable: &variable,
            };
            vault.bind(key, target, field)?;
            let queries = if removed { &mut broken } else { &mut hits };
            queries.push((project.clone(), variable));
            misses.push((project.clone(), format!("X{i:04}")));
        }
    }
    let (target, field) = &targets[0];
    vault.edit(target, field, Edit::Delete)?;
    Ok((vault, [hits, misses, broken]))
}

fn median_ns(mut run: impl FnMut()) -> f64 {
    let mut time = |repeats| {
        let start = Instant::now();
        for _ in 0..repeats {
            run();
        }
        start.elapsed().as_nanos()
    };
    let mut repeats = 1;
    while repeats < 1024 && time(repeats) < 100_000 {
        repeats *= 2;
    }
    let mut samples = [0; 5].map(|_| time(repeats));
    samples.sort_unstable();
    samples[2] as f64 / repeats as f64
}

fn batch<'a>(
    keys: &Queries,
    count: usize,
    lookup: impl Fn(&str, &str, &str) -> Result<Lookup<'a>>,
) {
    // A stride coprime to each set length visits every key before repeating.
    for i in 0..count {
        let (project, name) = black_box(&keys[i * 317 % keys.len()]);
        let _ = black_box(lookup(project, "dev", name));
    }
}

fn main() -> Result<()> {
    for (name, records, projects, per_project, shared) in [
        ("small", 4, 1, 8, false),
        ("large", 512, 8, 128, false),
        ("sparse", 512, 1, 8, false),
        ("shared", 512, 8, 128, true),
    ] {
        let (vault, queries) = fixture(records, projects, per_project, shared)?;
        let (kept, peak) = heap(&vault);
        let build = median_ns(|| drop(black_box(vault.binding_index())));
        println!("{name}  build+drop {build:.0} ns  kept {kept} B  peak {peak} B");
        println!(
            "path     direct/index ns per read    direct/index us for 8    direct/index us for 1024"
        );
        let index = vault.binding_index();
        for ((path, expected), keys) in [
            ("hit", None),
            ("miss", Some("missing_binding")),
            ("broken", Some("broken_field")),
        ]
        .into_iter()
        .zip(queries)
        {
            let direct = |p: &str, s: &str, v: &str| vault.lookup(p, s, v);
            let indexed = |p: &str, s: &str, v: &str| index.lookup(p, s, v);
            for (project, variable) in &keys {
                assert_eq!(direct(project, "dev", variable).err(), expected);
                assert_eq!(indexed(project, "dev", variable).err(), expected);
            }
            let hot = median_ns(|| batch(&keys, 1024, indexed)) / 1024.0;
            let session = |count| {
                let scan = median_ns(|| batch(&keys, count, direct));
                let built = median_ns(|| {
                    let fresh = vault.binding_index();
                    batch(&keys, count, |p, s, v| fresh.lookup(p, s, v));
                });
                (scan / 1000.0, built / 1000.0)
            };
            let (short, short_built) = session(8);
            let (long, long_built) = session(1024);
            let scan = long * 1000.0 / 1024.0;
            println!(
                "{path:7} {scan:10.1}/{hot:<10.1} {short:14.2}/{short_built:<10.2} {long:12.2}/{long_built:.2}"
            );
        }
    }
    Ok(())
}
