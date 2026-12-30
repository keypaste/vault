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

fn heap<T>(build: impl FnOnce() -> T) -> (usize, usize) {
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let index = black_box(build());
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

fn title_batch<T>(titles: &[String], count: usize, lookup: impl Fn(&str) -> Result<T>) {
    for i in 0..count {
        let title = black_box(&titles[i * 317 % titles.len()]);
        let _ = black_box(lookup(title));
    }
}

fn title_sessions(records: usize) -> Result<()> {
    let mut vault = Vault::new()?;
    let titles: Vec<_> = (0..records).map(|i| format!("Title {i:04}")).collect();
    // Both strides visit each title once per cycle, in different orders.
    for i in 0..records {
        let record = vault.create_record(&titles[i * 173 % records])?;
        vault.add_field(&record, FieldKind::Text, "Field", "")?;
    }
    let (kept, peak) = heap(|| vault.title_index());
    let build = median_ns(|| drop(black_box(vault.title_index())));
    println!("titles {records}  build+drop {build:.0} ns  kept {kept} B  peak {peak} B");
    let index = vault.title_index();
    for title in &titles {
        assert!(vault.record_by_title(title)?.0 == index.record_by_title(title)?.0);
    }
    let hot = median_ns(|| title_batch(&titles, 1024, |s| index.record_by_title(s))) / 1024.0;
    println!("existing index {hot:.1} ns per hit");
    println!("hits   direct/index us including build+drop");
    for count in [1, 8, 32, 1024] {
        let scan = median_ns(|| title_batch(&titles, count, |s| vault.record_by_title(s)));
        let built = median_ns(|| {
            let fresh = vault.title_index();
            title_batch(&titles, count, |s| fresh.record_by_title(s));
        });
        println!(
            "{count:4} {direct:10.2}/{indexed:.2}",
            direct = scan / 1000.0,
            indexed = built / 1000.0
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    for (name, records, projects, per_project, shared) in [
        ("small", 4, 1, 8, false),
        ("large", 512, 8, 128, false),
        ("sparse", 512, 1, 8, false),
        ("shared", 512, 8, 128, true),
    ] {
        let (vault, queries) = fixture(records, projects, per_project, shared)?;
        let (kept, peak) = heap(|| vault.binding_index());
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
    for records in [10, 1000] {
        title_sessions(records)?;
    }
    Ok(())
}
