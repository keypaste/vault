//! Compare the actual encrypted group paths with keys available and objects in memory.
#[path = "support/heap.rs"]
mod heap;
#[path = "../examples/support/memory.rs"]
mod memory;

use memory::Memory;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};
use vault::{Result, scoped::*};

const SAMPLES: usize = 15;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn cpu() -> Option<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: The clock writes a single timespec into this live stack variable.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    (rc == 0).then(|| Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn cpu() -> Option<Duration> {
    None
}

fn measure<S, T>(
    name: &str,
    setup: impl Fn() -> Result<S>,
    run: impl Fn(&mut S) -> Result<T>,
) -> Result<()> {
    let mut wall = [0; SAMPLES];
    let mut processor = Vec::with_capacity(SAMPLES);
    drop(run(&mut setup()?)?);
    for sample in &mut wall {
        let mut state = setup()?;
        let before = cpu();
        let start = Instant::now();
        let result = black_box(run(&mut state)?);
        *sample = start.elapsed().as_nanos();
        if let (Some(start), Some(end)) = (before, cpu()) {
            processor.push((end - start).as_nanos());
        }
        drop(result);
    }
    wall.sort_unstable();
    processor.sort_unstable();
    let time = if processor.len() == SAMPLES {
        format!("{:.1}", processor[SAMPLES / 2] as f64 / 1000.)
    } else {
        "n/a".to_owned()
    };
    println!(
        "{name:<23} {:>10.1} {time:>10}",
        wall[SAMPLES / 2] as f64 / 1000.
    );
    Ok(())
}

fn compare(count: usize, history: u8) -> Result<()> {
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let signer = SigningKey::generate()?;
    let writers = Writers::new(1, vec![signer.writer()])?;
    let mut records = (0..count)
        .map(|n| Record::new(Search::new(format!("sample {n:03}"))))
        .collect::<Result<Vec<_>>>()?;
    let id = records[0].id();
    let field = records[0].add_field("counter", &[0])?;

    let mut groups = [
        Group::new(key.clone(), writers.clone()),
        Group::new_paged(key.clone(), writers.clone()),
    ];
    if std::env::args().any(|arg| arg == "--reverse") {
        groups.reverse();
    }
    for mut group in groups {
        let store = Memory::default();
        for record in &records {
            group.put(&store, &signer, record)?;
        }
        let edit = |store: &Memory, group: &mut Group, n: u8| -> Result<()> {
            let mut row = group.read(store, id)?;
            row.set_value(field, &[n])?;
            group.put(store, &signer, &row)?;
            Ok(())
        };
        for n in 1..=history {
            edit(&store, &mut group, n)?;
        }
        let pin = group.save(&store, &signer)?;
        let open = || Group::open(&store, key.clone(), writers.clone(), pin);
        let loaded = open()?;
        assert_eq!(loaded.history(&store, id)?.len(), usize::from(history));
        assert_eq!(loaded.read(&store, id)?.value(field)?, &[history]);
        let version = if group.is_paged() {
            "Scoped 4 CBOR"
        } else {
            "Scoped 3 JSON"
        };
        let (held, peak) = heap::heap(|| open().expect("verified synthetic group"));
        println!(
            "{version}, records = {count}, prior = {history}, open heap held {held} B / peak {peak} B"
        );
        measure("Open group", || Ok(()), |_| open())?;
        measure("Read current", || Ok(()), |_| loaded.read(&store, id))?;
        measure("List prior IDs", || Ok(()), |_| loaded.history(&store, id))?;
        measure(
            "Read edit and save",
            || Ok((store.clone(), open()?)),
            |(local, draft)| {
                edit(local, draft, history + 1)?;
                draft.save(local, &signer)
            },
        )?;
        let local = store.clone();
        let mut draft = open()?;
        edit(&local, &mut draft, history + 1)?;
        let saved = draft.save(&local, &signer)?;
        let checked = Group::open(&local, key.clone(), writers.clone(), saved)?;
        assert_eq!(checked.history(&local, id)?.len(), usize::from(history) + 1);
        assert_eq!(checked.read(&local, id)?.value(field)?, &[history + 1]);
    }
    Ok(())
}

fn main() -> Result<()> {
    println!("{SAMPLES} single-thread samples per case. Median wall and process CPU microseconds.");
    println!(
        "Heap counters enabled. No password derivation, disk I/O or setup in the timed steps."
    );
    compare(1, 0)?;
    compare(128, 0)?;
    compare(128, 80)
}
