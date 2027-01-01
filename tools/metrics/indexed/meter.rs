//! Count successful calls at the scoped Store boundary, including repeated reads.
use super::Result;
use serde::Serialize;
use std::{cell::Cell, time::Instant};
use vault::scoped::{LogStore, Store};

#[derive(Default, Copy, Clone, Serialize)]
struct Counts {
    gets: u64,
    get_bytes: u64,
    published_gets: u64,
    published_bytes: u64,
    puts: u64,
    put_bytes: u64,
    heads: u64,
    confirmed_heads: u64,
    historical_queries: u64,
    publications: u64,
    publication_ms: f64,
    checkpoint_write_ms: f64,
    checkpoint_read_bytes: u64,
    retained_bytes: u64,
}

#[derive(Default)]
pub struct Meter(Cell<Counts>);

impl Meter {
    fn count(&self, update: impl FnOnce(&mut Counts)) {
        let mut counts = self.0.get();
        update(&mut counts);
        self.0.set(counts);
    }

    pub fn checkpoint_read(&self, n: usize) {
        self.count(|c| c.checkpoint_read_bytes += n as u64);
    }

    pub fn retained(&self, n: usize, start: Instant) {
        self.count(|c| {
            c.retained_bytes += n as u64;
            c.checkpoint_write_ms += start.elapsed().as_secs_f64() * 1_000.;
        });
    }

    pub fn store(&self, log: LogStore) -> Measured<'_> {
        Measured { log, meter: self }
    }

    pub fn measure<T>(&self, phase: &str, run: impl FnOnce() -> Result<T>) -> Result<(T, Sample)> {
        self.0.set(Counts::default());
        let before = memory()?;
        let cpu = usage()?;
        let start = Instant::now();
        let value = crate::observe(phase, run)?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.;
        let end = usage()?;
        let user_us = end.user_us - cpu.user_us;
        let system_us = end.system_us - cpu.system_us;
        let after = memory()?;
        let sample = Sample {
            elapsed_ms,
            user_ms: user_us as f64 / 1_000.,
            system_ms: system_us as f64 / 1_000.,
            cpu_ms: (user_us + system_us) as f64 / 1_000.,
            rss_before_bytes: before.rss,
            rss_after_bytes: after.rss,
            footprint_before_bytes: before.footprint,
            footprint_after_bytes: after.footprint,
            disk_read_bytes: after
                .read
                .checked_sub(before.read)
                .ok_or("disk counter reset")?,
            disk_write_bytes: after
                .written
                .checked_sub(before.written)
                .ok_or("disk counter reset")?,
            minor_faults: end.minor - cpu.minor,
            major_faults: end.major - cpu.major,
            voluntary_switches: end.voluntary - cpu.voluntary,
            preemptions: end.preempted - cpu.preempted,
            process_peak_before_bytes: cpu.peak,
            process_peak_after_bytes: end.peak,
            counts: self.0.get(),
        };
        Ok((value, sample))
    }
}

#[derive(Serialize)]
pub struct Sample {
    elapsed_ms: f64,
    user_ms: f64,
    system_ms: f64,
    cpu_ms: f64,
    rss_before_bytes: u64,
    rss_after_bytes: u64,
    footprint_before_bytes: Option<u64>,
    footprint_after_bytes: Option<u64>,
    disk_read_bytes: u64,
    disk_write_bytes: u64,
    minor_faults: u64,
    major_faults: u64,
    voluntary_switches: u64,
    preemptions: u64,
    process_peak_before_bytes: u64,
    process_peak_after_bytes: u64,
    #[serde(flatten)]
    counts: Counts,
}

pub struct Measured<'a> {
    pub log: LogStore,
    meter: &'a Meter,
}

impl Store for Measured<'_> {
    fn get(&self, object: &str) -> vault::Result<Vec<u8>> {
        let bytes = self.log.get(object)?;
        self.meter.count(|c| {
            c.gets += 1;
            c.get_bytes += bytes.len() as u64;
        });
        Ok(bytes)
    }

    fn get_published(&self, object: &str) -> vault::Result<Vec<u8>> {
        let bytes = self.log.get_published(object)?;
        self.meter.count(|c| {
            c.published_gets += 1;
            c.published_bytes += bytes.len() as u64;
        });
        Ok(bytes)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> vault::Result<()> {
        self.log.put(object, bytes)?;
        self.meter.count(|c| {
            c.puts += 1;
            c.put_bytes += bytes.len() as u64;
        });
        Ok(())
    }

    fn head(&self, group: &str) -> vault::Result<Option<String>> {
        let value = self.log.head(group)?;
        self.meter.count(|c| c.heads += 1);
        Ok(value)
    }

    fn confirmed_head(&self, group: &str) -> vault::Result<Option<String>> {
        let value = self.log.confirmed_head(group)?;
        self.meter.count(|c| c.confirmed_heads += 1);
        Ok(value)
    }

    fn historical(&self) -> bool {
        self.meter.count(|c| c.historical_queries += 1);
        self.log.historical()
    }

    fn compare_exchange(&self, group: &str, old: Option<&str>, next: &str) -> vault::Result<()> {
        let start = Instant::now();
        self.log.compare_exchange(group, old, next)?;
        self.meter.count(|c| {
            c.publications += 1;
            c.publication_ms += start.elapsed().as_secs_f64() * 1_000.;
        });
        Ok(())
    }
}

struct Resources {
    rss: u64,
    footprint: Option<u64>,
    read: u64,
    written: u64,
}

struct Usage {
    minor: u64,
    major: u64,
    voluntary: u64,
    preempted: u64,
    user_us: u64,
    system_us: u64,
    peak: u64,
}

fn usage() -> Result<Usage> {
    let mut data = std::mem::MaybeUninit::uninit();
    // SAFETY: getrusage initializes this rusage on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, data.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the success check above covers the entire output.
    let data = unsafe { data.assume_init() };
    let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
    Ok(Usage {
        minor: data.ru_minflt as u64,
        major: data.ru_majflt as u64,
        voluntary: data.ru_nvcsw as u64,
        preempted: data.ru_nivcsw as u64,
        user_us: us(data.ru_utime),
        system_us: us(data.ru_stime),
        peak: data.ru_maxrss as u64 * if cfg!(target_os = "macos") { 1 } else { 1024 },
    })
}

#[cfg(target_os = "macos")]
fn memory() -> Result<Resources> {
    let mut data = std::mem::MaybeUninit::<libc::rusage_info_v4>::uninit();
    // SAFETY: the output buffer matches the requested v4 layout and is read only on success.
    let status = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            data.as_mut_ptr().cast(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the v4 query succeeded for this process.
    let data = unsafe { data.assume_init() };
    Ok(Resources {
        rss: data.ri_resident_size,
        footprint: Some(data.ri_phys_footprint),
        read: data.ri_diskio_bytesread,
        written: data.ri_diskio_byteswritten,
    })
}

#[cfg(target_os = "linux")]
fn memory() -> Result<Resources> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let rss = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|line| line.split_whitespace().next())
        .ok_or("missing VmRSS")?
        .parse::<u64>()?
        * 1024;
    let io = std::fs::read_to_string("/proc/self/io")?;
    let count = |name: &str| -> Result<u64> {
        Ok(io
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .ok_or("missing IO counter")?
            .trim()
            .parse()?)
    };
    Ok(Resources {
        rss,
        footprint: None,
        read: count("read_bytes:")?,
        written: count("write_bytes:")?,
    })
}
