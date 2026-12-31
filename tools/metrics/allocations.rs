//! Single-threaded Rust allocation accounting. The timed binary contains no allocator probe.
mod driver;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counter;

#[global_allocator]
static METER: Counter = Counter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);

fn record(p: *mut u8, old: usize, size: usize) -> *mut u8 {
    if !p.is_null() {
        REQUESTS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size, Relaxed);
        LIVE.fetch_sub(old, Relaxed);
        let current = LIVE.fetch_add(size, Relaxed) + size;
        PEAK.fetch_max(current, Relaxed);
    }
    p
}

// SAFETY: Each operation forwards its original allocation contract to System.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(unsafe { System.alloc(layout) }, 0, layout.size())
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(unsafe { System.alloc_zeroed(layout) }, 0, layout.size())
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(
            unsafe { System.realloc(ptr, layout, size) },
            layout.size(),
            size,
        )
    }
}

fn observe<T>(phase: &str, run: impl FnOnce() -> T) -> T {
    let start = LIVE.load(Relaxed);
    PEAK.store(start, Relaxed);
    REQUESTS.store(0, Relaxed);
    BYTES.store(0, Relaxed);
    let output = std::hint::black_box(run());
    let peak = PEAK.load(Relaxed) - start;
    let net = LIVE.load(Relaxed) as isize - start as isize;
    let calls = REQUESTS.load(Relaxed);
    let bytes = BYTES.load(Relaxed);
    eprintln!("{phase} {start} {peak} {net} {calls} {bytes}");
    output
}

fn main() -> vault::Result<()> {
    driver::run()
}
