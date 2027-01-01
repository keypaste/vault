//! Run only on a separate trial copy. Use its heap counters and discard its timings.
mod driver;

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "../counter.rs"]
mod counter;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use counter::observe;

fn main() -> driver::Result<()> {
    driver::run()
}
