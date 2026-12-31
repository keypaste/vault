//! Test-only stopping points for child writers that skip Rust destructors.
use std::cell::Cell;
pub(crate) const EXIT_CODE: i32 = 73;

thread_local! {
    static LABEL: Cell<Option<&'static str>> = const { Cell::new(None) };
    static REMAINING: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(crate) fn stop_at(label: &'static str) {
    LABEL.set(Some(label));
}
pub(crate) fn stop_after(count: usize) {
    REMAINING.set(Some(count));
}
pub(crate) fn remaining() -> Option<usize> {
    REMAINING.take()
}

#[cfg(unix)]
fn interrupt(point: &str) -> ! {
    // SAFETY: this isolated child terminates only itself without running Rust destructors.
    unsafe {
        libc::kill(libc::getpid(), libc::SIGKILL);
    }
    panic!("failed to stop at {point}");
}

#[cfg(windows)]
fn interrupt(_: &str) -> ! {
    // Skip Rust destructors and distinguish this stop from a test failure.
    std::process::exit(EXIT_CODE)
}

pub(crate) fn hit(point: &str) {
    if let Some(n) = REMAINING.get() {
        if n == 1 {
            interrupt(point);
        }
        REMAINING.set(Some(n - 1));
    }
    if LABEL.get() == Some(point) {
        std::process::exit(EXIT_CODE);
    }
}
