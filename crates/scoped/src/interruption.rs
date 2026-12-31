//! Test-only stopping points for child writers that skip Rust destructors.
use std::{cell::Cell, collections::VecDeque};
pub(crate) const EXIT_CODE: i32 = 73;

thread_local! {
    static LABEL: Cell<Option<&'static str>> = const { Cell::new(None) };
    static REMAINING: Cell<Option<VecDeque<&'static str>>> = const { Cell::new(None) };
}

pub(crate) fn stop_at(label: &'static str) {
    LABEL.set(Some(label));
}
pub(crate) fn stop_after(points: &[&'static str]) {
    REMAINING.set(Some(points.iter().copied().collect()));
}
pub(crate) fn remaining() -> Option<usize> {
    REMAINING.take().map(|points| points.len())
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
    if let Some(mut expected) = REMAINING.take() {
        assert_eq!(expected.pop_front(), Some(point), "unexpected writer hook");
        if expected.is_empty() {
            interrupt(point);
        }
        REMAINING.set(Some(expected));
    }
    if LABEL.get() == Some(point) {
        std::process::exit(EXIT_CODE);
    }
}
