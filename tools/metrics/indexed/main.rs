//! The normal timing worker contains no allocator instrumentation.
mod driver;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn observe<T>(_: &str, run: impl FnOnce() -> T) -> T {
    run()
}

fn main() -> driver::Result<()> {
    driver::run()
}
