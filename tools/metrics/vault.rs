//! Uninstrumented CLI for synthetic whole-process measurements.
mod driver;

fn observe<T>(_: &str, run: impl FnOnce() -> T) -> T {
    run()
}

fn main() -> vault::Result<()> {
    driver::run()
}
