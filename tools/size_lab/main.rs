//! Uninstrumented CLI for synthetic whole-process measurements.
#[path = "driver.rs"]
mod driver;

fn observe<T>(_: &str, run: impl FnOnce() -> T) -> T {
    run()
}

fn main() -> vault_base::Result<()> {
    driver::run()
}
