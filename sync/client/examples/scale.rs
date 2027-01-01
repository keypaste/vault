//! Synthetic benchmark only. The controller gives this worker a disposable private working copy.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "../../../tools/metrics/indexed/fixture.rs"]
mod fixture;
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "../../../tools/metrics/indexed/meter.rs"]
mod meter;
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "scale/run.rs"]
mod run;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn observe<T>(_: &str, run: impl FnOnce() -> T) -> T {
    run()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn main() -> Result<()> {
    run::main()
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn main() -> Result<()> {
    Err("Process measurements require macOS or Linux".into())
}
