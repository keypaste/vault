//! Both measurement binaries use the same fixture and operations.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "fixture.rs"]
mod fixture;
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "meter.rs"]
mod meter;
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "worker.rs"]
mod worker;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use worker::run;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn run() -> Result<()> {
    Err("The process counters require macOS or Linux.".into())
}
