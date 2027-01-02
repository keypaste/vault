//! Finds libsodium. Releases link it statically, every other build dynamically.
use std::env::{var, var_os};

fn main() {
    println!("cargo::rerun-if-env-changed=SODIUM_LIB_DIR");
    println!("cargo::rerun-if-env-changed=SODIUM_STATIC");
    let windows = var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let macos = var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos");
    match var("SODIUM_LIB_DIR") {
        Ok(folder) => println!("cargo::rustc-link-search=native={folder}"),
        Err(_) if macos => println!("cargo::rustc-link-search=native=/opt/homebrew/lib"),
        Err(_) => {}
    }
    let kind = if var_os("SODIUM_STATIC").is_some() {
        "static"
    } else {
        "dylib"
    };
    let name = if windows { "libsodium" } else { "sodium" };
    println!("cargo::rustc-link-lib={kind}={name}");
}
