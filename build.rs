fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SODIUM_LIB_DIR");
    if let Some(path) = std::env::var_os("SODIUM_LIB_DIR") {
        let path = path.to_str().expect("SODIUM_LIB_DIR must be Unicode");
        assert!(
            !path.is_empty() && !path.contains(['\r', '\n']),
            "SODIUM_LIB_DIR must name a library directory"
        );
        println!("cargo:rustc-link-search=native={path}");
    } else if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-search=native=/opt/homebrew/lib");
    }
}
