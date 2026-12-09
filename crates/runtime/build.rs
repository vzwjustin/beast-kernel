//! Records the target triple this build is for, so `beast package` can name an
//! archive after it. Cargo only gives a build script the triple.

fn main() {
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=BEAST_TARGET={target}");
    println!("cargo:rerun-if-changed=build.rs");
}
