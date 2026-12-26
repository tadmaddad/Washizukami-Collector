#[path = "../build_support/commit.rs"]
mod commit;

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    commit::emit(std::path::Path::new(&manifest_dir));
    for path in [
        "src",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "../build_support",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
}
