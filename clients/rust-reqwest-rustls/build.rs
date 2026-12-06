//! Give the program the version of reqwest from Cargo.lock.

fn main() {
    let lock = std::fs::read_to_string("Cargo.lock").expect("Cargo.lock");
    let mut lines = lock.lines();
    let mut version = "unknown";
    while let Some(line) = lines.next() {
        if line == "name = \"reqwest\"" {
            version = lines.next().and_then(|v| v.split('"').nth(1)).unwrap_or("unknown");
        }
    }
    println!("cargo:rustc-env=REQWEST_VERSION={version}");
    println!("cargo:rerun-if-changed=Cargo.lock");
}
