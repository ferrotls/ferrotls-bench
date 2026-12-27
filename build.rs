fn main() {
    // record the rustls version actually resolved, for the report
    let lock = std::fs::read_to_string("Cargo.lock").unwrap_or_default();
    let mut v = String::from("unknown");
    let mut lines = lock.lines();
    while let Some(l) = lines.next() {
        if l == "name = \"rustls\"" {
            if let Some(n) = lines.next() {
                v = n.trim_start_matches("version = ").trim_matches('"').to_string();
            }
        }
    }
    println!("cargo:rustc-env=RUSTLS_VERSION={v}");
    println!("cargo:rerun-if-changed=Cargo.lock");
}
