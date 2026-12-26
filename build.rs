//! Compile-time identity of deterministic analyzer semantics. Cache reuse
//! must miss when relevant code or locked dependencies change, even if a
//! developer rebuilds without changing the public version.
use sha2::{Digest, Sha256};
use std::fs;

fn main() {
    const FILES: &[&str] = &[
        "Cargo.toml",
        "Cargo.lock",
        "desktop/Cargo.toml",
        "desktop/Cargo.lock",
        "src/lib.rs",
        "src/source_review/mod.rs",
        "src/source_review/java.rs",
        "src/source_review/javascript.rs",
        "src/source_review/php.rs",
        "src/sql_review.rs",
        "src/config/mod.rs",
        "src/config/dockerfile.rs",
        "src/config/kubernetes.rs",
        "src/config/npm_lock.rs",
        "src/config/cargo_metadata.rs",
        "src/imports/mod.rs",
        "src/scope.rs",
        "src/artifact.rs",
        "src/bundle/mod.rs",
        "src/bundle/source_summary.rs",
        "src/bundle/config_summary.rs",
        "src/review_run.rs",
        "build.rs",
    ];
    let mut hash = Sha256::new();
    for path in FILES {
        println!("cargo:rerun-if-changed={path}");
        hash.update((path.len() as u64).to_le_bytes());
        hash.update(path.as_bytes());
        // Git checkouts on Windows may convert LF to CRLF. Rust source and
        // lock metadata use normalized line endings for semantic identity.
        let text = match fs::read_to_string(path) {
            Ok(text) => text.replace("\r\n", "\n"),
            Err(e) if *path == "desktop/Cargo.lock" && e.kind() == std::io::ErrorKind::NotFound => {
                String::new()
            }
            Err(e) => panic!("cannot read analyzer fingerprint input {path}: {e}"),
        };
        hash.update((text.len() as u64).to_le_bytes());
        hash.update(text.as_bytes());
    }
    println!(
        "cargo:rustc-env=AUDITGLASS_ANALYZER_REVISION={:x}",
        hash.finalize()
    );
}
