//! Read Cargo.lock v3/v4 as inert TOML, never invoke Cargo or fetch packages.
//! Only explicitly declared official crates.io source shapes are admitted.
//! https://doc.rust-lang.org/cargo/reference/registry-index.html
use super::{Ecosystem, Inventory, MAX_LOCK_BYTES, Package};
use crate::scope;
use semver::Version;
use std::collections::{BTreeMap, BTreeSet};
use toml_edit::{Document, Item, Table};

const MAX_RECORDS: usize = 50_000;
const MAX_VERSION_BYTES: usize = 256;
const MAX_TOML_LINES: usize = 500_000;
const MAX_TOML_LINE_BYTES: usize = 64 * 1024;
const MAX_TOML_PUNCTUATION: usize = 1_000_000;

fn official_source(source: &str) -> bool {
    matches!(
        source,
        "registry+https://github.com/rust-lang/crates.io-index" | "sparse+https://index.crates.io/"
    )
}

fn admit(row: &Table) -> Option<(&str, Version)> {
    let source = row.get("source")?.as_str()?;
    if !official_source(source) || row.contains_key("replace") {
        return None;
    }
    let name = row.get("name")?.as_str()?;
    if !Ecosystem::Cargo.valid_name(name) {
        return None;
    }
    let raw = row.get("version")?.as_str()?;
    if raw.len() > MAX_VERSION_BYTES {
        return None;
    }
    let version = Version::parse(raw).ok()?;
    if version.to_string() != raw {
        return None;
    }
    // The source declaration and checksum are only metadata. Require the
    // normal shape when present; no installation or integrity verification.
    if let Some(checksum) = row.get("checksum") {
        let checksum = checksum.as_str()?;
        if checksum.len() != 64 || !checksum.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some((name, version))
}

pub(super) fn parse(input: &str) -> Result<Inventory, &'static str> {
    scope::validate_artifact(input.as_bytes(), MAX_LOCK_BYTES)?;
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.starts_with('\u{feff}') {
        return Err("multiple leading UTF-8 BOMs");
    }
    // Cap obvious dense input before creating a TOML document. toml_edit's
    // default bounded parser retains its recursion limit (no unbounded feature).
    let mut punctuation = 0usize;
    for (index, line) in input.lines().enumerate() {
        if index >= MAX_TOML_LINES || line.len() > MAX_TOML_LINE_BYTES {
            return Err("Cargo lockfile line limit exceeded");
        }
        punctuation += line.bytes().filter(|b| b"[]{}=,.".contains(b)).count();
        if punctuation > MAX_TOML_PUNCTUATION {
            return Err("Cargo lockfile density limit exceeded");
        }
    }
    let document = Document::parse(input).map_err(|_| "invalid Cargo lockfile TOML")?;
    let root = document.as_table();
    if !matches!(root.get("version").and_then(Item::as_integer), Some(3 | 4)) {
        return Err("unsupported Cargo lockfile version (expected 3 or 4)");
    }
    let rows = root
        .get("package")
        .and_then(Item::as_array_of_tables)
        .ok_or("Cargo lockfile package array required")?;
    let records = rows.len();
    if records > MAX_RECORDS {
        return Err("Cargo lockfile package record limit exceeded");
    }
    let mut unknown = 0;
    let mut grouped = BTreeMap::<(String, String), Package>::new();
    let mut ambiguous = BTreeSet::new();
    let mut spellings = BTreeMap::<String, String>::new();
    let mut ambiguous_names = BTreeSet::new();
    for row in rows.iter() {
        let Some((name, version)) = admit(row) else {
            unknown += 1;
            continue;
        };
        let key = Ecosystem::Cargo.lookup_key(name).into_owned();
        if let Some(previous) = spellings.get(&key) {
            if previous != name {
                ambiguous_names.insert(key.clone());
            }
        } else {
            spellings.insert(key.clone(), name.to_owned());
        }
        let identity = (key, Ecosystem::Cargo.version_key(&version));
        if grouped.contains_key(&identity) {
            ambiguous.insert(identity);
            unknown += 1;
            continue;
        }
        grouped.insert(
            identity,
            Package {
                name: name.into(),
                version,
                occurrences: 1,
                dev_only: false, // Cargo.lock has no dependency-kind evidence.
            },
        );
    }
    grouped.retain(|identity, _| {
        let keep = !ambiguous_names.contains(&identity.0) && !ambiguous.contains(identity);
        unknown += usize::from(!keep);
        keep
    });
    let mut packages: Vec<_> = grouped.into_values().collect();
    packages.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Ok(Inventory {
        records,
        unknown,
        packages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const SRC: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn row(name: &str, version: &str, source: Option<&str>) -> String {
        let mut text = format!("[[package]]\nname = {name:?}\nversion = {version:?}\n");
        if let Some(source) = source {
            text.push_str(&format!("source = {source:?}\n"));
        }
        text
    }

    #[test]
    fn exact_registry_metadata_and_unknown_sources() {
        let mut source = String::from("version = 4\n");
        source.push_str(&row("Sample_Crate", "1.2.3", Some(SRC)));
        source.push_str(&row(
            "other",
            "2.0.0-beta.1",
            Some("sparse+https://index.crates.io/"),
        ));
        source.push_str(&row("local", "1.0.0", None));
        source.push_str(&row(
            "git",
            "1.0.0",
            Some("git+https://example.invalid/repo"),
        ));
        source.push_str(&row(
            "mirror",
            "1.0.0",
            Some("registry+https://example.invalid/index"),
        ));
        source.push_str(&row(
            "lookalike",
            "1.0.0",
            Some("registry+https://github.com/rust-lang/crates.io-index-extra"),
        ));
        source.push_str(&row("bad-version", "1.0", Some(SRC)));
        source.push_str("[[patch.unused]]\nname = \"ignored\"\nversion = \"1.0.0\"\n");
        let result = parse(&source).unwrap();
        assert_eq!(
            (result.records, result.unknown, result.packages.len()),
            (7, 5, 2)
        );
        assert_eq!(result.packages[0].name, "Sample_Crate");
        assert!(result.packages.iter().all(|p| !p.dev_only));
    }

    #[test]
    fn identity_collisions_are_unknown_not_matches() {
        let mut source = String::from("version = 3\n");
        source.push_str(&row("same", "1.0.0", Some(SRC)));
        source.push_str(&row("same", "1.0.0+build", Some(SRC)));
        source.push_str(&row("Fancy_Crate", "1.0.0", Some(SRC)));
        source.push_str(&row("fancy-crate", "2.0.0", Some(SRC)));
        source.push_str(&row("other", "1.0.0", Some(SRC)));
        let result = parse(&source).unwrap();
        assert_eq!(
            (result.records, result.unknown, result.packages.len()),
            (5, 4, 1)
        );
        assert_eq!(result.packages[0].name, "other");
    }

    #[test]
    fn malformed_or_unsupported_lockfile_fails_closed() {
        for input in [
            "version = \"4\"\n[[package]]\nname = \"x\"",
            "version = 2\n[[package]]\nname = \"x\"",
            "version = 4\nversion = 4\n[[package]]\nname = \"x\"",
            "version = 4\n[[package]]\nname = \"x\"\nname = \"y\"",
            "version = 4\npackage = 1",
            "version = 4\n[[package]]\nname = \"x\"\ntrailing?",
            "\u{feff}\u{feff}version = 4\n[[package]]\nname = \"x\"",
        ] {
            assert!(parse(input).is_err());
        }
    }
}
