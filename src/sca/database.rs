//! Bounded, local OSV JSON admission. Only a selected regular file, a
//! selected top-level directory of regular `.json` files, or a selected
//! ZIP of regular `.json` members is read. No archive extraction, recursive
//! directory walking, downloads, package management or external lookup.
//! The filesystem must be trusted, as in `artifact::read_exact`; path-based
//! checks cannot prevent all concurrent replacement or mount/reparse races.

use super::DatabaseStats;
use crate::{artifact, imports, scope};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File},
    io::Read,
    path::Path,
};
use zip::{
    ZipReadOptions,
    read::{ArchiveOffset, Config},
    unstable::read::ZipIterable,
};

#[derive(Clone, Copy)]
struct Bounds {
    file_bytes: usize,
    total_bytes: u64,
    archive_bytes: u64,
    files: usize,
    records: usize,
    entries: usize,
}

const BOUNDS: Bounds = Bounds {
    file_bytes: 16 * 1024 * 1024,
    total_bytes: 512 * 1024 * 1024,
    archive_bytes: 256 * 1024 * 1024,
    files: 300_000,
    records: 300_000,
    entries: 400_000,
};

const MAX_ENTRY_NAME_BYTES: usize = 4096;

fn is_json_name(path: &Path) -> bool {
    path.extension() == Some(OsStr::new("json"))
}

fn is_zip_path(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
}

fn remaining_file_bytes(stats: &DatabaseStats, bounds: Bounds) -> Result<usize, &'static str> {
    if stats.files >= bounds.files {
        return Err("advisory database file limit exceeded");
    }
    let remaining = bounds
        .total_bytes
        .checked_sub(stats.bytes)
        .ok_or("advisory database byte limit exceeded")?;
    // Both product caps fit even on 32-bit hosts. Do not truncate a general
    // u64 to usize when computing the remaining per-file read ceiling.
    Ok(bounds
        .file_bytes
        .min(usize::try_from(remaining).unwrap_or(usize::MAX)))
}

fn visit_text(
    text: &str,
    stats: &mut DatabaseStats,
    bounds: Bounds,
    fingerprint: &mut Option<Sha256>,
    on_record: &mut impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let available = remaining_file_bytes(stats, bounds)?;
    if text.len() > available {
        return Err("advisory database byte limit exceeded");
    }
    // artifact::read_exact and ZIP admission both preserve (and count) a
    // single leading BOM; the strict JSON reader removes at most one.
    let value = imports::strict_value(text, available)?;
    let count = match &value {
        Value::Object(_) => 1,
        Value::Array(values) => values.len(),
        _ => return Err("advisory database JSON must be an object or array"),
    };
    if count > bounds.records - stats.records {
        return Err("advisory database record limit exceeded");
    }
    if let Some(hash) = fingerprint {
        hash.update((text.len() as u64).to_be_bytes());
        hash.update(text.as_bytes());
    }
    stats.files += 1;
    stats.bytes += text.len() as u64;
    stats.records += count;
    match &value {
        Value::Object(_) => on_record(&value)?,
        Value::Array(values) => {
            // An array is a batch of candidate OSV records. Leave validity
            // of each individual record to the schema-aware caller so an
            // invalid record is accounted for, never silently dropped.
            for record in values {
                on_record(record)?;
            }
        }
        _ => unreachable!("shape already checked"),
    }
    Ok(())
}

fn visit_file(
    path: &Path,
    stats: &mut DatabaseStats,
    bounds: Bounds,
    fingerprint: &mut Option<Sha256>,
    on_record: &mut impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let text = artifact::read_exact(path, remaining_file_bytes(stats, bounds)?)?;
    visit_text(&text, stats, bounds, fingerprint, on_record)
}

fn visit_directory(
    path: &Path,
    stats: &mut DatabaseStats,
    bounds: Bounds,
    fingerprint: &mut Option<Sha256>,
    on_record: &mut impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut names = Vec::new();
    for (i, entry) in fs::read_dir(path)
        .map_err(|_| "cannot list selected advisory directory")?
        .enumerate()
    {
        if i >= bounds.entries {
            return Err("advisory directory entry limit exceeded");
        }
        let entry = entry.map_err(|_| "cannot inspect advisory directory entry")?;
        let name = entry.file_name();
        if !is_json_name(Path::new(&name)) {
            continue;
        }
        if names.len() >= bounds.files || name.as_encoded_bytes().len() > MAX_ENTRY_NAME_BYTES {
            return Err("advisory database file or name limit exceeded");
        }
        // file_type() does not follow a symlink. The eventual bounded reader
        // also checks the actual opened handle and pre-open path metadata.
        if !entry
            .file_type()
            .map_err(|_| "cannot inspect advisory directory entry")?
            .is_file()
        {
            return Err("advisory directory contains a nonregular JSON entry");
        }
        // Store only bounded names, not a repeatedly allocated full prefix.
        names.push(name);
    }
    if names.is_empty() {
        return Err("advisory directory contains no JSON files");
    }
    names.sort_unstable();
    for name in names {
        visit_file(&path.join(name), stats, bounds, fingerprint, on_record)?;
    }
    Ok(())
}

fn archive_name_allowed(name: &str) -> bool {
    // Names are opaque labels used only for admission/duplicate checks, not
    // for paths or extraction. Reject ambiguous selected member names anyway.
    !name.is_empty()
        && name.len() <= MAX_ENTRY_NAME_BYTES
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && !name.split('/').any(|p| matches!(p, "" | "." | ".."))
}

fn visit_zip(
    path: &Path,
    stats: &mut DatabaseStats,
    bounds: Bounds,
    fingerprint: &mut Option<Sha256>,
    on_record: &mut impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    artifact::validate_path(path)?;
    let before = fs::symlink_metadata(path).map_err(|_| "cannot inspect advisory archive")?;
    if !before.is_file() || before.len() > bounds.archive_bytes {
        return Err("advisory archive is not a bounded regular file");
    }
    let file = File::open(path).map_err(|_| "cannot open advisory archive")?;
    let opened = file
        .metadata()
        .map_err(|_| "cannot inspect advisory archive")?;
    if !opened.is_file() || opened.len() > bounds.archive_bytes {
        return Err("advisory archive is not a bounded regular file");
    }
    // The pinned zip reader's iterable API reads the footer up front rather
    // than allocating a complete central-directory index before our count
    // cap. Its local-versus-central header checks run before yielding each
    // member; body readers verify declared size and CRC when read to EOF.
    let mut archive = ZipIterable::try_new(
        file,
        Config {
            archive_offset: ArchiveOffset::Known(0),
        },
    )
    .map_err(|_| "invalid or unsupported advisory archive")?
    .enforce_header_consistency(true);
    if archive.len() > bounds.entries {
        return Err("advisory archive entry limit exceeded");
    }
    let members = archive
        .files()
        .map_err(|_| "cannot read advisory archive directory")?;
    // Fixed-size digests bound duplicate-name bookkeeping, even when an
    // archive has thousands of long names. Raw and decoded names are both
    // checked, and never enter reports or errors. A digest collision would
    // conservatively reject an input, not admit a duplicate.
    let mut names = BTreeSet::<[u8; 32]>::new();
    while let Some(member) = members.next() {
        let member = member.map_err(|_| "invalid advisory archive entry metadata")?;
        let name = member
            .name()
            .map_err(|_| "invalid advisory archive member name")?;
        if member.name_raw().len() > MAX_ENTRY_NAME_BYTES || name.len() > MAX_ENTRY_NAME_BYTES {
            return Err("advisory archive member name exceeds byte limit");
        }
        if !names.insert(Sha256::digest(member.name_raw()).into())
            || (member.name_raw() != name.as_bytes()
                && !names.insert(Sha256::digest(name.as_bytes()).into()))
        {
            return Err("duplicate advisory archive member name");
        }
        if member.is_dir() || !name.ends_with(".json") {
            continue;
        }
        if !archive_name_allowed(&name)
            || !member.is_file()
            || member
                .unix_mode()
                .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o100000))
            || member.encrypted()
        {
            return Err("invalid or nonregular JSON member in advisory archive");
        }
        let max_bytes = remaining_file_bytes(stats, bounds)?;
        let declared = member.size();
        if declared > max_bytes as u64 {
            return Err("advisory archive JSON member exceeds remaining byte limit");
        }
        // Use the same opened archive handle for the member and metadata;
        // ZipIterable resets its position before the next central header.
        // Default reader options retain CRC checking and reject encryption
        // or unsupported compression instead of trying unsafe fallbacks.
        let entry = member
            .with_reader(members.reader_mut(), ZipReadOptions::new())
            .map_err(|_| "cannot read advisory archive JSON member")?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(declared as usize)
            .map_err(|_| "cannot allocate advisory JSON buffer")?;
        entry
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| "invalid or truncated advisory archive JSON member")?;
        if bytes.len() > max_bytes || bytes.len() as u64 != declared {
            return Err("advisory archive JSON member size mismatch or byte limit exceeded");
        }
        // Exactly the same UTF-8/NUL and JSON admission as local files, with
        // no decompressed path or extracted contents written to disk.
        scope::validate_text_bytes(&bytes, max_bytes)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "advisory member is not UTF-8 text")?;
        visit_text(text, stats, bounds, fingerprint, on_record)?;
    }
    if stats.files == 0 {
        return Err("advisory archive contains no JSON files");
    }
    Ok(())
}

fn visit_bounded_fingerprinted(
    path: &Path,
    bounds: Bounds,
    fingerprint_enabled: bool,
    mut on_record: impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<(DatabaseStats, String), &'static str> {
    artifact::validate_path(path)?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "cannot inspect selected advisory database")?;
    let mut stats = DatabaseStats::default();
    let mut fingerprint = fingerprint_enabled.then(|| {
        let mut hash = Sha256::new();
        hash.update(b"auditglass-osv-admitted-json-v1\0");
        hash
    });
    if metadata.is_file() {
        if is_zip_path(path) {
            visit_zip(path, &mut stats, bounds, &mut fingerprint, &mut on_record)?;
        } else {
            visit_file(path, &mut stats, bounds, &mut fingerprint, &mut on_record)?;
        }
    } else if metadata.is_dir() {
        visit_directory(path, &mut stats, bounds, &mut fingerprint, &mut on_record)?;
    } else {
        return Err("advisory database is not a regular file or directory");
    }
    Ok((
        stats,
        fingerprint
            .map(|hash| format!("{:x}", hash.finalize()))
            .unwrap_or_default(),
    ))
}

#[cfg(test)]
fn visit_bounded(
    path: &Path,
    bounds: Bounds,
    on_record: impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<DatabaseStats, &'static str> {
    visit_bounded_fingerprinted(path, bounds, false, on_record).map(|(stats, _)| stats)
}

/// Visit each candidate record once. Files and member bodies are not retained
/// between visits. Directory filenames are lexically sorted; ZIP entries are
/// visited in their central-directory order. `bytes` counts actual admitted
/// JSON bytes (uncompressed for ZIP), not unrelated files or archive metadata.
/// A callback error, bad file, malformed JSON or exceeded bound aborts the
/// whole report; callers must not publish the preceding partial observations.
#[cfg(test)]
pub(super) fn visit(
    path: &Path,
    on_record: impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<DatabaseStats, &'static str> {
    visit_bounded(path, BOUNDS, on_record)
}

/// Hash the actual admitted UTF-8 JSON texts, not archive filenames or a
/// second read of mutable inputs. Framing preserves boundaries and order.
/// This is an evidence-stream digest, not a ZIP checksum.
pub(super) fn visit_fingerprinted(
    path: &Path,
    fingerprint_enabled: bool,
    on_record: impl FnMut(&Value) -> Result<(), &'static str>,
) -> Result<(DatabaseStats, String), &'static str> {
    visit_bounded_fingerprinted(path, BOUNDS, fingerprint_enabled, on_record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            loop {
                let i = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "auditglass-sca-database-{}-{i}",
                    std::process::id()
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("cannot create test directory: {}", e.kind()),
                }
            }
        }
        fn file(&self, name: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, data).unwrap();
            path
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ids(path: &Path) -> Result<(DatabaseStats, Vec<String>), &'static str> {
        let mut ids = Vec::new();
        let stats = visit(path, |value| {
            ids.push(
                value
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("invalid-record")
                    .to_owned(),
            );
            Ok(())
        })?;
        Ok((stats, ids))
    }

    #[test]
    fn file_object_array_empty_and_exact_byte_counts() {
        let scratch = Scratch::new();
        let object = b"\xef\xbb\xbf{\"id\":\"A\"}\n";
        let path = scratch.file("single.txt", object);
        assert_eq!(
            ids(&path).unwrap(),
            (
                DatabaseStats {
                    files: 1,
                    records: 1,
                    bytes: object.len() as u64
                },
                vec!["A".into()]
            )
        );
        let array = br#"[{"id":"B"},null,{"id":"A"}]"#;
        let path = scratch.file("batch.json", array);
        assert_eq!(
            ids(&path).unwrap(),
            (
                DatabaseStats {
                    files: 1,
                    records: 3,
                    bytes: array.len() as u64
                },
                vec!["B".into(), "invalid-record".into(), "A".into()]
            )
        );
        let path = scratch.file("empty.json", b"[]");
        assert_eq!(
            ids(&path).unwrap(),
            (
                DatabaseStats {
                    files: 1,
                    records: 0,
                    bytes: 2
                },
                vec![]
            )
        );
    }

    #[test]
    fn directory_is_sorted_top_level_only_and_skips_non_json() {
        let scratch = Scratch::new();
        let a = br#"{"id":"A"}"#;
        let b = br#"[{"id":"B"},{"id":"C"}]"#;
        scratch.file("z.json", b);
        scratch.file("a.json", a);
        scratch.file("notes.txt", b"not JSON");
        fs::create_dir(scratch.0.join("nested")).unwrap();
        fs::write(scratch.0.join("nested/private.json"), b"not JSON").unwrap();
        assert_eq!(
            ids(&scratch.0).unwrap(),
            (
                DatabaseStats {
                    files: 2,
                    records: 3,
                    bytes: (a.len() + b.len()) as u64
                },
                vec!["A".into(), "B".into(), "C".into()]
            )
        );
        fs::create_dir(scratch.0.join("not-file.json")).unwrap();
        assert!(ids(&scratch.0).is_err());
        let empty = Scratch::new();
        empty.file("ignored.txt", b"not JSON");
        assert!(ids(&empty.0).is_err());
    }

    #[test]
    fn malformed_json_and_callback_failure_abort_report() {
        let scratch = Scratch::new();
        for data in [
            b"null".as_slice(),
            b"true",
            b"{\"id\":\"private-canary\",\"id\":\"B\"}",
            b"[{}] garbage",
            b"\xff",
            b"foo\0bar",
            b"\xef\xbb\xbf\xef\xbb\xbf{}",
        ] {
            let path = scratch.file("bad.json", data);
            assert!(!ids(&path).unwrap_err().contains("private-canary"));
        }
        let path = scratch.file("batch.json", b"[{},{}]");
        let mut visited = 0;
        assert_eq!(
            visit(&path, |_| {
                visited += 1;
                Err("stop selected record")
            }),
            Err("stop selected record")
        );
        assert_eq!(visited, 1);
    }

    #[test]
    fn all_bounds_checked_before_unbounded_scan_or_callback() {
        let scratch = Scratch::new();
        let a = scratch.file("a.json", b"[{},{}]");
        let mut b = Bounds {
            file_bytes: 8,
            total_bytes: 16,
            archive_bytes: 1024,
            files: 2,
            records: 2,
            entries: 3,
        };
        assert_eq!(visit_bounded(&a, b, |_| Ok(())).unwrap().records, 2);
        b.records = 1;
        let mut visited = 0;
        assert!(
            visit_bounded(&a, b, |_| {
                visited += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(visited, 0);
        b.records = 2;
        b.file_bytes = 6;
        assert!(visit_bounded(&a, b, |_| Ok(())).is_err());
        b.file_bytes = 8;
        scratch.file("b.json", b"{}");
        b.records = 3;
        b.total_bytes = 8;
        assert!(visit_bounded(&scratch.0, b, |_| Ok(())).is_err());
        b.total_bytes = 16;
        b.files = 1;
        assert!(visit_bounded(&scratch.0, b, |_| Ok(())).is_err());
        b.files = 2;
        b.entries = 2;
        scratch.file("ignored.txt", b"x");
        assert!(visit_bounded(&scratch.0, b, |_| Ok(())).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn selected_symlinks_are_never_followed() {
        use std::os::unix::fs::symlink;
        let scratch = Scratch::new();
        let a = scratch.file("a.json", b"{}");
        let link = scratch.0.join("link.json");
        symlink(&a, &link).unwrap();
        assert!(visit(&link, |_| Ok(())).is_err());
        assert!(visit(&scratch.0, |_| Ok(())).is_err());
        let outside = Scratch::new();
        symlink(&scratch.0, outside.0.join("dir-link")).unwrap();
        assert!(visit(&outside.0.join("dir-link"), |_| Ok(())).is_err());
    }

    fn zip_file(path: &Path, members: &[(&str, &[u8])], compression: CompressionMethod) {
        let mut writer = ZipWriter::new(File::create(path).unwrap());
        let options = SimpleFileOptions::default().compression_method(compression);
        for (name, data) in members {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }

    #[test]
    fn zip_deflate_reads_only_json_members_in_archive_order_without_extraction() {
        let scratch = Scratch::new();
        let path = scratch.0.join("all.zip");
        let a = br#"{"id":"A"}"#;
        let b = br#"[{"id":"B"},null]"#;
        zip_file(
            &path,
            &[
                ("z.json", b),
                ("README.txt", b"ignored"),
                ("nested/a.json", a),
            ],
            CompressionMethod::Deflated,
        );
        assert_eq!(
            ids(&path).unwrap(),
            (
                DatabaseStats {
                    files: 2,
                    records: 3,
                    bytes: (a.len() + b.len()) as u64
                },
                vec!["B".into(), "invalid-record".into(), "A".into()]
            )
        );
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
        for bounds in [
            Bounds {
                file_bytes: 1,
                ..BOUNDS
            },
            Bounds {
                total_bytes: 1,
                ..BOUNDS
            },
            Bounds {
                archive_bytes: 1,
                ..BOUNDS
            },
            Bounds {
                entries: 2,
                ..BOUNDS
            },
            Bounds { files: 1, ..BOUNDS },
            Bounds {
                records: 1,
                ..BOUNDS
            },
        ] {
            assert!(visit_bounded(&path, bounds, |_| Ok(())).is_err());
        }
    }

    #[test]
    fn zip_invalid_names_symlinks_duplicates_crc_and_json_are_rejected() {
        let scratch = Scratch::new();
        let path = scratch.0.join("bad.zip");
        fs::write(&path, b"not an archive").unwrap();
        assert!(ids(&path).is_err());
        for (name, data) in [
            ("ignored.txt", b"{}".as_slice()),
            ("../escape.json", b"{}"),
            ("bad.json", b"{\"id\":1,\"id\":2}"),
        ] {
            zip_file(&path, &[(name, data)], CompressionMethod::Stored);
            assert!(ids(&path).is_err());
        }
        let mut writer = ZipWriter::new(File::create(&path).unwrap());
        writer
            .add_symlink("link.json", "outside.json", SimpleFileOptions::default())
            .unwrap();
        writer.finish().unwrap();
        assert!(ids(&path).is_err());
        let data = br#"{"id":"CORRUPT_BODY"}"#;
        zip_file(&path, &[("a.json", data)], CompressionMethod::Stored);
        let mut bytes = fs::read(&path).unwrap();
        let position = bytes.windows(data.len()).position(|s| s == data).unwrap();
        bytes[position + 7] ^= 1; // keep valid JSON, invalidate the member CRC
        fs::write(&path, &bytes).unwrap();
        assert!(ids(&path).is_err());
        zip_file(
            &path,
            &[("a.json", b"{}"), ("b.json", b"{}")],
            CompressionMethod::Stored,
        );
        let mut bytes = fs::read(&path).unwrap();
        for i in 0..=bytes.len() - 6 {
            if &bytes[i..i + 6] == b"b.json" {
                bytes[i] = b'a';
            }
        }
        fs::write(&path, bytes).unwrap();
        assert!(ids(&path).is_err());
    }
}
