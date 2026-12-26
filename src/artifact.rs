//! Shared local file I/O for the CLI and desktop front ends.
//!
//! The operator must choose trusted local files and directories. Path checks
//! reject selected non-file namespaces, but do not determine the provenance
//! of mounted drives or every reparse point, or make path-based operations
//! safe against filesystem races. No artifact path is included in errors.

use crate::scope;
use std::io::{Read, Write};
use std::path::Path;

/// Reject Windows device/network paths and alternate data streams before any
/// filesystem call. This is a namespace filter, not an authorization check.
pub fn validate_path(_path: &Path) -> Result<(), &'static str> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = _path.components().next() {
            if !matches!(prefix.kind(), Prefix::Disk(_)) {
                return Err("network and device path namespaces are not supported");
            }
        }
        // Windows also treats a reserved DOS name followed by an extension
        // as a device, and supports some superscript-digit COM/LPT names.
        for component in _path.components() {
            if let Component::Normal(name) = component {
                let name = name.to_string_lossy();
                let stem = name
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(' ')
                    .to_ascii_uppercase();
                if name.contains(':')
                    || matches!(
                        stem.as_str(),
                        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                    )
                    || (stem.starts_with("COM") || stem.starts_with("LPT"))
                        && stem.chars().count() == 4
                        && stem
                            .chars()
                            .last()
                            .is_some_and(|c| matches!(c, '1'..='9' | '¹' | '²' | '³'))
                {
                    return Err("device names and alternate streams are not supported");
                }
            }
        }
    }
    Ok(())
}

fn require_regular(meta: &std::fs::Metadata, max_bytes: usize) -> Result<(), &'static str> {
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return Err("artifact is not a bounded regular file");
    }
    Ok(())
}

/// Read a local UTF-8 artifact byte-for-byte, including any leading BOM.
/// The byte limit is inclusive and enforced both before and during the read.
/// A pre-existing path to a symlink, FIFO, or directory is rejected without
/// opening it. The opened handle's metadata must describe a bounded file too.
pub fn read_exact(path: &Path, max_bytes: usize) -> Result<String, &'static str> {
    validate_path(path)?;
    let before = std::fs::symlink_metadata(path).map_err(|_| "cannot inspect artifact")?;
    require_regular(&before, max_bytes)?;

    let file = std::fs::File::open(path).map_err(|_| "cannot open local artifact")?;
    let opened = file.metadata().map_err(|_| "cannot inspect artifact")?;
    require_regular(&opened, max_bytes)?;

    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(opened.len() as usize)
        .map_err(|_| "cannot allocate artifact buffer")?;
    // Read one byte beyond the limit to detect growth/truncation of what
    // would otherwise appear to be a valid prefix. Saturation avoids overflow
    // if a caller supplies usize::MAX rather than one of the application caps.
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read local artifact")?;

    scope::validate_artifact(&bytes, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| "invalid UTF-8 artifact")
}

/// Read a textual artifact and strip exactly one leading UTF-8 BOM.
/// For byte-integrity receipts, use [`read_exact`] instead.
pub fn read_text(path: &Path, max_bytes: usize) -> Result<String, &'static str> {
    let mut text = read_exact(path, max_bytes)?;
    if text.starts_with('\u{feff}') {
        text.drain(..3);
    }
    Ok(text)
}

/// Create a new local file without overwriting an existing file or symlink.
/// This is exclusive creation, not a transactional commit or an fsync:
/// a failed write may leave a partially written new file.
pub fn write_new(path: &Path, data: &[u8]) -> Result<(), &'static str> {
    validate_path(path)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "cannot create new output file (existing files are not overwritten)")?;
    file.write_all(data)
        .and_then(|_| file.flush())
        .map_err(|_| "cannot complete output file")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            // Atomically create a unique directory, never reuse or clean up
            // another process's pre-existing path.
            loop {
                let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("auditglass-artifact-{}-{n}", std::process::id()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("cannot create test directory: {}", e.kind()),
                }
            }
        }
        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exact_read_enforces_byte_boundaries_and_accepts_zero_length() {
        let scratch = Scratch::new();
        let file = scratch.file("fixture.txt");
        let content = "é\r\n";
        std::fs::write(&file, content).unwrap();
        assert_eq!(read_exact(&file, 4), Ok(content.to_owned()));
        assert_eq!(
            read_exact(&file, 3),
            Err("artifact is not a bounded regular file")
        );
        assert_eq!(read_exact(&file, usize::MAX), Ok(content.to_owned()));
        std::fs::write(&file, b"").unwrap();
        assert_eq!(read_exact(&file, 0), Ok(String::new()));
    }

    #[test]
    fn text_removes_one_bom_but_exact_preserves_all_bytes() {
        let scratch = Scratch::new();
        let file = scratch.file("fixture.txt");
        let content = "\u{feff}\u{feff}é\r\n";
        std::fs::write(&file, content).unwrap();
        assert_eq!(read_exact(&file, content.len()), Ok(content.to_owned()));
        assert_eq!(
            read_text(&file, content.len()),
            Ok("\u{feff}é\r\n".to_owned())
        );
        assert!(read_text(&file, content.len() - 3).is_err());
        std::fs::write(&file, "plain").unwrap();
        assert_eq!(read_text(&file, 5), Ok("plain".to_owned()));
        std::fs::write(&file, "\u{feff}").unwrap();
        assert_eq!(read_text(&file, 3), Ok(String::new()));
    }

    #[test]
    fn malformed_text_and_nonfiles_have_static_errors() {
        let scratch = Scratch::new();
        let path = scratch.file("synthetic-local-name.txt");
        for (contents, expected) in [
            (&b"private\0value"[..], "artifact contains a NUL byte"),
            (&b"private\xff"[..], "artifact is not UTF-8 text"),
        ] {
            std::fs::write(&path, contents).unwrap();
            assert_eq!(read_exact(&path, 100), Err(expected));
        }
        assert_eq!(
            read_exact(&scratch.0, 100),
            Err("artifact is not a bounded regular file")
        );
        assert_eq!(
            read_exact(&scratch.file("not-present.txt"), 100),
            Err("cannot inspect artifact")
        );
    }

    #[test]
    fn output_is_new_file_only_and_preserves_binary_bytes() {
        let scratch = Scratch::new();
        let path = scratch.file("new.txt");
        let data = b"\xef\xbb\xbftext\r\n\xff";
        write_new(&path, data).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert_eq!(
            write_new(&path, b"changed"),
            Err("cannot create new output file (existing files are not overwritten)")
        );
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert!(write_new(&scratch.0, b"directory").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inputs_and_output_paths_are_rejected() {
        use std::os::unix::fs::symlink;
        let scratch = Scratch::new();
        let file = scratch.file("regular.txt");
        let link = scratch.file("link.txt");
        let missing = scratch.file("absent.txt");
        let dangling = scratch.file("dangling.txt");
        write_new(&file, b"original").unwrap();
        symlink(&file, &link).unwrap();
        symlink(&missing, &dangling).unwrap();
        for path in [&link, &dangling] {
            assert_eq!(
                read_exact(path, 100),
                Err("artifact is not a bounded regular file")
            );
            assert!(write_new(path, b"changed").is_err());
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
        assert!(!missing.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_device_network_and_stream_paths_fail_before_io() {
        for invalid in [
            r"\\server\share\artifact.txt",
            r"\\?\C:\artifact.txt",
            r"\\.\PhysicalDrive0",
            r"C:\folder\artifact.txt:private",
            r"C:\folder\NUL.txt",
            r"C:\folder\con .bin",
            r"CONIN$",
            "COM¹.txt",
            "LPT²",
            "COM³.log",
            "COM9",
            "lpt1",
        ] {
            let path = Path::new(invalid);
            assert!(validate_path(path).is_err(), "{invalid}");
            assert!(read_exact(path, 100).is_err());
            assert!(write_new(path, b"fixture").is_err());
        }
        for valid in [
            r"C:\folder\COM10.txt",
            r"C:\folder\artifact.txt",
            "COM0.txt",
            "NUL-safe.txt",
            "relative.txt",
        ] {
            assert!(validate_path(Path::new(valid)).is_ok(), "{valid}");
        }
    }
}
