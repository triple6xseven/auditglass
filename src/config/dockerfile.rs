//! Bounded offline review of selected standard Dockerfile controls. No build,
//! registry/image inspection, environment substitution or command execution.
//! Syntax reference: <https://docs.docker.com/reference/dockerfile/>.
//! `inspected` counts logical instructions, `unknown` counts unresolved
//! relevant controls (not vulnerabilities, and not a risk score). Only the
//! last declared stage is assessed for USER, not an arbitrary `--target`.
//! A syntactic user selection, digest or checksum does not establish runtime
//! identity, artifact integrity, trust, successful builds or deployment safety.

use super::{MAX_CONFIG_BYTES, MAX_OBSERVATIONS, MAX_RECORDS, Observation, Scan};
use crate::Severity;
use std::collections::{BTreeMap, BTreeSet};

// Keep individual parser allocations bounded even within the file limit.
const MAX_INSTRUCTION_BYTES: usize = 256 * 1024;
const MAX_TOKEN_BYTES: usize = 4096;

fn obs(
    scan: &mut Scan,
    id: &'static str,
    severity: Severity,
    detail: &'static str,
    location: usize,
) -> Result<(), &'static str> {
    if scan.observations.len() >= MAX_OBSERVATIONS {
        return Err("Dockerfile observation limit exceeded");
    }
    scan.observations.push(Observation {
        id,
        severity,
        detail,
        location,
    });
    Ok(())
}

fn unknown(
    scan: &mut Scan,
    id: &'static str,
    detail: &'static str,
    location: usize,
) -> Result<(), &'static str> {
    scan.unknown += 1;
    obs(scan, id, Severity::Info, detail, location)
}

fn word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim_start()),
        None => (text, ""),
    }
}

fn dynamic(text: &str, escape: char) -> bool {
    text.contains(['$', '\'', '"', escape])
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|s| hex(s, 64))
}

fn stage_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=128).contains(&b.len())
        && b[0].is_ascii_alphabetic()
        && b.iter()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'.' | b'_' | b'-'))
}

// This is an intentionally conservative literal image-reference subset,
// rather than a full Docker/OCI registry parser. No reference is resolved.
fn image_name(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_TOKEN_BYTES {
        return false;
    }
    let (path, tag) = match value.rsplit_once(':') {
        Some((path, tag)) if !tag.contains('/') => (path, Some(tag)),
        _ => (value, None),
    };
    if let Some(tag) = tag {
        let b = tag.as_bytes();
        if !(1..=128).contains(&b.len())
            || !(b[0].is_ascii_alphanumeric() || b[0] == b'_')
            || !b
                .iter()
                .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    let mut parts = path.split('/').peekable();
    let Some(first) = parts.next() else {
        return false;
    };
    let segment = |s: &str| {
        let b = s.as_bytes();
        !b.is_empty()
            && b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter()
                .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'.' | b'_' | b'-'))
    };
    if parts.peek().is_none() {
        return segment(first);
    }
    // Registry host (including numeric port or bracketed IPv6) only appears
    // before a path separator. Reject ambiguous/malformed bracket/port forms.
    let registry = if let Some(rest) = first.strip_prefix('[') {
        rest.split_once(']').is_some_and(|(host, tail)| {
            host.parse::<std::net::Ipv6Addr>().is_ok()
                && (tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port))
        })
    } else if let Some((host, port)) = first.split_once(':') {
        segment(host) && valid_port(port)
    } else {
        segment(first)
    };
    registry && parts.all(segment)
}

fn valid_port(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && value.parse::<u16>().is_ok_and(|v| v != 0)
}

#[derive(Clone, Copy)]
enum User {
    Inherited,
    Root(usize),
    ExplicitOther,
    Unresolved(usize),
}

#[derive(Clone, Copy)]
struct StageEnd {
    user: User,
    deferred: bool,
}

struct Stage {
    alias: Option<String>,
    from_line: usize,
    state: StageEnd,
}

#[derive(Default)]
struct Review {
    scan: Scan,
    current: Option<Stage>,
    previous: BTreeMap<String, StageEnd>,
}

impl Review {
    fn instruction(&mut self, line: &str, start: usize, escape: char) -> Result<(), &'static str> {
        if self.scan.inspected == MAX_RECORDS {
            return Err("Dockerfile instruction limit exceeded");
        }
        self.scan.inspected += 1;
        let (command, args) = word(line);
        if command.len() > 16
            || !command.bytes().all(|b| b.is_ascii_alphabetic())
            || args.is_empty()
        {
            return Err("malformed Dockerfile instruction");
        }
        let command = command.to_ascii_uppercase();
        // A heredoc can contain arbitrary lines that resemble instructions.
        // Until its grammar is implemented, reject the whole audit rather
        // than misinterpret a body as FROM/USER/ADD or report partial success.
        if matches!(command.as_str(), "RUN" | "ADD" | "COPY" | "ONBUILD") && args.contains("<<") {
            return Err("Dockerfile heredoc syntax is not assessed");
        }
        if command == "FROM" {
            return self.from(args, start, escape);
        }
        if self.current.is_none() {
            return if command == "ARG" {
                Ok(())
            } else {
                Err("only ARG may precede the first FROM")
            };
        }
        match command.as_str() {
            "USER" => {
                let selected = parse_user(args, start, escape)?;
                self.current.as_mut().expect("stage checked").state.user = selected;
                Ok(())
            }
            "ADD" => parse_add(&mut self.scan, args, start, escape),
            // Deferred instructions affect a future derived build, not the
            // current image. Do not execute or scan them as current commands;
            // a named descendant's inherited user is consequently unknown.
            "ONBUILD" => {
                self.current.as_mut().expect("stage checked").state.deferred = true;
                Ok(())
            }
            // Known but outside the three selected controls. Count the
            // boundary only; RUN, ENV, ARG and other contents are not analyzed.
            "ARG" | "CMD" | "COPY" | "ENTRYPOINT" | "ENV" | "EXPOSE" | "HEALTHCHECK" | "LABEL"
            | "MAINTAINER" | "RUN" | "SHELL" | "STOPSIGNAL" | "VOLUME" | "WORKDIR" => Ok(()),
            _ => Err("unrecognized Dockerfile instruction"),
        }
    }

    fn from(&mut self, args: &str, start: usize, escape: char) -> Result<(), &'static str> {
        if let Some(stage) = self.current.take()
            && let Some(alias) = stage.alias
            && self.previous.insert(alias, stage.state).is_some()
        {
            return Err("duplicate Dockerfile stage name");
        }
        let (first, rest) = word(args);
        let (image, rest) = if let Some(platform) = first.strip_prefix("--platform=") {
            if platform.is_empty() || platform.len() > MAX_TOKEN_BYTES {
                return Err("invalid FROM platform flag");
            }
            word(rest)
        } else {
            (first, rest)
        };
        if image.is_empty() || image.starts_with("--") || image.len() > MAX_TOKEN_BYTES {
            return Err("unsupported or malformed FROM instruction");
        }
        let alias = if rest.is_empty() {
            None
        } else {
            let (keyword, tail) = word(rest);
            let (name, trailing) = word(tail);
            if !keyword.eq_ignore_ascii_case("as")
                || !stage_name(name)
                || !trailing.is_empty()
                || name.eq_ignore_ascii_case("scratch")
                || name.eq_ignore_ascii_case("context")
            {
                return Err("malformed or unsupported FROM stage alias");
            }
            let normalized = name.to_ascii_lowercase();
            if self.previous.contains_key(&normalized) {
                return Err("duplicate Dockerfile stage name");
            }
            Some(normalized)
        };
        let state = if dynamic(image, escape) {
            unknown(
                &mut self.scan,
                "dockerfile.base-variable-unknown",
                "FROM contains a variable or unsupported quoting; the selected base and digest are unresolved.",
                start,
            )?;
            StageEnd {
                user: User::Inherited,
                deferred: false,
            }
        } else if let Some(base) = self.previous.get(&image.to_ascii_lowercase()) {
            // A local stage is not a second registry dependency; propagate
            // the effective USER only when its deferred triggers are absent.
            StageEnd {
                user: if base.deferred {
                    User::Inherited
                } else {
                    base.user
                },
                deferred: false,
            }
        } else {
            if !image.eq_ignore_ascii_case("scratch") {
                let (name, digest) = image
                    .split_once('@')
                    .map_or((image, None), |(n, d)| (n, Some(d)));
                if !image_name(name) {
                    return Err("unsupported or malformed FROM image reference");
                }
                match digest {
                    Some(d) if sha256(d) => {}
                    Some(d)
                        if d.strip_prefix("sha384:").is_some_and(|s| hex(s, 96))
                            || d.strip_prefix("sha512:").is_some_and(|s| hex(s, 128)) => {}
                    Some(_) => return Err("unsupported or malformed FROM digest"),
                    None => obs(
                        &mut self.scan,
                        "dockerfile.base-unpinned",
                        Severity::Low,
                        "Literal external FROM has no recognized content digest; tag resolution and actual image contents were not checked.",
                        start,
                    )?,
                }
            }
            StageEnd {
                user: User::Inherited,
                deferred: false,
            }
        };
        self.current = Some(Stage {
            alias,
            from_line: start,
            state,
        });
        Ok(())
    }

    fn finish(mut self) -> Result<Scan, &'static str> {
        let stage = self.current.ok_or("Dockerfile has no FROM stage")?;
        match stage.state.user {
            User::Root(line) => obs(
                &mut self.scan,
                "dockerfile.root-user",
                Severity::Medium,
                "The final declared stage selects root or UID zero through an explicit or inherited USER; runtime overrides and identity mapping were not inspected.",
                line,
            )?,
            User::Inherited => unknown(
                &mut self.scan,
                "dockerfile.user-inherited-unknown",
                "The final declared stage has no resolved explicit USER; inherited image configuration and runtime UID are unknown.",
                stage.from_line,
            )?,
            User::Unresolved(line) => unknown(
                &mut self.scan,
                "dockerfile.user-variable-unknown",
                "The final declared stage USER contains unresolved or unsupported syntax; effective identity was not inspected.",
                line,
            )?,
            User::ExplicitOther => {}
        }
        self.scan.observations.sort_by_key(|o| (o.location, o.id));
        Ok(self.scan)
    }
}

fn parse_user(args: &str, line: usize, escape: char) -> Result<User, &'static str> {
    let original = args.trim();
    // A single fully quoted literal can be interpreted without any expansion.
    let value = original
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| original.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(original);
    if value.is_empty() || value.starts_with("--") || value.len() > MAX_TOKEN_BYTES {
        return Err("malformed USER instruction");
    }
    if dynamic(value, escape) || value.chars().any(char::is_whitespace) {
        return Ok(User::Unresolved(line));
    }
    let (user, group) = value
        .split_once(':')
        .map_or((value, None), |(u, g)| (u, Some(g)));
    let identity = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    if !identity(user) || user.starts_with(['-', '.']) || group.is_some_and(|g| !identity(g)) {
        return Ok(User::Unresolved(line));
    }
    // A non-root-looking name is a literal selection, not proof it maps to
    // a nonzero UID. Group 0 alone is not a root user selection.
    if user == "root" || user.bytes().all(|b| b == b'0') {
        Ok(User::Root(line))
    } else if user.bytes().all(|b| b.is_ascii_digit()) && user.parse::<u32>().is_err() {
        Ok(User::Unresolved(line))
    } else {
        Ok(User::ExplicitOther)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Checksum {
    Missing,
    HttpSha256,
    FullGit,
    PrefixGit,
    Dynamic,
}

fn parse_add(scan: &mut Scan, args: &str, start: usize, escape: char) -> Result<(), &'static str> {
    let mut rest = args;
    let mut seen = BTreeSet::new();
    let mut checksum = Checksum::Missing;
    while rest.starts_with("--") {
        let (flag, tail) = word(rest);
        rest = tail;
        let (key, value) = flag
            .split_once('=')
            .map_or((flag, None), |(k, v)| (k, Some(v)));
        if key != "--exclude" && !seen.insert(key) {
            return Err("duplicate ADD flag");
        }
        if value.is_some_and(|v| {
            v.is_empty() || v.len() > MAX_TOKEN_BYTES || v.contains(['\'', '"', escape])
        }) {
            return Err("unsupported or malformed ADD flag value");
        }
        match key {
            "--checksum" => {
                let value = value.ok_or("ADD checksum requires a value")?;
                checksum = if value.contains('$') {
                    Checksum::Dynamic
                } else if sha256(value) {
                    Checksum::HttpSha256
                } else if hex(value, 40) || hex(value, 64) {
                    Checksum::FullGit
                } else if (1..=64).contains(&value.len()) && hex(value, value.len()) {
                    Checksum::PrefixGit
                } else {
                    return Err("unsupported or malformed ADD checksum");
                };
            }
            "--chown" | "--chmod" | "--exclude" => {
                if value.is_none() {
                    return Err("ADD flag requires a value");
                }
            }
            "--keep-git-dir" | "--link" | "--unpack" => {
                if value.is_some_and(|v| !matches!(v, "true" | "false")) {
                    return Err("unsupported ADD boolean flag");
                }
            }
            _ => return Err("unrecognized ADD flag"),
        }
    }
    // JSON form is the supported representation for paths with spaces;
    // malformed JSON must not silently fall back to a clean shell-form review.
    let json: Vec<String>;
    let fields: Vec<&str> = if rest.starts_with('[') {
        json = serde_json::from_str(rest).map_err(|_| "invalid ADD JSON source list")?;
        json.iter().map(String::as_str).collect()
    } else {
        rest.split_whitespace().collect()
    };
    if fields.len() < 2
        || fields
            .iter()
            .any(|s| s.is_empty() || s.len() > MAX_TOKEN_BYTES || s.chars().any(char::is_control))
    {
        return Err("malformed or oversized ADD source list");
    }
    let mut plain_http = false;
    let mut unverified = false;
    let mut unresolved = checksum == Checksum::Dynamic;
    // The last argument is destination, never a remote source. Aggregate
    // repeated observations per instruction without retaining paths or URLs.
    for &source in &fields[..fields.len() - 1] {
        if dynamic(source, escape) {
            unresolved = true;
            // A literal scheme remains visible even if later components use
            // substitutions. Quoted/escaped starts remain unknown instead.
        }
        let http = source.starts_with("http://");
        let https = source.starts_with("https://");
        let git = source.starts_with("git@")
            || source.starts_with("ssh://")
            || source.starts_with("git://")
            || ((http || https)
                && source
                    .split('#')
                    .next()
                    .is_some_and(|s| s.ends_with(".git")));
        if http || https || git {
            plain_http |= http;
            if !(git && checksum == Checksum::FullGit || !git && checksum == Checksum::HttpSha256) {
                unverified = true;
            }
        } else if source.split_once("://").is_some_and(|(scheme, _)| {
            // A URI scheme starts at the beginning, not in a local path
            // component. One-letter prefixes are ambiguous Windows drives.
            let bytes = scheme.as_bytes();
            bytes.len() > 1
                && bytes[0].is_ascii_alphabetic()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        }) {
            unresolved = true;
        }
    }
    if plain_http {
        obs(
            scan,
            "dockerfile.add-plain-http",
            Severity::Medium,
            "ADD has a literal HTTP source; transport lacks an HTTPS requirement, even when a checksum is supplied.",
            start,
        )?;
    }
    if unverified {
        obs(
            scan,
            "dockerfile.add-unverified-remote",
            Severity::Low,
            "ADD has a remote source without a recognized full content checksum or Git commit checksum; source and bytes were not verified.",
            start,
        )?;
    }
    if unresolved {
        unknown(
            scan,
            "dockerfile.add-source-unknown",
            "ADD source or checksum uses unresolved substitutions or unsupported quoting/scheme; remote provenance is not established.",
            start,
        )?;
    }
    Ok(())
}

// BuildKit accepts parser directives only at the beginning, until the first
// non-directive line (including a blank line or ordinary comment).
fn directive(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.strip_prefix('#')?.split_once('=')?;
    let key = key.trim();
    ["syntax", "escape", "check"]
        .iter()
        .any(|s| key.eq_ignore_ascii_case(s))
        .then_some((key, value.trim()))
}

fn standard_frontend(value: &str) -> bool {
    // Do not assume arbitrary frontend images implement Dockerfile syntax.
    // Recognize stable official major 1 tags only, not experimental labs.
    let Some(tag) = value.strip_prefix("docker/dockerfile:") else {
        return false;
    };
    let mut parts = tag.split('.');
    parts.next() == Some("1")
        && parts.clone().count() <= 2
        && parts.all(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

pub fn parse(input: &str) -> Result<Scan, &'static str> {
    crate::scope::validate_artifact(input.as_bytes(), MAX_CONFIG_BYTES)?;
    if input
        .bytes()
        .any(|b| b.is_ascii_control() && !matches!(b, b'\r' | b'\n' | b'\t'))
    {
        return Err("Dockerfile contains unsupported control characters");
    }
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut review = Review::default();
    let mut directive_window = true;
    let mut directives = BTreeSet::new();
    let mut escape = '\\';
    let mut logical = String::new();
    let mut start = 0;
    let mut continuing = false;
    for (index, physical) in input.lines().enumerate() {
        if physical.contains('\r') {
            return Err("unsupported Dockerfile line ending");
        }
        let line = physical.trim_start();
        if directive_window {
            if let Some((key, value)) = directive(line) {
                let key = key.to_ascii_lowercase();
                if !directives.insert(key.clone()) || value.is_empty() {
                    return Err("invalid or duplicate Dockerfile parser directive");
                }
                match key.as_str() {
                    "escape" => {
                        escape = match value {
                            "\\" => '\\',
                            "`" => '`',
                            _ => return Err("unsupported Dockerfile escape directive"),
                        }
                    }
                    "syntax" if standard_frontend(value) => {}
                    "syntax" => return Err("unsupported Dockerfile frontend syntax"),
                    "check" if !value.ends_with(['\\', '`']) => {}
                    _ => return Err("unsupported Dockerfile parser directive"),
                }
                continue;
            }
            directive_window = false;
        }
        if line.is_empty() || line.starts_with('#') {
            // Whole-line comments and empty continuation lines are discarded;
            // inline # stays in the instruction's arguments.
            continue;
        }
        let content = if continuing { physical } else { line };
        if !continuing {
            start = index + 1;
        }
        let stem = content.trim_end_matches([' ', '\t']);
        // Standard BuildKit recognizes one ending escape unless immediately
        // preceded by another. Reject >2 trailing escapes as ambiguous across
        // frontend versions instead of guessing at instruction boundaries.
        let escapes = stem.chars().rev().take_while(|c| *c == escape).count();
        if escapes > 2 {
            return Err("ambiguous Dockerfile continuation escape");
        }
        continuing = escapes == 1;
        let chunk = if continuing {
            &stem[..stem.len() - escape.len_utf8()]
        } else {
            content
        };
        if logical.len().saturating_add(chunk.len()) > MAX_INSTRUCTION_BYTES {
            return Err("Dockerfile logical instruction exceeds byte limit");
        }
        logical.push_str(chunk);
        if !continuing {
            review.instruction(logical.trim_end(), start, escape)?;
            logical.clear();
        }
    }
    if continuing {
        // BuildKit processes the accumulated instruction when its scanner
        // reaches EOF, even if the last physical line has an escape. See
        // moby/buildkit@7cbc3e4490e7c2af6ec2d98ed549790687fa11fa,
        // frontend/dockerfile/parser/parser.go:351-382. Apply the same
        // bounded instruction checks here, rather than silently dropping
        // the final instruction. This is not a full build validation.
        review.instruction(logical.trim_end(), start, escape)?;
    }
    review.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(scan: &Scan) -> Vec<(&str, usize)> {
        scan.observations
            .iter()
            .map(|o| (o.id, o.location))
            .collect()
    }

    #[test]
    fn final_effective_user_and_local_named_stage_are_not_confused() {
        let sample = "FROM alpine:3.20 AS Build\nUSER root\nFROM build AS final\nUSER 1000:0\n";
        let scan = parse(sample).unwrap();
        assert_eq!(scan.inspected, 4);
        assert_eq!(scan.unknown, 0);
        assert_eq!(ids(&scan), [("dockerfile.base-unpinned", 1)]);
        let inherited = parse("FROM alpine AS base\nUSER 0000:7\nFROM BASE\n").unwrap();
        assert_eq!(
            ids(&inherited),
            [("dockerfile.base-unpinned", 1), ("dockerfile.root-user", 2)]
        );
        let unrelated = parse("FROM alpine AS base\nUSER root\nFROM scratch\n").unwrap();
        assert_eq!(
            ids(&unrelated),
            [
                ("dockerfile.base-unpinned", 1),
                ("dockerfile.user-inherited-unknown", 3)
            ]
        );
        assert_eq!(unrelated.unknown, 1);
        let inherited_nonroot = parse("FROM scratch AS base\nUSER 1000\nFROM base\n").unwrap();
        assert_eq!(inherited_nonroot.unknown, 0);
        assert!(inherited_nonroot.observations.is_empty());
        let deferred =
            parse("FROM scratch AS base\nUSER 1000\nONBUILD USER root\nFROM base\n").unwrap();
        assert_eq!(ids(&deferred), [("dockerfile.user-inherited-unknown", 4)]);
    }

    #[test]
    fn pinned_refs_and_variable_base_preserve_unknowns() {
        let hash = "a".repeat(64);
        let sample = format!(
            "ARG BASE=private\nFROM --platform=$BUILDPLATFORM registry.invalid:5000/path/image:stable@sha256:{hash} AS base\nFROM base\nUSER 'root'\n"
        );
        let scan = parse(&sample).unwrap();
        assert_eq!(ids(&scan), [("dockerfile.root-user", 4)]);
        let dynamic = parse("ARG BASE=private\nFROM ${BASE}\nUSER ${UID:-1000}\n").unwrap();
        assert_eq!(dynamic.unknown, 2);
        assert_eq!(
            ids(&dynamic),
            [
                ("dockerfile.base-variable-unknown", 2),
                ("dockerfile.user-variable-unknown", 3)
            ]
        );
        assert!(!format!("{dynamic:?}").contains("private"));
        assert!(parse("FROM image@sha256:abc\nUSER 1000\n").is_err());
    }

    #[test]
    fn add_checks_sources_not_destinations_and_never_emit_urls() {
        let checksum = "1".repeat(64);
        let sample = format!(
            "FROM scratch\nADD --checksum=sha256:{checksum} http://secret.invalid/x /one\nADD [\"https://secret.invalid/raw\",\"/two\"]\nADD local https://secret.invalid/not-a-source\nADD /local/http://example.invalid/x /path\nADD $SOURCE /three\nUSER 0:2000\n"
        );
        let scan = parse(&sample).unwrap();
        assert_eq!(scan.inspected, 7);
        assert_eq!(scan.unknown, 1);
        assert_eq!(
            ids(&scan),
            [
                ("dockerfile.add-plain-http", 2),
                ("dockerfile.add-unverified-remote", 3),
                ("dockerfile.add-source-unknown", 6),
                ("dockerfile.root-user", 7)
            ]
        );
        assert!(!format!("{scan:?}").contains("secret.invalid"));
        let ordinary = parse(&format!("FROM scratch\nADD --checksum=sha256:{checksum} https://example.invalid/archive /file\nADD --checksum={} git@example.invalid:path.git /repo\nUSER 1000\n", "a".repeat(40))).unwrap();
        assert!(ordinary.observations.is_empty());
        let short_git = parse(
            "FROM scratch\nADD --checksum=abcd git@example.invalid:path.git /repo\nUSER 1000\n",
        )
        .unwrap();
        assert_eq!(ids(&short_git), [("dockerfile.add-unverified-remote", 2)]);
    }

    #[test]
    fn continuations_and_parser_directive_window_do_not_reclassify_comments() {
        let sample = "# syntax=docker/dockerfile:1.9\r\n# escape=`\r\n\r\n  from scratch\r\n  RUN echo fake `\r\n    # USER root\r\n    USER 0\r\n  ADD `\r\n # comment\r\n    http://example.invalid/private /x\r\n  USER `\r\n  1000\r\n";
        let scan = parse(sample).unwrap();
        assert_eq!(scan.inspected, 4);
        assert_eq!(
            ids(&scan),
            [
                ("dockerfile.add-plain-http", 8),
                ("dockerfile.add-unverified-remote", 8)
            ]
        );
        let closed_window =
            parse("# ordinary comment\n# escape=`\nFROM scratch\nUSER 10\\\n00\n").unwrap();
        assert!(closed_window.observations.is_empty());
        assert_eq!(closed_window.inspected, 2);
        let inline = parse("FROM scratch\nRUN echo '# USER root'\nUSER 1000\n").unwrap();
        assert!(inline.observations.is_empty());
        assert!(parse("FROM scratch # not a comment\nUSER 1000\n").is_err());
    }

    #[test]
    fn eof_continuation_is_finalized_with_the_same_instruction_checks() {
        for (prefix, tail, escape) in [
            ("FROM alpine\n", "RUN true ", "\\"),
            ("FROM scratch\nUSER 1000\n", "USER root ", "\\"),
            ("# escape=`\nFROM scratch\n", "USER 0 ", "`"),
            (
                "FROM scratch\nADD \\\n  ",
                "http://example.invalid/x /file ",
                "\\",
            ),
        ] {
            let normal = parse(&format!("{prefix}{tail}\n")).unwrap();
            for ending in ["", "\n", " \t\r\n", "\n# trailing comment\n\n"] {
                assert_eq!(
                    parse(&format!("{prefix}{tail}{escape}{ending}")).unwrap(),
                    normal
                );
            }
        }
        assert_eq!(
            ids(&parse("FROM scratch\nUSER 1000\nUSER root \\\n").unwrap()),
            [("dockerfile.root-user", 3)]
        );
        for malformed in [
            "\\\n",
            "FROM scratch\n\\",
            "FROM scratch\nUSER \\\n",
            "FROM scratch\nRUN <<EOF \\\n",
            "FROM scratch\nADD [\"x\", 3] \\\n",
        ] {
            assert!(parse(malformed).is_err());
        }
        assert!(
            parse(&format!(
                "FROM scratch\nRUN {} \\",
                "x".repeat(MAX_INSTRUCTION_BYTES)
            ))
            .is_err()
        );
        let boundary = format!(
            "FROM scratch\n{}USER 1000 \\",
            "RUN true\n".repeat(MAX_RECORDS - 2)
        );
        assert_eq!(parse(&boundary).unwrap().inspected, MAX_RECORDS);
        let over_limit = format!(
            "FROM scratch\n{}USER 1000 \\",
            "RUN true\n".repeat(MAX_RECORDS - 1)
        );
        assert!(parse(&over_limit).is_err());
    }

    #[test]
    fn malformed_or_unsupported_forms_discard_partial_results() {
        for input in [
            "RUN echo hi\n",
            "# comment\n",
            "FROM scratch\nRUN <<EOF\nUSER root\nEOF\n",
            "# syntax=example.invalid/custom\nFROM scratch\n",
            "# escape=x\nFROM scratch\n",
            "# escape=`\n# escape=\\\nFROM scratch\n",
            "FROM scratch\nUSER \\",
            "FROM alpine AS base\nFROM alpine AS BASE\n",
            "FROM --reset=all scratch\n",
            "FROM scratch\nADD [\"x\", 3]\n",
            "FROM scratch\nADD --checksum=private https://example.invalid/x /x\n",
            "FROM scratch\nUNKNOWN private\n",
        ] {
            let err = parse(input).unwrap_err();
            assert!(!err.contains("private"));
        }
        assert!(parse(&"x".repeat(MAX_CONFIG_BYTES + 1)).is_err());
        assert!(
            parse(&format!(
                "FROM scratch\nRUN {}\n",
                "x".repeat(MAX_INSTRUCTION_BYTES)
            ))
            .is_err()
        );
        let boundary = format!(
            "FROM scratch\n{}USER 1000\n",
            "RUN true\n".repeat(MAX_RECORDS - 2)
        );
        assert_eq!(parse(&boundary).unwrap().inspected, MAX_RECORDS);
        assert!(parse(&(boundary + "RUN true\n")).is_err());
    }
}
