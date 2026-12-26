//! Deterministic local checks for explicit configuration and dependency
//! metadata. Observations identify specific source controls, not confirmed
//! vulnerabilities. Missing/unrecognized evidence is never a clean result.
use crate::{Severity, imports};
use serde::Serialize;

mod cargo_metadata;
mod dockerfile;
mod kubernetes;
mod npm_lock;

pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORDS: usize = 50_000;
const MAX_OBSERVATIONS: usize = 100_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub enum Format {
    #[default]
    #[serde(rename = "dockerfile")]
    Dockerfile,
    #[serde(rename = "kubernetes")]
    Kubernetes,
    #[serde(rename = "npm-lock")]
    NpmLock,
    #[serde(rename = "cargo-metadata")]
    CargoMetadata,
}
impl Format {
    pub const ALL: [Self; 4] = [
        Self::Dockerfile,
        Self::Kubernetes,
        Self::NpmLock,
        Self::CargoMetadata,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Dockerfile => "dockerfile",
            Self::Kubernetes => "kubernetes",
            Self::NpmLock => "npm-lock",
            Self::CargoMetadata => "cargo-metadata",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Scan {
    pub inspected: usize,
    /// Number of unresolved or unsupported control/record observations as
    /// defined by the particular input format, not a vulnerability score.
    pub unknown: usize,
    pub observations: Vec<Observation>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub id: &'static str,
    pub severity: Severity,
    pub detail: &'static str,
    /// One-based instruction line or source record index (format-specific).
    pub location: usize,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub format: Format,
    pub scan: Scan,
}

pub fn parse(format: Format, input: &str) -> Result<Report, &'static str> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err("configuration exceeds byte limit");
    }
    let normalized = input.strip_prefix('\u{feff}').unwrap_or(input);
    if normalized.starts_with('\u{feff}') {
        return Err("multiple leading UTF-8 BOMs");
    }
    let mut scan = match format {
        Format::Dockerfile => dockerfile::parse(normalized)?,
        _ => {
            let value = imports::strict_value(input, MAX_CONFIG_BYTES)?;
            match format {
                Format::Kubernetes => kubernetes::parse(&value)?,
                Format::NpmLock => npm_lock::parse(&value)?,
                Format::CargoMetadata => cargo_metadata::parse(&value)?,
                Format::Dockerfile => unreachable!(),
            }
        }
    };
    if scan.inspected > MAX_RECORDS
        || scan.unknown > MAX_OBSERVATIONS
        || scan.observations.len() > MAX_OBSERVATIONS
    {
        return Err("configuration review exceeds record or observation limit");
    }
    scan.observations.sort_by_key(|o| (o.location, o.id));
    Ok(Report {
        schema: 1,
        format,
        scan,
    })
}
