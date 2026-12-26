//! Versioned, offline application evidence bundle. Normalized reports are
//! associated by operator-selected labels; no inferred runtime/data-flow or
//! exploitability. Each selected result is read once, not reanalyzed.
use crate::{artifact, imports, scope};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::{Path, PathBuf},
};

mod config_summary;
mod diff;
mod map_summary;
mod source_summary;
pub use diff::{BundleDiff, Change, compare};

pub const MAX_SLOTS: usize = 32;
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Source,
    Config,
}
impl Kind {
    pub const ALL: [Self; 2] = [Self::Source, Self::Config];
    pub fn name(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Config => "config",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Count {
    pub id: String,
    pub severity: String,
    pub count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub format: String,
    pub inspected: usize,
    pub unknown: usize,
    pub parse_complete: bool,
    pub counts: Vec<Count>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSummary {
    pub route: String,
    pub state: String,
    pub incoming: usize,
    pub reachable: bool,
    pub links_truncated: bool,
    pub base_unsupported: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapSummary {
    pub entry: String,
    pub routes: Vec<RouteSummary>,
    pub missing_exports: usize,
    pub edges: usize,
    pub parsed: usize,
    pub reachable_exports: usize,
    pub cancelled: bool,
    pub all_observed_routes_supplied: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapSnapshot {
    pub result_sha256: String,
    pub summary: MapSummary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub id: String,
    pub kind: Kind,
    /// Operator association only; not a verified runtime relationship.
    pub route: Option<String>,
    pub result_sha256: String,
    pub summary: Summary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub schema: u32,
    pub case_id: String,
    pub map: Option<MapSnapshot>,
    pub slots: Vec<Slot>,
}

#[derive(Clone, Debug)]
pub struct SlotInput {
    pub id: String,
    pub kind: Kind,
    pub route: Option<String>,
    pub file: PathBuf,
}

#[derive(Clone, Debug, Default)]
pub struct BundlePaths {
    pub map: Option<PathBuf>,
    pub slots: Vec<SlotInput>,
}

fn read_value(path: &Path) -> Result<Value, &'static str> {
    imports::strict_value(
        &artifact::read_exact(path, MAX_INPUT_BYTES)?,
        MAX_INPUT_BYTES,
    )
}
fn digest(value: &Value) -> Result<String, &'static str> {
    struct HashWriter(Sha256);
    impl Write for HashWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.update(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    // serde_json's default key-ordered Value map preserves canonical JSON
    // while streaming directly into the digest, without a second full buffer.
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, value).map_err(|_| "cannot encode normalized result")?;
    Ok(format!("{:x}", writer.0.finalize()))
}
pub(crate) fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Shared route syntax of offline map v1. No query values or credentials.
pub(crate) fn route_allowed(route: &str) -> bool {
    scope::export_route_allowed(route)
}

pub(crate) fn validate_slot(slot: &Slot, map: Option<&MapSnapshot>) -> Result<(), &'static str> {
    scope::validate_case_id(&slot.id)?;
    if !valid_digest(&slot.result_sha256) {
        return Err("invalid normalized result digest");
    }
    if let Some(route) = &slot.route
        && (!route_allowed(route)
            || !map.is_some_and(|m| m.summary.routes.iter().any(|r| &r.route == route)))
    {
        return Err("associated route is not among the supplied map exports");
    }
    match slot.kind {
        Kind::Source => source_summary::validate_summary(&slot.summary),
        Kind::Config => config_summary::validate_summary(&slot.summary),
    }
}
pub(crate) fn validate(bundle: &Bundle) -> Result<(), &'static str> {
    if bundle.schema != 1 {
        return Err("unsupported bundle schema");
    }
    scope::validate_case_id(&bundle.case_id)?;
    if bundle.slots.len() > MAX_SLOTS || (bundle.slots.is_empty() && bundle.map.is_none()) {
        return Err("select one to 32 slots or a map");
    }
    if let Some(map) = &bundle.map {
        validate_map(map)?;
    }
    let mut previous: Option<&str> = None;
    for slot in &bundle.slots {
        if previous.is_some_and(|last| last >= slot.id.as_str()) {
            return Err("slot IDs must be sorted and unique");
        }
        validate_slot(slot, bundle.map.as_ref())?;
        previous = Some(&slot.id);
    }
    Ok(())
}

pub(crate) fn validate_map(map: &MapSnapshot) -> Result<(), &'static str> {
    if !valid_digest(&map.result_sha256) {
        return Err("invalid map digest");
    }
    map_summary::validate_summary(&map.summary)
}

pub(crate) fn load_map(path: &Path) -> Result<MapSnapshot, &'static str> {
    let v = read_value(path)?;
    let summary = map_summary::parse(&v)?;
    Ok(MapSnapshot {
        result_sha256: digest(&v)?,
        summary,
    })
}

pub(crate) fn slot_from_value(
    id: String,
    kind: Kind,
    route: Option<String>,
    v: &Value,
) -> Result<Slot, &'static str> {
    let summary = match kind {
        Kind::Source => source_summary::parse(v)?,
        Kind::Config => config_summary::parse(v)?,
    };
    Ok(Slot {
        id,
        kind,
        route,
        result_sha256: digest(v)?,
        summary,
    })
}

pub fn build_paths(case_id: &str, paths: &BundlePaths) -> Result<Bundle, &'static str> {
    scope::validate_case_id(case_id)?;
    if paths.slots.len() > MAX_SLOTS || (paths.slots.is_empty() && paths.map.is_none()) {
        return Err("select one to 32 slots or a map");
    }
    let mut ids = BTreeSet::new();
    for slot in &paths.slots {
        scope::validate_case_id(&slot.id)?;
        if !ids.insert(slot.id.as_str()) {
            return Err("duplicate slot id");
        }
        if slot.route.as_ref().is_some_and(|r| !route_allowed(r)) {
            return Err("invalid associated route");
        }
    }
    let map = paths.map.as_deref().map(load_map).transpose()?;
    for spec in &paths.slots {
        if let Some(route) = &spec.route
            && !map
                .as_ref()
                .is_some_and(|m| m.summary.routes.iter().any(|r| &r.route == route))
        {
            return Err("associated route is not among the supplied map exports");
        }
    }
    let mut slots = Vec::with_capacity(paths.slots.len());
    for spec in &paths.slots {
        let v = read_value(&spec.file)?;
        slots.push(slot_from_value(
            spec.id.clone(),
            spec.kind,
            spec.route.clone(),
            &v,
        )?);
    }
    slots.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    let bundle = Bundle {
        schema: 1,
        case_id: case_id.into(),
        map,
        slots,
    };
    validate(&bundle)?;
    Ok(bundle)
}

pub fn parse(input: &str) -> Result<Bundle, &'static str> {
    let v = imports::strict_value(input, MAX_BUNDLE_BYTES)?;
    let bundle: Bundle = serde_json::from_value(v).map_err(|_| "invalid bundle shape")?;
    validate(&bundle)?;
    Ok(bundle)
}
pub fn read_bundle(path: &Path) -> Result<Bundle, &'static str> {
    parse(&artifact::read_exact(path, MAX_BUNDLE_BYTES)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn streaming_digest_matches_canonical_buffer_and_key_order() {
        let a = serde_json::json!({"summary":{"b":2,"a":1},"schema":1,"values":[1,2,"é"]});
        let b: Value =
            serde_json::from_str(r#"{"schema":1,"values":[1,2,"é"],"summary":{"a":1,"b":2}}"#)
                .unwrap();
        assert_eq!(digest(&a).unwrap(), digest(&b).unwrap());
        assert_eq!(
            digest(&a).unwrap(),
            format!("{:x}", Sha256::digest(serde_json::to_vec(&a).unwrap()))
        );
    }
    #[test]
    fn duplicate_slot_rejected_before_io() {
        let slots = vec![
            SlotInput {
                id: "same".into(),
                kind: Kind::Source,
                route: None,
                file: "unavailable-one".into(),
            },
            SlotInput {
                id: "same".into(),
                kind: Kind::Config,
                route: None,
                file: "unavailable-two".into(),
            },
        ];
        assert_eq!(
            build_paths("case", &BundlePaths { map: None, slots }),
            Err("duplicate slot id")
        );
    }
    #[test]
    fn rejects_invalid_route_syntax() {
        for route in [
            "/?x=1",
            "/x#/../y",
            "/x#section",
            "/x//y",
            "http://example.invalid/x",
        ] {
            assert!(!route_allowed(route));
        }
        assert!(route_allowed("/app#/settings"));
    }
}
