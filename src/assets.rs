//! Search and compare operator-supplied inventories of owned assets.
//! Labels are opaque local identifiers, not connection destinations. This
//! module has no discovery, network, external service, or credential access.
//! Observations are supplied claims, not independently verified live states.

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer},
};
use std::{cmp::Ordering, collections::BTreeSet, fmt, marker::PhantomData};

pub const MAX_INVENTORY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OBSERVATIONS: usize = 20_000;
const MAX_ASSET_BYTES: usize = 64;
const MAX_PRODUCT_BYTES: usize = 96;
const MAX_VERSION_BYTES: usize = 64;
// Inclusive Unix seconds through 9999-12-31T23:59:59Z. A stable numerical
// bound, independent of the platform clock or the age of an observation.
const MAX_EPOCH_SECONDS: u64 = 253_402_300_799;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AssetRecord {
    pub asset: String,
    pub port: u16,
    pub transport: String,
    pub product: String,
    pub version: String,
    pub observed_at: u64,
}

/// Latest supplied observation per (asset, port, transport) tuple, sorted
/// by that tuple. This result is not the original import format.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AssetInventory {
    pub case_id: String,
    pub records: Vec<AssetRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Filter {
    pub port: Option<u16>,
    pub transport: Option<String>,
    pub product: Option<String>,
    pub asset: Option<String>,
    pub observed_after: Option<u64>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AssetSummary {
    pub schema: u32,
    pub case_id: String,
    pub assets: usize,
    pub services: usize,
    pub ports: usize,
    pub transports: usize,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AssetChange {
    pub before: AssetRecord,
    pub after: AssetRecord,
}

/// Differences among the supplied observations only. A missing tuple is
/// "not observed", not proof a service stopped or an issue was remediated.
/// A difference in fields is not necessarily a change in chronological order:
/// inspect the preserved timestamps, which may come from different sources.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AssetComparison {
    pub schema: u32,
    pub case_id: String,
    pub added: Vec<AssetRecord>,
    pub not_observed: Vec<AssetRecord>,
    pub changed: Vec<AssetChange>,
    pub unchanged: usize,
}

// Derived Deserialize structs can accept positional arrays. Force object
// syntax without first materializing a serde_json::Value (which would discard
// duplicate keys before the schema could reject them).
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(ObjectVisitor(PhantomData))
    }
}

/// Bound the list during deserialization as well as bounding the outer file.
struct Rows(Vec<AssetRecord>);
impl<'de> Deserialize<'de> for Rows {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct RowsVisitor;
        impl<'de> Visitor<'de> for RowsVisitor {
            type Value = Rows;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an observation list within the entry limit")
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut records =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_OBSERVATIONS));
                while let Some(Object(row)) = seq.next_element::<Object<AssetRecord>>()? {
                    if records.len() == MAX_OBSERVATIONS {
                        return Err(S::Error::custom("asset observation limit exceeded"));
                    }
                    records.push(row);
                }
                Ok(Rows(records))
            }
        }
        d.deserialize_seq(RowsVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInventory {
    schema: u32,
    case_id: String,
    observations: Rows,
}

fn token(value: &str, max_bytes: usize, separators: &[u8]) -> bool {
    let b = value.as_bytes();
    (1..=max_bytes).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|v| v.is_ascii_alphanumeric() || separators.contains(v))
}

fn valid_asset(value: &str) -> bool {
    token(value, MAX_ASSET_BYTES, b"-_.")
}
fn valid_product(value: &str) -> bool {
    token(value, MAX_PRODUCT_BYTES, b"-_.")
}
fn valid_version(value: &str) -> bool {
    token(value, MAX_VERSION_BYTES, b"-_.+")
}
fn valid_transport(value: &str) -> bool {
    matches!(value, "tcp" | "udp")
}

fn valid_record(row: &AssetRecord) -> bool {
    valid_asset(&row.asset)
        && row.port != 0
        && valid_transport(&row.transport)
        && valid_product(&row.product)
        && valid_version(&row.version)
        && row.observed_at <= MAX_EPOCH_SECONDS
}

fn service_key(row: &AssetRecord) -> (&str, u16, &str) {
    (&row.asset, row.port, &row.transport)
}

/// Import a v1 inventory. No raw banners, URLs, credentials or arbitrary text
/// fields are admitted. Identical observations at the same timestamp are
/// idempotent; inconsistent product/version data for the same service and
/// time reject the entire inventory, including conflicting historical rows.
/// Newer timestamps replace older ones independently of input order.
pub fn parse(input: &str) -> Result<AssetInventory, &'static str> {
    crate::scope::validate_artifact(input.as_bytes(), MAX_INVENTORY_BYTES)?;
    let Object(raw): Object<RawInventory> =
        serde_json::from_str(input).map_err(|_| "invalid or oversized asset inventory")?;
    if raw.schema != 1 {
        return Err("unsupported asset inventory schema");
    }
    crate::scope::validate_case_id(&raw.case_id)?;
    let mut rows = raw.observations.0;
    if rows.iter().any(|row| !valid_record(row)) {
        return Err("invalid asset observation");
    }
    // Sort every historical row before collapsing. Keeping only the highest
    // timestamp during import would hide same-time contradictions at earlier
    // timestamps, and could make the import result order-dependent.
    rows.sort_unstable_by(|a, b| {
        service_key(a)
            .cmp(&service_key(b))
            .then(a.observed_at.cmp(&b.observed_at))
    });
    let mut records: Vec<AssetRecord> = Vec::new();
    for row in rows {
        if let Some(previous) = records.last_mut() {
            if service_key(previous) == service_key(&row) {
                if previous.observed_at == row.observed_at {
                    if previous != &row {
                        return Err("conflicting asset observations at the same timestamp");
                    }
                } else {
                    *previous = row;
                }
                continue;
            }
        }
        records.push(row);
    }
    Ok(AssetInventory {
        case_id: raw.case_id,
        records,
    })
}

// Public record fields support GUI consumers. Enforce the parse invariant at
// Result-returning entry points too, if callers construct a value directly.
fn validate_inventory(inventory: &AssetInventory) -> Result<(), &'static str> {
    crate::scope::validate_case_id(&inventory.case_id)?;
    if inventory.records.len() > MAX_OBSERVATIONS
        || inventory.records.iter().any(|row| !valid_record(row))
        || inventory
            .records
            .windows(2)
            .any(|p| service_key(&p[0]) >= service_key(&p[1]))
    {
        return Err("invalid or unordered asset inventory");
    }
    Ok(())
}

fn validate_filter(filter: &Filter) -> Result<(), &'static str> {
    if filter.port == Some(0)
        || filter
            .transport
            .as_deref()
            .is_some_and(|v| !valid_transport(v))
        || filter.product.as_deref().is_some_and(|v| !valid_product(v))
        || filter.asset.as_deref().is_some_and(|v| !valid_asset(v))
        || filter.observed_after.is_some_and(|v| v > MAX_EPOCH_SECONDS)
    {
        return Err("invalid asset search filter");
    }
    Ok(())
}

/// Combine filters with logical AND. Port, lowercase transport, and
/// case-sensitive asset label match exactly. Product matches an ASCII
/// case-insensitive literal substring, not a regex or query language.
/// observed_after is strictly newer than the given Unix second.
pub fn search<'a>(
    inventory: &'a AssetInventory,
    filter: &Filter,
) -> Result<Vec<&'a AssetRecord>, &'static str> {
    validate_inventory(inventory)?;
    validate_filter(filter)?;
    Ok(inventory
        .records
        .iter()
        .filter(|row| {
            filter.port.is_none_or(|v| v == row.port)
                && filter
                    .transport
                    .as_deref()
                    .is_none_or(|v| v == row.transport)
                && filter.asset.as_deref().is_none_or(|v| v == row.asset)
                && filter.observed_after.is_none_or(|v| row.observed_at > v)
                && filter.product.as_deref().is_none_or(|v| {
                    // The validated nonempty ASCII pattern permits a no-allocation
                    // substring comparison bounded by the short token lengths.
                    row.product
                        .as_bytes()
                        .windows(v.len())
                        .any(|candidate| candidate.eq_ignore_ascii_case(v.as_bytes()))
                })
        })
        .collect())
}

/// Count distinct assets, numeric ports, transport labels and service tuples
/// in a parsed inventory. Numeric ports on TCP and UDP count once in ports,
/// but separately in services.
pub fn summarize(inventory: &AssetInventory) -> AssetSummary {
    let mut assets = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut transports = BTreeSet::new();
    for row in &inventory.records {
        assets.insert(row.asset.as_str());
        ports.insert(row.port);
        transports.insert(row.transport.as_str());
    }
    AssetSummary {
        schema: 1,
        case_id: inventory.case_id.clone(),
        assets: assets.len(),
        services: inventory.records.len(),
        ports: ports.len(),
        transports: transports.len(),
    }
}

/// Compare inventories from the same case in a linear merge of their ordered
/// keys. Only product/version differences count as changed; timestamps remain
/// available in records but a timestamp alone is not a product/version change.
pub fn compare(
    before: &AssetInventory,
    after: &AssetInventory,
) -> Result<AssetComparison, &'static str> {
    validate_inventory(before)?;
    validate_inventory(after)?;
    if before.case_id != after.case_id {
        return Err("asset inventory case IDs differ");
    }
    let mut result = AssetComparison {
        schema: 1,
        case_id: before.case_id.clone(),
        added: Vec::new(),
        not_observed: Vec::new(),
        changed: Vec::new(),
        unchanged: 0,
    };
    let mut previous = before.records.iter().peekable();
    let mut current = after.records.iter().peekable();
    while let (Some(a), Some(b)) = (previous.peek(), current.peek()) {
        match service_key(a).cmp(&service_key(b)) {
            Ordering::Less => {
                result.not_observed.push((*a).clone());
                previous.next();
            }
            Ordering::Greater => {
                result.added.push((*b).clone());
                current.next();
            }
            Ordering::Equal => {
                if a.product != b.product || a.version != b.version {
                    result.changed.push(AssetChange {
                        before: (*a).clone(),
                        after: (*b).clone(),
                    });
                } else {
                    result.unchanged += 1;
                }
                previous.next();
                current.next();
            }
        }
    }
    result.not_observed.extend(previous.cloned());
    result.added.extend(current.cloned());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn row(
        asset: &str,
        port: u16,
        transport: &str,
        product: &str,
        version: &str,
        observed_at: u64,
    ) -> Value {
        json!({"asset": asset, "port":port, "transport":transport, "product":product, "version":version, "observed_at":observed_at})
    }
    fn input(case_id: &str, rows: Vec<Value>) -> String {
        json!({"schema":1,"case_id":case_id,"observations":rows}).to_string()
    }

    #[test]
    fn import_is_latest_only_and_order_independent() {
        let rows = vec![
            row("B", 443, "tcp", "Example-Server", "2.0", 20),
            row("A", 443, "udp", "Other", "1", 15),
            row("B", 443, "tcp", "Example-Server", "1.0", 10),
            row("A", 53, "udp", "DNS", "2", 7),
            row("B", 443, "tcp", "Example-Server", "2.0", 20),
            row("A", 443, "tcp", "Example-Server", "1", 20),
        ];
        let got = parse(&input("Demo", rows.clone())).unwrap();
        let reversed = parse(&input("Demo", rows.into_iter().rev().collect())).unwrap();
        assert_eq!(got, reversed);
        assert_eq!(got.records.len(), 4);
        assert_eq!(service_key(&got.records[0]), ("A", 53, "udp"));
        assert_eq!(service_key(&got.records[1]), ("A", 443, "tcp"));
        assert_eq!(service_key(&got.records[2]), ("A", 443, "udp"));
        assert_eq!(got.records[3].version, "2.0");
        assert_eq!(got.records[3].observed_at, 20);
        assert_eq!(
            summarize(&got),
            AssetSummary {
                schema: 1,
                case_id: "Demo".into(),
                assets: 2,
                services: 4,
                ports: 2,
                transports: 2
            }
        );
    }

    #[test]
    fn same_timestamp_conflict_is_detected_even_in_superseded_history() {
        let rows = vec![
            row("A", 443, "tcp", "App", "3", 30),
            row("A", 443, "tcp", "App", "1", 10),
            row("A", 443, "tcp", "App", "2", 10),
        ];
        for rows in [rows.clone(), rows.into_iter().rev().collect()] {
            assert_eq!(
                parse(&input("Demo", rows)),
                Err("conflicting asset observations at the same timestamp")
            );
        }
    }

    #[test]
    fn strict_schema_and_tokens_reject_unexpected_inputs() {
        let good = input("Demo", vec![row("A", 443, "tcp", "App", "1.0", 0)]);
        assert!(parse(&good).is_ok());
        for invalid in [
            good.replace("\"schema\":1", "\"schema\":2"),
            good.replace("\"schema\":1", "\"schema\":1,\"schema\":1"),
            good.replace(
                "\"schema\":1",
                "\"schema\":1,\"secret\":\"sample_sensitive_marker\"",
            ),
            good.replace("\"port\":443", "\"port\":443,\"port\":443"),
            good.replace(
                "\"port\":443",
                "\"port\":443,\"raw_banner\":\"sample_sensitive_marker\"",
            ),
            good.replace("\"port\":443", "\"port\":0"),
            good.replace("\"port\":443", "\"port\":65536"),
            good.replace("\"port\":443", "\"port\":true"),
            good.replace("\"port\":443", "\"port\":\"443\""),
            good.replace("\"observed_at\":0", "\"observed_at\":-1"),
            good.replace("\"observed_at\":0", "\"observed_at\":253402300800"),
            good.replace("\"transport\":\"tcp\"", "\"transport\":\"TCP\""),
            good.replace(
                "\"asset\":\"A\"",
                "\"asset\":\"https://sample_sensitive_marker.test\"",
            ),
            good.replace(
                "\"product\":\"App\"",
                "\"product\":\"sample_sensitive_marker token\"",
            ),
            good.replace("\"version\":\"1.0\"", "\"version\":\"user:password\""),
            good.replace("\"case_id\":\"Demo\"", "\"case_id\":\"../invalid\""),
            "[1,\"Demo\",[]]".into(),
            r#"{"schema":1,"case_id":"Demo","observations":[["A",443,"tcp","App","1.0",0]]}"#
                .into(),
            r#"{"schema":1,"case_id":"Demo","observations":[{"asset":"A"}]}"#.into(),
            format!("{good}{good}"),
        ] {
            let err = parse(&invalid).unwrap_err();
            assert!(!err.contains("sample_sensitive_marker") && !err.contains("user:password"));
        }
        assert!(
            parse(&input(
                "Demo",
                vec![row(&"a".repeat(65), 1, "tcp", "App", "1", 0)]
            ))
            .is_err()
        );
        assert!(
            parse(&input(
                "Demo",
                vec![row("A", 1, "tcp", &"a".repeat(97), "1", 0)]
            ))
            .is_err()
        );
        assert!(
            parse(&input(
                "Demo",
                vec![row("A", 1, "tcp", "App", &"1".repeat(65), 0)]
            ))
            .is_err()
        );
        assert!(
            parse(&input(
                "Demo",
                vec![row(
                    &"a".repeat(64),
                    65535,
                    "udp",
                    &"a".repeat(96),
                    &"1".repeat(64),
                    MAX_EPOCH_SECONDS
                )]
            ))
            .is_ok()
        );
    }

    #[test]
    fn both_outer_bytes_and_observation_count_are_bounded() {
        let item = row("A", 1, "tcp", "A", "1", 0);
        let max = input("Demo", vec![item.clone(); MAX_OBSERVATIONS]);
        assert!(max.len() <= MAX_INVENTORY_BYTES);
        assert_eq!(parse(&max).unwrap().records.len(), 1);
        let over = input("Demo", vec![item; MAX_OBSERVATIONS + 1]);
        assert!(over.len() <= MAX_INVENTORY_BYTES);
        assert!(parse(&over).is_err());
        let empty = input("Demo", vec![]);
        let max_bytes = format!("{empty}{}", " ".repeat(MAX_INVENTORY_BYTES - empty.len()));
        assert!(parse(&max_bytes).is_ok());
        assert!(parse(&(max_bytes + " ")).is_err());
    }

    #[test]
    fn filters_are_conjunctive_literal_and_strictly_newer() {
        let inv = parse(&input(
            "Demo",
            vec![
                row("A", 443, "tcp", "Example-Server", "1", 7),
                row("A", 443, "udp", "Example-Server", "2", 8),
                row("B", 443, "tcp", "EXAMPLE-server", "3", 9),
            ],
        ))
        .unwrap();
        assert_eq!(search(&inv, &Filter::default()).unwrap().len(), 3);
        let filter = Filter {
            port: Some(443),
            transport: Some("tcp".into()),
            product: Some("aMpLe-S".into()),
            asset: Some("B".into()),
            observed_after: Some(8),
        };
        assert_eq!(search(&inv, &filter).unwrap()[0].asset, "B");
        assert!(
            search(
                &inv,
                &Filter {
                    observed_after: Some(9),
                    ..filter.clone()
                }
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            search(
                &inv,
                &Filter {
                    asset: Some("b".into()),
                    ..filter.clone()
                }
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            search(
                &inv,
                &Filter {
                    product: Some("NoMatch".into()),
                    ..filter.clone()
                }
            )
            .unwrap()
            .is_empty()
        );
        for filter in [
            Filter {
                port: Some(0),
                ..Filter::default()
            },
            Filter {
                transport: Some("http".into()),
                ..Filter::default()
            },
            Filter {
                asset: Some("../path".into()),
                ..Filter::default()
            },
            Filter {
                product: Some("".into()),
                ..Filter::default()
            },
            Filter {
                observed_after: Some(MAX_EPOCH_SECONDS + 1),
                ..Filter::default()
            },
        ] {
            assert_eq!(search(&inv, &filter), Err("invalid asset search filter"));
        }
    }

    #[test]
    fn comparison_preserves_evidence_and_does_not_infer_disappearance() {
        let before = parse(&input(
            "Demo",
            vec![
                row("A", 443, "tcp", "App", "1", 10),
                row("A", 443, "udp", "App", "1", 15),
                row("B", 53, "udp", "DNS", "1", 20),
            ],
        ))
        .unwrap();
        let after = parse(&input(
            "Demo",
            vec![
                row("A", 443, "tcp", "App", "2", 30),
                row("A", 443, "udp", "App", "1", 40),
                row("C", 53, "udp", "DNS", "2", 50),
            ],
        ))
        .unwrap();
        let diff = compare(&before, &after).unwrap();
        assert_eq!(diff.added[0].asset, "C");
        assert_eq!(diff.not_observed[0].asset, "B");
        assert_eq!(diff.changed[0].before.version, "1");
        assert_eq!(diff.changed[0].after.version, "2");
        assert_eq!(diff.changed[0].before.observed_at, 10);
        assert_eq!(diff.changed[0].after.observed_at, 30);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(compare(&before, &before).unwrap().unchanged, 3);
        let wrong_case = parse(&input("Else", vec![])).unwrap();
        assert!(compare(&before, &wrong_case).is_err());
        let mut malformed = before.clone();
        malformed.records.reverse();
        assert!(compare(&before, &malformed).is_err());
        assert!(search(&malformed, &Filter::default()).is_err());
    }
}
