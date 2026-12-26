//! Offline, bounded import of operator-supplied third-party report metadata.
//! The source report is not retained and a source severity is not a verified
//! finding or evidence that a target is exploitable.
use serde::{
    Serialize,
    de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, fmt};

mod cyclonedx;
mod sarif;
mod trivy;
mod zap;

pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_NODES: usize = 500_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    CycloneDx,
    Trivy,
    Sarif,
    Zap,
}
impl Format {
    pub const ALL: [Self; 4] = [Self::CycloneDx, Self::Trivy, Self::Sarif, Self::Zap];
    pub const fn name(self) -> &'static str {
        match self {
            Self::CycloneDx => "cyclonedx",
            Self::Trivy => "trivy",
            Self::Sarif => "sarif",
            Self::Zap => "zap",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub records: usize,
    pub info: usize,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
    pub unknown: usize,
    pub cves: BTreeSet<String>,
    pub components: usize,
    pub result_sections: usize,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Report {
    pub schema: u32,
    pub format: Format,
    pub summary: Summary,
}

// JSON object duplicate fields are rejected, rather than silently allowing a
// later severity or section to override earlier evidence. A node budget bounds
// the temporary generic tree even for dense small JSON values.
struct Strict<'a>(&'a mut usize);

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if *self.0 == 0 {
            return Err(D::Error::custom("report structure limit"));
        }
        *self.0 -= 1;
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON value")
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E: Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_none<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(Strict(self.0))? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(A::Error::custom("duplicate report key"));
            }
            let v = a.next_value_seed(Strict(self.0))?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

pub(crate) fn strict_value(input: &str, max_bytes: usize) -> Result<Value, &'static str> {
    if input.len() > max_bytes {
        return Err("report exceeds byte limit");
    }
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut budget = MAX_JSON_NODES;
    let mut de = serde_json::Deserializer::from_str(input);
    let value = Strict(&mut budget)
        .deserialize(&mut de)
        .map_err(|_| "invalid, duplicate or oversized JSON report")?;
    de.end().map_err(|_| "trailing JSON report content")?;
    Ok(value)
}

pub fn parse(format: Format, input: &str) -> Result<Report, &'static str> {
    let value = strict_value(input, MAX_IMPORT_BYTES)?;
    let summary = match format {
        Format::CycloneDx => cyclonedx::parse(&value),
        Format::Trivy => trivy::parse(&value),
        Format::Sarif => sarif::parse(&value),
        Format::Zap => zap::parse(&value),
    }?;
    if summary.records
        != summary.info
            + summary.low
            + summary.medium
            + summary.high
            + summary.critical
            + summary.unknown
    {
        return Err("inconsistent observation count");
    }
    Ok(Report {
        schema: 1,
        format,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicate_trailing_and_deep_json_before_dispatch() {
        for input in [
            r#"{"version":"2.1.0","version":"2.1.0","runs":[]}"#,
            r#"{"version":"2.1.0","runs":[]}{}"#,
        ] {
            assert!(parse(Format::Sarif, input).is_err());
        }
        let deep = format!("{}0{}", "[".repeat(130), "]".repeat(130));
        assert!(parse(Format::Sarif, &deep).is_err());
    }
    #[test]
    fn rejects_dense_node_limit_before_dispatch() {
        let dense = format!("[{}0]", "0,".repeat(MAX_JSON_NODES));
        assert!(parse(Format::Sarif, &dense).is_err());
    }
}
