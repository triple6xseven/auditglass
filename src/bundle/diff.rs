//! Structural comparison of two validated, explicitly associated local
//! evidence bundles. The normalized result digest is supplied metadata;
//! neither equality nor absence establishes the state of a real application.

use super::{Bundle, MapSnapshot, Slot, validate};
use serde::Serialize;
use std::cmp::Ordering;

const LIMITATION: &str = "This compares supplied normalized reports and result digests only. Added or removed evidence describes availability, not discoveries, remediation or runtime changes. Unchanged does not establish source identity, complete coverage, authenticity or safety. A different slot kind, format, route association or map entry is not comparable.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Unchanged,
    Changed,
    Added,
    Removed,
    NotComparable,
}

impl Change {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Changed => "changed",
            Self::Added => "added",
            Self::Removed => "removed",
            Self::NotComparable => "not_comparable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MapDiff {
    pub change: Change,
    pub before: Option<MapSnapshot>,
    pub after: Option<MapSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SlotDiff {
    pub id: String,
    pub change: Change,
    pub before: Option<Slot>,
    pub after: Option<Slot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BundleDiff {
    pub schema: u32,
    pub case_id: String,
    pub map: MapDiff,
    /// Sorted union of explicitly supplied slot IDs.
    pub slots: Vec<SlotDiff>,
    /// Counts are slot comparisons only. Map presence/change is separate,
    /// and observation totals remain in each normalized before/after summary.
    pub unchanged: usize,
    pub changed: usize,
    pub added: usize,
    pub removed: usize,
    pub not_comparable: usize,
    pub limitation: &'static str,
}

fn map_diff(before: Option<&MapSnapshot>, after: Option<&MapSnapshot>) -> MapDiff {
    let change = match (before, after) {
        (None, None) => Change::Unchanged,
        (None, Some(_)) => Change::Added,
        (Some(_), None) => Change::Removed,
        (Some(b), Some(a)) if b.summary.entry != a.summary.entry => Change::NotComparable,
        (Some(b), Some(a)) if b == a => Change::Unchanged,
        (Some(_), Some(_)) => Change::Changed,
    };
    MapDiff {
        change,
        before: before.cloned(),
        after: after.cloned(),
    }
}

fn slot_diff(id: &str, before: Option<&Slot>, after: Option<&Slot>) -> SlotDiff {
    let change = match (before, after) {
        (Some(b), Some(a))
            if b.kind != a.kind || b.summary.format != a.summary.format || b.route != a.route =>
        {
            Change::NotComparable
        }
        (Some(b), Some(a)) if b == a => Change::Unchanged,
        (Some(_), Some(_)) => Change::Changed,
        (None, Some(_)) => Change::Added,
        (Some(_), None) => Change::Removed,
        // The merge never emits an absent ID, but two absent observations
        // would not authorize any assertion about the underlying application.
        (None, None) => Change::Unchanged,
    };
    SlotDiff {
        id: id.into(),
        change,
        before: before.cloned(),
        after: after.cloned(),
    }
}

/// Compare two validated bundles for exactly the same case ID. The stable
/// slot label is an operator association, not evidence that the underlying
/// artifact is the same. Compare in one linear merge of the canonical slot
/// order. Declared format/route/kind changes are always incomparable, even
/// when the supplied result digest happens to match.
pub fn compare(before: &Bundle, after: &Bundle) -> Result<BundleDiff, &'static str> {
    validate(before)?;
    validate(after)?;
    if before.case_id != after.case_id {
        return Err("bundle case IDs differ");
    }
    let mut result = BundleDiff {
        schema: 1,
        case_id: before.case_id.clone(),
        map: map_diff(before.map.as_ref(), after.map.as_ref()),
        slots: Vec::with_capacity(before.slots.len() + after.slots.len()),
        unchanged: 0,
        changed: 0,
        added: 0,
        removed: 0,
        not_comparable: 0,
        limitation: LIMITATION,
    };
    let (mut i, mut j) = (0, 0);
    loop {
        let diff = match (before.slots.get(i), after.slots.get(j)) {
            (None, None) => break,
            (Some(b), None) => {
                i += 1;
                slot_diff(&b.id, Some(b), None)
            }
            (None, Some(a)) => {
                j += 1;
                slot_diff(&a.id, None, Some(a))
            }
            (Some(b), Some(a)) => match b.id.cmp(&a.id) {
                Ordering::Less => {
                    i += 1;
                    slot_diff(&b.id, Some(b), None)
                }
                Ordering::Greater => {
                    j += 1;
                    slot_diff(&a.id, None, Some(a))
                }
                Ordering::Equal => {
                    i += 1;
                    j += 1;
                    slot_diff(&b.id, Some(b), Some(a))
                }
            },
        };
        match diff.change {
            Change::Unchanged => result.unchanged += 1,
            Change::Changed => result.changed += 1,
            Change::Added => result.added += 1,
            Change::Removed => result.removed += 1,
            Change::NotComparable => result.not_comparable += 1,
        }
        result.slots.push(diff);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::super::{Kind, MapSummary, RouteSummary, config_summary, digest, source_summary};
    use super::*;
    use crate::{config, source_review};

    fn source_slot(
        id: &str,
        language: source_review::Language,
        text: &str,
        route: Option<&str>,
    ) -> Slot {
        let value = serde_json::to_value(source_review::review(language, text).unwrap()).unwrap();
        Slot {
            id: id.into(),
            kind: Kind::Source,
            route: route.map(str::to_owned),
            result_sha256: digest(&value).unwrap(),
            summary: source_summary::parse(&value).unwrap(),
        }
    }

    fn config_slot(id: &str) -> Slot {
        let result =
            config::parse(config::Format::Dockerfile, "FROM scratch\nUSER 1000\n").unwrap();
        let value = serde_json::to_value(result).unwrap();
        Slot {
            id: id.into(),
            kind: Kind::Config,
            route: None,
            result_sha256: digest(&value).unwrap(),
            summary: config_summary::parse(&value).unwrap(),
        }
    }

    fn map(entry: &str) -> MapSnapshot {
        // Two independent parsed export labels and no links; the selected
        // entry is reachable, not the unrelated disconnected route.
        MapSnapshot {
            result_sha256: "a".repeat(64),
            summary: MapSummary {
                entry: entry.into(),
                routes: ["/", "/alt"]
                    .into_iter()
                    .map(|route| RouteSummary {
                        route: route.into(),
                        state: "parsed".into(),
                        incoming: 0,
                        reachable: route == entry,
                        links_truncated: false,
                        base_unsupported: false,
                    })
                    .collect(),
                missing_exports: 0,
                edges: 0,
                parsed: 2,
                reachable_exports: 1,
                cancelled: false,
                all_observed_routes_supplied: true,
            },
        }
    }

    fn bundle(map: Option<MapSnapshot>, mut slots: Vec<Slot>) -> Bundle {
        slots.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Bundle {
            schema: 1,
            case_id: "case-1".into(),
            map,
            slots,
        }
    }

    const PY: source_review::Language = source_review::Language::Python;
    const JS: source_review::Language = source_review::Language::JavaScript;

    #[test]
    fn merge_counts_states_and_preserves_before_after_evidence() {
        let unchanged = source_slot("b-same", PY, "db.execute('sample')\n", None);
        let differing = source_slot("d-changed", PY, "db.execute('sample')\n", None);
        let removed = config_slot("a-removed");
        let before = bundle(
            None,
            vec![differing.clone(), unchanged.clone(), removed.clone()],
        );
        let changed = source_slot("d-changed", PY, "db.execute(query)\n", None);
        let added = source_slot("c-added", JS, "db.query('sample');", None);
        let after = bundle(
            None,
            vec![changed.clone(), unchanged.clone(), added.clone()],
        );
        let diff = compare(&before, &after).unwrap();
        assert_eq!(
            (
                diff.unchanged,
                diff.changed,
                diff.added,
                diff.removed,
                diff.not_comparable
            ),
            (1, 1, 1, 1, 0)
        );
        assert_eq!(diff.map.change, Change::Unchanged);
        assert_eq!(diff.map.before, None);
        assert_eq!(diff.map.after, None);
        assert_eq!(
            diff.slots
                .iter()
                .map(|d| (d.id.as_str(), d.change))
                .collect::<Vec<_>>(),
            [
                ("a-removed", Change::Removed),
                ("b-same", Change::Unchanged),
                ("c-added", Change::Added),
                ("d-changed", Change::Changed),
            ]
        );
        assert_eq!(diff.slots[0].before, Some(removed));
        assert_eq!(diff.slots[0].after, None);
        assert_eq!(diff.slots[2].before, None);
        assert_eq!(diff.slots[2].after, Some(added));
        assert_eq!(diff.slots[3].before, Some(differing));
        assert_eq!(diff.slots[3].after, Some(changed));
        assert!(diff.limitation.contains("remediation"));
        assert_eq!(
            serde_json::to_vec(&diff).unwrap(),
            serde_json::to_vec(&compare(&before, &after).unwrap()).unwrap()
        );
    }

    #[test]
    fn change_in_kind_format_or_route_is_incomparable_even_with_equal_digest() {
        let mut format_after = source_slot("format", JS, "db.query('sample');", None);
        let format_before = source_slot("format", PY, "db.execute('sample')\n", None);
        format_after
            .result_sha256
            .clone_from(&format_before.result_sha256);
        let kind_before = source_slot("kind", PY, "db.execute('sample')\n", None);
        let mut kind_after = config_slot("kind");
        kind_after
            .result_sha256
            .clone_from(&kind_before.result_sha256);
        let route_before = source_slot("route", PY, "db.execute('sample')\n", Some("/"));
        let route_after = source_slot("route", PY, "db.execute('sample')\n", Some("/alt"));
        assert_eq!(route_before.result_sha256, route_after.result_sha256);
        let before = bundle(
            Some(map("/")),
            vec![kind_before, format_before, route_before],
        );
        let after = bundle(Some(map("/")), vec![kind_after, format_after, route_after]);
        let diff = compare(&before, &after).unwrap();
        assert_eq!(diff.not_comparable, 3);
        assert_eq!(diff.changed, 0);
        assert!(
            diff.slots
                .iter()
                .all(|slot| slot.change == Change::NotComparable
                    && slot.before.is_some()
                    && slot.after.is_some())
        );
    }

    #[test]
    fn compares_map_presence_entry_digest_and_summary_separately() {
        let slot = config_slot("s");
        let absent = bundle(None, vec![slot.clone()]);
        let before = bundle(Some(map("/")), vec![slot.clone()]);
        assert_eq!(compare(&absent, &before).unwrap().map.change, Change::Added);
        assert_eq!(
            compare(&before, &absent).unwrap().map.change,
            Change::Removed
        );
        assert_eq!(
            compare(&before, &before).unwrap().map.change,
            Change::Unchanged
        );
        let other_entry = bundle(Some(map("/alt")), vec![slot]);
        assert_eq!(
            compare(&before, &other_entry).unwrap().map.change,
            Change::NotComparable
        );
        let mut other_digest = before.clone();
        other_digest.map.as_mut().unwrap().result_sha256 = "b".repeat(64);
        let diff = compare(&before, &other_digest).unwrap();
        assert_eq!(diff.map.change, Change::Changed);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.changed, 0);
        let mut other_summary = before.clone();
        let summary = &mut other_summary.map.as_mut().unwrap().summary;
        summary.routes[1].base_unsupported = true;
        summary.all_observed_routes_supplied = false;
        assert_eq!(
            compare(&before, &other_summary).unwrap().map.change,
            Change::Changed
        );
        assert_eq!(
            compare(
                &bundle(Some(map("/")), vec![]),
                &bundle(Some(map("/")), vec![])
            )
            .unwrap()
            .slots
            .len(),
            0
        );
    }

    #[test]
    fn same_association_changed_summary_or_digest_is_changed_not_unchanged() {
        let stable = source_slot("s", PY, "db.execute('sample')\n", None);
        let before = bundle(None, vec![stable.clone()]);
        let mut changed_summary = source_slot("s", PY, "db.execute(query)\n", None);
        changed_summary
            .result_sha256
            .clone_from(&stable.result_sha256);
        assert_eq!(
            compare(&before, &bundle(None, vec![changed_summary]))
                .unwrap()
                .slots[0]
                .change,
            Change::Changed
        );
        let mut changed_digest = stable;
        changed_digest.result_sha256 = "b".repeat(64);
        assert_eq!(
            compare(&before, &bundle(None, vec![changed_digest]))
                .unwrap()
                .slots[0]
                .change,
            Change::Changed
        );
    }

    #[test]
    fn validates_publicly_constructed_values_and_case_id_before_comparison() {
        let valid = bundle(None, vec![config_slot("a"), config_slot("b")]);
        let mut wrong_case = valid.clone();
        wrong_case.case_id = "case-2".into();
        assert_eq!(compare(&valid, &wrong_case), Err("bundle case IDs differ"));
        let mut unsorted = valid.clone();
        unsorted.slots.swap(0, 1);
        assert!(compare(&unsorted, &valid).is_err());
        let mut duplicate = valid.clone();
        duplicate.slots[1].id = "a".into();
        assert!(compare(&valid, &duplicate).is_err());
        let mut invalid_digest = valid.clone();
        invalid_digest.slots[0].result_sha256 = "PRIVATE_MARKER".into();
        let error = compare(&valid, &invalid_digest).unwrap_err();
        assert!(!error.contains("PRIVATE_MARKER"));
        let mut invalid_route = valid.clone();
        invalid_route.slots[0].route = Some("/missing".into());
        assert!(compare(&valid, &invalid_route).is_err());
    }

    #[test]
    fn change_names_are_exact_wire_values() {
        for change in [
            Change::Unchanged,
            Change::Changed,
            Change::Added,
            Change::Removed,
            Change::NotComparable,
        ] {
            assert_eq!(
                serde_json::to_value(change).unwrap().as_str(),
                Some(change.name())
            );
        }
    }
}
