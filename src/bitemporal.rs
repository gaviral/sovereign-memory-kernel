//! Bi-temporal decision edge versioning and point-in-time query helpers.

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct BitemporalDecision {
    pub id: String,
    pub decision: String,
    pub valid_from: u64,
    pub valid_to: Option<u64>,
    pub created_at: u64,
    pub superseded_by: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct BitemporalQueryResult {
    pub query_time: u64,
    pub active: Vec<BitemporalDecision>,
    pub superseded: Vec<BitemporalDecision>,
}

/// Supersede a decision: end-dates the prior edge and appends the replacement.
pub fn bitemporal_decision_supersede(
    ledger: &mut Vec<BitemporalDecision>,
    old_id: &str,
    new_decision: BitemporalDecision,
    at_time: u64,
) -> Result<(), String> {
    let old = ledger
        .iter_mut()
        .find(|d| d.id == old_id && d.valid_to.is_none());
    match old {
        Some(d) => {
            d.valid_to = Some(at_time);
            d.superseded_by = Some(new_decision.id.clone());
        }
        None => return Err(format!("no active decision with id '{old_id}'")),
    }
    ledger.push(new_decision);
    Ok(())
}

/// Query decisions active at a point in time.
pub fn bitemporal_decision_query(
    ledger: &[BitemporalDecision],
    at_time: u64,
) -> BitemporalQueryResult {
    let mut active = Vec::new();
    let mut superseded = Vec::new();
    for d in ledger {
        let in_range = d.valid_from <= at_time && d.valid_to.map_or(true, |vt| vt > at_time);
        if in_range && d.superseded_by.is_none() {
            active.push(d.clone());
        } else {
            superseded.push(d.clone());
        }
    }
    BitemporalQueryResult {
        query_time: at_time,
        active,
        superseded,
    }
}

#[derive(Clone, Debug, serde::Serialize, PartialEq)]
pub struct ValidTimeRange {
    pub start_ms: i64,
    pub end_ms: i64,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct BitemporalMergeResult {
    pub ranges: Vec<ValidTimeRange>,
    pub input_count: usize,
    pub merged_count: usize,
}

/// Merge overlapping valid-time ranges into disjoint ranges sorted by start time.
pub fn bitemporal_merge_ranges(ranges: &[ValidTimeRange]) -> BitemporalMergeResult {
    let input_count = ranges.len();
    if input_count == 0 {
        return BitemporalMergeResult {
            ranges: vec![],
            input_count: 0,
            merged_count: 0,
        };
    }

    let mut sorted: Vec<ValidTimeRange> = ranges.to_vec();
    sorted.sort_by_key(|r| (r.start_ms, r.end_ms));

    let mut merged: Vec<ValidTimeRange> = vec![sorted[0].clone()];
    for r in &sorted[1..] {
        let last = merged.last_mut().unwrap();
        if r.start_ms <= last.end_ms {
            last.end_ms = last.end_ms.max(r.end_ms);
        } else {
            merged.push(r.clone());
        }
    }

    let merged_count = merged.len();
    BitemporalMergeResult {
        ranges: merged,
        input_count,
        merged_count,
    }
}

#[cfg(test)]
mod bitemporal_tests {
    use super::*;

    fn mk(id: &str, decision: &str, vf: u64, ca: u64) -> BitemporalDecision {
        BitemporalDecision {
            id: id.into(),
            decision: decision.into(),
            valid_from: vf,
            valid_to: None,
            created_at: ca,
            superseded_by: None,
        }
    }

    #[test]
    fn supersede_and_point_in_time_query() {
        let mut ledger = vec![mk("d1", "approve", 10, 10)];
        let d2 = mk("d2", "revise", 20, 20);
        bitemporal_decision_supersede(&mut ledger, "d1", d2, 20).unwrap();
        assert_eq!(ledger[0].valid_to, Some(20));
        let r_after = bitemporal_decision_query(&ledger, 25);
        assert_eq!(r_after.active.len(), 1);
        assert_eq!(r_after.active[0].id, "d2");
    }

    #[test]
    fn merge_overlapping_ranges() {
        let vr = |s, e| ValidTimeRange {
            start_ms: s,
            end_ms: e,
        };
        let r = bitemporal_merge_ranges(&[vr(300, 400), vr(100, 250), vr(200, 320)]);
        assert_eq!(r.merged_count, 1);
        assert_eq!(r.ranges[0], vr(100, 400));
    }
}
