//! Pure BM25 + vector RRF fusion scoring with deterministic tie-breaking by doc id.

use std::collections::BTreeMap;

#[derive(Clone, Debug, serde::Serialize)]
pub struct FusionHit {
    pub doc_id: String,
    pub bm25_rank: Option<usize>,
    pub vector_rank: Option<usize>,
    pub rrf_score: f64,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct FusionResult {
    pub hits: Vec<FusionHit>,
    pub bm25_only: usize,
    pub vector_only: usize,
    pub both: usize,
}

const RRF_K: f64 = 60.0;

pub fn rrf_fusion(bm25_ranked: &[String], vector_ranked: &[String]) -> FusionResult {
    let mut scores: BTreeMap<String, (Option<usize>, Option<usize>, f64)> = BTreeMap::new();

    for (rank, doc_id) in bm25_ranked.iter().enumerate() {
        let e = scores.entry(doc_id.clone()).or_insert((None, None, 0.0));
        e.0 = Some(rank);
        e.2 += 1.0 / (RRF_K + rank as f64 + 1.0);
    }
    for (rank, doc_id) in vector_ranked.iter().enumerate() {
        let e = scores.entry(doc_id.clone()).or_insert((None, None, 0.0));
        e.1 = Some(rank);
        e.2 += 1.0 / (RRF_K + rank as f64 + 1.0);
    }

    let mut hits: Vec<FusionHit> = scores
        .into_iter()
        .map(|(doc_id, (bm25_rank, vector_rank, rrf_score))| FusionHit {
            doc_id,
            bm25_rank,
            vector_rank,
            rrf_score,
        })
        .collect();

    hits.sort_by(|a, b| {
        b.rrf_score
            .partial_cmp(&a.rrf_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.doc_id.cmp(&b.doc_id))
    });

    let bm25_only = hits
        .iter()
        .filter(|h| h.bm25_rank.is_some() && h.vector_rank.is_none())
        .count();
    let vector_only = hits
        .iter()
        .filter(|h| h.bm25_rank.is_none() && h.vector_rank.is_some())
        .count();
    let both = hits
        .iter()
        .filter(|h| h.bm25_rank.is_some() && h.vector_rank.is_some())
        .count();

    FusionResult {
        hits,
        bm25_only,
        vector_only,
        both,
    }
}

#[cfg(test)]
mod index_fusion_tests {
    use super::*;

    #[test]
    fn index_fusion_both_boost_and_tiebreak() {
        let r = rrf_fusion(&["a".into(), "b".into()], &["b".into(), "c".into()]);
        assert_eq!(r.both, 1);
        assert_eq!(r.hits[0].doc_id, "b");

        let tie = rrf_fusion(&["a".into()], &["b".into()]);
        assert_eq!(tie.hits[0].doc_id, "a");
        assert_eq!(tie.hits[1].doc_id, "b");
    }
}
