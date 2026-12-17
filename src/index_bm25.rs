//! Pure BM25 term-frequency saturation and inverse-document-frequency helpers.

/// BM25 TF saturation: `tf * (k1 + 1) / (tf + k1 * (1 - b + b * dl / avgdl))`
pub fn bm25_tf_saturation(tf: f64, dl: f64, avgdl: f64, k1: f64, b: f64) -> f64 {
    if avgdl <= 0.0 || dl < 0.0 || tf <= 0.0 {
        return 0.0;
    }
    let norm = 1.0 - b + b * (dl / avgdl);
    tf * (k1 + 1.0) / (tf + k1 * norm)
}

/// BM25 IDF: `ln((N - df + 0.5) / (df + 0.5) + 1)`
pub fn bm25_idf(n: f64, df: f64) -> f64 {
    if n <= 0.0 || df < 0.0 {
        return 0.0;
    }
    ((n - df + 0.5) / (df + 0.5) + 1.0).ln()
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Bm25ScoreResult {
    pub score: f64,
    pub tf_component: f64,
    pub idf_component: f64,
}

pub fn bm25_score(
    tf: f64,
    dl: f64,
    avgdl: f64,
    n: f64,
    df: f64,
    k1: f64,
    b: f64,
) -> Bm25ScoreResult {
    let tf_component = bm25_tf_saturation(tf, dl, avgdl, k1, b);
    let idf_component = bm25_idf(n, df);
    Bm25ScoreResult {
        score: tf_component * idf_component,
        tf_component,
        idf_component,
    }
}

#[cfg(test)]
mod bm25_saturation_tests {
    use super::*;

    #[test]
    fn bm25_basic_and_rare_idf() {
        let s = bm25_tf_saturation(3.0, 100.0, 100.0, 1.2, 0.75);
        assert!(s > 0.0 && s < 4.0);
        assert_eq!(bm25_tf_saturation(0.0, 100.0, 100.0, 1.2, 0.75), 0.0);
        assert!(bm25_idf(10000.0, 5.0) > bm25_idf(10000.0, 5000.0));
        let r = bm25_score(2.0, 50.0, 80.0, 1000.0, 10.0, 1.2, 0.75);
        assert!((r.score - r.tf_component * r.idf_component).abs() < 1e-10);
    }
}
