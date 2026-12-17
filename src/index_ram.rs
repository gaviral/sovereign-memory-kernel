//! High-level RamEngine loader and privacy-filtered substring scan helpers.

pub use crate::embed::EmbedMode;
pub use crate::index::{
    enrich_hits_with_exchange_frames, format_packed_lens, framed_context_assembly, pack_context,
    purge_chunks_for_doc, purge_orphan_chunks, should_skip_chunk_refresh,
    AssembledExchangeFrame, ChunkRefreshDecision, FramedContextAssemblyResult, PackLens, RamDoc,
    RamEngine, RamFastIndex, SearchHit, SearchOutcome,
};
use serde::Serialize;
use std::path::Path;

pub const DEFAULT_RAM_FTS_LIMIT: usize = 100;

#[derive(Debug, Clone, Serialize)]
pub struct RamLoadResult {
    pub doc_count: usize,
    pub vec_dim: usize,
    pub vec_model: String,
    pub load_ms: f64,
    pub has_privacy_col: bool,
    pub zone0_count: usize,
    pub zone1_count: usize,
    pub zone2_count: usize,
}

/// Fail-closed privacy classifier: empty/whitespace legacy defaults to "Zone0",
/// "zone1"/"internal" maps to "Zone1", everything else fails closed to "Zone2".
pub fn classify_privacy_zone(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "zone0" | "public" => "Zone0",
        "zone1" | "internal" => "Zone1",
        _ => "Zone2",
    }
}

pub fn is_doc_searchable(doc: &RamDoc) -> bool {
    if doc.stage == crate::vault::Stage::Superseded {
        return false;
    }
    if !matches!(classify_privacy_zone(&doc.privacy_class), "Zone0" | "Zone1") {
        return false;
    }
    let has_unsearchable_tag = doc.tags.iter().any(|t| {
        matches!(
            t.trim().trim_start_matches('#').to_ascii_lowercase().as_str(),
            "unsearchable" | "nosearch" | "no-search" | "searchable:false"
        )
    });
    if has_unsearchable_tag {
        return false;
    }
    !crate::safety::scan_privacy(&doc.title).hard_blocked
        && !crate::safety::scan_privacy(&doc.body_text).hard_blocked
}

pub fn ram_load_with_stats(root: &Path) -> Result<(RamEngine, RamLoadResult), String> {
    let engine = RamEngine::load(root)?;
    let db_path = crate::index::index_db_path(root);
    let has_privacy_col = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map(|conn| conn.prepare("SELECT privacy_class FROM docs LIMIT 0").is_ok())
    .unwrap_or(false);

    let (mut z0, mut z1, mut z2) = (0usize, 0usize, 0usize);
    for doc in &engine.docs {
        match classify_privacy_zone(&doc.privacy_class) {
            "Zone0" => z0 += 1,
            "Zone1" => z1 += 1,
            _ => z2 += 1,
        }
    }
    let result = RamLoadResult {
        doc_count: engine.docs.len(),
        vec_dim: engine.vec_dim,
        vec_model: engine.vec_model.clone(),
        load_ms: engine.load_ms,
        has_privacy_col,
        zone0_count: z0,
        zone1_count: z1,
        zone2_count: z2,
    };
    Ok((engine, result))
}

#[derive(Debug, Clone, Serialize)]
pub struct RamFtsResult {
    pub hits: Vec<RamFtsHit>,
    pub total_scanned: usize,
    pub excluded_private: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RamFtsHit {
    pub doc_id: String,
    pub title: String,
    pub privacy_class: String,
    pub score: f64,
}

pub fn ram_fts_privacy_filtered(engine: &RamEngine, query: &str) -> RamFtsResult {
    ram_fts_privacy_filtered_limited(engine, query, DEFAULT_RAM_FTS_LIMIT)
}

pub fn ram_fts_privacy_filtered_limited(
    engine: &RamEngine,
    query: &str,
    limit: usize,
) -> RamFtsResult {
    let trimmed = query.trim();
    if trimmed.is_empty() || limit == 0 {
        return RamFtsResult {
            total_scanned: engine.docs.len(),
            excluded_private: 0,
            hits: Vec::new(),
        };
    }
    let lower_query = trimmed.to_lowercase();
    let mut hits = Vec::new();
    let mut excluded = 0usize;
    for doc in &engine.docs {
        let title_match = doc.title_lower.contains(&lower_query);
        let matched = title_match || doc.body_lower.contains(&lower_query);
        let pc = classify_privacy_zone(&doc.privacy_class);
        if pc != "Zone0" && pc != "Zone1" {
            if matched {
                excluded += 1;
            }
            continue;
        }
        if !is_doc_searchable(doc) {
            continue;
        }
        if matched {
            hits.push(RamFtsHit {
                doc_id: doc.doc_id.clone(),
                title: doc.title.clone(),
                privacy_class: pc.to_string(),
                score: if title_match { 2.0 } else { 1.0 },
            });
        }
    }
    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    hits.truncate(limit);
    RamFtsResult {
        total_scanned: engine.docs.len(),
        excluded_private: excluded,
        hits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn ram_fts_fail_closed_filtering() {
        let dir = std::env::temp_dir().join(format!("smk_ram_fts_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("notes")).unwrap();
        fs::write(
            dir.join("notes/a.md"),
            "---\nid: d1\ntitle: Kernel Alpha\nprivacy_class: Zone0\n---\nalpha body\n",
        )
        .unwrap();
        fs::write(
            dir.join("notes/b.md"),
            "---\nid: d2\ntitle: Secret Alpha\nprivacy_class: Zone2\n---\nalpha secret\n",
        )
        .unwrap();
        crate::index::reindex_vault(&dir, EmbedMode::Hash, "hash").unwrap();
        let (eng, stats) = ram_load_with_stats(&dir).unwrap();
        assert_eq!(stats.zone0_count, 1);
        assert_eq!(stats.zone2_count, 1);
        let res = ram_fts_privacy_filtered(&eng, "alpha");
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.excluded_private, 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
