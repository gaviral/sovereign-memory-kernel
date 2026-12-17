//! Disposable `index.sqlite` projection, contiguous int8 vector matrix, multi-index RAM engine,
//! hybrid FTS5 + int8 cosine + 1-hop graph + RRF k=60 + ACT-R search, and lens packer.

use crate::embed::{
    embed_texts, embed_texts_with_f32, quantization_max_error, tokenize, EmbedMode,
    DEFAULT_EMBED_DIM,
};
use crate::safety::{
    check_sqlite_version, now_unix_secs, reject_cloud_sync_path, scan_privacy, sha256_hex,
};
use crate::vault::{parse_markdown_doc, Stage, Trust, MAX_ZONE1_DEPTH};
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Instant, UNIX_EPOCH};

const FTS_STOPWORDS: [&str; 22] = [
    "the", "and", "for", "with", "that", "this", "from", "into", "are", "was", "were", "not",
    "but", "you", "your", "can", "how", "what", "why", "when", "where", "which",
];

pub const QUANT_ERROR_THRESHOLD: f32 = 0.02;
pub const EMBED_FINGERPRINT_MISMATCH: i32 = 90;
pub const DEFAULT_TITLE_BOOST: f64 = 2.0;

pub fn index_db_path(root: &Path) -> PathBuf {
    root.join(".kernel").join("index.sqlite")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackLens {
    TvVoice,
    DeskTree,
    MobileTriage,
    AgentPack,
}

pub const VALID_LENS_NAMES: &[&str] = &["tv_voice", "desk_tree", "mobile_triage", "agent_pack"];

impl PackLens {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tv_voice" => Ok(PackLens::TvVoice),
            "desk_tree" => Ok(PackLens::DeskTree),
            "mobile_triage" => Ok(PackLens::MobileTriage),
            "agent_pack" => Ok(PackLens::AgentPack),
            other => Err(format!(
                "unknown lens: {other} (valid: {})",
                VALID_LENS_NAMES.join(", ")
            )),
        }
    }
    pub fn rrf_k(&self) -> f64 {
        match self {
            Self::TvVoice => 40.0,
            Self::DeskTree | Self::AgentPack => 60.0,
            Self::MobileTriage => 30.0,
        }
    }
    pub fn rrf_weights(&self) -> (f64, f64) {
        match self {
            Self::TvVoice => (1.0, 0.8),
            Self::DeskTree | Self::AgentPack => (1.0, 1.0),
            Self::MobileTriage => (1.2, 0.6),
        }
    }
    pub fn preset_name(&self) -> &'static str {
        match self {
            Self::TvVoice => "tv_voice",
            Self::DeskTree => "desk_tree",
            Self::MobileTriage => "mobile_triage",
            Self::AgentPack => "agent_pack",
        }
    }
    pub fn max_hits(&self) -> usize {
        match self {
            Self::TvVoice => 5,
            Self::DeskTree => 20,
            Self::MobileTriage => 8,
            Self::AgentPack => 30,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ReindexReport {
    pub indexed_docs: usize,
    pub embedded_new: usize,
    pub embedded_cached: usize,
    pub embed_quarantined: usize,
    pub vec_dim: usize,
    pub model: String,
    pub privacy_blocked: usize,
    pub tags_stripped: usize,
    pub elapsed_ms: u128,
    pub skipped_checkpoint: usize,
    pub skipped_dataless: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skip_reasons: Vec<(String, String)>,
    pub orphan_vectors_pruned: usize,
    pub failed_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RamDoc {
    pub doc_id: String,
    pub rel_path: String,
    pub parent_dir: String,
    pub depth: usize,
    pub title: String,
    pub stage: Stage,
    pub trust: Trust,
    pub access_count: u64,
    pub last_access: i64,
    pub body_text: String,
    pub tags: Vec<String>,
    pub privacy_class: String,
    pub title_lower: String,
    pub body_lower: String,
    pub searchable: bool,
}

impl RamDoc {
    pub fn refresh_lower_cache(&mut self) {
        self.title_lower = self.title.to_lowercase();
        self.body_lower = self.body_text.to_lowercase();
    }

    pub fn refresh_searchable(&mut self) {
        self.searchable =
            self.stage != Stage::Superseded && is_searchable_privacy_class(&self.privacy_class);
    }
}

pub struct RamEngine {
    pub docs: Vec<RamDoc>,
    pub id_to_slot: HashMap<String, usize>,
    pub topic_tree: BTreeMap<String, Vec<usize>>,
    pub out_links: Vec<Vec<(usize, String)>>,
    pub in_links: Vec<Vec<(usize, String)>>,
    pub vec_dim: usize,
    pub vec_model: String,
    pub vec_matrix: Vec<i8>,
    pub vec_norms: Vec<f32>,
    pub vec_f32_fallback: HashMap<usize, Vec<f32>>,
    pub load_ms: f64,
    pub byte_budget: Option<usize>,
    pub spilled_slots: HashSet<usize>,
    pub(crate) fast_index_cache: Option<Arc<RamFastIndex>>,
}

#[derive(Clone, Debug)]
pub struct CachedDocSnippet {
    pub title: String,
    pub snippet: Option<String>,
    pub hard_blocked: bool,
}

#[derive(Clone, Debug)]
pub struct RamFastIndex {
    pub inverted: HashMap<String, Vec<(usize, u32)>>,
    pub doc_lens: Vec<u32>,
    pub avg_dl: f64,
    pub num_docs: usize,
    pub cached_snippets: Vec<CachedDocSnippet>,
}

struct FastIndexEntry {
    len: usize,
    first_doc_id: String,
    index: Arc<RamFastIndex>,
}

static FAST_INDEX_REGISTRY: OnceLock<RwLock<HashMap<usize, FastIndexEntry>>> = OnceLock::new();

fn fast_registry() -> &'static RwLock<HashMap<usize, FastIndexEntry>> {
    FAST_INDEX_REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

#[inline]
pub fn is_searchable_privacy_class(pc: &str) -> bool {
    let trimmed = pc.trim().as_bytes();
    if trimmed.is_empty() {
        return true;
    }
    trimmed.eq_ignore_ascii_case(b"zone0")
        || trimmed.eq_ignore_ascii_case(b"zone1")
        || trimmed.eq_ignore_ascii_case(b"public")
        || trimmed.eq_ignore_ascii_case(b"internal")
}

fn is_public_privacy_class_strict(pc: &str) -> bool {
    let t = pc.trim();
    t.eq_ignore_ascii_case("Zone0") || t.eq_ignore_ascii_case("public")
}

fn collapse_whitespace_200(text: &str) -> String {
    let mut out = String::with_capacity(200);
    let mut chars = 0usize;
    for word in text.split_whitespace() {
        if chars > 0 {
            if chars >= 200 {
                break;
            }
            out.push(' ');
            chars += 1;
        }
        for ch in word.chars() {
            if chars >= 200 {
                break;
            }
            out.push(ch);
            chars += 1;
        }
        if chars >= 200 {
            break;
        }
    }
    out
}

fn for_each_ram_token(text: &str, mut emit: impl FnMut(&str)) {
    let mut buf = String::with_capacity(32);
    if text.is_ascii() {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let mut i = 0;
        while i < len {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i - start >= 2 {
                buf.clear();
                buf.extend(bytes[start..i].iter().map(|b| b.to_ascii_lowercase() as char));
                emit(&buf);
            }
            while i < len && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
        }
    } else {
        let folded = unicode_fold_str(text);
        let mut char_count = 0usize;
        for ch in folded.chars() {
            if ch.is_alphanumeric() || ch == '_' {
                buf.push(ch);
                char_count += 1;
            } else if !buf.is_empty() {
                if char_count >= 2 {
                    emit(&buf);
                }
                buf.clear();
                char_count = 0;
            }
        }
        if char_count >= 2 {
            emit(&buf);
        }
    }
}

fn top_k_partial_sort(ranked: &mut Vec<(usize, f64)>, k: usize, docs: &[RamDoc]) {
    if ranked.len() <= k {
        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| docs[a.0].doc_id.cmp(&docs[b.0].doc_id))
        });
        return;
    }
    ranked.select_nth_unstable_by(k, |a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| docs[a.0].doc_id.cmp(&docs[b.0].doc_id))
    });
    ranked.truncate(k);
    ranked.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| docs[a.0].doc_id.cmp(&docs[b.0].doc_id))
    });
}

fn parse_fast_query(query: &str) -> (Vec<String>, Vec<String>) {
    let mut phrases = Vec::new();
    let mut remainder = String::new();
    let mut chars = query.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            let mut phrase = String::new();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                phrase.push(c);
            }
            let norm = unicode_fold_str(phrase.trim());
            if !norm.is_empty() {
                phrases.push(norm);
            }
        } else {
            remainder.push(ch);
        }
    }
    let mut all_tokens = Vec::new();
    for p in &phrases {
        for_each_ram_token(p, |t| all_tokens.push(t.to_string()));
    }
    for_each_ram_token(&remainder, |t| all_tokens.push(t.to_string()));
    let mut filtered: Vec<String> = all_tokens
        .iter()
        .filter(|t| !FTS_STOPWORDS.contains(&t.as_str()))
        .cloned()
        .collect();
    if filtered.is_empty() {
        filtered = all_tokens;
    }
    filtered.sort();
    filtered.dedup();
    (phrases, filtered)
}

impl RamFastIndex {
    pub fn empty() -> Self {
        Self {
            inverted: HashMap::new(),
            doc_lens: Vec::new(),
            avg_dl: 0.0,
            num_docs: 0,
            cached_snippets: Vec::new(),
        }
    }

    pub fn build(docs: &[RamDoc]) -> Self {
        let n = docs.len();
        if n == 0 {
            return Self::empty();
        }
        let mut inverted: HashMap<String, Vec<(usize, u32)>> = HashMap::new();
        let mut doc_lens = vec![0u32; n];
        let mut cached_snippets = Vec::with_capacity(n);
        let mut total_dl: u64 = 0;
        let mut num_docs: usize = 0;
        let mut tf_map: HashMap<String, u32> = HashMap::with_capacity(64);

        for (slot, doc) in docs.iter().enumerate() {
            let raw_snip = collapse_whitespace_200(&doc.body_text);
            let body_scan = scan_privacy(&raw_snip);
            let title_scan = scan_privacy(&doc.title);
            let hard_blocked = body_scan.hard_blocked || title_scan.hard_blocked;
            let snippet = if hard_blocked {
                None
            } else if doc.trust == Trust::U {
                Some(wrap_untrusted_quote(&body_scan.cleaned_text))
            } else {
                Some(body_scan.cleaned_text)
            };
            let clean_title = title_scan.cleaned_text;
            let eligible = doc.stage != Stage::Superseded
                && is_searchable_privacy_class(&doc.privacy_class)
                && !hard_blocked;

            if eligible {
                tf_map.clear();
                let mut dl: u32 = 0;
                for_each_ram_token(&clean_title, |tok| {
                    *tf_map.entry(tok.to_string()).or_insert(0) += 2;
                    dl += 2;
                });
                for_each_ram_token(&doc.body_text, |tok| {
                    *tf_map.entry(tok.to_string()).or_insert(0) += 1;
                    dl += 1;
                });
                for tag in &doc.tags {
                    for_each_ram_token(tag, |tok| {
                        *tf_map.entry(tok.to_string()).or_insert(0) += 1;
                        dl += 1;
                    });
                }
                doc_lens[slot] = dl;
                total_dl += dl as u64;
                num_docs += 1;
                for (term, tf) in tf_map.drain() {
                    inverted.entry(term).or_default().push((slot, tf));
                }
            }

            cached_snippets.push(CachedDocSnippet {
                title: clean_title,
                snippet,
                hard_blocked,
            });
        }

        let avg_dl = if num_docs > 0 {
            total_dl as f64 / num_docs as f64
        } else {
            0.0
        };
        Self {
            inverted,
            doc_lens,
            avg_dl,
            num_docs,
            cached_snippets,
        }
    }

    pub fn upsert(&mut self, slot: usize, doc: &RamDoc) {
        self.remove_slot_postings(slot);

        let raw_snip = collapse_whitespace_200(&doc.body_text);
        let body_scan = scan_privacy(&raw_snip);
        let title_scan = scan_privacy(&doc.title);
        let hard_blocked = body_scan.hard_blocked || title_scan.hard_blocked;
        let snippet = if hard_blocked {
            None
        } else if doc.trust == Trust::U {
            Some(wrap_untrusted_quote(&body_scan.cleaned_text))
        } else {
            Some(body_scan.cleaned_text)
        };
        let clean_title = title_scan.cleaned_text;

        let eligible = doc.stage != Stage::Superseded
            && is_searchable_privacy_class(&doc.privacy_class)
            && !hard_blocked;

        if eligible {
            let mut tf_map: HashMap<String, u32> = HashMap::with_capacity(64);
            let mut dl: u32 = 0;
            for_each_ram_token(&clean_title, |tok| {
                *tf_map.entry(tok.to_string()).or_insert(0) += 2;
                dl += 2;
            });
            for_each_ram_token(&doc.body_text, |tok| {
                *tf_map.entry(tok.to_string()).or_insert(0) += 1;
                dl += 1;
            });
            for tag in &doc.tags {
                for_each_ram_token(tag, |tok| {
                    *tf_map.entry(tok.to_string()).or_insert(0) += 1;
                    dl += 1;
                });
            }
            self.doc_lens[slot] = dl;
            self.num_docs += 1;
            for (term, tf) in tf_map {
                self.inverted.entry(term).or_default().push((slot, tf));
            }
        } else {
            self.doc_lens[slot] = 0;
        }

        self.cached_snippets[slot] = CachedDocSnippet {
            title: clean_title,
            snippet,
            hard_blocked,
        };
        self.recompute_avg_dl();
    }

    pub fn delete(&mut self, slot: usize) {
        self.remove_slot_postings(slot);
        if slot < self.doc_lens.len() {
            self.doc_lens[slot] = 0;
        }
        if slot < self.cached_snippets.len() {
            self.cached_snippets[slot] = CachedDocSnippet {
                title: String::new(),
                snippet: None,
                hard_blocked: true,
            };
        }
        self.recompute_avg_dl();
    }

    pub fn ensure_slot(&mut self, slot: usize) {
        if slot >= self.doc_lens.len() {
            self.doc_lens.resize(slot + 1, 0);
        }
        while self.cached_snippets.len() <= slot {
            self.cached_snippets.push(CachedDocSnippet {
                title: String::new(),
                snippet: None,
                hard_blocked: true,
            });
        }
    }

    fn remove_slot_postings(&mut self, slot: usize) {
        if slot < self.doc_lens.len() && self.doc_lens[slot] > 0 && self.num_docs > 0 {
            self.num_docs -= 1;
        }
        self.inverted.retain(|_, postings| {
            postings.retain(|&(s, _)| s != slot);
            !postings.is_empty()
        });
    }

    fn recompute_avg_dl(&mut self) {
        if self.num_docs == 0 {
            self.avg_dl = 0.0;
        } else {
            let total: u64 = self.doc_lens.iter().map(|&d| d as u64).sum();
            self.avg_dl = total as f64 / self.num_docs as f64;
        }
    }
}

impl Drop for RamEngine {
    fn drop(&mut self) {
        if !self.docs.is_empty() {
            let key = self.docs.as_ptr() as usize;
            let mut reg = fast_registry().write().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = reg.get(&key) {
                if entry.len == self.docs.len() && entry.first_doc_id == self.docs[0].doc_id {
                    reg.remove(&key);
                }
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SearchHit {
    pub doc_id: String,
    pub rel_path: String,
    pub parent_dir: String,
    pub title: String,
    pub stage: String,
    pub trust: String,
    pub score: f64,
    pub bm25_rank: Option<usize>,
    pub vec_rank: Option<usize>,
    pub vec_cosine: Option<f32>,
    pub graph_hops: usize,
    pub contradicted: bool,
    pub snippet: String,
    pub linked_ids: Vec<String>,
    pub last_access: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explain: Option<ScoreExplain>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub privacy_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange_opening: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange_closing: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange_next_prompt: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScoreExplain {
    pub bm25_contrib: f64,
    pub vec_contrib: f64,
    pub rrf_raw: f64,
    pub activity_boost: f64,
    pub stage_boost: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SearchOutcome {
    pub load_ms: f64,
    pub query_ms: f64,
    pub doc_count: usize,
    pub hits: Vec<SearchHit>,
    pub next_cursor: Option<String>,
    pub total_hit_count: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub vector_missing: bool,
}

pub struct CachedIndexConn {
    conn: Connection,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

pub fn open_cached_index_conn(root: &Path) -> Result<CachedIndexConn, String> {
    let db_path = index_db_path(root);
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open index.sqlite: {e}"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));
    check_sqlite_version(&conn)?;
    let meta = fs::metadata(&db_path).map_err(|e| format!("open index.sqlite: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(CachedIndexConn {
            conn,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(CachedIndexConn { conn })
    }
}

pub fn init_index_db(db_path: &Path) -> Result<Connection, String> {
    reject_cloud_sync_path(db_path)?;
    if let Some(p) = db_path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?;
    }
    let conn = Connection::open(db_path).map_err(|e| format!("open {}: {e}", db_path.display()))?;
    check_sqlite_version(&conn)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         CREATE TABLE IF NOT EXISTS docs (
             doc_id TEXT PRIMARY KEY,
             rel_path TEXT NOT NULL UNIQUE,
             parent_dir TEXT NOT NULL,
             depth INTEGER NOT NULL,
             title TEXT NOT NULL,
             stage TEXT NOT NULL DEFAULT 'raw' CHECK(stage IN ('raw','draft','verified','canonical','superseded')),
             trust TEXT NOT NULL DEFAULT 'T' CHECK(trust IN ('T','U')),
             sha256 TEXT NOT NULL,
             mtime_ns INTEGER NOT NULL,
             access_count INTEGER NOT NULL DEFAULT 1,
             last_access INTEGER NOT NULL,
             body_text TEXT NOT NULL,
             privacy_class TEXT NOT NULL DEFAULT 'Zone0'
         );
         CREATE TABLE IF NOT EXISTS doc_tags (
             doc_id TEXT NOT NULL REFERENCES docs(doc_id) ON DELETE CASCADE,
             tag TEXT NOT NULL,
             PRIMARY KEY (doc_id, tag)
         );
         CREATE TABLE IF NOT EXISTS doc_links (
             src_id TEXT NOT NULL REFERENCES docs(doc_id) ON DELETE CASCADE,
             rel_type TEXT NOT NULL,
             dst_ref TEXT NOT NULL,
             PRIMARY KEY (src_id, rel_type, dst_ref)
         );
         CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
             title, body_text, content='docs', content_rowid='rowid', tokenize='porter unicode61'
         );
         CREATE TABLE IF NOT EXISTS doc_vectors (
             doc_id TEXT PRIMARY KEY REFERENCES docs(doc_id) ON DELETE CASCADE,
             model TEXT NOT NULL,
             dim INTEGER NOT NULL,
             scale REAL NOT NULL,
             vec_i8 BLOB NOT NULL,
             vec_f32 BLOB
         );
         CREATE TABLE IF NOT EXISTS reindex_checkpoint (
             rel_path TEXT PRIMARY KEY,
             sha256 TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS embed_meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS doc_chunks (
             chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
             doc_id TEXT NOT NULL REFERENCES docs(doc_id) ON DELETE CASCADE,
             opening_prompt TEXT NOT NULL,
             matched_chunk TEXT NOT NULL,
             closing_summary TEXT NOT NULL,
             next_prompt TEXT NOT NULL,
             privacy_class TEXT NOT NULL DEFAULT 'Zone0',
             classification TEXT NOT NULL DEFAULT 'general'
         );",
    )
    .map_err(|e| format!("init index schema: {e}"))?;
    let has_privacy_class = conn.prepare("SELECT privacy_class FROM docs LIMIT 0").is_ok();
    if !has_privacy_class {
        conn.execute_batch("ALTER TABLE docs ADD COLUMN privacy_class TEXT NOT NULL DEFAULT 'Zone0'")
            .map_err(|e| format!("migrate privacy_class: {e}"))?;
    }
    Ok(conn)
}

#[derive(Clone, Debug, Serialize)]
pub struct LegacyPrivacyBackfillResult {
    pub docs_updated: usize,
    pub chunks_updated: usize,
}

pub fn backfill_legacy_privacy_class(
    conn: &Connection,
) -> Result<LegacyPrivacyBackfillResult, String> {
    let docs_updated = conn
        .execute(
            "UPDATE docs SET privacy_class = 'Zone0' WHERE privacy_class IS NULL OR privacy_class = ''",
            [],
        )
        .map_err(|e| format!("backfill docs privacy_class: {e}"))?;
    let has_chunks = conn.prepare("SELECT chunk_id FROM doc_chunks LIMIT 0").is_ok();
    let chunks_updated = if has_chunks {
        conn.execute(
            "UPDATE doc_chunks SET privacy_class = 'Zone0' WHERE privacy_class IS NULL OR privacy_class = ''",
            [],
        )
        .map_err(|e| format!("backfill doc_chunks privacy_class: {e}"))?
    } else {
        0
    };
    Ok(LegacyPrivacyBackfillResult {
        docs_updated,
        chunks_updated,
    })
}

pub fn check_embed_fingerprint(
    conn: &Connection,
    model: &str,
    dim: usize,
) -> Result<(), (i32, String)> {
    let stored_model: Option<String> = conn
        .query_row("SELECT value FROM embed_meta WHERE key = 'model'", [], |r| {
            r.get(0)
        })
        .ok();
    let stored_dim: Option<usize> = conn
        .query_row("SELECT value FROM embed_meta WHERE key = 'dim'", [], |r| {
            r.get::<_, String>(0)
        })
        .ok()
        .and_then(|s| s.parse().ok());
    if let (Some(sm), Some(sd)) = (&stored_model, stored_dim) {
        if sm != model || sd != dim {
            return Err((
                EMBED_FINGERPRINT_MISMATCH,
                format!("embed fingerprint mismatch: stored {sm}/{sd}, requested {model}/{dim}"),
            ));
        }
    }
    Ok(())
}

pub fn store_embed_fingerprint(
    conn: &Connection,
    model: &str,
    dim: usize,
) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO embed_meta (key, value) VALUES ('model', ?1)",
        params![model],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT OR REPLACE INTO embed_meta (key, value) VALUES ('dim', ?1)",
        params![dim.to_string()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct RepairFtsResult {
    pub total_docs: usize,
    pub fts_present: usize,
    pub repaired: usize,
}

pub fn repair_fts(root: &Path) -> Result<RepairFtsResult, String> {
    reject_cloud_sync_path(root)?;
    let db_path = index_db_path(root);
    if !db_path.exists() {
        return Ok(RepairFtsResult {
            total_docs: 0,
            fts_present: 0,
            repaired: 0,
        });
    }
    let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
    let total_docs: i64 = conn
        .query_row("SELECT COUNT(*) FROM docs", [], |r| r.get(0))
        .unwrap_or(0);
    let fts_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM docs_fts", [], |r| r.get(0))
        .unwrap_or(0);
    if fts_count >= total_docs {
        return Ok(RepairFtsResult {
            total_docs: total_docs as usize,
            fts_present: fts_count as usize,
            repaired: 0,
        });
    }
    conn.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')", [])
        .map_err(|e| e.to_string())?;
    let new_fts: i64 = conn
        .query_row("SELECT COUNT(*) FROM docs_fts", [], |r| r.get(0))
        .unwrap_or(0);
    let repaired = (new_fts - fts_count).max(0) as usize;
    Ok(RepairFtsResult {
        total_docs: total_docs as usize,
        fts_present: new_fts as usize,
        repaired,
    })
}

pub fn reindex_vault(root: &Path, mode: EmbedMode, model: &str) -> Result<ReindexReport, String> {
    reindex_vault_prefix(root, mode, model, None)
}

pub fn reindex_vault_prefix(
    root: &Path,
    mode: EmbedMode,
    model: &str,
    only_prefix: Option<&str>,
) -> Result<ReindexReport, String> {
    reindex_vault_filtered(root, mode, model, only_prefix, None)
}

pub fn reindex_vault_files(
    root: &Path,
    mode: EmbedMode,
    model: &str,
    files: &[String],
) -> Result<ReindexReport, String> {
    reindex_vault_filtered(root, mode, model, None, Some(files))
}

fn reindex_vault_filtered(
    root: &Path,
    mode: EmbedMode,
    model: &str,
    only_prefix: Option<&str>,
    only_files: Option<&[String]>,
) -> Result<ReindexReport, String> {
    let t0 = Instant::now();
    reject_cloud_sync_path(root)?;
    let mut conn = init_index_db(&index_db_path(root))?;
    backfill_legacy_privacy_class(&conn)?;
    let eff_dim = DEFAULT_EMBED_DIM;
    check_embed_fingerprint(&conn, model, eff_dim).map_err(|(_code, msg)| msg)?;
    let file_set: Option<HashSet<&str>> =
        only_files.map(|fs| fs.iter().map(String::as_str).collect());
    let mut md_files = Vec::new();
    collect_md(root, root, 0, &mut md_files)?;
    if let Some(pfx) = only_prefix {
        md_files.retain(|(rel, _, _)| rel.starts_with(pfx));
    }
    if let Some(ref fs) = file_set {
        md_files.retain(|(rel, _, _)| fs.contains(rel.as_str()));
    }
    md_files.sort();
    let mut checkpoint: HashMap<String, String> = HashMap::new();
    if let Ok(mut st) = conn.prepare("SELECT rel_path, sha256 FROM reindex_checkpoint") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
            for (rp, sha) in rows.flatten() {
                checkpoint.insert(rp, sha);
            }
        }
    }
    type ExistingDocMeta = (String, i64, i64, String, i64, f32, Vec<u8>);
    let mut existing: HashMap<String, ExistingDocMeta> = HashMap::new();
    {
        let mut st = conn.prepare(
            "SELECT d.doc_id, d.sha256, d.access_count, d.last_access, COALESCE(v.model,''), COALESCE(v.dim,0), COALESCE(v.scale,1.0), v.vec_i8 FROM docs d LEFT JOIN doc_vectors v ON v.doc_id = d.doc_id",
        ).map_err(|e| e.to_string())?;
        for r in st
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
                ))
            })
            .map_err(|e| e.to_string())?
            .flatten()
        {
            existing.insert(r.0, (r.1, r.2, r.3, r.4, r.5, r.6, r.7));
        }
    }

    let now = now_unix_secs();
    let eff_model = if mode == EmbedMode::Ollama {
        model.to_string()
    } else {
        format!("hash-{DEFAULT_EMBED_DIM}")
    };
    struct Staged {
        doc_id: String,
        rel: String,
        dir: String,
        depth: usize,
        title: String,
        stage: Stage,
        trust: Trust,
        sha: String,
        file_sha: String,
        mtime: i64,
        ac: i64,
        la: i64,
        body: String,
        tags: Vec<String>,
        links: Vec<(String, String)>,
        privacy_class: String,
    }

    let (
        mut staged,
        mut need_idx,
        mut need_txt,
        mut cached,
        mut blocked,
        mut stripped,
        mut seen_ids,
    ) = (
        Vec::new(),
        Vec::new(),
        Vec::new(),
        HashMap::new(),
        0usize,
        0usize,
        HashSet::new(),
    );

    let mut skipped_checkpoint = 0usize;
    let mut skip_reasons: Vec<(String, String)> = Vec::new();
    let mut failed_count = 0usize;
    let mut failed_paths: Vec<String> = Vec::new();
    let all_rel_paths: HashSet<String> = md_files.iter().map(|(r, _, _)| r.clone()).collect();
    let mut skipped_dataless = 0usize;

    for (rel, abs, depth) in md_files {
        if let Err(e) = crate::safety::enforce_path_fence(root, &abs) {
            failed_count += 1;
            failed_paths.push(rel.clone());
            skip_reasons.push((rel.clone(), format!("fence:{e}")));
            continue;
        }
        if crate::safety::check_dataless(&abs)
            .map(|r| r.is_dataless)
            .unwrap_or(false)
        {
            skipped_dataless += 1;
            skip_reasons.push((rel.clone(), "SF_DATALESS".into()));
            continue;
        }
        let raw = match fs::read_to_string(&abs) {
            Ok(r) => r,
            Err(e) => {
                failed_count += 1;
                failed_paths.push(rel.clone());
                skip_reasons.push((rel.clone(), format!("read_error:{e}")));
                continue;
            }
        };
        let file_sha = sha256_hex(raw.as_bytes());
        if let Some(prev) = checkpoint.get(&rel) {
            if prev == &file_sha {
                skipped_checkpoint += 1;
                skip_reasons.push((rel.clone(), "hash-unchanged".into()));
                continue;
            }
        }
        let mtime = fs::metadata(&abs)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let parsed = parse_markdown_doc(&rel, &raw, (mtime / 1_000_000_000).max(0));
        let privacy_class = crate::vault_parse::extract_privacy_class_fail_closed(&raw);
        let (st, sb) = (scan_privacy(&parsed.title), scan_privacy(&parsed.body_text));
        stripped += st.unicode_tags_stripped + sb.unicode_tags_stripped;
        if st.hard_blocked || sb.hard_blocked {
            blocked += 1;
            continue;
        }
        let mut doc_id = parsed.doc_id;
        if !seen_ids.insert(doc_id.clone()) {
            doc_id = format!("{doc_id}_{}", &sha256_hex(rel.as_bytes())[..6]);
            seen_ids.insert(doc_id.clone());
        }
        let sha = sha256_hex(format!("{}\n{}", st.cleaned_text, sb.cleaned_text).as_bytes());
        let (ac, la, cv) =
            if let Some((osha, ac, la, om, od, osc, oblob)) = existing.get(&doc_id) {
                let ok = osha == &sha
                    && om == &eff_model
                    && *od > 0
                    && oblob.len() == (*od as usize);
                (
                    *ac,
                    *la,
                    if ok {
                        Some((*od as usize, *osc, oblob.clone()))
                    } else {
                        None
                    },
                )
            } else {
                (1, parsed.created_epoch.min(now).max(1), None)
            };
        let idx = staged.len();
        if let Some(v) = cv {
            cached.insert(idx, v);
        } else {
            need_idx.push(idx);
            need_txt.push(format!("{}\n{}", st.cleaned_text, sb.cleaned_text));
        }
        let dir = Path::new(&rel)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("")
            .to_string();
        staged.push(Staged {
            doc_id,
            rel,
            dir,
            depth,
            title: st.cleaned_text,
            stage: parsed.stage,
            trust: parsed.trust,
            sha,
            file_sha,
            mtime,
            ac,
            la,
            body: sb.cleaned_text,
            tags: parsed.tags,
            links: parsed.links,
            privacy_class,
        });
    }

    let refs: Vec<&str> = need_txt.iter().map(String::as_str).collect();
    let (fresh_dim, fresh_vecs_with_f32) = if refs.is_empty() {
        (
            cached.values().next().map(|v| v.0).unwrap_or(DEFAULT_EMBED_DIM),
            Vec::new(),
        )
    } else {
        embed_texts_with_f32(&refs, mode, &eff_model, DEFAULT_EMBED_DIM)?
    };
    let fresh_map: HashMap<usize, (Vec<i8>, f32, Vec<f32>)> =
        need_idx.into_iter().zip(fresh_vecs_with_f32).collect();

    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let is_full_reindex =
        skipped_checkpoint == 0 && only_prefix.is_none() && file_set.is_none();
    if is_full_reindex {
        tx.execute_batch(
            "DELETE FROM doc_vectors; DELETE FROM doc_links; DELETE FROM doc_tags; DELETE FROM doc_chunks; DELETE FROM docs;",
        )
        .map_err(|e| e.to_string())?;
    } else {
        let mut fts_del = tx
            .prepare("INSERT INTO docs_fts(docs_fts, rowid, title, body_text) VALUES('delete', ?1, ?2, ?3)")
            .map_err(|e| e.to_string())?;
        let mut sel = tx
            .prepare("SELECT rowid, title, body_text FROM docs WHERE doc_id = ?1")
            .map_err(|e| e.to_string())?;
        for d in staged.iter() {
            let old_rows: Vec<(i64, String, String)> = sel
                .query_map(params![d.doc_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .map_err(|e| e.to_string())?
                .flatten()
                .collect();
            for (rid, title, body) in &old_rows {
                fts_del
                    .execute(params![rid, title, body])
                    .map_err(|e| format!("fts5 delete stale row: {e}"))?;
            }
            tx.execute("DELETE FROM doc_chunks WHERE doc_id = ?1", params![d.doc_id])
                .ok();
            tx.execute("DELETE FROM docs WHERE doc_id = ?1", params![d.doc_id])
                .map_err(|e| e.to_string())?;
        }
    }
    let embed_q = {
        let mut idoc = tx
            .prepare("INSERT INTO docs(doc_id, rel_path, parent_dir, depth, title, stage, trust, sha256, mtime_ns, access_count, last_access, body_text, privacy_class) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)")
            .map_err(|e| e.to_string())?;
        let mut itag = tx
            .prepare("INSERT OR IGNORE INTO doc_tags(doc_id, tag) VALUES (?1, ?2)")
            .map_err(|e| e.to_string())?;
        let mut ilnk = tx
            .prepare("INSERT OR IGNORE INTO doc_links(src_id, rel_type, dst_ref) VALUES (?1, ?2, ?3)")
            .map_err(|e| e.to_string())?;
        let mut ivec = tx
            .prepare("INSERT INTO doc_vectors(doc_id, model, dim, scale, vec_i8, vec_f32) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
            .map_err(|e| e.to_string())?;
        let mut ichunk = tx
            .prepare("INSERT INTO doc_chunks(doc_id, opening_prompt, matched_chunk, closing_summary, next_prompt, privacy_class) VALUES (?1,?2,?3,?4,?5,?6)")
            .map_err(|e| e.to_string())?;
        let mut eq = 0usize;
        for (i, d) in staged.iter().enumerate() {
            idoc.execute(params![
                d.doc_id,
                d.rel,
                d.dir,
                d.depth as i64,
                d.title,
                d.stage.as_str(),
                d.trust.as_str(),
                d.sha,
                d.mtime,
                d.ac,
                d.la,
                d.body,
                d.privacy_class
            ])
            .map_err(|e| e.to_string())?;
            for t in &d.tags {
                itag.execute(params![d.doc_id, t])
                    .map_err(|e| e.to_string())?;
            }
            for (r, dst) in &d.links {
                ilnk.execute(params![d.doc_id, r, dst])
                    .map_err(|e| e.to_string())?;
            }
            let paras: Vec<&str> = d
                .body
                .split("\n\n")
                .filter(|s| !s.trim().is_empty())
                .collect();
            for (ci, chunk_body) in paras.iter().enumerate() {
                let opening = if ci > 0 {
                    paras[ci - 1].to_string()
                } else {
                    d.title.clone()
                };
                let closing = format!("[{}/{}] {}", ci + 1, paras.len(), d.title);
                let next = if ci + 1 < paras.len() {
                    let end = floor_char_boundary_idx(paras[ci + 1], 80);
                    paras[ci + 1][..end].to_string()
                } else {
                    String::new()
                };
                ichunk
                    .execute(params![
                        d.doc_id,
                        opening,
                        chunk_body.to_string(),
                        closing,
                        next,
                        d.privacy_class
                    ])
                    .map_err(|e| e.to_string())?;
            }
            if let Some((dim, scale, blob)) = cached.get(&i) {
                if blob.len() != *dim {
                    eq += 1;
                } else {
                    let no_f32: Option<Vec<u8>> = None;
                    ivec.execute(params![
                        d.doc_id,
                        eff_model,
                        *dim as i64,
                        *scale,
                        blob,
                        no_f32
                    ])
                    .map_err(|e| e.to_string())?;
                }
            } else if let Some((qi8, scale, orig_f32)) = fresh_map.get(&i) {
                if qi8.len() != fresh_dim {
                    eq += 1;
                } else {
                    let blob_i8: Vec<u8> = qi8.iter().map(|&v| v as u8).collect();
                    let merr = quantization_max_error(qi8, *scale, orig_f32);
                    let f32_blob: Option<Vec<u8>> = if merr > QUANT_ERROR_THRESHOLD {
                        Some(orig_f32.iter().flat_map(|f| f.to_le_bytes()).collect())
                    } else {
                        None
                    };
                    ivec.execute(params![
                        d.doc_id,
                        eff_model,
                        fresh_dim as i64,
                        *scale,
                        blob_i8,
                        f32_blob
                    ])
                    .map_err(|e| e.to_string())?;
                }
            }
        }
        eq
    };
    if is_full_reindex {
        tx.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')", [])
            .map_err(|e| e.to_string())?;
    } else {
        let mut fts_ins = tx
            .prepare("INSERT INTO docs_fts(rowid, title, body_text) SELECT rowid, title, body_text FROM docs WHERE doc_id = ?1")
            .map_err(|e| e.to_string())?;
        for d in staged.iter() {
            fts_ins
                .execute(params![d.doc_id])
                .map_err(|e| format!("fts5 insert updated row: {e}"))?;
        }
    }
    let mut orphan_pruned = 0usize;
    if skipped_checkpoint > 0 || only_prefix.is_some() || file_set.is_some() {
        let mut orphan_st = tx
            .prepare("SELECT rowid, doc_id, rel_path, title, body_text FROM docs")
            .map_err(|e| e.to_string())?;
        let orphans: Vec<(i64, String, String, String, String)> = orphan_st
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .map_err(|e| e.to_string())?
            .flatten()
            .collect();
        drop(orphan_st);
        let mut orphan_fts_del = tx
            .prepare("INSERT INTO docs_fts(docs_fts, rowid, title, body_text) VALUES('delete', ?1, ?2, ?3)")
            .map_err(|e| e.to_string())?;
        for (rid, oid, orel, otitle, obody) in &orphans {
            if let Some(pfx) = only_prefix {
                if !orel.starts_with(pfx) {
                    continue;
                }
            }
            if let Some(ref fs) = file_set {
                if !fs.contains(orel.as_str()) {
                    continue;
                }
            }
            if !all_rel_paths.contains(orel.as_str()) {
                orphan_fts_del
                    .execute(params![rid, otitle, obody])
                    .map_err(|e| format!("fts5 delete orphan row: {e}"))?;
                tx.execute("DELETE FROM doc_chunks WHERE doc_id = ?1", params![oid])
                    .ok();
                tx.execute("DELETE FROM docs WHERE doc_id = ?1", params![oid])
                    .map_err(|e| e.to_string())?;
                tx.execute(
                    "DELETE FROM reindex_checkpoint WHERE rel_path = ?1",
                    params![orel],
                )
                .ok();
                orphan_pruned += 1;
            }
        }
    }
    {
        let mut ckpt = tx
            .prepare("INSERT OR REPLACE INTO reindex_checkpoint(rel_path, sha256) VALUES (?1, ?2)")
            .map_err(|e| e.to_string())?;
        for d in staged.iter() {
            ckpt.execute(params![d.rel, d.file_sha])
                .map_err(|e| e.to_string())?;
        }
    }
    tx.commit().map_err(|e| e.to_string())?;
    store_embed_fingerprint(
        &conn,
        model,
        if fresh_dim > 0 { fresh_dim } else { eff_dim },
    )?;
    Ok(ReindexReport {
        indexed_docs: staged.len(),
        embedded_new: fresh_map.len(),
        embedded_cached: cached.len(),
        embed_quarantined: embed_q,
        vec_dim: fresh_dim,
        model: eff_model,
        privacy_blocked: blocked,
        tags_stripped: stripped,
        elapsed_ms: t0.elapsed().as_millis(),
        skipped_checkpoint,
        skipped_dataless,
        skip_reasons,
        orphan_vectors_pruned: orphan_pruned,
        failed_count,
        failed_paths,
    })
}

fn collect_md(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf, usize)>,
) -> Result<(), String> {
    if depth > MAX_ZONE1_DEPTH {
        return Ok(());
    }
    for entry in fs::read_dir(dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        .flatten()
    {
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_md(root, &path, depth + 1, out)?;
        } else if ft.is_file() && path.extension().and_then(|s| s.to_str()) == Some("md") {
            out.push((
                path.strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .to_string(),
                path,
                depth,
            ));
        }
    }
    Ok(())
}

impl RamEngine {
    pub fn load(root: &Path) -> Result<Self, String> {
        let t0 = Instant::now();
        let db_path = index_db_path(root);
        reject_cloud_sync_path(root)?;
        reject_cloud_sync_path(&db_path)?;
        let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("open index.sqlite: {e}"))?;
        check_sqlite_version(&conn)?;

        let (mut docs, mut id_to_slot, mut topic_tree) =
            (Vec::new(), HashMap::new(), BTreeMap::<String, Vec<usize>>::new());
        {
            let has_privacy_class = conn.prepare("SELECT privacy_class FROM docs LIMIT 0").is_ok();
            let docs_sql = if has_privacy_class {
                "SELECT doc_id, rel_path, parent_dir, depth, title, stage, trust, access_count, last_access, body_text, COALESCE(privacy_class, 'Zone0') FROM docs ORDER BY rowid ASC"
            } else {
                "SELECT doc_id, rel_path, parent_dir, depth, title, stage, trust, access_count, last_access, body_text, 'Zone0' FROM docs ORDER BY rowid ASC"
            };
            let mut st = conn.prepare(docs_sql).map_err(|e| e.to_string())?;
            for r in st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                    ))
                })
                .map_err(|e| e.to_string())?
            {
                let (
                    doc_id,
                    rel_path,
                    parent_dir,
                    depth,
                    title,
                    ss,
                    ts,
                    ac,
                    la,
                    body_text,
                    pc,
                ) = r.map_err(|e| e.to_string())?;
                let slot = docs.len();
                id_to_slot.insert(doc_id.clone(), slot);
                topic_tree.entry(parent_dir.clone()).or_default().push(slot);
                let title_lower = title.to_lowercase();
                let body_lower = body_text.to_lowercase();
                let stage = Stage::parse(&ss).unwrap_or(Stage::Raw);
                let searchable =
                    stage != Stage::Superseded && is_searchable_privacy_class(&pc);
                docs.push(RamDoc {
                    doc_id,
                    rel_path,
                    parent_dir,
                    depth: depth.max(0) as usize,
                    title,
                    stage,
                    trust: Trust::parse(&ts).unwrap_or(Trust::T),
                    access_count: ac.max(1) as u64,
                    last_access: la,
                    body_text,
                    tags: Vec::new(),
                    privacy_class: pc,
                    title_lower,
                    body_lower,
                    searchable,
                });
            }
        }
        if let Ok(mut ts) = conn.prepare("SELECT doc_id, tag FROM doc_tags") {
            if let Ok(rows) =
                ts.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            {
                for (d, t) in rows.flatten() {
                    if let Some(&s) = id_to_slot.get(&d) {
                        docs[s].tags.push(t);
                    }
                }
            }
        }
        let n = docs.len();
        let mut title_to_slot = HashMap::new();
        for (i, d) in docs.iter().enumerate() {
            title_to_slot.insert(d.title.to_ascii_lowercase(), i);
            if let Some(stem) = Path::new(&d.rel_path).file_stem().and_then(|s| s.to_str()) {
                title_to_slot.insert(stem.to_ascii_lowercase(), i);
            }
        }
        let (mut out_links, mut in_links) = (vec![Vec::new(); n], vec![Vec::new(); n]);
        if let Ok(mut ls) = conn.prepare("SELECT src_id, rel_type, dst_ref FROM doc_links") {
            if let Ok(rows) = ls.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            }) {
                for (src, rel, dst) in rows.flatten() {
                    let dst_slot = id_to_slot
                        .get(&dst)
                        .copied()
                        .or_else(|| title_to_slot.get(&dst.to_ascii_lowercase()).copied());
                    if let (Some(&s), Some(d)) = (id_to_slot.get(&src), dst_slot) {
                        if s != d {
                            out_links[s].push((d, rel.clone()));
                            in_links[d].push((s, rel));
                        }
                    }
                }
            }
        }
        let (mut vec_dim, mut vec_model, mut by_slot) = (0usize, String::new(), HashMap::new());
        let mut f32_fallback: HashMap<usize, Vec<f32>> = HashMap::new();
        let has_vec_f32 = conn.prepare("SELECT vec_f32 FROM doc_vectors LIMIT 0").is_ok();
        let vec_query = if has_vec_f32 {
            "SELECT doc_id, model, dim, vec_i8, vec_f32 FROM doc_vectors"
        } else {
            "SELECT doc_id, model, dim, vec_i8, NULL FROM doc_vectors"
        };
        if let Ok(mut vs) = conn.prepare(vec_query) {
            if let Ok(rows) = vs.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            }) {
                for (did, m, dim, blob, f32_blob) in rows.flatten() {
                    let du = dim.max(0) as usize;
                    if du > 0 && blob.len() == du {
                        if vec_dim == 0 {
                            vec_dim = du;
                            vec_model = m;
                        }
                        if du == vec_dim {
                            if let Some(&s) = id_to_slot.get(&did) {
                                by_slot.insert(
                                    s,
                                    blob.into_iter().map(|b| b as i8).collect::<Vec<_>>(),
                                );
                                if let Some(fb) = f32_blob {
                                    if fb.len() == du * 4 {
                                        let floats: Vec<f32> = fb
                                            .as_chunks::<4>()
                                            .0
                                            .iter()
                                            .map(|c| f32::from_le_bytes(*c))
                                            .collect();
                                        f32_fallback.insert(s, floats);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let (mut vec_matrix, mut vec_norms) =
            (Vec::with_capacity(n * vec_dim), Vec::with_capacity(n));
        for slot in 0..n {
            if let Some(vi8) = by_slot.remove(&slot) {
                vec_norms.push(norm_i8(&vi8));
                vec_matrix.extend_from_slice(&vi8);
            } else {
                vec_matrix.resize(vec_matrix.len() + vec_dim, 0);
                vec_norms.push(0.0);
            }
        }
        let fast_idx = Arc::new(RamFastIndex::build(&docs));
        if !docs.is_empty() {
            let key = docs.as_ptr() as usize;
            let first_doc_id = docs[0].doc_id.clone();
            let mut reg = fast_registry().write().unwrap_or_else(|e| e.into_inner());
            reg.insert(
                key,
                FastIndexEntry {
                    len: docs.len(),
                    first_doc_id,
                    index: Arc::clone(&fast_idx),
                },
            );
        }
        Ok(Self {
            docs,
            id_to_slot,
            topic_tree,
            out_links,
            in_links,
            vec_dim,
            vec_model,
            vec_matrix,
            vec_norms,
            vec_f32_fallback: f32_fallback,
            load_ms: t0.elapsed().as_secs_f64() * 1000.0,
            byte_budget: None,
            spilled_slots: HashSet::new(),
            fast_index_cache: Some(fast_idx),
        })
    }

    fn fast_index(&self) -> Arc<RamFastIndex> {
        if let Some(ref cached) = self.fast_index_cache {
            return Arc::clone(cached);
        }
        if self.docs.is_empty() {
            return Arc::new(RamFastIndex::empty());
        }
        let key = self.docs.as_ptr() as usize;
        let first_id = self.docs[0].doc_id.as_str();
        {
            let reg = fast_registry().read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = reg.get(&key) {
                if entry.len == self.docs.len() && entry.first_doc_id == first_id {
                    return Arc::clone(&entry.index);
                }
            }
        }
        let built = Arc::new(RamFastIndex::build(&self.docs));
        let mut reg = fast_registry().write().unwrap_or_else(|e| e.into_inner());
        reg.insert(
            key,
            FastIndexEntry {
                len: self.docs.len(),
                first_doc_id: self.docs[0].doc_id.clone(),
                index: Arc::clone(&built),
            },
        );
        built
    }

    pub fn fast_index_stats(&self) -> (usize, usize, f64) {
        let fast = self.fast_index();
        (fast.inverted.len(), fast.num_docs, fast.avg_dl)
    }

    pub fn cached_snippet(&self, slot: usize) -> Option<CachedDocSnippet> {
        let fast = self.fast_index();
        fast.cached_snippets.get(slot).cloned()
    }

    pub fn set_byte_budget(&mut self, budget: usize) {
        self.byte_budget = Some(budget);
    }

    pub fn resident_bytes(&self) -> usize {
        if self.vec_dim == 0 {
            return 0;
        }
        (self.docs.len() - self.spilled_slots.len()) * self.vec_dim
    }

    pub fn spill_cold(&mut self) -> usize {
        let budget = match self.byte_budget {
            Some(b) => b,
            None => return 0,
        };
        if self.vec_dim == 0 || self.resident_bytes() <= budget {
            return 0;
        }
        let mut by_access: Vec<(usize, i64)> = (0..self.docs.len())
            .filter(|s| !self.spilled_slots.contains(s))
            .map(|s| (s, self.docs[s].last_access))
            .collect();
        by_access.sort_by_key(|&(_, la)| la);
        let mut spilled = 0usize;
        for (slot, _) in by_access {
            if self.resident_bytes() <= budget {
                break;
            }
            let start = slot * self.vec_dim;
            let end = start + self.vec_dim;
            if end <= self.vec_matrix.len() {
                for b in &mut self.vec_matrix[start..end] {
                    *b = 0;
                }
                self.vec_norms[slot] = 0.0;
            }
            self.spilled_slots.insert(slot);
            spilled += 1;
        }
        spilled
    }

    pub fn reload_slot(&mut self, root: &Path, slot: usize) -> Result<bool, String> {
        if !self.spilled_slots.contains(&slot) {
            return Ok(false);
        }
        let doc_id = &self.docs[slot].doc_id;
        let conn =
            Connection::open_with_flags(index_db_path(root), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| format!("open index.sqlite: {e}"))?;
        let maybe: Option<(Vec<u8>, f32)> = conn
            .query_row(
                "SELECT vec_i8, scale FROM doc_vectors WHERE doc_id = ?1",
                params![doc_id],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, f32>(1)?)),
            )
            .ok();
        if let Some((blob, _scale)) = maybe {
            if blob.len() == self.vec_dim {
                let start = slot * self.vec_dim;
                for (i, &b) in blob.iter().enumerate() {
                    self.vec_matrix[start + i] = b as i8;
                }
                self.vec_norms[slot] = norm_i8(&self.vec_matrix[start..start + self.vec_dim]);
                self.spilled_slots.remove(&slot);
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn search_fast(
        &self,
        query: &str,
        top_k: usize,
        after_cursor: Option<&str>,
        weights: Option<(f64, f64)>,
        rrf_k: Option<f64>,
    ) -> Result<SearchOutcome, String> {
        let (bw, vw) = weights.unwrap_or((1.0, 1.0));
        if bw + vw <= 0.0 {
            return Err("bm25-weight + vector-weight must be > 0".into());
        }
        let cursor_bound = match after_cursor {
            Some(c) => Some(decode_cursor(c)?),
            None => None,
        };
        let k = rrf_k.unwrap_or(60.0);
        let t0 = Instant::now();
        let vector_missing = self.vec_dim == 0;
        if self.docs.is_empty() || query.trim().is_empty() {
            return Ok(SearchOutcome {
                load_ms: self.load_ms,
                query_ms: t0.elapsed().as_secs_f64() * 1000.0,
                doc_count: self.docs.len(),
                hits: Vec::new(),
                next_cursor: None,
                total_hit_count: 0,
                vector_missing,
            });
        }

        let fast = self.fast_index();
        let (phrases, query_terms) = parse_fast_query(query);
        if query_terms.is_empty() && phrases.is_empty() {
            return Ok(SearchOutcome {
                load_ms: self.load_ms,
                query_ms: t0.elapsed().as_secs_f64() * 1000.0,
                doc_count: self.docs.len(),
                hits: Vec::new(),
                next_cursor: None,
                total_hit_count: 0,
                vector_missing,
            });
        }

        let n_docs = self.docs.len();
        let n_bm25 = fast.num_docs.max(1) as f64;
        let avg_dl = fast.avg_dl.max(1.0);
        let mut bm25_ranked: Vec<(usize, f64)> = Vec::new();

        if n_docs <= 8192 {
            let mut scores = vec![0.0f64; n_docs];
            let mut touched: Vec<usize> = Vec::with_capacity(64);
            for term in &query_terms {
                let Some(postings) = fast.inverted.get(term) else {
                    continue;
                };
                let idf = crate::index_bm25::bm25_idf(n_bm25, postings.len() as f64);
                for &(slot, tf) in postings {
                    let dl = fast.doc_lens[slot] as f64;
                    let sat =
                        crate::index_bm25::bm25_tf_saturation(tf as f64, dl, avg_dl, 1.2, 0.75);
                    if scores[slot] == 0.0 {
                        touched.push(slot);
                    }
                    scores[slot] += sat * idf;
                }
            }
            bm25_ranked.reserve(touched.len());
            for slot in touched {
                let sc = scores[slot];
                if sc > 0.0 {
                    bm25_ranked.push((slot, sc));
                }
            }
        } else {
            let mut score_map: HashMap<usize, f64> = HashMap::with_capacity(128);
            for term in &query_terms {
                let Some(postings) = fast.inverted.get(term) else {
                    continue;
                };
                let idf = crate::index_bm25::bm25_idf(n_bm25, postings.len() as f64);
                for &(slot, tf) in postings {
                    let dl = fast.doc_lens[slot] as f64;
                    let sat =
                        crate::index_bm25::bm25_tf_saturation(tf as f64, dl, avg_dl, 1.2, 0.75);
                    *score_map.entry(slot).or_insert(0.0) += sat * idf;
                }
            }
            bm25_ranked.extend(score_map.into_iter().filter(|&(_, sc)| sc > 0.0));
        }

        if !phrases.is_empty() {
            bm25_ranked.retain(|&(slot, _)| {
                let doc = &self.docs[slot];
                let folded_title = unicode_fold_str(&doc.title);
                let folded_body = unicode_fold_str(&doc.body_text);
                phrases
                    .iter()
                    .all(|p| folded_title.contains(p) || folded_body.contains(p))
            });
        }

        top_k_partial_sort(&mut bm25_ranked, 60, &self.docs);

        let mut vec_ranked: Vec<(usize, f32)> = Vec::new();
        if vw > 0.0
            && self.vec_dim > 0
            && !self.vec_matrix.is_empty()
            && (self.vec_model.is_empty() || self.vec_model.starts_with("hash-"))
        {
            let qf32 = crate::embed::hash_embed_f32(query, self.vec_dim);
            let qf32_norm = qf32.iter().map(|x| x * x).sum::<f32>().sqrt();
            let (qi8, _) = crate::embed::quantize_f32_to_i8(&qf32);
            let qi8_norm = norm_i8(&qi8);
            if qf32_norm > 1e-6 {
                for (slot, chunk) in self.vec_matrix.chunks_exact(self.vec_dim).enumerate() {
                    if self.docs[slot].searchable && self.vec_norms[slot] > 1e-6 {
                        let cos = quantized_cosine(
                            chunk,
                            self.vec_norms[slot],
                            &qi8,
                            qi8_norm,
                            self.vec_f32_fallback.get(&slot).map(|v| v.as_slice()),
                            &qf32,
                            qf32_norm,
                        );
                        if cos > 0.0 {
                            vec_ranked.push((slot, cos));
                        }
                    }
                }
                vec_ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
                vec_ranked.truncate(60);
            }
        }

        let eff_bw = if bw > 0.0 {
            bw
        } else if vec_ranked.is_empty() {
            vw
        } else {
            0.0
        };
        let eff_vw = if vw > 0.0 { vw } else { 0.0 };
        type CandEntry = (
            Option<usize>,
            Option<usize>,
            Option<f32>,
            f64,
            usize,
            f64,
            f64,
        );
        let mut cand: HashMap<usize, CandEntry> =
            HashMap::with_capacity(bm25_ranked.len() + vec_ranked.len() + 16);
        if eff_bw > 0.0 {
            for (r, &(slot, _)) in bm25_ranked.iter().enumerate() {
                let doc = &self.docs[slot];
                let cached = &fast.cached_snippets[slot];
                if doc.stage != Stage::Superseded
                    && is_searchable_privacy_class(&doc.privacy_class)
                    && !cached.hard_blocked
                {
                    let contrib = eff_bw / (k + (r + 1) as f64);
                    let e = cand
                        .entry(slot)
                        .or_insert((None, None, None, 0.0, 0, 0.0, 0.0));
                    e.0 = Some(r + 1);
                    e.3 += contrib;
                    e.5 += contrib;
                }
            }
        }
        if eff_vw > 0.0 {
            for (r, &(slot, cos)) in vec_ranked.iter().enumerate() {
                let cached = &fast.cached_snippets[slot];
                if !cached.hard_blocked {
                    let contrib = eff_vw / (k + (r + 1) as f64);
                    let e = cand
                        .entry(slot)
                        .or_insert((None, None, None, 0.0, 0, 0.0, 0.0));
                    e.1 = Some(r + 1);
                    e.2 = Some(cos);
                    e.3 += contrib;
                    e.6 += contrib;
                }
            }
        }

        let mut seeds: Vec<(usize, f64)> = cand.iter().map(|(&s, v)| (s, v.3)).collect();
        seeds.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| self.docs[a.0].doc_id.cmp(&self.docs[b.0].doc_id))
        });
        seeds.truncate(12);
        for (ss, sc) in seeds {
            for &(nbr, ref rel) in self.out_links[ss].iter().chain(self.in_links[ss].iter()) {
                let ndoc = &self.docs[nbr];
                let ncached = &fast.cached_snippets[nbr];
                if ndoc.stage == Stage::Superseded
                    || !is_searchable_privacy_class(&ndoc.privacy_class)
                    || ncached.hard_blocked
                {
                    continue;
                }
                let boost = sc
                    * if rel == "contradicts" || rel == "trades_off_with" {
                        0.15
                    } else {
                        0.30
                    };
                let e = cand
                    .entry(nbr)
                    .or_insert((None, None, None, 0.0, 1, 0.0, 0.0));
                e.3 += boost;
            }
        }

        let now = now_unix_secs();
        let mut hits = Vec::with_capacity(cand.len());
        for (slot, (bm_r, vec_r, cos, rrf, hops, bm25c, vecc)) in cand {
            let doc = &self.docs[slot];
            let cached = &fast.cached_snippets[slot];
            if doc.stage == Stage::Superseded
                || !is_searchable_privacy_class(&doc.privacy_class)
                || cached.hard_blocked
            {
                continue;
            }
            let Some(ref cached_snippet) = cached.snippet else {
                continue;
            };
            let age_days = ((now - doc.last_access).max(0) as f64) / 86_400.0;
            let act_r = (doc.access_count as f64).ln_1p() / (1.0 + age_days).powf(0.5);
            let st_b = match doc.stage {
                Stage::Verified => 0.0025,
                Stage::Draft => 0.001,
                _ => 0.0,
            };
            let contradicted = self.in_links[slot]
                .iter()
                .chain(self.out_links[slot].iter())
                .any(|(_, r)| r == "contradicts" || r == "trades_off_with");
            let score = (rrf + act_r * 0.002 + st_b) * if contradicted { 0.92 } else { 1.0 };
            let mut linked_ids: Vec<String> = self.out_links[slot]
                .iter()
                .filter(|&&(d, _)| self.docs[d].searchable)
                .map(|&(d, _)| self.docs[d].doc_id.clone())
                .chain(
                    self.in_links[slot]
                        .iter()
                        .filter(|&&(s, _)| self.docs[s].searchable)
                        .map(|&(s, _)| self.docs[s].doc_id.clone()),
                )
                .collect();
            linked_ids.sort();
            linked_ids.dedup();
            linked_ids.truncate(5);
            let explain_data = ScoreExplain {
                bm25_contrib: bm25c,
                vec_contrib: vecc,
                rrf_raw: rrf,
                activity_boost: act_r * 0.002,
                stage_boost: st_b,
            };
            hits.push(SearchHit {
                doc_id: doc.doc_id.clone(),
                rel_path: doc.rel_path.clone(),
                parent_dir: doc.parent_dir.clone(),
                title: cached.title.clone(),
                stage: doc.stage.as_str().into(),
                trust: doc.trust.as_str().into(),
                score: (score * 100_000.0).round() / 100_000.0,
                bm25_rank: bm_r,
                vec_rank: vec_r,
                vec_cosine: cos,
                graph_hops: hops,
                contradicted,
                snippet: cached_snippet.clone(),
                linked_ids,
                last_access: doc.last_access,
                explain: Some(explain_data),
                privacy_class: doc.privacy_class.clone(),
                exchange_opening: None,
                exchange_closing: None,
                exchange_next_prompt: None,
            });
        }
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        if let Some((cs, cid)) = cursor_bound {
            hits.retain(|h| h.score < cs || (h.score == cs && h.doc_id.as_str() > cid.as_str()));
        }
        let total_hit_count = hits.len();
        hits.truncate(top_k);
        let nc = hits.last().map(|h| encode_cursor(h.score, &h.doc_id));
        Ok(SearchOutcome {
            load_ms: self.load_ms,
            query_ms: t0.elapsed().as_secs_f64() * 1000.0,
            doc_count: self.docs.len(),
            hits,
            next_cursor: nc,
            total_hit_count,
            vector_missing,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search(
        &self,
        root: &Path,
        query: &str,
        top_k: usize,
        mode: EmbedMode,
        model: &str,
        after_cursor: Option<&str>,
        weights: Option<(f64, f64)>,
        rrf_k: Option<f64>,
    ) -> Result<SearchOutcome, String> {
        self.search_with_cached_conn(
            root,
            query,
            top_k,
            mode,
            model,
            after_cursor,
            weights,
            rrf_k,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search_with_cached_conn(
        &self,
        root: &Path,
        query: &str,
        top_k: usize,
        mode: EmbedMode,
        model: &str,
        after_cursor: Option<&str>,
        weights: Option<(f64, f64)>,
        rrf_k: Option<f64>,
        cached_conn: Option<&Mutex<Option<CachedIndexConn>>>,
    ) -> Result<SearchOutcome, String> {
        let (bw, vw) = weights.unwrap_or((1.0, 1.0));
        if bw + vw <= 0.0 {
            return Err("bm25-weight + vector-weight must be > 0".into());
        }
        if mode == EmbedMode::Hash && vw == 0.0 {
            return self.search_fast(query, top_k, after_cursor, weights, rrf_k);
        }
        let k = rrf_k.unwrap_or(60.0);
        let t0 = Instant::now();
        let bm25_hits = if let Some(cache) = cached_conn {
            let mut slot = cache.lock().unwrap_or_else(|e| e.into_inner());
            let db_path = index_db_path(root);
            let cur_meta = fs::metadata(&db_path).map_err(|e| {
                *slot = None;
                format!("open index.sqlite: {e}")
            })?;
            #[cfg(unix)]
            let stale = {
                use std::os::unix::fs::MetadataExt;
                match slot.as_ref() {
                    Some(c) => c.dev != cur_meta.dev() || c.ino != cur_meta.ino(),
                    None => true,
                }
            };
            #[cfg(not(unix))]
            let stale = {
                let _ = cur_meta;
                slot.is_none()
            };
            if stale {
                *slot = None;
                *slot = Some(open_cached_index_conn(root)?);
            }
            let conn = &slot.as_ref().expect("cached index conn populated").conn;
            query_fts5_bm25(conn, query, &self.id_to_slot, 60)?
        } else {
            let conn =
                Connection::open_with_flags(index_db_path(root), OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(|e| format!("open index.sqlite: {e}"))?;
            check_sqlite_version(&conn)?;
            let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));
            query_fts5_bm25(&conn, query, &self.id_to_slot, 60)?
        };

        let mut vec_ranked = Vec::new();
        if self.vec_dim > 0 && !self.docs.is_empty() {
            let eff_m = if mode == EmbedMode::Ollama
                && !self.vec_model.is_empty()
                && !self.vec_model.starts_with("hash-")
            {
                &self.vec_model
            } else {
                model
            };
            let (qdim, qvecs) = embed_texts(&[query], mode, eff_m, self.vec_dim)?;
            if qdim == self.vec_dim && !qvecs.is_empty() {
                let (qv, qn) = (&qvecs[0].0, norm_i8(&qvecs[0].0));
                let qf32: Vec<f32> = qvecs[0].0.iter().map(|&b| b as f32).collect();
                let qf32_norm = qf32.iter().map(|x| x * x).sum::<f32>().sqrt();
                if qn > 1e-6 {
                    for (slot, chunk) in self.vec_matrix.chunks_exact(self.vec_dim).enumerate() {
                        if self.docs[slot].searchable && self.vec_norms[slot] > 1e-6 {
                            let cos = quantized_cosine(
                                chunk,
                                self.vec_norms[slot],
                                qv,
                                qn,
                                self.vec_f32_fallback.get(&slot).map(|v| v.as_slice()),
                                &qf32,
                                qf32_norm,
                            );
                            if cos > 0.0 {
                                vec_ranked.push((slot, cos));
                            }
                        }
                    }
                    vec_ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
                    vec_ranked.truncate(60);
                }
            }
        }

        type C = (
            Option<usize>,
            Option<usize>,
            Option<f32>,
            f64,
            usize,
            f64,
            f64,
        );
        let mut cand: HashMap<usize, C> = HashMap::new();
        for (r, &slot) in bm25_hits.iter().enumerate() {
            if self.docs[slot].searchable {
                let contrib = bw / (k + (r + 1) as f64);
                let e = cand
                    .entry(slot)
                    .or_insert((None, None, None, 0.0, 0, 0.0, 0.0));
                e.0 = Some(r + 1);
                e.3 += contrib;
                e.5 += contrib;
            }
        }
        for (r, &(slot, cos)) in vec_ranked.iter().enumerate() {
            if self.docs[slot].searchable {
                let contrib = vw / (k + (r + 1) as f64);
                let e = cand
                    .entry(slot)
                    .or_insert((None, None, None, 0.0, 0, 0.0, 0.0));
                e.1 = Some(r + 1);
                e.2 = Some(cos);
                e.3 += contrib;
                e.6 += contrib;
            }
        }
        let mut seeds: Vec<(usize, f64)> = cand.iter().map(|(&s, v)| (s, v.3)).collect();
        seeds.sort_by(|a, b| b.1.total_cmp(&a.1));
        seeds.truncate(12);
        for (ss, sc) in seeds {
            for &(nbr, ref rel) in self.out_links[ss].iter().chain(self.in_links[ss].iter()) {
                if !self.docs[nbr].searchable {
                    continue;
                }
                let boost = sc
                    * if rel == "contradicts" || rel == "trades_off_with" {
                        0.15
                    } else {
                        0.30
                    };
                let e = cand
                    .entry(nbr)
                    .or_insert((None, None, None, 0.0, 1, 0.0, 0.0));
                e.3 += boost;
            }
        }

        let now = now_unix_secs();
        let mut hits = Vec::with_capacity(cand.len());
        for (slot, (bm_r, vec_r, cos, rrf, hops, bm25c, vecc)) in cand {
            let doc = &self.docs[slot];
            let age_days = ((now - doc.last_access).max(0) as f64) / 86_400.0;
            let act_r = (doc.access_count as f64).ln_1p() / (1.0 + age_days).powf(0.5);
            let st_b = match doc.stage {
                Stage::Verified => 0.0025,
                Stage::Draft => 0.001,
                _ => 0.0,
            };
            let contradicted = self.in_links[slot]
                .iter()
                .chain(self.out_links[slot].iter())
                .any(|(_, r)| r == "contradicts" || r == "trades_off_with");
            let score = (rrf + act_r * 0.002 + st_b) * if contradicted { 0.92 } else { 1.0 };
            let raw_snip: String = doc
                .body_text
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(200)
                .collect();
            let scan = scan_privacy(&raw_snip);
            if scan.hard_blocked {
                continue;
            }
            let snippet = if doc.trust == Trust::U {
                wrap_untrusted_quote(&scan.cleaned_text)
            } else {
                scan.cleaned_text
            };
            let mut linked_ids: Vec<String> = self.out_links[slot]
                .iter()
                .filter(|&&(d, _)| self.docs[d].searchable)
                .map(|&(d, _)| self.docs[d].doc_id.clone())
                .chain(
                    self.in_links[slot]
                        .iter()
                        .filter(|&&(s, _)| self.docs[s].searchable)
                        .map(|&(s, _)| self.docs[s].doc_id.clone()),
                )
                .collect();
            linked_ids.sort();
            linked_ids.dedup();
            linked_ids.truncate(5);
            let explain_data = ScoreExplain {
                bm25_contrib: bm25c,
                vec_contrib: vecc,
                rrf_raw: rrf,
                activity_boost: act_r * 0.002,
                stage_boost: st_b,
            };
            hits.push(SearchHit {
                doc_id: doc.doc_id.clone(),
                rel_path: doc.rel_path.clone(),
                parent_dir: doc.parent_dir.clone(),
                title: scan_privacy(&doc.title).cleaned_text,
                stage: doc.stage.as_str().into(),
                trust: doc.trust.as_str().into(),
                score: (score * 100_000.0).round() / 100_000.0,
                bm25_rank: bm_r,
                vec_rank: vec_r,
                vec_cosine: cos,
                graph_hops: hops,
                contradicted,
                snippet,
                linked_ids,
                last_access: doc.last_access,
                explain: Some(explain_data),
                privacy_class: doc.privacy_class.clone(),
                exchange_opening: None,
                exchange_closing: None,
                exchange_next_prompt: None,
            });
        }
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        if let Some(c) = after_cursor {
            let (cs, cid) = decode_cursor(c)?;
            hits.retain(|h| h.score < cs || (h.score == cs && h.doc_id.as_str() > cid.as_str()));
        }
        let total_hit_count = hits.len();
        hits.truncate(top_k);
        let nc = hits.last().map(|h| encode_cursor(h.score, &h.doc_id));
        let vector_missing = self.vec_dim == 0;
        Ok(SearchOutcome {
            load_ms: self.load_ms,
            query_ms: t0.elapsed().as_secs_f64() * 1000.0,
            doc_count: self.docs.len(),
            hits,
            next_cursor: nc,
            total_hit_count,
            vector_missing,
        })
    }
}

fn encode_cursor(s: f64, id: &str) -> String {
    format!("{:016x}:{}", s.to_bits(), id)
}

fn decode_cursor(c: &str) -> Result<(f64, String), String> {
    let (h, id) = c.split_once(':').ok_or("invalid cursor")?;
    Ok((
        f64::from_bits(u64::from_str_radix(h, 16).map_err(|_| "bad cursor hex")?),
        id.into(),
    ))
}

pub fn wrap_untrusted_quote(text: &str) -> String {
    format!(
        "[UNVERIFIED_EXTERNAL] \"\"\"{}\"\"\" [/UNVERIFIED_EXTERNAL]",
        text.replace("\"\"\"", "'''")
    )
}

fn build_fts5_expr(query: &str) -> String {
    let mut phrases = Vec::new();
    let mut remainder = String::new();
    let mut chars = query.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            let mut phrase = String::new();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                phrase.push(c);
            }
            let p = phrase.trim().to_string();
            if !p.is_empty() {
                phrases.push(p);
            }
        } else {
            remainder.push(ch);
        }
    }
    let tokens = tokenize(&remainder);
    let filtered: Vec<&str> = tokens
        .iter()
        .map(String::as_str)
        .filter(|t| !FTS_STOPWORDS.contains(t))
        .collect();
    let word_tokens = if filtered.is_empty() {
        tokens.iter().map(String::as_str).collect::<Vec<_>>()
    } else {
        filtered
    };
    let mut parts = Vec::new();
    for p in &phrases {
        parts.push(format!("\"{}\"", p.replace('"', "")));
    }
    for w in &word_tokens {
        parts.push(format!("\"{}\"", w.replace('"', "")));
    }
    if phrases.is_empty() {
        parts.join(" OR ")
    } else {
        parts.join(" AND ")
    }
}

pub fn query_fts5_bm25(
    conn: &Connection,
    query: &str,
    id_to_slot: &HashMap<String, usize>,
    limit: usize,
) -> Result<Vec<usize>, String> {
    let expr = build_fts5_expr(query);
    if expr.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT d.doc_id FROM docs_fts JOIN docs d ON d.rowid = docs_fts.rowid WHERE docs_fts MATCH ?1 AND d.stage != 'superseded' AND LOWER(TRIM(COALESCE(d.privacy_class, ''))) IN ('', 'zone0', 'zone1', 'public', 'internal') ORDER BY bm25(docs_fts, {DEFAULT_TITLE_BOOST}, 1.0) ASC LIMIT ?2"
    );
    let mut st = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(params![expr, limit as i64], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    Ok(rows
        .flatten()
        .filter_map(|id| id_to_slot.get(&id).copied())
        .collect())
}

#[inline]
fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    let n = a.len().min(b.len());
    let chunks = n / 4;
    let (mut s0, mut s1, mut s2, mut s3) = (0i32, 0i32, 0i32, 0i32);
    for i in 0..chunks {
        let base = i * 4;
        s0 += (a[base] as i32) * (b[base] as i32);
        s1 += (a[base + 1] as i32) * (b[base + 1] as i32);
        s2 += (a[base + 2] as i32) * (b[base + 2] as i32);
        s3 += (a[base + 3] as i32) * (b[base + 3] as i32);
    }
    let mut sum = s0 + s1 + s2 + s3;
    for i in (chunks * 4)..n {
        sum += (a[i] as i32) * (b[i] as i32);
    }
    sum
}

#[inline]
fn norm_i8(v: &[i8]) -> f32 {
    let n = v.len();
    let chunks = n / 4;
    let (mut s0, mut s1, mut s2, mut s3) = (0i32, 0i32, 0i32, 0i32);
    for i in 0..chunks {
        let base = i * 4;
        s0 += (v[base] as i32) * (v[base] as i32);
        s1 += (v[base + 1] as i32) * (v[base + 1] as i32);
        s2 += (v[base + 2] as i32) * (v[base + 2] as i32);
        s3 += (v[base + 3] as i32) * (v[base + 3] as i32);
    }
    let mut sum = s0 + s1 + s2 + s3;
    for &x in &v[(chunks * 4)..n] {
        sum += (x as i32) * (x as i32);
    }
    (sum as f32).sqrt()
}

#[inline]
pub fn quantized_cosine(
    i8_chunk: &[i8],
    i8_norm: f32,
    query_i8: &[i8],
    query_i8_norm: f32,
    f32_fallback: Option<&[f32]>,
    query_f32: &[f32],
    query_f32_norm: f32,
) -> f32 {
    if let Some(f32_vec) = f32_fallback {
        let f32_norm = f32_vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        if f32_norm > 1e-6 && query_f32_norm > 1e-6 {
            let dot: f32 = f32_vec.iter().zip(query_f32.iter()).map(|(a, b)| a * b).sum();
            dot / (f32_norm * query_f32_norm)
        } else {
            0.0
        }
    } else if i8_norm > 1e-6 && query_i8_norm > 1e-6 {
        (dot_i8(i8_chunk, query_i8) as f32) / (i8_norm * query_i8_norm)
    } else {
        0.0
    }
}

pub fn purge_reclassified_vectors(conn: &Connection) -> Result<usize, String> {
    conn.execute(
        "DELETE FROM doc_vectors WHERE doc_id IN (SELECT doc_id FROM docs WHERE LOWER(TRIM(privacy_class)) NOT IN ('', 'zone0', 'zone1', 'public', 'internal'))",
        [],
    )
    .map_err(|e| format!("purge reclassified vectors: {e}"))
}

fn strip_heading(s: &str) -> &str {
    let t = s.trim_start();
    if t.starts_with('#') {
        t.trim_start_matches('#').trim_start()
    } else {
        t
    }
}

fn trunc_word(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.into();
    }
    let bound = floor_char_boundary_idx(s, max);
    let c = s[..bound].rfind(char::is_whitespace).unwrap_or(bound);
    let c = floor_char_boundary_idx(s, c);
    format!("{}...", &s[..c])
}

fn rank_tag(h: &SearchHit) -> String {
    let mut t = String::new();
    if let Some(r) = h.bm25_rank {
        t.push_str(&format!(" bm{r}"));
    }
    if let Some(r) = h.vec_rank {
        t.push_str(&format!(" v{r}"));
    }
    t
}

fn stage_mark(s: &str) -> &str {
    match s {
        "raw" => " [RAW]",
        "canonical" => " [CANONICAL]",
        _ => "",
    }
}

pub fn pack_context(
    root: &Path,
    query: &str,
    lens: PackLens,
    mode: EmbedMode,
    model: &str,
) -> Result<(SearchOutcome, String), String> {
    let eng = RamEngine::load(root)?;
    let mut outcome = eng.search(
        root,
        query,
        10,
        mode,
        model,
        None,
        Some(lens.rrf_weights()),
        Some(lens.rrf_k()),
    )?;
    let _ = enrich_hits_with_exchange_frames(root, &mut outcome.hits);
    let packed = format_packed_lens(&eng, &outcome, query, lens);
    Ok((outcome, packed))
}

pub fn format_packed_lens(
    eng: &RamEngine,
    outcome: &SearchOutcome,
    query: &str,
    lens: PackLens,
) -> String {
    let hits = &outcome.hits;
    match lens {
        PackLens::TvVoice => {
            let ok_v = !hits.is_empty()
                && hits
                    .iter()
                    .take(3)
                    .all(|h| h.trust == "T" && h.stage == "verified");
            let mut words = vec![
                if ok_v { "VERIFIED" } else { "REPORTED" }.to_string(),
                "|".into(),
            ];
            for h in hits.iter().take(3) {
                for w in format!("{}: {}", strip_heading(&h.title), strip_heading(&h.snippet))
                    .split_whitespace()
                {
                    if words.len() >= 60 {
                        break;
                    }
                    words.push(w.to_string());
                }
                if words.len() >= 60 {
                    break;
                }
            }
            if hits.is_empty() {
                words.push("No matching non-superseded records.".into());
            }
            words.join(" ")
        }
        PackLens::DeskTree => {
            let mut out = String::from("- smk desk_tree\n");
            for h in hits {
                let lstr = if h.linked_ids.is_empty() {
                    String::new()
                } else {
                    format!(" links=[{}]", h.linked_ids.join(","))
                };
                let rt = rank_tag(h);
                let sm = stage_mark(&h.stage);
                out.push_str(&format!(
                    "  - {} ({}){sm}\n    - [{} trust={} score={:.4}{rt}{lstr}] {}\n    - {}\n",
                    h.parent_dir,
                    h.doc_id,
                    h.stage,
                    h.trust,
                    h.score,
                    strip_heading(&h.title),
                    trunc_word(strip_heading(&h.snippet), 200)
                ));
            }
            let (bw, vw) = lens.rrf_weights();
            out.push_str(&format!(
                "[ops-delta] docs={} hits={} preset={} k={} bw={bw} vw={vw} load_ms={:.2} query_ms={:.2}\n",
                outcome.doc_count,
                hits.len(),
                lens.preset_name(),
                lens.rrf_k() as u32,
                outcome.load_ms,
                outcome.query_ms
            ));
            out
        }
        PackLens::MobileTriage => {
            let mut out = String::from("- mobile_triage (top 3)\n");
            for (i, h) in hits.iter().take(3).enumerate() {
                out.push_str(&format!(
                    "  - {}. [{}|{}] {} ({}) - {}\n",
                    i + 1,
                    h.stage,
                    h.trust,
                    strip_heading(&h.title),
                    h.doc_id,
                    trunc_word(strip_heading(&h.snippet), 120)
                ));
            }
            out.push_str(&format!(
                "[ops-delta] docs={} shown={}\n",
                outcome.doc_count,
                hits.len().min(3)
            ));
            out
        }
        PackLens::AgentPack => {
            let header = "[SMK-AGENT-PACK v1] stage!=superseded trust=U-quoted\n";
            let (bw, vw) = lens.rrf_weights();
            let footer = format!(
                "[ops-delta] query={query:?} docs={} hits={} preset={} k={} bw={bw} vw={vw} load_ms={:.2} query_ms={:.2}\n",
                outcome.doc_count,
                hits.len(),
                lens.preset_name(),
                lens.rrf_k() as u32,
                outcome.load_ms,
                outcome.query_ms
            );
            let budget = 4096usize.saturating_sub(header.len() + footer.len() + 16);
            let fast = eng.fast_index();
            let (mut body, mut inc) = (String::new(), HashSet::new());
            for h in hits {
                let rt = rank_tag(h);
                let sm = stage_mark(&h.stage);
                let line = format!(
                    "- {}{sm} [{}|{}|{:.4}{rt}] {}: {}\n",
                    h.doc_id,
                    h.stage,
                    h.trust,
                    h.score,
                    strip_heading(&h.title),
                    trunc_word(strip_heading(&h.snippet), 200)
                );
                if body.len() + line.len() > budget {
                    break;
                }
                body.push_str(&line);
                inc.insert(h.doc_id.clone());
                for dep_id in &h.linked_ids {
                    if inc.contains(dep_id) {
                        continue;
                    }
                    if let Some(&slot) = eng.id_to_slot.get(dep_id) {
                        let dep = &eng.docs[slot];
                        if dep.stage == Stage::Superseded
                            || !is_searchable_privacy_class(&dep.privacy_class)
                        {
                            continue;
                        }
                        let cached = &fast.cached_snippets[slot];
                        if cached.hard_blocked {
                            continue;
                        }
                        let Some(ref qs) = cached.snippet else {
                            continue;
                        };
                        let dline = format!(
                            "  - dep {} [{}|{}] {}: {}\n",
                            dep.doc_id,
                            dep.stage.as_str(),
                            dep.trust.as_str(),
                            strip_heading(&cached.title),
                            trunc_word(qs, 100)
                        );
                        if body.len() + dline.len() <= budget {
                            body.push_str(&dline);
                            inc.insert(dep_id.clone());
                        }
                    }
                }
            }
            let mut full = format!("{header}{body}{footer}");
            if full.len() > 4096 {
                let mut c = 4096;
                while !full.is_char_boundary(c) {
                    c -= 1;
                }
                full.truncate(c);
            }
            full
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChunkRefreshDecision {
    pub doc_id: String,
    pub skip: bool,
    pub reason: String,
}

pub fn should_skip_chunk_refresh(
    root: &Path,
    doc_shas: &[(&str, &str)],
) -> Result<Vec<ChunkRefreshDecision>, String> {
    let db_path = index_db_path(root);
    if !db_path.exists() {
        return Ok(doc_shas
            .iter()
            .map(|&(id, _)| ChunkRefreshDecision {
                doc_id: id.into(),
                skip: false,
                reason: "no_db".into(),
            })
            .collect());
    }
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open index: {e}"))?;
    if conn.prepare("SELECT sha256 FROM docs WHERE doc_id = ?1").is_err() {
        return Ok(doc_shas
            .iter()
            .map(|&(id, _)| ChunkRefreshDecision {
                doc_id: id.into(),
                skip: false,
                reason: "no_docs_table".into(),
            })
            .collect());
    }
    let mut stmt = conn
        .prepare("SELECT sha256 FROM docs WHERE doc_id = ?1")
        .map_err(|e| format!("prepare: {e}"))?;
    let mut decisions = Vec::with_capacity(doc_shas.len());
    for &(doc_id, current_sha) in doc_shas {
        let stored_sha: Option<String> = stmt.query_row(params![doc_id], |r| r.get(0)).ok();
        let (skip, reason) = match stored_sha {
            Some(ref s) if s == current_sha => (true, "sha_match".to_string()),
            Some(_) => (false, "sha_changed".into()),
            None => (false, "not_found".into()),
        };
        decisions.push(ChunkRefreshDecision {
            doc_id: doc_id.into(),
            skip,
            reason,
        });
    }
    Ok(decisions)
}

pub fn purge_chunks_for_doc(conn: &Connection, doc_id: &str) -> Result<usize, String> {
    conn.execute("DELETE FROM doc_chunks WHERE doc_id = ?1", params![doc_id])
        .map_err(|e| format!("purge_chunks: {e}"))
}

pub fn purge_orphan_chunks(root: &Path, doc_ids: &[&str]) -> Result<usize, String> {
    let db_path = index_db_path(root);
    if !db_path.exists() {
        return Ok(0);
    }
    let conn = Connection::open(&db_path).map_err(|e| format!("open index: {e}"))?;
    if conn.prepare("SELECT 1 FROM doc_chunks LIMIT 0").is_err() {
        return Ok(0);
    }
    let mut total = 0usize;
    for id in doc_ids {
        total += purge_chunks_for_doc(&conn, id)?;
    }
    Ok(total)
}

pub fn enrich_hits_with_exchange_frames(
    root: &Path,
    hits: &mut [SearchHit],
) -> Result<usize, String> {
    let db_path = index_db_path(root);
    if !db_path.exists() {
        return Ok(0);
    }
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open index db: {e}"))?;
    if conn.prepare("SELECT 1 FROM doc_chunks LIMIT 0").is_err() {
        return Ok(0);
    }
    let mut stmt = conn
        .prepare(
            "SELECT opening_prompt, closing_summary, next_prompt FROM doc_chunks WHERE doc_id = ?1 LIMIT 1",
        )
        .map_err(|e| format!("prepare doc_chunks: {e}"))?;
    let mut enriched = 0usize;
    for hit in hits.iter_mut() {
        if let Ok(row) = stmt.query_row(params![hit.doc_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            if !row.0.is_empty() {
                hit.exchange_opening = Some(row.0);
            }
            if !row.1.is_empty() {
                hit.exchange_closing = Some(row.1);
            }
            if !row.2.is_empty() {
                hit.exchange_next_prompt = Some(row.2);
            }
            enriched += 1;
        }
    }
    Ok(enriched)
}

#[derive(Clone, Debug, Serialize)]
pub struct VaultFsckResult {
    pub disk_only: Vec<String>,
    pub index_only: Vec<String>,
    pub matched: usize,
    pub clean: bool,
}

pub fn vault_fsck(root: &Path) -> Result<VaultFsckResult, String> {
    reject_cloud_sync_path(root)?;
    let db_path = index_db_path(root);
    let mut disk_files: HashSet<String> = HashSet::new();
    let mut md_entries = Vec::new();
    collect_md(root, root, 0, &mut md_entries)?;
    for (rel, _, _) in &md_entries {
        disk_files.insert(rel.clone());
    }
    let mut index_files: HashSet<String> = HashSet::new();
    if db_path.exists() {
        let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare("SELECT rel_path FROM docs")
            .map_err(|e| e.to_string())?;
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok())
            .collect();
        for rp in rows {
            index_files.insert(rp);
        }
    }
    let mut disk_only: Vec<String> = disk_files.difference(&index_files).cloned().collect();
    let mut index_only: Vec<String> = index_files.difference(&disk_files).cloned().collect();
    disk_only.sort();
    index_only.sort();
    let matched = disk_files.intersection(&index_files).count();
    let clean = disk_only.is_empty() && index_only.is_empty();
    Ok(VaultFsckResult {
        disk_only,
        index_only,
        matched,
        clean,
    })
}

pub fn unicode_fold_char(c: char) -> char {
    match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' => 'i',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ō' | 'ŏ' | 'ő' => 'o',
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
        'ñ' | 'ń' | 'ņ' | 'ň' => 'n',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'ý' | 'ÿ' => 'y',
        'ś' | 'ŝ' | 'ş' | 'š' => 's',
        'ž' | 'ź' | 'ż' => 'z',
        'ð' | 'đ' | 'ď' => 'd',
        'ř' | 'ŕ' => 'r',
        'ł' | 'ĺ' | 'ļ' | 'ľ' => 'l',
        'ţ' | 'ť' => 't',
        'ğ' | 'ĝ' | 'ġ' | 'ģ' => 'g',
        _ => c,
    }
}

pub fn unicode_fold_str(s: &str) -> String {
    if s.is_ascii() {
        let mut out = String::with_capacity(s.len());
        for &b in s.as_bytes() {
            out.push(b.to_ascii_lowercase() as char);
        }
        return out;
    }
    let nfkc = unicode_nfkc_normalize(s);
    nfkc.chars()
        .map(|c| unicode_fold_char(c.to_lowercase().next().unwrap_or(c)))
        .collect()
}

pub fn unicode_nfkc_normalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{00B2}' => out.push('2'),
            '\u{00B3}' => out.push('3'),
            '\u{00B9}' => out.push('1'),
            '\u{2070}' => out.push('0'),
            '\u{2074}' => out.push('4'),
            '\u{2075}' => out.push('5'),
            '\u{2076}' => out.push('6'),
            '\u{2077}' => out.push('7'),
            '\u{2078}' => out.push('8'),
            '\u{2079}' => out.push('9'),
            '\u{2080}' => out.push('0'),
            '\u{2081}' => out.push('1'),
            '\u{2082}' => out.push('2'),
            '\u{2083}' => out.push('3'),
            '\u{2084}' => out.push('4'),
            '\u{00BC}' => out.push_str("1/4"),
            '\u{00BD}' => out.push_str("1/2"),
            '\u{00BE}' => out.push_str("3/4"),
            '\u{FF01}'..='\u{FF5E}' => {
                out.push(char::from_u32(c as u32 - 0xFF00 + 0x20).unwrap_or(c));
            }
            _ => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct UnicodeNfkcTermsResult {
    pub terms: Vec<String>,
    pub normalized_count: usize,
}

pub fn unicode_nfkc_terms(raw_terms: &[String]) -> UnicodeNfkcTermsResult {
    let mut normalized_count = 0usize;
    let terms: Vec<String> = raw_terms
        .iter()
        .map(|t| {
            let n = unicode_nfkc_normalize(t);
            if n != *t {
                normalized_count += 1;
            }
            n
        })
        .collect();
    UnicodeNfkcTermsResult {
        terms,
        normalized_count,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UnicodeNormalizeResult {
    pub tokens: Vec<String>,
    pub normalized_count: usize,
}

pub fn unicode_normalize_tokens(raw: &[String]) -> UnicodeNormalizeResult {
    let mut normalized_count = 0usize;
    let tokens: Vec<String> = raw
        .iter()
        .map(|t| {
            let n = unicode_nfkc_normalize(t);
            if n != *t {
                normalized_count += 1;
            }
            n
        })
        .collect();
    UnicodeNormalizeResult {
        tokens,
        normalized_count,
    }
}

pub(crate) fn floor_char_boundary_idx(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[derive(Debug, Clone, Serialize)]
pub struct AssembledExchangeFrame {
    pub doc_id: String,
    pub opening_prompt: String,
    pub matched_content: String,
    pub closing_summary: String,
    pub next_prompt: String,
    pub bm25_rank: f32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub frame_open: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub frame_close: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_chunk_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FramedContextAssemblyResult {
    pub frames: Vec<AssembledExchangeFrame>,
    pub from_chunks: usize,
    pub from_fallback: usize,
}

pub fn framed_context_assembly(
    root: &Path,
    hits: &[SearchHit],
) -> Result<FramedContextAssemblyResult, String> {
    let db_path = index_db_path(root);
    if !db_path.exists() {
        return Ok(FramedContextAssemblyResult {
            frames: Vec::new(),
            from_chunks: 0,
            from_fallback: 0,
        });
    }
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open index db: {e}"))?;
    let has_chunks = conn.prepare("SELECT 1 FROM doc_chunks LIMIT 0").is_ok();
    let has_chunk_pc = conn.prepare("SELECT privacy_class FROM doc_chunks LIMIT 0").is_ok();
    let has_docs_pc = conn.prepare("SELECT privacy_class FROM docs LIMIT 0").is_ok();
    if !has_docs_pc {
        return Ok(FramedContextAssemblyResult {
            frames: Vec::new(),
            from_chunks: 0,
            from_fallback: 0,
        });
    }
    let sql = "SELECT opening_prompt, matched_chunk, closing_summary, next_prompt, chunk_id FROM doc_chunks WHERE doc_id = ?1 AND LOWER(TRIM(COALESCE(privacy_class, ''))) IN ('zone0', 'public') LIMIT 1";
    let mut frames = Vec::new();
    let mut from_chunks = 0usize;
    let mut from_fallback = 0usize;

    for hit in hits {
        if !is_public_privacy_class_strict(&hit.privacy_class) {
            continue;
        }
        let doc_pc = match conn.query_row(
            "SELECT COALESCE(privacy_class, '') FROM docs WHERE doc_id = ?1 LIMIT 1",
            params![hit.doc_id],
            |r| r.get::<_, String>(0),
        ) {
            Ok(pc) => pc,
            Err(_) => continue,
        };
        if !is_public_privacy_class_strict(&doc_pc) {
            continue;
        }
        let mut found_chunk = false;
        let mut chunk_failed = false;
        if has_chunks {
            if !has_chunk_pc {
                continue;
            }
            let blocked_cnt: i64 = match conn.query_row(
                "SELECT COUNT(*) FROM doc_chunks WHERE doc_id = ?1 AND LOWER(TRIM(COALESCE(privacy_class, ''))) NOT IN ('zone0', 'public')",
                params![hit.doc_id],
                |r| r.get(0),
            ) {
                Ok(cnt) => cnt,
                Err(_) => continue,
            };
            if blocked_cnt > 0 {
                continue;
            }
            match conn.query_row(sql, params![hit.doc_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            }) {
                Ok(row) => {
                    frames.push(AssembledExchangeFrame {
                        doc_id: hit.doc_id.clone(),
                        frame_open: row.0.clone(),
                        opening_prompt: row.0,
                        matched_content: row.1,
                        frame_close: row.2.clone(),
                        closing_summary: row.2,
                        next_prompt: row.3,
                        bm25_rank: hit.score as f32,
                        matched_chunk_id: Some(row.4),
                    });
                    from_chunks += 1;
                    found_chunk = true;
                }
                Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Err(_) => {
                    chunk_failed = true;
                }
            }
        }
        if chunk_failed {
            continue;
        }
        if !found_chunk {
            frames.push(AssembledExchangeFrame {
                doc_id: hit.doc_id.clone(),
                opening_prompt: String::new(),
                matched_content: hit.snippet.clone(),
                closing_summary: String::new(),
                next_prompt: String::new(),
                bm25_rank: hit.score as f32,
                frame_open: String::new(),
                frame_close: String::new(),
                matched_chunk_id: None,
            });
            from_fallback += 1;
        }
    }
    Ok(FramedContextAssemblyResult {
        frames,
        from_chunks,
        from_fallback,
    })
}

#[cfg(test)]
mod index_tests {
    use super::*;

    #[test]
    fn reindex_and_hybrid_search_exclude_private_and_superseded() {
        let dir = std::env::temp_dir().join(format!("smk_idx_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("notes")).unwrap();

        fs::write(
            dir.join("notes/pub.md"),
            "---\nid: d_pub\ntitle: Sovereign Beacon Public\nstage: verified\ntrust: T\nprivacy_class: Zone0\n---\nsovereign beacon shared anchor\n",
        )
        .unwrap();
        fs::write(
            dir.join("notes/priv.md"),
            "---\nid: d_priv\ntitle: Sovereign Beacon Private\nstage: verified\ntrust: T\nprivacy_class: Zone2\n---\nsovereign beacon private secret\n",
        )
        .unwrap();
        fs::write(
            dir.join("notes/old.md"),
            "---\nid: d_sup\ntitle: Sovereign Beacon Old\nstage: superseded\ntrust: T\nprivacy_class: Zone0\n---\nsovereign beacon outdated\n",
        )
        .unwrap();

        let rep = reindex_vault(&dir, EmbedMode::Hash, "hash").unwrap();
        assert_eq!(rep.indexed_docs, 3);

        let eng = RamEngine::load(&dir).unwrap();
        let hybrid = eng
            .search(
                &dir,
                "sovereign beacon",
                10,
                EmbedMode::Hash,
                "hash",
                None,
                Some((1.0, 1.0)),
                None,
            )
            .unwrap();
        assert_eq!(hybrid.hits.len(), 1);
        assert_eq!(hybrid.hits[0].doc_id, "d_pub");

        let fsck = vault_fsck(&dir).unwrap();
        assert!(fsck.clean);
        assert_eq!(fsck.matched, 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
