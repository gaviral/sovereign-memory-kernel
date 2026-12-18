//! Single-writer WAL (`journal/` chained SHA-256 JSONL with F_FULLFSYNC + single-creation dir fsync)
//! and `ops.sqlite` durable effect ledger (`WAL + FULL + F_FULLFSYNC`) with hash-chained audit trail.

use crate::safety::{
    check_sqlite_version, fullfsync_file, now_iso8601, now_unix_secs, reject_cloud_sync_path,
    reject_fenced_path, reject_special_file, sha256_hex, FENCED_PREFIXES,
};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

pub fn ops_db_path(root: &Path) -> PathBuf {
    root.join(".kernel").join("ops.sqlite")
}

pub fn journal_dir_path(root: &Path) -> PathBuf {
    root.join(".kernel").join("journal")
}

pub fn journal_file_path(root: &Path) -> PathBuf {
    journal_dir_path(root).join("events.jsonl")
}

pub const WAL_SIZE_WARN_BYTES: u64 = 10 * 1024 * 1024;
pub const DOTKERNEL_STATE_SUBDIRS: &[&str] = &["journal", "state", "cache", "locks"];
const BATCH_WINDOW_MS: i64 = 15;

/// RAII immediate SQLite transaction guard that rolls back on drop unless committed.
struct ImmediateTx<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, String> {
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("begin immediate: {e}"))?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<(), String> {
        self.conn
            .execute_batch("COMMIT")
            .map_err(|e| format!("commit: {e}"))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

/// Chained SHA-256 journal event written append-only before SQLite projection updates.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalEvent {
    pub seq: u64,
    pub ts_utc: String,
    pub op: String,
    pub doc_id: String,
    pub rel_path: String,
    pub parent_dir: String,
    pub depth: usize,
    pub title: String,
    pub stage: String,
    pub trust: String,
    pub privacy_class: String,
    pub body_text: String,
    pub tags: Vec<String>,
    pub links: Vec<(String, String)>,
    pub payload_sha256: String,
    pub prev_hash: String,
    pub event_hash: String,
}

pub fn compute_wal_event_hash(
    prev_hash: &str,
    seq: u64,
    op: &str,
    doc_id: &str,
    rel_path: &str,
    payload_sha256: &str,
) -> String {
    sha256_hex(format!("{prev_hash}|{seq}|{op}|{doc_id}|{rel_path}|{payload_sha256}").as_bytes())
}

#[derive(Clone, Debug, Serialize)]
pub struct WalVerifyReport {
    pub entries: usize,
    pub last_seq: u64,
    pub head_hash: String,
    pub intact: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_broken_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WalReplayReport {
    pub events_replayed: usize,
    pub docs_indexed: usize,
    pub head_hash: String,
    pub elapsed_ms: u128,
}

/// Input specification for appending one event to the single-writer WAL journal.
#[derive(Clone, Debug)]
pub struct WalWriteItem {
    pub op: String,
    pub doc_id: String,
    pub rel_path: String,
    pub parent_dir: String,
    pub depth: usize,
    pub title: String,
    pub stage: String,
    pub trust: String,
    pub privacy_class: String,
    pub body_text: String,
    pub tags: Vec<String>,
    pub links: Vec<(String, String)>,
}

/// Verify the append-only chained SHA-256 WAL journal at `<root>/.kernel/journal/events.jsonl`.
pub fn verify_wal_journal(root: &Path) -> Result<WalVerifyReport, String> {
    reject_cloud_sync_path(root)?;
    let path = journal_file_path(root);
    if !path.exists() {
        return Ok(WalVerifyReport {
            entries: 0,
            last_seq: 0,
            head_hash: "GENESIS".into(),
            intact: true,
            first_broken_seq: None,
            error: None,
        });
    }
    reject_special_file(&path)?;
    let file = open_readonly_nofollow(&path)?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut line = String::new();
    let mut expected_prev = "GENESIS".to_string();
    let mut expected_seq = 1u64;
    let mut entries = 0usize;

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read wal: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: WalEvent = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                return Ok(WalVerifyReport {
                    entries,
                    last_seq: expected_seq.saturating_sub(1),
                    head_hash: expected_prev,
                    intact: false,
                    first_broken_seq: Some(expected_seq),
                    error: Some(format!("json parse error at seq {expected_seq}: {e}")),
                });
            }
        };
        if ev.seq != expected_seq {
            return Ok(WalVerifyReport {
                entries,
                last_seq: expected_seq.saturating_sub(1),
                head_hash: expected_prev,
                intact: false,
                first_broken_seq: Some(ev.seq),
                error: Some(format!("seq gap: expected {expected_seq}, got {}", ev.seq)),
            });
        }
        if ev.prev_hash != expected_prev {
            return Ok(WalVerifyReport {
                entries,
                last_seq: expected_seq.saturating_sub(1),
                head_hash: expected_prev.clone(),
                intact: false,
                first_broken_seq: Some(ev.seq),
                error: Some(format!(
                    "prev_hash mismatch at seq {}: {} != {}",
                    ev.seq, ev.prev_hash, expected_prev
                )),
            });
        }
        let expected_payload_sha = sha256_hex(
            format!("{}\n{}\n{}", ev.title, ev.privacy_class, ev.body_text).as_bytes(),
        );
        if ev.payload_sha256 != expected_payload_sha {
            return Ok(WalVerifyReport {
                entries,
                last_seq: expected_seq.saturating_sub(1),
                head_hash: expected_prev,
                intact: false,
                first_broken_seq: Some(ev.seq),
                error: Some(format!("payload_sha256 mismatch at seq {}", ev.seq)),
            });
        }
        let calc = compute_wal_event_hash(
            &ev.prev_hash,
            ev.seq,
            &ev.op,
            &ev.doc_id,
            &ev.rel_path,
            &ev.payload_sha256,
        );
        if ev.event_hash != calc {
            return Ok(WalVerifyReport {
                entries,
                last_seq: expected_seq.saturating_sub(1),
                head_hash: expected_prev,
                intact: false,
                first_broken_seq: Some(ev.seq),
                error: Some(format!("event_hash mismatch at seq {}", ev.seq)),
            });
        }
        expected_prev = ev.event_hash;
        expected_seq += 1;
        entries += 1;
    }

    Ok(WalVerifyReport {
        entries,
        last_seq: expected_seq.saturating_sub(1),
        head_hash: expected_prev,
        intact: true,
        first_broken_seq: None,
        error: None,
    })
}

/// Append a batch (or single event) to the chained SHA-256 WAL journal.
/// Syncs the journal file on every call (`F_FULLFSYNC`), and fsyncs the parent
/// directory only when the journal file is newly created (single-creation barrier).
pub fn append_wal_events(root: &Path, items: &[WalWriteItem]) -> Result<WalEvent, String> {
    if items.is_empty() {
        return Err("append_wal_events requires at least one item".into());
    }
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;

    let jdir = journal_dir_path(root);
    fs::create_dir_all(&jdir).map_err(|e| format!("mkdir {}: {e}", jdir.display()))?;
    let jpath = journal_file_path(root);
    if jpath.exists() {
        reject_special_file(&jpath)?;
    }

    let report = verify_wal_journal(root)?;
    if !report.intact {
        return Err(format!(
            "wal_chain_corrupt: {}",
            report.error.unwrap_or_else(|| "unknown error".into())
        ));
    }

    let mut prev_hash = report.head_hash;
    let mut seq = report.last_seq + 1;
    let newly_created = !jpath.exists();

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    let file = opts
        .open(&jpath)
        .map_err(|e| format!("open wal {}: {e}", jpath.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "flock wal failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    let mut last_ev: Option<WalEvent> = None;
    let write_res: Result<(), String> = (|| {
        let mut writer = BufWriter::with_capacity(256 * 1024, &file);
        let ts = now_iso8601();
        for item in items {
            let payload_sha256 = sha256_hex(
                format!("{}\n{}\n{}", item.title, item.privacy_class, item.body_text).as_bytes(),
            );
            let event_hash = compute_wal_event_hash(
                &prev_hash,
                seq,
                &item.op,
                &item.doc_id,
                &item.rel_path,
                &payload_sha256,
            );
            let ev = WalEvent {
                seq,
                ts_utc: ts.clone(),
                op: item.op.clone(),
                doc_id: item.doc_id.clone(),
                rel_path: item.rel_path.clone(),
                parent_dir: item.parent_dir.clone(),
                depth: item.depth,
                title: item.title.clone(),
                stage: item.stage.clone(),
                trust: item.trust.clone(),
                privacy_class: item.privacy_class.clone(),
                body_text: item.body_text.clone(),
                tags: item.tags.clone(),
                links: item.links.clone(),
                payload_sha256,
                prev_hash: prev_hash.clone(),
                event_hash: event_hash.clone(),
            };
            serde_json::to_writer(&mut writer, &ev).map_err(|e| e.to_string())?;
            writer.write_all(b"\n").map_err(|e| e.to_string())?;
            prev_hash = event_hash;
            seq += 1;
            last_ev = Some(ev);
        }
        writer.flush().map_err(|e| e.to_string())?;
        fullfsync_file(&file)?;
        Ok(())
    })();

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
    }
    write_res?;

    if newly_created {
        if let Ok(dir) = File::open(&jdir) {
            let _ = fullfsync_file(&dir);
        }
    }

    Ok(last_ev.unwrap())
}

/// Replay the entire chained SHA-256 WAL journal into `index.sqlite` in a single transaction,
/// rebuilding `docs`, `doc_tags`, `doc_links`, and `docs_fts` from scratch (crash recovery).
pub fn replay_wal_to_index(root: &Path) -> Result<WalReplayReport, String> {
    let t0 = std::time::Instant::now();
    reject_cloud_sync_path(root)?;
    let vrep = verify_wal_journal(root)?;
    if !vrep.intact {
        return Err(format!(
            "wal_replay_aborted_tamper: {}",
            vrep.error.unwrap_or_else(|| "corrupt wal".into())
        ));
    }

    let jpath = journal_file_path(root);
    let mut events = Vec::new();
    if jpath.exists() {
        let file = open_readonly_nofollow(&jpath)?;
        let mut reader = BufReader::with_capacity(256 * 1024, file);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("read wal: {e}"))?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ev: WalEvent = serde_json::from_str(trimmed).map_err(|e| e.to_string())?;
            events.push(ev);
        }
    }

    let db_path = crate::index::index_db_path(root);
    let conn = crate::index::init_index_db(&db_path)?;
    let tx = ImmediateTx::begin(&conn)?;
    conn.execute_batch(
        "DELETE FROM doc_links; DELETE FROM doc_tags; DELETE FROM doc_chunks; DELETE FROM docs;",
    )
    .map_err(|e| format!("clear index tables: {e}"))?;

    let mut events_replayed = 0usize;
    {
        let mut ins_doc = conn.prepare_cached(
            "INSERT OR REPLACE INTO docs(doc_id, rel_path, parent_dir, depth, title, stage, trust, sha256, mtime_ns, access_count, last_access, body_text, privacy_class)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,0,1,?9,?10,?11)",
        ).map_err(|e| e.to_string())?;
        let mut ins_tag = conn
            .prepare_cached("INSERT OR IGNORE INTO doc_tags(doc_id, tag) VALUES (?1,?2)")
            .map_err(|e| e.to_string())?;
        let mut ins_link = conn
            .prepare_cached(
                "INSERT OR IGNORE INTO doc_links(src_id, rel_type, dst_ref) VALUES (?1,?2,?3)",
            )
            .map_err(|e| e.to_string())?;
        let mut del_doc = conn
            .prepare_cached("DELETE FROM docs WHERE doc_id = ?1")
            .map_err(|e| e.to_string())?;

        let now = now_unix_secs().max(1);
        for ev in &events {
            events_replayed += 1;
            if ev.op == "delete" || ev.op == "tombstone" {
                del_doc
                    .execute(params![ev.doc_id])
                    .map_err(|e| e.to_string())?;
                continue;
            }
            ins_doc
                .execute(params![
                    ev.doc_id,
                    ev.rel_path,
                    ev.parent_dir,
                    ev.depth as i64,
                    ev.title,
                    ev.stage,
                    ev.trust,
                    ev.payload_sha256,
                    now,
                    ev.body_text,
                    ev.privacy_class,
                ])
                .map_err(|e| format!("replay insert doc {}: {e}", ev.doc_id))?;
            for tag in &ev.tags {
                ins_tag
                    .execute(params![ev.doc_id, tag])
                    .map_err(|e| e.to_string())?;
            }
            for (rel_t, dst) in &ev.links {
                ins_link
                    .execute(params![ev.doc_id, rel_t, dst])
                    .map_err(|e| e.to_string())?;
            }
        }
    }

    conn.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')", [])
        .map_err(|e| format!("rebuild fts5: {e}"))?;
    let docs_indexed: i64 = conn
        .query_row("SELECT COUNT(*) FROM docs", [], |r| r.get(0))
        .unwrap_or(0);
    tx.commit()?;

    Ok(WalReplayReport {
        events_replayed,
        docs_indexed: docs_indexed.max(0) as usize,
        head_hash: vrep.head_hash,
        elapsed_ms: t0.elapsed().as_millis(),
    })
}

fn open_readonly_nofollow(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))
}

pub fn reject_args_fenced_paths(args_json: &str) -> Result<(), String> {
    for prefix in FENCED_PREFIXES {
        if args_json.contains(prefix) {
            return Err(format!("fenced_path_in_args: args_json contains {prefix}"));
        }
    }
    for marker in crate::safety::DEFAULT_FENCED_MARKERS {
        if args_json.to_ascii_lowercase().contains(marker) {
            return Err(format!(
                "fenced_marker_in_args: args_json contains {marker}"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct WalSizeStatus {
    pub wal_bytes: u64,
    pub checkpoint_ok: bool,
    pub above_threshold: bool,
}

pub fn ops_wal_size_status(root: &Path) -> Result<WalSizeStatus, String> {
    let db = ops_db_path(root);
    reject_cloud_sync_path(&db)?;
    let wal = db.with_extension("sqlite-wal");
    let wal_bytes = match fs::symlink_metadata(&wal) {
        Ok(m) if m.file_type().is_file() => m.len(),
        _ => 0,
    };
    let checkpoint_ok = match fs::symlink_metadata(&db) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!("ops db symlink refused: {}", db.display()));
        }
        Ok(_) => {
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            match Connection::open_with_flags(&db, flags) {
                Ok(conn) => conn
                    .execute_batch("PRAGMA busy_timeout = 5000; PRAGMA wal_checkpoint(PASSIVE);")
                    .is_ok(),
                Err(_) => false,
            }
        }
    };
    Ok(WalSizeStatus {
        wal_bytes,
        above_threshold: wal_bytes > WAL_SIZE_WARN_BYTES,
        checkpoint_ok,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct WalCheckpointReport {
    pub pages_before: i64,
    pub pages_after: i64,
    pub wal_bytes_before: u64,
    pub wal_bytes_after: u64,
    pub checkpointed: bool,
}

pub fn wal_checkpoint_doctor(
    root: &Path,
    do_checkpoint: bool,
) -> Result<WalCheckpointReport, String> {
    let db_path = ops_db_path(root);
    reject_cloud_sync_path(&db_path)?;
    match fs::symlink_metadata(&db_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(WalCheckpointReport {
                pages_before: 0,
                pages_after: 0,
                wal_bytes_before: 0,
                wal_bytes_after: 0,
                checkpointed: false,
            });
        }
        Err(e) => return Err(format!("stat ops db: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!("ops db symlink refused: {}", db_path.display()));
        }
        Ok(_) => {}
    }
    let wal_path = db_path.with_extension("sqlite-wal");
    let wal_bytes_before = match fs::symlink_metadata(&wal_path) {
        Ok(m) if m.file_type().is_file() => m.len(),
        _ => 0,
    };
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&db_path, flags).map_err(|e| format!("open: {e}"))?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")
        .map_err(|e| format!("busy_timeout: {e}"))?;
    let pages_before: i64 = conn
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .map_err(|e| format!("page_count: {e}"))?;
    if do_checkpoint {
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .map_err(|e| format!("checkpoint: {e}"))?;
    }
    let pages_after: i64 = conn
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .map_err(|e| format!("page_count: {e}"))?;
    drop(conn);
    let wal_bytes_after = match fs::symlink_metadata(&wal_path) {
        Ok(m) if m.file_type().is_file() => m.len(),
        _ => 0,
    };
    Ok(WalCheckpointReport {
        pages_before,
        pages_after,
        wal_bytes_before,
        wal_bytes_after,
        checkpointed: do_checkpoint,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct OpsHealth {
    pub sqlite_version: String,
    pub fullfsync_pragma: i64,
    pub journal_mode: String,
    pub effect_count: usize,
    pub audit_entries_verified: usize,
    pub hold_decisions: usize,
    pub pending_batch_commits: usize,
    pub sync_tier: SyncTierInfo,
    pub proposed_count: usize,
    pub approved_count: usize,
    pub cancelled_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncTierInfo {
    pub effect_transitions: &'static str,
    pub normal_notes: &'static str,
    pub batch_window_ms: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct EffectRow {
    pub effect_id: String,
    pub topic_action: String,
    pub state: String,
    pub irreversible: bool,
    pub args_sha256: String,
    pub run_epoch: i64,
    pub fencing_token: i64,
    pub confirm_ms: Option<i64>,
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_json: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DecisionRow {
    pub decision_id: String,
    pub status: String,
    pub scope: String,
    pub trigger_hash: Option<String>,
    pub recorded_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyOnOpenResult {
    pub chain_verified: bool,
    pub rows_checked: usize,
    pub tampered_effect_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TamperLocateResult {
    pub verified_prefix: usize,
    pub total: usize,
    pub first_broken_seq: Option<i64>,
    pub expected_hash: Option<String>,
    pub actual_hash: Option<String>,
    pub intact: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditReceiptRow {
    pub seq: i64,
    pub effect_id: String,
    pub prev_state: String,
    pub next_state: String,
    pub actor: String,
    pub ts: i64,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyRangeResult {
    pub verified: usize,
    pub first_broken_seq: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OpsBackupResult {
    pub dest_path: String,
    pub sha256: String,
    pub byte_len: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct BackupVerifyResult {
    pub path: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CommitPolicy {
    Immediate,
    Batched,
}

pub struct OpsStore {
    conn: Connection,
    pub sqlite_version: String,
    pending: usize,
    batch_epoch_ms: i64,
}

pub fn compute_audit_hash(
    prev_hash: &str,
    effect_id: &str,
    prev_state: &str,
    next_state: &str,
    actor: &str,
    ts: i64,
) -> String {
    sha256_hex(format!("{prev_hash}|{effect_id}|{prev_state}|{next_state}|{actor}|{ts}").as_bytes())
}

fn append_audit_conn(
    conn: &Connection,
    eid: &str,
    prev_s: &str,
    next_s: &str,
    actor: &str,
    ts: i64,
) -> Result<(), String> {
    let prev_h: String = match conn.query_row(
        "SELECT entry_hash FROM effect_audit_log ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get(0),
    ) {
        Ok(h) => h,
        Err(rusqlite::Error::QueryReturnedNoRows) => "GENESIS".into(),
        Err(e) => return Err(format!("read last audit hash: {e}")),
    };
    let entry_h = compute_audit_hash(&prev_h, eid, prev_s, next_s, actor, ts);
    conn.execute(
        "INSERT INTO effect_audit_log(effect_id, prev_state, next_state, actor, ts, prev_hash, entry_hash) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![eid, prev_s, next_s, actor, ts, prev_h, entry_h],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

impl OpsStore {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        reject_cloud_sync_path(db_path)?;
        reject_fenced_path(db_path)?;
        if let Some(p) = db_path.parent() {
            fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?;
            for sub in DOTKERNEL_STATE_SUBDIRS {
                let d = p.join(sub);
                fs::create_dir_all(&d).map_err(|e| format!("mkdir {}: {e}", d.display()))?;
            }
        }
        let conn = Connection::open(db_path).map_err(|e| format!("open ops.sqlite: {e}"))?;
        let sqlite_version = check_sqlite_version(&conn)?;
        let no_hold_table_existed: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='no_hold_ledger'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA fullfsync = ON;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS effect_queue (
                 effect_id TEXT PRIMARY KEY,
                 idempotency_key TEXT NOT NULL UNIQUE,
                 topic_action TEXT NOT NULL,
                 state TEXT NOT NULL CHECK(state IN ('Proposed','Approved','Claimed','Started','Done','Unknown','Failed','Cancelled')),
                 irreversible INTEGER NOT NULL CHECK(irreversible IN (0,1)),
                 args_json TEXT NOT NULL,
                 args_sha256 TEXT NOT NULL,
                 run_epoch INTEGER NOT NULL DEFAULT 1,
                 fencing_token INTEGER NOT NULL DEFAULT 0,
                 confirm_ms INTEGER,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 expires_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS effect_audit_log (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 effect_id TEXT NOT NULL REFERENCES effect_queue(effect_id),
                 prev_state TEXT NOT NULL,
                 next_state TEXT NOT NULL,
                 actor TEXT NOT NULL,
                 ts INTEGER NOT NULL,
                 prev_hash TEXT NOT NULL,
                 entry_hash TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS no_hold_ledger (
                 decision_id TEXT PRIMARY KEY,
                 status TEXT NOT NULL CHECK(status IN ('NO','HOLD','YES','PAUSED')),
                 scope TEXT NOT NULL,
                 trigger_hash TEXT,
                 recorded_at INTEGER NOT NULL,
                 supersedes TEXT
             );",
        )
        .map_err(|e| format!("init ops schema: {e}"))?;
        if !no_hold_table_existed {
            Self::seed_default_no_hold_rows(&conn)?;
        }
        let fsync_on: i64 = conn
            .query_row("PRAGMA fullfsync", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if fsync_on != 1 {
            return Err(format!("PRAGMA fullfsync != 1 (got {fsync_on})"));
        }
        fullfsync_file(&File::open(db_path).map_err(|e| format!("open ops fd: {e}"))?)?;
        Ok(Self {
            conn,
            sqlite_version,
            pending: 0,
            batch_epoch_ms: 0,
        })
    }

    fn seed_default_no_hold_rows(conn: &Connection) -> Result<(), String> {
        let defaults: &[(&str, &str, &str)] = &[
            ("default.external_effect", "HOLD", "external"),
            ("default.irreversible", "HOLD", "irreversible"),
        ];
        for (id, status, scope) in defaults {
            conn.execute(
                "INSERT OR IGNORE INTO no_hold_ledger(decision_id, status, scope, trigger_hash, recorded_at) VALUES (?1, ?2, ?3, '', strftime('%s','now'))",
                params![id, status, scope],
            )
            .map_err(|e| format!("seed no_hold {id}: {e}"))?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), String> {
        if self.pending > 0 {
            self.conn
                .execute_batch("PRAGMA wal_checkpoint(PASSIVE)")
                .map_err(|e| e.to_string())?;
            self.pending = 0;
        }
        Ok(())
    }

    fn apply_policy(&mut self, policy: CommitPolicy) -> Result<(), String> {
        match policy {
            CommitPolicy::Immediate => {
                self.conn
                    .execute_batch("PRAGMA wal_checkpoint(PASSIVE)")
                    .map_err(|e| e.to_string())?;
                self.pending = 0;
            }
            CommitPolicy::Batched => {
                self.pending += 1;
                let now_ms = now_unix_secs() * 1000;
                if now_ms - self.batch_epoch_ms >= BATCH_WINDOW_MS {
                    self.flush()?;
                    self.batch_epoch_ms = now_ms;
                }
            }
        }
        Ok(())
    }

    pub fn propose_effect(
        &mut self,
        effect_id: &str,
        idem_key: &str,
        action: &str,
        irreversible: bool,
        args_json: &str,
        actor: &str,
    ) -> Result<String, String> {
        reject_args_fenced_paths(args_json)?;
        let now = now_unix_secs();
        let sha = sha256_hex(args_json.as_bytes());
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute(
            "INSERT INTO effect_queue(effect_id, idempotency_key, topic_action, state, irreversible, args_json, args_sha256, run_epoch, fencing_token, confirm_ms, created_at, updated_at)
             VALUES (?1,?2,?3,'Proposed',?4,?5,?6,1,0,NULL,?7,?7)",
            params![effect_id, idem_key, action, i64::from(irreversible), args_json, sha, now],
        )
        .map_err(|e| format!("propose_effect: {e}"))?;
        append_audit_conn(&self.conn, effect_id, "NONE", "Proposed", actor, now)?;
        tx.commit()?;
        self.apply_policy(CommitPolicy::Batched)?;
        Ok(sha)
    }

    pub fn approve_effect(
        &mut self,
        effect_id: &str,
        expected_sha: &str,
        confirm_ms: i64,
        actor: &str,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        let tx = ImmediateTx::begin(&self.conn)?;
        let (state, irrev, sha, exp, args_json): (String, i64, String, Option<i64>, String) = self
            .conn
            .query_row(
                "SELECT state, irreversible, args_sha256, expires_at, args_json FROM effect_queue WHERE effect_id = ?1",
                [effect_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(|e| format!("effect not found {effect_id}: {e}"))?;
        reject_args_fenced_paths(&args_json)?;
        if state != "Proposed" {
            return Err(format!("invalid transition {state} -> Approved"));
        }
        if let Some(ea) = exp {
            if now > ea {
                return Err(format!("approval_expired: {effect_id} expired at {ea}"));
            }
        }
        if sha != expected_sha {
            return Err(format!("args_sha256_mismatch for {effect_id}"));
        }
        if irrev == 1 && confirm_ms < 2000 {
            return Err(format!(
                "confirm_ms_below_2000ms_gate: got {confirm_ms}ms for {effect_id}"
            ));
        }
        self.conn
            .execute(
                "UPDATE effect_queue SET state = 'Approved', confirm_ms = ?2, updated_at = ?3 WHERE effect_id = ?1",
                params![effect_id, confirm_ms, now],
            )
            .map_err(|e| e.to_string())?;
        append_audit_conn(&self.conn, effect_id, "Proposed", "Approved", actor, now)?;
        tx.commit()?;
        self.apply_policy(CommitPolicy::Immediate)
    }

    pub fn claim_effect(
        &mut self,
        effect_id: &str,
        run_epoch: i64,
        fencing_token: i64,
        actor: &str,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        let tx = ImmediateTx::begin(&self.conn)?;
        let rows = self
            .conn
            .execute(
                "UPDATE effect_queue SET state = 'Claimed', run_epoch = ?2, fencing_token = ?3, updated_at = ?4 WHERE effect_id = ?1 AND state = 'Approved' AND (run_epoch < ?2 OR (run_epoch = ?2 AND fencing_token < ?3))",
                params![effect_id, run_epoch, fencing_token, now],
            )
            .map_err(|e| e.to_string())?;
        if rows == 0 {
            let current: Result<(String, i64, i64), _> = self.conn.query_row(
                "SELECT state, run_epoch, fencing_token FROM effect_queue WHERE effect_id = ?1",
                [effect_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            );
            match current {
                Err(_) => return Err(format!("effect not found {effect_id}")),
                Ok((s, _, _)) if s != "Approved" => {
                    return Err(format!("claim_cas_conflict: state is {s}, expected Approved"))
                }
                Ok((_, ce, cf)) => {
                    return Err(format!(
                        "stale_fencing_token ({run_epoch},{fencing_token}) <= ({ce},{cf})"
                    ))
                }
            }
        }
        append_audit_conn(&self.conn, effect_id, "Approved", "Claimed", actor, now)?;
        tx.commit()?;
        self.apply_policy(CommitPolicy::Immediate)
    }

    pub fn start_effect(
        &mut self,
        effect_id: &str,
        fencing_token: i64,
        actor: &str,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        let tx = ImmediateTx::begin(&self.conn)?;
        let (state, cf): (String, i64) = self
            .conn
            .query_row(
                "SELECT state, fencing_token FROM effect_queue WHERE effect_id = ?1",
                [effect_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("effect not found {effect_id}: {e}"))?;
        if state != "Claimed" {
            return Err(format!("invalid transition {state} -> Started"));
        }
        if cf != fencing_token {
            return Err(format!(
                "fencing_token_mismatch: expected {cf}, got {fencing_token}"
            ));
        }
        self.conn
            .execute(
                "UPDATE effect_queue SET state = 'Started', updated_at = ?2 WHERE effect_id = ?1",
                params![effect_id, now],
            )
            .map_err(|e| e.to_string())?;
        append_audit_conn(&self.conn, effect_id, "Claimed", "Started", actor, now)?;
        tx.commit()?;
        self.apply_policy(CommitPolicy::Immediate)
    }

    pub fn finish_effect(
        &mut self,
        effect_id: &str,
        outcome: &str,
        actor: &str,
    ) -> Result<(), String> {
        if !matches!(outcome, "Done" | "Unknown" | "Failed") {
            return Err(format!("invalid outcome: {outcome}"));
        }
        let now = now_unix_secs();
        let tx = ImmediateTx::begin(&self.conn)?;
        let state: String = self
            .conn
            .query_row(
                "SELECT state FROM effect_queue WHERE effect_id = ?1",
                [effect_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("effect not found {effect_id}: {e}"))?;
        if state != "Started" && !(state == "Claimed" && outcome == "Failed") {
            return Err(format!("invalid transition {state} -> {outcome}"));
        }
        self.conn
            .execute(
                "UPDATE effect_queue SET state = ?2, updated_at = ?3 WHERE effect_id = ?1",
                params![effect_id, outcome, now],
            )
            .map_err(|e| e.to_string())?;
        append_audit_conn(&self.conn, effect_id, &state, outcome, actor, now)?;
        tx.commit()?;
        self.apply_policy(CommitPolicy::Immediate)
    }

    pub fn cancel_effect(
        &mut self,
        effect_id: &str,
        reason: &str,
        actor: &str,
    ) -> Result<(), String> {
        if reason.trim().is_empty() {
            return Err("cancel_reason_required".into());
        }
        let now = now_unix_secs();
        let tx = ImmediateTx::begin(&self.conn)?;
        let state: String = self
            .conn
            .query_row(
                "SELECT state FROM effect_queue WHERE effect_id = ?1",
                [effect_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("effect not found {effect_id}: {e}"))?;
        if !matches!(state.as_str(), "Proposed" | "Approved") {
            return Err(format!(
                "cannot cancel from state {state}: only Proposed/Approved"
            ));
        }
        self.conn
            .execute(
                "UPDATE effect_queue SET state = 'Cancelled', updated_at = ?2 WHERE effect_id = ?1",
                params![effect_id, now],
            )
            .map_err(|e| e.to_string())?;
        let audit_reason = format!("{actor}:cancel:{reason}");
        append_audit_conn(&self.conn, effect_id, &state, "Cancelled", &audit_reason, now)?;
        tx.commit()?;
        self.apply_policy(CommitPolicy::Batched)
    }

    pub fn list_effects(&self, state_filter: Option<&str>) -> Result<Vec<EffectRow>, String> {
        let cols = "effect_id, topic_action, state, irreversible, args_sha256, run_epoch, fencing_token, confirm_ms, args_json, expires_at";
        let (sql, bind): (String, Vec<Box<dyn rusqlite::types::ToSql>>) = match state_filter {
            Some(s) => (
                format!("SELECT {cols} FROM effect_queue WHERE state = ?1 ORDER BY created_at"),
                vec![Box::new(s.to_string())],
            ),
            None => (
                format!("SELECT {cols} FROM effect_queue ORDER BY created_at"),
                vec![],
            ),
        };
        let mut st = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
        let refs: Vec<&dyn rusqlite::types::ToSql> = bind.iter().map(|b| b.as_ref()).collect();
        let rows = st
            .query_map(refs.as_slice(), |r| {
                Ok(EffectRow {
                    effect_id: r.get(0)?,
                    topic_action: r.get(1)?,
                    state: r.get(2)?,
                    irreversible: r.get::<_, i64>(3)? == 1,
                    args_sha256: r.get(4)?,
                    run_epoch: r.get(5)?,
                    fencing_token: r.get(6)?,
                    confirm_ms: r.get(7)?,
                    args_json: Some(r.get::<_, String>(8)?),
                    expires_at: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn verify_audit_chain(&self) -> Result<usize, String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT seq, effect_id, prev_state, next_state, actor, ts, prev_hash, entry_hash FROM effect_audit_log ORDER BY seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let mut expected = "GENESIS".to_string();
        let mut count = 0usize;
        for row in st
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })
            .map_err(|e| e.to_string())?
        {
            let (seq, eid, ps, ns, actor, ts, ph, eh) = row.map_err(|e| e.to_string())?;
            if ph != expected {
                return Err(format!(
                    "audit_chain_broken at seq={seq}: {ph} != {expected}"
                ));
            }
            let calc = compute_audit_hash(&ph, &eid, &ps, &ns, &actor, ts);
            if calc != eh {
                return Err(format!("audit_hash_mismatch at seq={seq}"));
            }
            expected = eh;
            count += 1;
        }
        Ok(count)
    }

    pub fn tamper_locate(&self) -> Result<TamperLocateResult, String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT seq, effect_id, prev_state, next_state, actor, ts, prev_hash, entry_hash FROM effect_audit_log ORDER BY seq ASC",
            )
            .map_err(|e| e.to_string())?;
        type AuditWalRow = (i64, String, String, String, String, i64, String, String);
        let rows: Vec<AuditWalRow> = st
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;

        let total = rows.len();
        let mut expected_prev = "GENESIS".to_string();
        let mut verified_prefix = 0usize;

        for (seq, eid, ps, ns, actor, ts, ph, eh) in &rows {
            if *ph != expected_prev {
                return Ok(TamperLocateResult {
                    verified_prefix,
                    total,
                    first_broken_seq: Some(*seq),
                    expected_hash: Some(expected_prev),
                    actual_hash: Some(ph.clone()),
                    intact: false,
                });
            }
            let calc = compute_audit_hash(ph, eid, ps, ns, actor, *ts);
            if calc != *eh {
                return Ok(TamperLocateResult {
                    verified_prefix,
                    total,
                    first_broken_seq: Some(*seq),
                    expected_hash: Some(calc),
                    actual_hash: Some(eh.clone()),
                    intact: false,
                });
            }
            expected_prev = eh.clone();
            verified_prefix += 1;
        }

        Ok(TamperLocateResult {
            verified_prefix,
            total,
            first_broken_seq: None,
            expected_hash: None,
            actual_hash: None,
            intact: true,
        })
    }

    /// Verify the `effect_audit_log` hash chain and report the first broken sequence number if tampered.
    pub fn verify_chain(&self) -> Result<TamperLocateResult, String> {
        self.tamper_locate()
    }

    /// Return all hash-chained receipts from `effect_audit_log` ordered by sequence number.
    pub fn list_audit_receipts(&self) -> Result<Vec<AuditReceiptRow>, String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT seq, effect_id, prev_state, next_state, actor, ts, prev_hash, entry_hash FROM effect_audit_log ORDER BY seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(AuditReceiptRow {
                    seq: r.get(0)?,
                    effect_id: r.get(1)?,
                    prev_state: r.get(2)?,
                    next_state: r.get(3)?,
                    actor: r.get(4)?,
                    ts: r.get(5)?,
                    prev_hash: r.get(6)?,
                    entry_hash: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    /// Check active `no_hold_ledger` rules before executing an effect.
    /// Returns `Some(DecisionRow)` when an active `HOLD`, `NO`, or `PAUSED` rule blocks execution.
    pub fn check_hold_policy(
        &self,
        scope: &str,
        irreversible: bool,
    ) -> Result<Option<DecisionRow>, String> {
        let active = self.list_decisions(false)?;
        for row in active {
            if matches!(row.status.as_str(), "HOLD" | "NO" | "PAUSED")
                && (row.scope == scope || (irreversible && row.scope == "irreversible"))
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    /// Record a policy-allowed local reversible action as `Done` with a single audit receipt.
    pub fn record_allowed_local_action(
        &mut self,
        effect_id: &str,
        idem_key: &str,
        action: &str,
        args_json: &str,
        actor: &str,
    ) -> Result<String, String> {
        reject_args_fenced_paths(args_json)?;
        let scan = crate::safety::scan_privacy(args_json);
        if scan.hard_blocked {
            return Err(format!(
                "privacy_hard_block: {}",
                scan.block_reasons.join(",")
            ));
        }
        if let Some(hold) = self.check_hold_policy("local", false)? {
            return Err(format!(
                "no_hold_blocked ({}): {} [{}]",
                hold.status, hold.decision_id, hold.scope
            ));
        }
        let now = now_unix_secs();
        let sha = sha256_hex(args_json.as_bytes());
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn
            .execute(
                "INSERT INTO effect_queue(effect_id, idempotency_key, topic_action, state, irreversible, args_json, args_sha256, run_epoch, fencing_token, confirm_ms, created_at, updated_at)
                 VALUES (?1,?2,?3,'Done',0,?4,?5,1,0,0,?6,?6)",
                params![effect_id, idem_key, action, args_json, sha, now],
            )
            .map_err(|e| format!("record_allowed_local_action: {e}"))?;
        append_audit_conn(&self.conn, effect_id, "NONE", "Done", actor, now)?;
        tx.commit()?;
        self.apply_policy(CommitPolicy::Immediate)?;
        Ok(sha)
    }

    pub fn verify_on_open(&self) -> Result<VerifyOnOpenResult, String> {
        self.verify_audit_chain()
            .map_err(|e| format!("verify_on_open: audit chain verification failed: {e}"))?;
        let mut rows_checked = 0usize;
        let mut st = self
            .conn
            .prepare("SELECT effect_id, args_json, args_sha256 FROM effect_queue ORDER BY created_at ASC")
            .map_err(|e| format!("verify_on_open prepare: {e}"))?;
        let rows: Vec<(String, String, String)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| format!("verify_on_open query: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("verify_on_open row: {e}"))?;
        for (eid, args_json, stored_sha) in &rows {
            rows_checked += 1;
            if sha256_hex(args_json.as_bytes()) != *stored_sha {
                return Err(format!("verify_on_open: args_sha256 mismatch for {eid}"));
            }
        }
        Ok(VerifyOnOpenResult {
            chain_verified: true,
            rows_checked,
            tampered_effect_id: None,
        })
    }

    pub fn record_decision(
        &mut self,
        id: &str,
        status: &str,
        scope: &str,
        trigger_hash: Option<&str>,
        supersedes: Option<&str>,
    ) -> Result<(), String> {
        if !matches!(status, "YES" | "NO" | "HOLD" | "PAUSED") {
            return Err(format!("invalid decision status: {status}"));
        }
        self.conn
            .execute(
                "INSERT OR REPLACE INTO no_hold_ledger(decision_id, status, scope, trigger_hash, recorded_at, supersedes) VALUES (?1,?2,?3,?4,?5,?6)",
                params![id, status, scope, trigger_hash, now_unix_secs(), supersedes],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_decisions(&self, include_superseded: bool) -> Result<Vec<DecisionRow>, String> {
        let mut st = self
            .conn
            .prepare("SELECT decision_id, status, scope, trigger_hash, recorded_at, supersedes FROM no_hold_ledger ORDER BY recorded_at DESC")
            .map_err(|e| e.to_string())?;
        let all: Vec<DecisionRow> = st
            .query_map([], |r| {
                Ok(DecisionRow {
                    decision_id: r.get(0)?,
                    status: r.get(1)?,
                    scope: r.get(2)?,
                    trigger_hash: r.get(3)?,
                    recorded_at: r.get(4)?,
                    supersedes: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        if include_superseded {
            return Ok(all);
        }
        let superseded_ids: std::collections::HashSet<String> =
            all.iter().filter_map(|d| d.supersedes.clone()).collect();
        Ok(all
            .into_iter()
            .filter(|d| !superseded_ids.contains(&d.decision_id))
            .collect())
    }

    pub fn health(&self) -> Result<OpsHealth, String> {
        let fullfsync_pragma: i64 = self
            .conn
            .query_row("PRAGMA fullfsync", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let journal_mode: String = self
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let qc: String = self
            .conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if qc != "ok" {
            return Err(format!("ops quick_check failed: {qc}"));
        }
        let cnt = |tbl: &str| {
            self.conn
                .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|v| v as usize)
                .map_err(|e| e.to_string())
        };
        let state_cnt = |st: &str| -> usize {
            self.conn
                .query_row(
                    "SELECT COUNT(*) FROM effect_queue WHERE state = ?1",
                    [st],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0) as usize
        };
        Ok(OpsHealth {
            sqlite_version: self.sqlite_version.clone(),
            fullfsync_pragma,
            journal_mode,
            effect_count: cnt("effect_queue")?,
            audit_entries_verified: self.verify_audit_chain()?,
            hold_decisions: cnt("no_hold_ledger")?,
            pending_batch_commits: self.pending,
            sync_tier: SyncTierInfo {
                effect_transitions: "immediate-fullfsync",
                normal_notes: "group-commit",
                batch_window_ms: BATCH_WINDOW_MS,
            },
            proposed_count: state_cnt("Proposed"),
            approved_count: state_cnt("Approved"),
            cancelled_count: state_cnt("Cancelled"),
        })
    }

    pub fn backup_to(&self, dest: &Path) -> Result<OpsBackupResult, String> {
        reject_fenced_path(dest)?;
        reject_cloud_sync_path(dest)?;
        if fs::symlink_metadata(dest).is_ok() {
            return Err("backup_destination_exists".into());
        }
        let dest_str = dest.to_string_lossy().to_string();
        if dest_str.contains('\0') {
            return Err("invalid_backup_path: NUL byte".into());
        }
        self.conn
            .execute("VACUUM INTO ?1", params![dest_str])
            .map_err(|e| format!("vacuum_into: {e}"))?;
        let sha = crate::safety::sha256_file(dest)?;
        let byte_len = fs::metadata(dest).map(|m| m.len() as usize).unwrap_or(0);
        Ok(OpsBackupResult {
            dest_path: dest_str,
            sha256: sha,
            byte_len,
        })
    }
}

pub fn verify_backup_sha(
    backup_path: &Path,
    expected_sha256: &str,
) -> Result<BackupVerifyResult, String> {
    let actual = crate::safety::sha256_file(backup_path)?;
    Ok(BackupVerifyResult {
        path: backup_path.to_string_lossy().to_string(),
        expected_sha256: expected_sha256.to_string(),
        verified: actual == expected_sha256,
        actual_sha256: actual,
    })
}

#[cfg(test)]
mod ops_tests {
    use super::*;

    #[test]
    fn wal_journal_append_verify_and_crash_replay() {
        let dir = std::env::temp_dir().join(format!("smk_wal_replay_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();

        let item1 = WalWriteItem {
            op: "upsert".into(),
            doc_id: "doc_1".into(),
            rel_path: "notes/a.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Alpha Sovereignty".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: "Crash safe WAL replay test alpha.".into(),
            tags: vec!["wal".into()],
            links: vec![],
        };
        let item2 = WalWriteItem {
            op: "upsert".into(),
            doc_id: "doc_2".into(),
            rel_path: "notes/b.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Private Secret".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone2".into(),
            body_text: "Hidden private entry alpha.".into(),
            tags: vec![],
            links: vec![],
        };

        append_wal_events(&dir, &[item1, item2]).unwrap();
        let vrep = verify_wal_journal(&dir).unwrap();
        assert!(vrep.intact);
        assert_eq!(vrep.entries, 2);

        // Simulate empty DB crash recovery
        let db = crate::index::index_db_path(&dir);
        let _ = fs::remove_file(&db);
        let rrep = replay_wal_to_index(&dir).unwrap();
        assert_eq!(rrep.events_replayed, 2);
        assert_eq!(rrep.docs_indexed, 2);

        let eng = crate::index::RamEngine::load(&dir).unwrap();
        let res = eng.search_fast("alpha", 10, None, None, None).unwrap();
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].doc_id, "doc_1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ops_effect_audit_chain_and_tamper_locate() {
        let dir = std::env::temp_dir().join(format!("smk_ops_audit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();
        let mut ops = OpsStore::open(&ops_db_path(&dir)).unwrap();
        let sha = ops
            .propose_effect("eff_1", "k1", "vault.capture", false, r#"{"x":1}"#, "cli")
            .unwrap();
        ops.approve_effect("eff_1", &sha, 0, "owner").unwrap();
        ops.claim_effect("eff_1", 1, 1, "worker").unwrap();
        ops.start_effect("eff_1", 1, "worker").unwrap();
        ops.finish_effect("eff_1", "Done", "worker").unwrap();

        assert!(ops.verify_on_open().unwrap().chain_verified);
        assert_eq!(ops.tamper_locate().unwrap().verified_prefix, 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ops_hold_policy_local_read_and_verify_chain() {
        let dir = std::env::temp_dir().join(format!("smk_ops_hold_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();
        let mut ops = OpsStore::open(&ops_db_path(&dir)).unwrap();

        assert!(ops.check_hold_policy("local", false).unwrap().is_none());
        let ext_hold = ops.check_hold_policy("external", true).unwrap().unwrap();
        assert_eq!(ext_hold.status, "HOLD");

        ops.record_allowed_local_action(
            "eff_local_1",
            "idem_local_1",
            "inbox.read_local",
            r#"{"folder":"clinic_inbox","count":1}"#,
            "inbox-agent",
        )
        .unwrap();

        let pii_err = ops
            .record_allowed_local_action(
                "eff_local_pii",
                "idem_local_pii",
                "inbox.read_local",
                r#"{"note":"phn 9876543218"}"#,
                "inbox-agent",
            )
            .unwrap_err();
        assert!(pii_err.contains("privacy_hard_block"));

        let chain = ops.verify_chain().unwrap();
        assert!(chain.intact);
        assert_eq!(chain.total, 1);
        assert_eq!(ops.list_audit_receipts().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
