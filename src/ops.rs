//! Single-writer WAL (`journal/` chained SHA-256 JSONL with F_FULLFSYNC + single-creation dir fsync)
//! and `ops.sqlite` durable effect ledger (`WAL + FULL + F_FULLFSYNC`) with hash-chained audit trail.

use crate::safety::{
    check_sqlite_version, fullfsync_file, now_iso8601, now_unix_secs, reject_cloud_sync_path,
    reject_fenced_path, reject_special_file, FENCED_PREFIXES,
};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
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

pub fn wal_blobs_db_path(root: &Path) -> PathBuf {
    journal_dir_path(root).join("blobs.sqlite")
}

pub fn wal_lock_path(root: &Path) -> PathBuf {
    root.join(".kernel").join("locks").join("wal.lock")
}

pub const WAL_SIZE_WARN_BYTES: u64 = 10 * 1024 * 1024;
pub const DOTKERNEL_STATE_SUBDIRS: &[&str] = &["journal", "state", "cache", "locks"];
const BATCH_WINDOW_MS: i64 = 15;
const AUDIT_HASH_DOMAIN: &str = "smk.audit.v3";
const WAL_HASH_DOMAIN: &str = "smk.wal.v2";
const BODY_COMMITMENT_DOMAIN: &str = "smk.body_commitment.v1";
const PAYLOAD_COMMITMENT_DOMAIN: &str = "smk.payload.v2";
const ERASURE_COMMITMENT_DOMAIN: &str = "smk.erase.v2";
const ARGS_COMMITMENT_DOMAIN: &str = "smk.args_commitment.v1";
const ERASE_WAL_OP: &str = "erase_payload";
const ARGS_ERASED_AUDIT_STATE: &str = "ArgsErased";

fn write_lp_field(hasher: &mut Sha256, field: &str) {
    hasher.update(field.len().to_string().as_bytes());
    hasher.update(b":");
    hasher.update(field.as_bytes());
    hasher.update(b"\n");
}

fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    let slice = bytes.as_ref();
    let mut out = String::with_capacity(slice.len() * 2);
    for b in slice {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn generate_salt_hex() -> Result<String, String> {
    let mut buf = [0u8; 32];
    #[cfg(unix)]
    {
        let mut f = File::open("/dev/urandom")
            .map_err(|e| format!("open /dev/urandom for commitment salt: {e}"))?;
        f.read_exact(&mut buf)
            .map_err(|e| format!("read /dev/urandom for commitment salt: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        return Err("secure OS randomness unavailable on non-unix target".into());
    }
    if buf.iter().all(|&b| b == 0) {
        return Err("commitment salt RNG returned all zeros".into());
    }
    Ok(hex_digest(buf))
}

fn reject_non_regular_if_exists(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("lstat {} failed: {e}", path.display())),
        Ok(meta) => {
            reject_special_file(path)?;
            if !meta.file_type().is_file() {
                return Err(format!("non_regular_file_refused: {}", path.display()));
            }
            Ok(())
        }
    }
}

fn reject_sqlite_sidecars(db_path: &Path) -> Result<(), String> {
    reject_non_regular_if_exists(db_path)?;
    let base = db_path.as_os_str().to_string_lossy();
    reject_non_regular_if_exists(Path::new(&format!("{base}-wal")))?;
    reject_non_regular_if_exists(Path::new(&format!("{base}-shm")))?;
    reject_non_regular_if_exists(Path::new(&format!("{base}-journal")))?;
    Ok(())
}

#[cfg(unix)]
fn enforce_mode_0600_file(file: &File, path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("fchmod 0600 {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn enforce_mode_0600_file(_file: &File, _path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn flock_fd(file: &File, op: libc::c_int) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("flock failed: {err}"));
    }
}

struct WalLockGuard {
    file: File,
}

fn open_wal_lock_file(root: &Path) -> Result<File, String> {
    let lpath = wal_lock_path(root);
    if let Some(parent) = lpath.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    reject_non_regular_if_exists(&lpath)?;
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    let file = opts
        .open(&lpath)
        .map_err(|e| format!("open wal lock {}: {e}", lpath.display()))?;
    enforce_mode_0600_file(&file, &lpath)?;
    Ok(file)
}

impl WalLockGuard {
    fn exclusive(root: &Path) -> Result<Self, String> {
        reject_cloud_sync_path(root)?;
        reject_fenced_path(root)?;
        let file = open_wal_lock_file(root)?;
        #[cfg(unix)]
        flock_fd(&file, libc::LOCK_EX)?;
        Ok(Self { file })
    }

    fn shared(root: &Path) -> Result<Option<Self>, String> {
        reject_cloud_sync_path(root)?;
        reject_fenced_path(root)?;
        if !root.exists() {
            return Ok(None);
        }
        let file = open_wal_lock_file(root)?;
        #[cfg(unix)]
        flock_fd(&file, libc::LOCK_SH)?;
        Ok(Some(Self { file }))
    }
}

impl Drop for WalLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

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
/// Detached payloads are stored outside `events.jsonl` in `blobs.sqlite` with a 256-bit random
/// salt so `PIPEDA`/`GDPR` payload erasure never breaks hash-chain verification.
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
    #[serde(default)]
    pub body_commitment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_blob_id: Option<String>,
    #[serde(default)]
    pub payload_erased: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erased_target_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erased_blob_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure_reason: Option<String>,
    pub tags: Vec<String>,
    pub links: Vec<(String, String)>,
    pub payload_sha256: String,
    pub prev_hash: String,
    pub event_hash: String,
}

pub fn compute_body_commitment(salt_hex: &str, body_text: &str) -> String {
    let mut hasher = Sha256::new();
    write_lp_field(&mut hasher, BODY_COMMITMENT_DOMAIN);
    write_lp_field(&mut hasher, salt_hex);
    write_lp_field(&mut hasher, body_text);
    hex_digest(hasher.finalize())
}

pub fn compute_payload_commitment(
    title: &str,
    privacy_class: &str,
    body_commitment: &str,
) -> String {
    let mut hasher = Sha256::new();
    write_lp_field(&mut hasher, PAYLOAD_COMMITMENT_DOMAIN);
    write_lp_field(&mut hasher, title);
    write_lp_field(&mut hasher, privacy_class);
    write_lp_field(&mut hasher, body_commitment);
    hex_digest(hasher.finalize())
}

pub fn compute_erasure_payload_commitment(
    target_seq: u64,
    erased_blob_id: &str,
    body_commitment: &str,
    erasure_reason: &str,
) -> String {
    let mut hasher = Sha256::new();
    write_lp_field(&mut hasher, ERASURE_COMMITMENT_DOMAIN);
    write_lp_field(&mut hasher, &target_seq.to_string());
    write_lp_field(&mut hasher, erased_blob_id);
    write_lp_field(&mut hasher, body_commitment);
    write_lp_field(&mut hasher, erasure_reason);
    hex_digest(hasher.finalize())
}

pub fn compute_wal_event_hash(
    prev_hash: &str,
    seq: u64,
    op: &str,
    doc_id: &str,
    rel_path: &str,
    payload_sha256: &str,
) -> String {
    let mut hasher = Sha256::new();
    write_lp_field(&mut hasher, WAL_HASH_DOMAIN);
    write_lp_field(&mut hasher, prev_hash);
    write_lp_field(&mut hasher, &seq.to_string());
    write_lp_field(&mut hasher, op);
    write_lp_field(&mut hasher, doc_id);
    write_lp_field(&mut hasher, rel_path);
    write_lp_field(&mut hasher, payload_sha256);
    hex_digest(hasher.finalize())
}

#[derive(Clone, Debug, Serialize)]
pub struct WalVerifyReport {
    pub entries: usize,
    pub last_seq: u64,
    pub head_hash: String,
    pub intact: bool,
    pub erased_payloads: usize,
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

#[derive(Clone, Debug)]
struct DetachedBlobRow {
    salt_hex: String,
    body_text: String,
}

fn is_valid_blob_id(blob_id: &str) -> bool {
    !blob_id.is_empty()
        && blob_id.len() <= 128
        && blob_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn open_wal_blobs_db_rw(root: &Path) -> Result<Connection, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    let jdir = journal_dir_path(root);
    fs::create_dir_all(&jdir).map_err(|e| format!("mkdir {}: {e}", jdir.display()))?;
    let bpath = wal_blobs_db_path(root);
    reject_sqlite_sidecars(&bpath)?;
    {
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let bf = opts
            .open(&bpath)
            .map_err(|e| format!("open wal blobs fd {}: {e}", bpath.display()))?;
        enforce_mode_0600_file(&bf, &bpath)?;
    }
    let conn = Connection::open(&bpath)
        .map_err(|e| format!("open wal blobs db {}: {e}", bpath.display()))?;
    let _ = check_sqlite_version(&conn)?;
    conn.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;
         PRAGMA secure_delete = ON;
         PRAGMA busy_timeout = 5000;
         CREATE TABLE IF NOT EXISTS wal_payload_blobs (
             blob_id TEXT PRIMARY KEY,
             seq INTEGER NOT NULL UNIQUE,
             salt_hex TEXT NOT NULL,
             body_text TEXT NOT NULL,
             body_commitment TEXT NOT NULL
         );",
    )
    .map_err(|e| format!("init wal blobs schema: {e}"))?;
    let fsync_on: i64 = conn
        .query_row("PRAGMA fullfsync", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if fsync_on != 1 {
        return Err(format!("wal blobs PRAGMA fullfsync != 1 (got {fsync_on})"));
    }
    Ok(conn)
}

fn load_wal_blobs_readonly(root: &Path) -> Result<HashMap<String, DetachedBlobRow>, String> {
    let bpath = wal_blobs_db_path(root);
    reject_sqlite_sidecars(&bpath)?;
    match fs::symlink_metadata(&bpath) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(format!("lstat wal blobs db {}: {e}", bpath.display())),
        Ok(_) => {}
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&bpath, flags)
        .map_err(|e| format!("open wal blobs db ro: {e}"))?;
    let mut st = conn
        .prepare("SELECT blob_id, salt_hex, body_text FROM wal_payload_blobs")
        .map_err(|e| format!("prepare wal blobs query: {e}"))?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                DetachedBlobRow {
                    salt_hex: r.get(1)?,
                    body_text: r.get(2)?,
                },
            ))
        })
        .map_err(|e| format!("query wal blobs: {e}"))?;
    let mut map = HashMap::new();
    for row in rows {
        let (id, blob) = row.map_err(|e| format!("read wal blob row: {e}"))?;
        map.insert(id, blob);
    }
    Ok(map)
}

struct VerifiedWalLoad {
    report: WalVerifyReport,
    events: Vec<WalEvent>,
    erased_seqs: HashSet<u64>,
    blobs: HashMap<String, DetachedBlobRow>,
    pending_erased_blobs: Vec<String>,
}

fn broken_wal_load(
    entries: usize,
    last_seq: u64,
    head_hash: String,
    erased_seqs: HashSet<u64>,
    first_broken_seq: u64,
    error: String,
) -> VerifiedWalLoad {
    let erased_payloads = erased_seqs.len();
    VerifiedWalLoad {
        report: WalVerifyReport {
            entries,
            last_seq,
            head_hash,
            intact: false,
            erased_payloads,
            first_broken_seq: Some(first_broken_seq),
            error: Some(error),
        },
        events: Vec::new(),
        erased_seqs,
        blobs: HashMap::new(),
        pending_erased_blobs: Vec::new(),
    }
}

fn verify_and_load_wal_unlocked(root: &Path) -> Result<VerifiedWalLoad, String> {
    verify_and_load_wal_inner(root, false)
}

fn verify_and_load_wal_inner(
    root: &Path,
    allow_pending_erased_blobs: bool,
) -> Result<VerifiedWalLoad, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    let path = journal_file_path(root);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(VerifiedWalLoad {
                report: WalVerifyReport {
                    entries: 0,
                    last_seq: 0,
                    head_hash: "GENESIS".into(),
                    intact: true,
                    erased_payloads: 0,
                    first_broken_seq: None,
                    error: None,
                },
                events: Vec::new(),
                erased_seqs: HashSet::new(),
                blobs: HashMap::new(),
                pending_erased_blobs: Vec::new(),
            });
        }
        Err(e) => return Err(format!("lstat wal {}: {e}", path.display())),
        Ok(_) => {}
    }
    reject_non_regular_if_exists(&path)?;
    let file = open_readonly_nofollow(&path)?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut line = String::new();
    let mut expected_prev = "GENESIS".to_string();
    let mut expected_seq = 1u64;
    let mut entries = 0usize;
    let mut events = Vec::new();
    let mut normal_targets: HashMap<u64, (String, String, String)> = HashMap::new();
    let mut erased_seqs: HashSet<u64> = HashSet::new();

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
        let last_ok_seq = expected_seq.saturating_sub(1);
        let ev: WalEvent = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    expected_seq,
                    format!("json parse error at seq {expected_seq}: {e}"),
                ));
            }
        };
        if ev.seq != expected_seq {
            return Ok(broken_wal_load(
                entries,
                last_ok_seq,
                expected_prev,
                erased_seqs,
                ev.seq,
                format!("seq gap: expected {expected_seq}, got {}", ev.seq),
            ));
        }
        if ev.prev_hash != expected_prev {
            return Ok(broken_wal_load(
                entries,
                last_ok_seq,
                expected_prev.clone(),
                erased_seqs,
                ev.seq,
                format!(
                    "prev_hash mismatch at seq {}: {} != {}",
                    ev.seq, ev.prev_hash, expected_prev
                ),
            ));
        }
        if !ev.body_text.is_empty() {
            return Ok(broken_wal_load(
                entries,
                last_ok_seq,
                expected_prev,
                erased_seqs,
                ev.seq,
                format!(
                    "inline plaintext body_text disallowed in detached WAL at seq {}",
                    ev.seq
                ),
            ));
        }

        if ev.op == ERASE_WAL_OP {
            let (Some(target_seq), Some(erased_blob_id), Some(reason)) = (
                ev.erased_target_seq,
                ev.erased_blob_id.as_deref(),
                ev.erasure_reason.as_deref(),
            ) else {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!("erasure receipt missing metadata at seq {}", ev.seq),
                ));
            };
            if !ev.payload_erased
                || ev.title != "[ERASED]"
                || ev.body_blob_id.is_some()
                || reason.trim().is_empty()
                || target_seq >= ev.seq
                || erased_seqs.contains(&target_seq)
            {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!("invalid erasure marker at seq {}", ev.seq),
                ));
            }
            let Some((orig_doc_id, orig_blob_id, orig_commitment)) = normal_targets.get(&target_seq)
            else {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!("erasure target seq {target_seq} not found at seq {}", ev.seq),
                ));
            };
            if orig_doc_id != &ev.doc_id
                || orig_blob_id != erased_blob_id
                || orig_commitment != &ev.body_commitment
            {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!(
                        "erasure commitment mismatch for target seq {target_seq} at seq {}",
                        ev.seq
                    ),
                ));
            }
            let expected_payload_sha = compute_erasure_payload_commitment(
                target_seq,
                erased_blob_id,
                &ev.body_commitment,
                reason,
            );
            if ev.payload_sha256 != expected_payload_sha {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!("erasure payload_sha256 mismatch at seq {}", ev.seq),
                ));
            }
            erased_seqs.insert(target_seq);
        } else {
            let Some(blob_id) = ev.body_blob_id.as_deref() else {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!("missing body_blob_id at seq {}", ev.seq),
                ));
            };
            if ev.payload_erased
                || !is_valid_blob_id(blob_id)
                || !is_valid_sha256_hex(&ev.body_commitment)
            {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!("invalid detached commitment fields at seq {}", ev.seq),
                ));
            }
            let expected_payload_sha =
                compute_payload_commitment(&ev.title, &ev.privacy_class, &ev.body_commitment);
            if ev.payload_sha256 != expected_payload_sha {
                return Ok(broken_wal_load(
                    entries,
                    last_ok_seq,
                    expected_prev,
                    erased_seqs,
                    ev.seq,
                    format!("payload_sha256 mismatch at seq {}", ev.seq),
                ));
            }
            normal_targets.insert(
                ev.seq,
                (
                    ev.doc_id.clone(),
                    blob_id.to_string(),
                    ev.body_commitment.clone(),
                ),
            );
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
            return Ok(broken_wal_load(
                entries,
                last_ok_seq,
                expected_prev,
                erased_seqs,
                ev.seq,
                format!("event_hash mismatch at seq {}", ev.seq),
            ));
        }
        expected_prev = ev.event_hash.clone();
        expected_seq += 1;
        entries += 1;
        events.push(ev);
    }

    let last_ok_seq = expected_seq.saturating_sub(1);
    let blobs = load_wal_blobs_readonly(root)?;
    let mut pending_erased_blobs = Vec::new();
    for ev in &events {
        if ev.op == ERASE_WAL_OP {
            continue;
        }
        let blob_id = ev.body_blob_id.as_deref().unwrap_or("");
        if erased_seqs.contains(&ev.seq) {
            if blobs.contains_key(blob_id) {
                if allow_pending_erased_blobs {
                    pending_erased_blobs.push(blob_id.to_string());
                } else {
                    return Ok(broken_wal_load(
                        entries,
                        last_ok_seq,
                        expected_prev,
                        erased_seqs,
                        ev.seq,
                        format!("erased detached blob still present on disk at seq {}", ev.seq),
                    ));
                }
            }
            continue;
        }
        let Some(blob) = blobs.get(blob_id) else {
            return Ok(broken_wal_load(
                entries,
                last_ok_seq,
                expected_prev,
                erased_seqs,
                ev.seq,
                format!("detached body blob missing for seq {}", ev.seq),
            ));
        };
        let actual_commitment = compute_body_commitment(&blob.salt_hex, &blob.body_text);
        if actual_commitment != ev.body_commitment {
            return Ok(broken_wal_load(
                entries,
                last_ok_seq,
                expected_prev,
                erased_seqs,
                ev.seq,
                format!("detached body_commitment mismatch at seq {}", ev.seq),
            ));
        }
    }

    Ok(VerifiedWalLoad {
        report: WalVerifyReport {
            entries,
            last_seq: last_ok_seq,
            head_hash: expected_prev,
            intact: true,
            erased_payloads: erased_seqs.len(),
            first_broken_seq: None,
            error: None,
        },
        events,
        erased_seqs,
        blobs,
        pending_erased_blobs,
    })
}

/// Verify the append-only chained SHA-256 WAL journal at `<root>/.kernel/journal/events.jsonl`.
pub fn verify_wal_journal(root: &Path) -> Result<WalVerifyReport, String> {
    let _wal_lock = WalLockGuard::shared(root)?;
    Ok(verify_and_load_wal_unlocked(root)?.report)
}

/// Append a batch (or single event) to the chained SHA-256 WAL journal.
/// Acquires exclusive `flock` on `.kernel/locks/wal.lock` BEFORE reading/verifying
/// the WAL head to eliminate verify-before-lock TOCTOU races.
/// Stores salted plaintext payloads in `.kernel/journal/blobs.sqlite` and writes only
/// `body_commitment` + `body_blob_id` into `events.jsonl`.
pub fn append_wal_events(root: &Path, items: &[WalWriteItem]) -> Result<WalEvent, String> {
    if items.is_empty() {
        return Err("append_wal_events requires at least one item".into());
    }
    for item in items {
        if item.op == ERASE_WAL_OP {
            return Err(format!(
                "wal_reserved_op_disallowed: use erase_wal_payload instead of op '{ERASE_WAL_OP}'"
            ));
        }
    }
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;

    let jdir = journal_dir_path(root);
    fs::create_dir_all(&jdir).map_err(|e| format!("mkdir {}: {e}", jdir.display()))?;

    // ATK-03 fix: hold exclusive lock BEFORE verifying chain head or checking existence.
    let _wal_lock = WalLockGuard::exclusive(root)?;

    let jpath = journal_file_path(root);
    reject_non_regular_if_exists(&jpath)?;
    let newly_created = match fs::symlink_metadata(&jpath) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(format!("lstat wal {}: {e}", jpath.display())),
        Ok(_) => false,
    };

    let report = verify_and_load_wal_unlocked(root)?.report;
    if !report.intact {
        return Err(format!(
            "wal_chain_corrupt: {}",
            report.error.unwrap_or_else(|| "unknown error".into())
        ));
    }

    let start_seq = report
        .last_seq
        .checked_add(1)
        .ok_or_else(|| "wal_seq_overflow".to_string())?;
    if report.last_seq.checked_add(items.len() as u64).is_none() {
        return Err("wal_seq_overflow".into());
    }
    let mut prev_hash = report.head_hash;
    let ts = now_iso8601();

    let mut prepared_blobs: Vec<(String, u64, String, String, String)> =
        Vec::with_capacity(items.len());
    let mut prepared_events: Vec<WalEvent> = Vec::with_capacity(items.len());
    for (seq, item) in (start_seq..).zip(items.iter()) {
        let salt_hex = generate_salt_hex()?;
        let body_commitment = compute_body_commitment(&salt_hex, &item.body_text);
        let blob_id = format!("seq_{seq:016}_{}", &body_commitment[..16]);
        let payload_sha256 =
            compute_payload_commitment(&item.title, &item.privacy_class, &body_commitment);
        let event_hash = compute_wal_event_hash(
            &prev_hash,
            seq,
            &item.op,
            &item.doc_id,
            &item.rel_path,
            &payload_sha256,
        );
        prepared_blobs.push((
            blob_id.clone(),
            seq,
            salt_hex,
            item.body_text.clone(),
            body_commitment.clone(),
        ));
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
            body_text: String::new(),
            body_commitment,
            body_blob_id: Some(blob_id),
            payload_erased: false,
            erased_target_seq: None,
            erased_blob_id: None,
            erasure_reason: None,
            tags: item.tags.clone(),
            links: item.links.clone(),
            payload_sha256,
            prev_hash: prev_hash.clone(),
            event_hash: event_hash.clone(),
        };
        prev_hash = event_hash;
        prepared_events.push(ev);
    }

    // Commit detached salted payload blobs durably before appending to events.jsonl.
    {
        let blob_conn = open_wal_blobs_db_rw(root)?;
        let tx = ImmediateTx::begin(&blob_conn)?;
        blob_conn
            .execute(
                "DELETE FROM wal_payload_blobs WHERE seq >= ?1",
                params![start_seq as i64],
            )
            .map_err(|e| format!("clean uncommitted wal blobs: {e}"))?;
        {
            let mut ins = blob_conn
                .prepare_cached(
                    "INSERT INTO wal_payload_blobs(blob_id, seq, salt_hex, body_text, body_commitment)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| format!("prepare insert wal blob: {e}"))?;
            for (blob_id, ev_seq, salt_hex, body_text, body_commitment) in &prepared_blobs {
                ins.execute(params![
                    blob_id,
                    *ev_seq as i64,
                    salt_hex,
                    body_text,
                    body_commitment
                ])
                .map_err(|e| format!("insert wal blob seq {ev_seq}: {e}"))?;
            }
        }
        tx.commit()?;
    }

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

    let mut writer = BufWriter::with_capacity(256 * 1024, &file);
    for ev in &prepared_events {
        serde_json::to_writer(&mut writer, ev).map_err(|e| e.to_string())?;
        writer.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    writer.flush().map_err(|e| e.to_string())?;
    fullfsync_file(&file)?;

    if newly_created {
        if let Ok(dir) = File::open(&jdir) {
            let _ = fullfsync_file(&dir);
        }
    }

    prepared_events
        .pop()
        .ok_or_else(|| "wal_append_internal_empty".to_string())
}

fn scrub_erased_wal_blobs(
    root: &Path,
    blob_ids: &[String],
    force_vacuum: bool,
) -> Result<usize, String> {
    let bpath = wal_blobs_db_path(root);
    if blob_ids.is_empty() && !force_vacuum {
        match fs::symlink_metadata(&bpath) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(format!("lstat wal blobs db {}: {e}", bpath.display())),
            Ok(_) => {}
        }
    }
    let blob_conn = open_wal_blobs_db_rw(root)?;
    let mut deleted = 0usize;
    if !blob_ids.is_empty() {
        let tx = ImmediateTx::begin(&blob_conn)?;
        for blob_id in blob_ids {
            deleted += blob_conn
                .execute(
                    "DELETE FROM wal_payload_blobs WHERE blob_id = ?1",
                    params![blob_id],
                )
                .map_err(|e| format!("delete erased wal blob {blob_id}: {e}"))?;
        }
        tx.commit()?;
    }
    let freelist: i64 = blob_conn
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .map_err(|e| format!("query wal blobs freelist_count: {e}"))?;
    if force_vacuum || deleted > 0 || freelist > 0 {
        blob_conn
            .execute_batch("VACUUM;")
            .map_err(|e| format!("vacuum wal blobs after erasure: {e}"))?;
        drop(blob_conn);
        let bf = open_readonly_nofollow(&bpath)?;
        fullfsync_file(&bf)?;
    }
    Ok(deleted)
}

/// Complete any pending detached-blob deletions left behind if a prior `erase_wal_payload`
/// crashed after `fullfsync`ing the `erase_payload` receipt in `events.jsonl`.
/// Still fails closed on any chain corruption or non-erased blob mismatch.
pub fn complete_pending_wal_erasures(root: &Path) -> Result<usize, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    let _wal_lock = WalLockGuard::exclusive(root)?;
    let loaded = verify_and_load_wal_inner(root, true)?;
    if !loaded.report.intact {
        return Err(format!(
            "wal_chain_corrupt: {}",
            loaded.report.error.unwrap_or_else(|| "unknown error".into())
        ));
    }
    let mut pending = loaded.pending_erased_blobs;
    pending.sort();
    pending.dedup();
    scrub_erased_wal_blobs(root, &pending, false)
}

/// Cryptographically erase a detached WAL body payload and its 256-bit random salt while
/// appending a hash-chained `erase_payload` receipt so `verify_wal_journal()` stays `VALID`.
/// Idempotent across crashes between receipt `fullfsync` and `blobs.sqlite` scrubbing.
pub fn erase_wal_payload(
    root: &Path,
    target_seq: u64,
    reason: &str,
    actor: &str,
) -> Result<WalEvent, String> {
    if reason.trim().is_empty() {
        return Err("erasure_reason_required".into());
    }
    if actor.trim().is_empty() {
        return Err("erasure_actor_required".into());
    }
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;

    let _wal_lock = WalLockGuard::exclusive(root)?;
    let loaded = verify_and_load_wal_inner(root, true)?;
    if !loaded.report.intact {
        return Err(format!(
            "wal_chain_corrupt: {}",
            loaded.report.error.unwrap_or_else(|| "unknown error".into())
        ));
    }
    let target = loaded
        .events
        .iter()
        .find(|ev| ev.seq == target_seq)
        .ok_or_else(|| format!("wal_target_seq_not_found: {target_seq}"))?;
    if target.op == ERASE_WAL_OP {
        return Err(format!("cannot_erase_erasure_receipt: seq {target_seq}"));
    }
    let blob_id = target
        .body_blob_id
        .clone()
        .ok_or_else(|| format!("wal_target_missing_blob_id: seq {target_seq}"))?;
    if loaded.erased_seqs.contains(&target_seq) {
        if loaded.blobs.contains_key(&blob_id) {
            let mut to_scrub = loaded.pending_erased_blobs;
            to_scrub.push(blob_id);
            to_scrub.sort();
            to_scrub.dedup();
            scrub_erased_wal_blobs(root, &to_scrub, true)?;
            if let Some(existing_receipt) = loaded
                .events
                .into_iter()
                .find(|ev| ev.op == ERASE_WAL_OP && ev.erased_target_seq == Some(target_seq))
            {
                return Ok(existing_receipt);
            }
            return Err(format!("wal_erasure_receipt_missing: seq {target_seq}"));
        }
        return Err(format!("wal_payload_already_erased: seq {target_seq}"));
    }

    let seq = loaded
        .report
        .last_seq
        .checked_add(1)
        .ok_or_else(|| "wal_seq_overflow".to_string())?;
    let prev_hash = loaded.report.head_hash;
    let full_reason = format!("{actor}:{reason}");
    let payload_sha256 = compute_erasure_payload_commitment(
        target_seq,
        &blob_id,
        &target.body_commitment,
        &full_reason,
    );
    let event_hash = compute_wal_event_hash(
        &prev_hash,
        seq,
        ERASE_WAL_OP,
        &target.doc_id,
        &target.rel_path,
        &payload_sha256,
    );
    let erasure_ev = WalEvent {
        seq,
        ts_utc: now_iso8601(),
        op: ERASE_WAL_OP.into(),
        doc_id: target.doc_id.clone(),
        rel_path: target.rel_path.clone(),
        parent_dir: target.parent_dir.clone(),
        depth: target.depth,
        title: "[ERASED]".into(),
        stage: target.stage.clone(),
        trust: target.trust.clone(),
        privacy_class: target.privacy_class.clone(),
        body_text: String::new(),
        body_commitment: target.body_commitment.clone(),
        body_blob_id: None,
        payload_erased: true,
        erased_target_seq: Some(target_seq),
        erased_blob_id: Some(blob_id.clone()),
        erasure_reason: Some(full_reason),
        tags: Vec::new(),
        links: Vec::new(),
        payload_sha256,
        prev_hash,
        event_hash,
    };

    let jpath = journal_file_path(root);
    reject_non_regular_if_exists(&jpath)?;
    let mut opts = OpenOptions::new();
    opts.append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&jpath)
        .map_err(|e| format!("open wal for erasure receipt: {e}"))?;
    let mut writer = BufWriter::new(&file);
    serde_json::to_writer(&mut writer, &erasure_ev).map_err(|e| e.to_string())?;
    writer.write_all(b"\n").map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;
    fullfsync_file(&file)?;

    // Physically scrub the detached plaintext body and salt (plus any prior pending erasures).
    let mut to_scrub = loaded.pending_erased_blobs;
    to_scrub.push(blob_id);
    to_scrub.sort();
    to_scrub.dedup();
    scrub_erased_wal_blobs(root, &to_scrub, true)?;

    Ok(erasure_ev)
}

/// Replay the entire chained SHA-256 WAL journal into `index.sqlite` in a single transaction,
/// rebuilding `docs`, `doc_tags`, `doc_links`, and `docs_fts` from scratch (crash recovery).
pub fn replay_wal_to_index(root: &Path) -> Result<WalReplayReport, String> {
    let t0 = std::time::Instant::now();
    reject_cloud_sync_path(root)?;
    let _wal_lock = WalLockGuard::shared(root)?;
    let loaded = verify_and_load_wal_unlocked(root)?;
    if !loaded.report.intact {
        return Err(format!(
            "wal_replay_aborted_tamper: {}",
            loaded.report.error.unwrap_or_else(|| "corrupt wal".into())
        ));
    }

    let db_path = crate::index::index_db_path(root);
    let conn = crate::index::init_index_db(&db_path)?;
    let tx = ImmediateTx::begin(&conn)?;
    conn.execute_batch(
        "DELETE FROM doc_links; DELETE FROM doc_tags; DELETE FROM doc_chunks; DELETE FROM docs;",
    )
    .map_err(|e| format!("clear index tables: {e}"))?;

    let mut events_replayed = 0usize;
    let mut last_live_seq_by_doc: HashMap<String, u64> = HashMap::new();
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
        let mut del_tags = conn
            .prepare_cached("DELETE FROM doc_tags WHERE doc_id = ?1")
            .map_err(|e| e.to_string())?;
        let mut del_links = conn
            .prepare_cached("DELETE FROM doc_links WHERE src_id = ?1")
            .map_err(|e| e.to_string())?;

        let now = now_unix_secs().max(1);
        for ev in &loaded.events {
            events_replayed += 1;
            if ev.op == ERASE_WAL_OP {
                let target_seq = ev.erased_target_seq.unwrap_or(0);
                let should_delete = last_live_seq_by_doc
                    .get(&ev.doc_id)
                    .copied()
                    .map(|live_seq| live_seq <= target_seq)
                    .unwrap_or(true);
                if should_delete {
                    del_tags.execute(params![ev.doc_id]).map_err(|e| e.to_string())?;
                    del_links.execute(params![ev.doc_id]).map_err(|e| e.to_string())?;
                    del_doc.execute(params![ev.doc_id]).map_err(|e| e.to_string())?;
                    last_live_seq_by_doc.remove(&ev.doc_id);
                }
                continue;
            }
            if loaded.erased_seqs.contains(&ev.seq) {
                continue;
            }
            if ev.op == "delete" || ev.op == "tombstone" {
                del_tags.execute(params![ev.doc_id]).map_err(|e| e.to_string())?;
                del_links.execute(params![ev.doc_id]).map_err(|e| e.to_string())?;
                del_doc
                    .execute(params![ev.doc_id])
                    .map_err(|e| e.to_string())?;
                last_live_seq_by_doc.remove(&ev.doc_id);
                continue;
            }
            let blob_id = ev
                .body_blob_id
                .as_deref()
                .ok_or_else(|| format!("replay missing blob_id at seq {}", ev.seq))?;
            let blob = loaded
                .blobs
                .get(blob_id)
                .ok_or_else(|| format!("replay missing detached blob at seq {}", ev.seq))?;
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
                    blob.body_text,
                    ev.privacy_class,
                ])
                .map_err(|e| format!("replay insert doc {}: {e}", ev.doc_id))?;
            last_live_seq_by_doc.insert(ev.doc_id.clone(), ev.seq);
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
        head_hash: loaded.report.head_hash,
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
    pub topic_action: String,
    pub irreversible: bool,
    pub args_sha256: String,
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

pub fn compute_args_commitment(salt_hex: &str, args_json: &str) -> String {
    let mut hasher = Sha256::new();
    write_lp_field(&mut hasher, ARGS_COMMITMENT_DOMAIN);
    write_lp_field(&mut hasher, salt_hex);
    write_lp_field(&mut hasher, args_json);
    hex_digest(hasher.finalize())
}

/// Compute the unambiguous length-prefixed SHA-256 audit chain digest binding
/// `topic_action`, `irreversible`, and `args_sha256` alongside state transition metadata (ATK-02 fix).
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_hash(
    prev_hash: &str,
    effect_id: &str,
    topic_action: &str,
    irreversible: bool,
    args_sha256: &str,
    prev_state: &str,
    next_state: &str,
    actor: &str,
    ts: i64,
) -> String {
    let mut hasher = Sha256::new();
    write_lp_field(&mut hasher, AUDIT_HASH_DOMAIN);
    write_lp_field(&mut hasher, prev_hash);
    write_lp_field(&mut hasher, effect_id);
    write_lp_field(&mut hasher, topic_action);
    write_lp_field(&mut hasher, if irreversible { "1" } else { "0" });
    write_lp_field(&mut hasher, args_sha256);
    write_lp_field(&mut hasher, prev_state);
    write_lp_field(&mut hasher, next_state);
    write_lp_field(&mut hasher, actor);
    write_lp_field(&mut hasher, &ts.to_string());
    hex_digest(hasher.finalize())
}

fn ensure_column_exists(
    conn: &Connection,
    table: &str,
    column: &str,
    col_ddl: &str,
) -> Result<(), String> {
    let mut st = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| format!("table_info {table}: {e}"))?;
    let cols: Vec<String> = st
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("query table_info {table}: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read table_info {table}: {e}"))?;
    if !cols.iter().any(|c| c == column) {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {col_ddl};"))
            .map_err(|e| format!("alter {table} add {column}: {e}"))?;
    }
    Ok(())
}

fn strict_wal_checkpoint_truncate(conn: &Connection, context: &str) -> Result<(), String> {
    let (busy, log_frames, checkpointed): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| format!("{context}: wal_checkpoint(TRUNCATE) failed: {e}"))?;
    if busy != 0 || log_frames != checkpointed {
        return Err(format!(
            "{context}: wal_checkpoint_incomplete (busy={busy}, log={log_frames}, checkpointed={checkpointed})"
        ));
    }
    Ok(())
}

fn append_audit_conn(
    conn: &Connection,
    eid: &str,
    prev_s: &str,
    next_s: &str,
    actor: &str,
    ts: i64,
) -> Result<(), String> {
    let (topic_action, irrev_i64, args_sha256): (String, i64, String) = conn
        .query_row(
            "SELECT topic_action, irreversible, args_sha256 FROM effect_queue WHERE effect_id = ?1",
            [eid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| format!("read effect metadata for audit {eid}: {e}"))?;
    if irrev_i64 != 0 && irrev_i64 != 1 {
        return Err(format!("invalid irreversible flag {irrev_i64} for {eid}"));
    }
    let prev_h: String = match conn.query_row(
        "SELECT entry_hash FROM effect_audit_log ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get(0),
    ) {
        Ok(h) => h,
        Err(rusqlite::Error::QueryReturnedNoRows) => "GENESIS".into(),
        Err(e) => return Err(format!("read last audit hash: {e}")),
    };
    let entry_h = compute_audit_hash(
        &prev_h,
        eid,
        &topic_action,
        irrev_i64 == 1,
        &args_sha256,
        prev_s,
        next_s,
        actor,
        ts,
    );
    conn.execute(
        "INSERT INTO effect_audit_log(effect_id, topic_action, irreversible, args_sha256, prev_state, next_state, actor, ts, prev_hash, entry_hash)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            eid,
            topic_action,
            irrev_i64,
            args_sha256,
            prev_s,
            next_s,
            actor,
            ts,
            prev_h,
            entry_h
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

impl OpsStore {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        reject_cloud_sync_path(db_path)?;
        reject_fenced_path(db_path)?;
        reject_sqlite_sidecars(db_path)?;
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
             PRAGMA secure_delete = ON;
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
                 args_salt TEXT NOT NULL DEFAULT '',
                 args_erased INTEGER NOT NULL DEFAULT 0 CHECK(args_erased IN (0,1)),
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
                 topic_action TEXT NOT NULL DEFAULT '',
                 irreversible INTEGER NOT NULL DEFAULT 0 CHECK(irreversible IN (0,1)),
                 args_sha256 TEXT NOT NULL DEFAULT '',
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
        ensure_column_exists(&conn, "effect_queue", "args_salt", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column_exists(
            &conn,
            "effect_queue",
            "args_erased",
            "INTEGER NOT NULL DEFAULT 0 CHECK(args_erased IN (0,1))",
        )?;
        ensure_column_exists(
            &conn,
            "effect_audit_log",
            "topic_action",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column_exists(
            &conn,
            "effect_audit_log",
            "irreversible",
            "INTEGER NOT NULL DEFAULT 0 CHECK(irreversible IN (0,1))",
        )?;
        ensure_column_exists(
            &conn,
            "effect_audit_log",
            "args_sha256",
            "TEXT NOT NULL DEFAULT ''",
        )?;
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
        let salt = generate_salt_hex()?;
        let sha = compute_args_commitment(&salt, args_json);
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute(
            "INSERT INTO effect_queue(effect_id, idempotency_key, topic_action, state, irreversible, args_json, args_sha256, args_salt, args_erased, run_epoch, fencing_token, confirm_ms, created_at, updated_at)
             VALUES (?1,?2,?3,'Proposed',?4,?5,?6,?7,0,1,0,NULL,?8,?8)",
            params![effect_id, idem_key, action, i64::from(irreversible), args_json, sha, salt, now],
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

    /// Cryptographically erase plaintext `args_json` and `args_salt` for a terminal effect
    /// while preserving `args_sha256` commitment and appending a chained `ArgsErased` receipt.
    pub fn erase_effect_args(
        &mut self,
        effect_id: &str,
        reason: &str,
        actor: &str,
    ) -> Result<(), String> {
        if reason.trim().is_empty() {
            return Err("erasure_reason_required".into());
        }
        if actor.trim().is_empty() {
            return Err("erasure_actor_required".into());
        }
        let now = now_unix_secs();
        let tx = ImmediateTx::begin(&self.conn)?;
        let (state, erased): (String, i64) = self
            .conn
            .query_row(
                "SELECT state, args_erased FROM effect_queue WHERE effect_id = ?1",
                [effect_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("effect not found {effect_id}: {e}"))?;
        if !matches!(state.as_str(), "Done" | "Unknown" | "Failed" | "Cancelled") {
            return Err(format!(
                "cannot erase args from non-terminal state {state}: {effect_id}"
            ));
        }
        if erased != 0 {
            return Err(format!("effect_args_already_erased: {effect_id}"));
        }
        self.conn
            .execute(
                "UPDATE effect_queue SET args_json = '', args_salt = '', args_erased = 1, updated_at = ?2 WHERE effect_id = ?1",
                params![effect_id, now],
            )
            .map_err(|e| e.to_string())?;
        let audit_actor = format!("{actor}:erase_args:{reason}");
        append_audit_conn(
            &self.conn,
            effect_id,
            &state,
            ARGS_ERASED_AUDIT_STATE,
            &audit_actor,
            now,
        )?;
        tx.commit()?;
        // Truncate WAL and VACUUM under PRAGMA secure_delete=ON to scrub freed pages on disk.
        // Fail closed if a concurrent reader blocks checkpointing (busy != 0 or incomplete).
        strict_wal_checkpoint_truncate(&self.conn, "erase_effect_args pre-vacuum")?;
        self.conn
            .execute_batch("VACUUM;")
            .map_err(|e| format!("scrub ops db after args erasure: {e}"))?;
        strict_wal_checkpoint_truncate(&self.conn, "erase_effect_args post-vacuum")?;
        self.pending = 0;
        Ok(())
    }

    fn inspect_audit_chain(&self) -> Result<(TamperLocateResult, Option<String>), String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT a.seq, a.effect_id, a.topic_action, a.irreversible, a.args_sha256, a.prev_state, a.next_state, a.actor, a.ts, a.prev_hash, a.entry_hash,
                        q.topic_action, q.state, q.irreversible, q.args_sha256, q.args_json, q.args_salt, q.args_erased
                 FROM effect_audit_log a
                 LEFT JOIN effect_queue q ON q.effect_id = a.effect_id
                 ORDER BY a.seq ASC",
            )
            .map_err(|e| e.to_string())?;
        struct JoinedAuditRow {
            seq: i64,
            effect_id: String,
            a_action: String,
            a_irreversible: i64,
            a_args_sha: String,
            prev_state: String,
            next_state: String,
            actor: String,
            ts: i64,
            prev_hash: String,
            entry_hash: String,
            q_action: Option<String>,
            q_state: Option<String>,
            q_irreversible: Option<i64>,
            q_args_sha: Option<String>,
            q_args_json: Option<String>,
            q_args_salt: Option<String>,
            q_args_erased: Option<i64>,
        }
        let rows: Vec<JoinedAuditRow> = st
            .query_map([], |r| {
                Ok(JoinedAuditRow {
                    seq: r.get(0)?,
                    effect_id: r.get(1)?,
                    a_action: r.get(2)?,
                    a_irreversible: r.get(3)?,
                    a_args_sha: r.get(4)?,
                    prev_state: r.get(5)?,
                    next_state: r.get(6)?,
                    actor: r.get(7)?,
                    ts: r.get(8)?,
                    prev_hash: r.get(9)?,
                    entry_hash: r.get(10)?,
                    q_action: r.get(11)?,
                    q_state: r.get(12)?,
                    q_irreversible: r.get(13)?,
                    q_args_sha: r.get(14)?,
                    q_args_json: r.get(15)?,
                    q_args_salt: r.get(16)?,
                    q_args_erased: r.get(17)?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;

        let total = rows.len();
        let mut expected_prev = "GENESIS".to_string();
        let mut verified_prefix = 0usize;
        let mut verified_erased_effects: HashSet<String> = HashSet::new();
        let mut latest_state_by_effect: HashMap<String, String> = HashMap::new();

        for row in &rows {
            if row.prev_hash != expected_prev {
                return Ok((
                    TamperLocateResult {
                        verified_prefix,
                        total,
                        first_broken_seq: Some(row.seq),
                        expected_hash: Some(expected_prev.clone()),
                        actual_hash: Some(row.prev_hash.clone()),
                        intact: false,
                    },
                    Some(format!(
                        "audit_chain_broken at seq={}: {} != {}",
                        row.seq, row.prev_hash, expected_prev
                    )),
                ));
            }
            let (Some(q_action), Some(q_irrev), Some(q_args_sha)) = (
                row.q_action.as_deref(),
                row.q_irreversible,
                row.q_args_sha.as_deref(),
            ) else {
                return Ok((
                    TamperLocateResult {
                        verified_prefix,
                        total,
                        first_broken_seq: Some(row.seq),
                        expected_hash: Some(row.a_args_sha.clone()),
                        actual_hash: None,
                        intact: false,
                    },
                    Some(format!(
                        "audit_effect_missing at seq={} for {}",
                        row.seq, row.effect_id
                    )),
                ));
            };
            if row.a_action.is_empty() || row.a_action != q_action {
                return Ok((
                    TamperLocateResult {
                        verified_prefix,
                        total,
                        first_broken_seq: Some(row.seq),
                        expected_hash: Some(row.a_action.clone()),
                        actual_hash: Some(q_action.to_string()),
                        intact: false,
                    },
                    Some(format!(
                        "audit_topic_action_mismatch at seq={} for {}",
                        row.seq, row.effect_id
                    )),
                ));
            }
            if !matches!(row.a_irreversible, 0 | 1)
                || !matches!(q_irrev, 0 | 1)
                || row.a_irreversible != q_irrev
            {
                return Ok((
                    TamperLocateResult {
                        verified_prefix,
                        total,
                        first_broken_seq: Some(row.seq),
                        expected_hash: Some(row.a_irreversible.to_string()),
                        actual_hash: Some(q_irrev.to_string()),
                        intact: false,
                    },
                    Some(format!(
                        "audit_irreversible_mismatch at seq={} for {}",
                        row.seq, row.effect_id
                    )),
                ));
            }
            if !is_valid_sha256_hex(&row.a_args_sha) || row.a_args_sha != q_args_sha {
                return Ok((
                    TamperLocateResult {
                        verified_prefix,
                        total,
                        first_broken_seq: Some(row.seq),
                        expected_hash: Some(row.a_args_sha.clone()),
                        actual_hash: Some(q_args_sha.to_string()),
                        intact: false,
                    },
                    Some(format!(
                        "audit_args_sha256_mismatch at seq={} for {}",
                        row.seq, row.effect_id
                    )),
                ));
            }
            let calc = compute_audit_hash(
                &row.prev_hash,
                &row.effect_id,
                &row.a_action,
                row.a_irreversible == 1,
                &row.a_args_sha,
                &row.prev_state,
                &row.next_state,
                &row.actor,
                row.ts,
            );
            if calc != row.entry_hash {
                return Ok((
                    TamperLocateResult {
                        verified_prefix,
                        total,
                        first_broken_seq: Some(row.seq),
                        expected_hash: Some(calc),
                        actual_hash: Some(row.entry_hash.clone()),
                        intact: false,
                    },
                    Some(format!("audit_hash_mismatch at seq={}", row.seq)),
                ));
            }
            if row.next_state == ARGS_ERASED_AUDIT_STATE {
                verified_erased_effects.insert(row.effect_id.clone());
            } else {
                latest_state_by_effect.insert(row.effect_id.clone(), row.next_state.clone());
            }
            expected_prev = row.entry_hash.clone();
            verified_prefix += 1;
        }

        // Phase 2: Verify effect_queue state and payload commitment (or bidirectional erasure).
        let mut checked_effects: HashSet<String> = HashSet::new();
        for (idx, row) in rows.iter().enumerate() {
            if !checked_effects.insert(row.effect_id.clone()) {
                continue;
            }
            let q_state = row.q_state.as_deref().unwrap_or("");
            let expected_state = latest_state_by_effect.get(&row.effect_id);
            if expected_state.map(String::as_str) != Some(q_state) {
                return Ok((
                    TamperLocateResult {
                        verified_prefix: idx,
                        total,
                        first_broken_seq: Some(row.seq),
                        expected_hash: expected_state.cloned(),
                        actual_hash: Some(q_state.to_string()),
                        intact: false,
                    },
                    Some(format!(
                        "audit_state_mismatch at seq={} for {}: expected {:?}, got {}",
                        row.seq, row.effect_id, expected_state, q_state
                    )),
                ));
            }
            let q_args_sha = row.q_args_sha.as_deref().unwrap_or("");
            let q_args_json = row.q_args_json.as_deref().unwrap_or("");
            let q_args_salt = row.q_args_salt.as_deref().unwrap_or("");
            let q_args_erased = row.q_args_erased.unwrap_or(0);
            if q_args_erased != 0 {
                if !q_args_json.is_empty()
                    || !q_args_salt.is_empty()
                    || !verified_erased_effects.contains(&row.effect_id)
                {
                    return Ok((
                        TamperLocateResult {
                            verified_prefix: idx,
                            total,
                            first_broken_seq: Some(row.seq),
                            expected_hash: Some(q_args_sha.to_string()),
                            actual_hash: None,
                            intact: false,
                        },
                        Some(format!(
                            "audit_invalid_args_erasure at seq={} for {}",
                            row.seq, row.effect_id
                        )),
                    ));
                }
            } else {
                if verified_erased_effects.contains(&row.effect_id) {
                    return Ok((
                        TamperLocateResult {
                            verified_prefix: idx,
                            total,
                            first_broken_seq: Some(row.seq),
                            expected_hash: Some(ARGS_ERASED_AUDIT_STATE.to_string()),
                            actual_hash: Some("args_erased=0".to_string()),
                            intact: false,
                        },
                        Some(format!(
                            "audit_erased_receipt_with_unerased_row at seq={} for {}",
                            row.seq, row.effect_id
                        )),
                    ));
                }
                if q_args_salt.is_empty() {
                    return Ok((
                        TamperLocateResult {
                            verified_prefix: idx,
                            total,
                            first_broken_seq: Some(row.seq),
                            expected_hash: Some(q_args_sha.to_string()),
                            actual_hash: None,
                            intact: false,
                        },
                        Some(format!(
                            "audit_missing_args_salt at seq={} for {}",
                            row.seq, row.effect_id
                        )),
                    ));
                }
                let actual = compute_args_commitment(q_args_salt, q_args_json);
                if actual != q_args_sha {
                    return Ok((
                        TamperLocateResult {
                            verified_prefix: idx,
                            total,
                            first_broken_seq: Some(row.seq),
                            expected_hash: Some(q_args_sha.to_string()),
                            actual_hash: Some(actual),
                            intact: false,
                        },
                        Some(format!(
                            "audit_args_payload_mismatch at seq={} for {}",
                            row.seq, row.effect_id
                        )),
                    ));
                }
            }
        }

        Ok((
            TamperLocateResult {
                verified_prefix,
                total,
                first_broken_seq: None,
                expected_hash: None,
                actual_hash: None,
                intact: true,
            },
            None,
        ))
    }

    pub fn verify_audit_chain(&self) -> Result<usize, String> {
        let (res, err) = self.inspect_audit_chain()?;
        if !res.intact {
            return Err(err.unwrap_or_else(|| "audit_chain_corrupt".into()));
        }
        Ok(res.verified_prefix)
    }

    pub fn tamper_locate(&self) -> Result<TamperLocateResult, String> {
        Ok(self.inspect_audit_chain()?.0)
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
                "SELECT seq, effect_id, topic_action, irreversible, args_sha256, prev_state, next_state, actor, ts, prev_hash, entry_hash FROM effect_audit_log ORDER BY seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(AuditReceiptRow {
                    seq: r.get(0)?,
                    effect_id: r.get(1)?,
                    topic_action: r.get(2)?,
                    irreversible: r.get::<_, i64>(3)? == 1,
                    args_sha256: r.get(4)?,
                    prev_state: r.get(5)?,
                    next_state: r.get(6)?,
                    actor: r.get(7)?,
                    ts: r.get(8)?,
                    prev_hash: r.get(9)?,
                    entry_hash: r.get(10)?,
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
        let salt = generate_salt_hex()?;
        let sha = compute_args_commitment(&salt, args_json);
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn
            .execute(
                "INSERT INTO effect_queue(effect_id, idempotency_key, topic_action, state, irreversible, args_json, args_sha256, args_salt, args_erased, run_epoch, fencing_token, confirm_ms, created_at, updated_at)
                 VALUES (?1,?2,?3,'Done',0,?4,?5,?6,0,1,0,0,?7,?7)",
                params![effect_id, idem_key, action, args_json, sha, salt, now],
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
        let mut audited_effects: HashSet<String> = HashSet::new();
        let mut erased_effects: HashSet<String> = HashSet::new();
        let mut latest_state_by_effect: HashMap<String, String> = HashMap::new();
        let mut irrev_by_effect: HashMap<String, i64> = HashMap::new();
        {
            let mut ast = self
                .conn
                .prepare("SELECT effect_id, next_state, irreversible FROM effect_audit_log ORDER BY seq ASC")
                .map_err(|e| format!("verify_on_open audit scan: {e}"))?;
            for row in ast
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| format!("verify_on_open audit query: {e}"))?
            {
                let (eid, next_state, a_irrev) =
                    row.map_err(|e| format!("verify_on_open audit row: {e}"))?;
                audited_effects.insert(eid.clone());
                if next_state == ARGS_ERASED_AUDIT_STATE {
                    erased_effects.insert(eid.clone());
                } else {
                    latest_state_by_effect.insert(eid.clone(), next_state);
                }
                if let Some(prev_irrev) = irrev_by_effect.insert(eid.clone(), a_irrev) {
                    if prev_irrev != a_irrev {
                        return Err(format!(
                            "verify_on_open: inconsistent irreversible audit flag for {eid}"
                        ));
                    }
                }
            }
        }
        let mut rows_checked = 0usize;
        let mut st = self
            .conn
            .prepare("SELECT effect_id, state, irreversible, args_json, args_sha256, args_salt, args_erased FROM effect_queue ORDER BY created_at ASC")
            .map_err(|e| format!("verify_on_open prepare: {e}"))?;
        type QueueVerifyRow = (String, String, i64, String, String, String, i64);
        let rows: Vec<QueueVerifyRow> = st
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .map_err(|e| format!("verify_on_open query: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("verify_on_open row: {e}"))?;
        for (eid, state, irrev, args_json, stored_sha, args_salt, args_erased) in &rows {
            rows_checked += 1;
            if !audited_effects.contains(eid) {
                return Err(format!("verify_on_open: unaudited effect_queue row {eid}"));
            }
            if latest_state_by_effect.get(eid).map(String::as_str) != Some(state.as_str()) {
                return Err(format!(
                    "verify_on_open: effect_queue state mismatch for {eid} (got {state}, expected {:?})",
                    latest_state_by_effect.get(eid)
                ));
            }
            if !matches!(*irrev, 0 | 1) || irrev_by_effect.get(eid) != Some(irrev) {
                return Err(format!(
                    "verify_on_open: effect_queue irreversible mismatch for {eid}"
                ));
            }
            if *args_erased != 0 {
                if !args_json.is_empty() || !args_salt.is_empty() || !erased_effects.contains(eid) {
                    return Err(format!("verify_on_open: invalid args erasure state for {eid}"));
                }
            } else if erased_effects.contains(eid) {
                return Err(format!(
                    "verify_on_open: effect {eid} has ArgsErased receipt but args_erased=0"
                ));
            } else if args_salt.is_empty()
                || compute_args_commitment(args_salt, args_json) != *stored_sha
            {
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

    #[test]
    fn atk03_concurrent_wal_appends_preserve_contiguous_chain() {
        let dir = std::env::temp_dir().join(format!("smk_wal_conc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();

        let workers = 8usize;
        let per_worker = 8usize;
        let mut handles = Vec::with_capacity(workers);
        for w in 0..workers {
            let root = dir.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..per_worker {
                    let item = WalWriteItem {
                        op: "upsert".into(),
                        doc_id: format!("w{w}_doc_{i}"),
                        rel_path: format!("notes/w{w}_{i}.md"),
                        parent_dir: "notes".into(),
                        depth: 1,
                        title: format!("Worker {w} Item {i}"),
                        stage: "verified".into(),
                        trust: "T".into(),
                        privacy_class: "Zone0".into(),
                        body_text: format!("Concurrent body payload w={w} i={i}"),
                        tags: vec!["conc".into()],
                        links: vec![],
                    };
                    append_wal_events(&root, &[item]).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let expected_total = workers * per_worker;
        let vrep = verify_wal_journal(&dir).unwrap();
        assert!(vrep.intact, "expected intact WAL, got {:?}", vrep.error);
        assert_eq!(vrep.entries, expected_total);
        assert_eq!(vrep.last_seq, expected_total as u64);

        let rrep = replay_wal_to_index(&dir).unwrap();
        assert_eq!(rrep.events_replayed, expected_total);
        assert_eq!(rrep.docs_indexed, expected_total);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atk03_dangling_lock_symlink_fails_closed() {
        let dir = std::env::temp_dir().join(format!("smk_wal_lock_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();
        let lpath = wal_lock_path(&dir);
        fs::create_dir_all(lpath.parent().unwrap()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("nonexistent_target"), &lpath).unwrap();

        let item = WalWriteItem {
            op: "upsert".into(),
            doc_id: "doc_sym".into(),
            rel_path: "notes/sym.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Sym".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: "Body".into(),
            tags: vec![],
            links: vec![],
        };
        assert!(append_wal_events(&dir, &[item]).is_err());
        assert!(verify_wal_journal(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atk02_audit_hash_length_prefixed_and_binds_action_and_args() {
        // Unambiguous length-prefixed framing prevents pipe-delimiter collisions.
        let h1 = compute_audit_hash("GENESIS", "e1", "a|b", false, "sha", "NONE", "Proposed", "c", 10);
        let h2 = compute_audit_hash("GENESIS", "e1", "a", false, "b|sha", "NONE", "Proposed", "c", 10);
        assert_ne!(h1, h2);
        let h3 = compute_audit_hash("GENESIS", "e1", "act", false, "sha", "NONE", "Proposed|x", "y", 10);
        let h4 = compute_audit_hash("GENESIS", "e1", "act", false, "sha", "NONE", "Proposed", "x|y", 10);
        assert_ne!(h3, h4);
        let h5 = compute_audit_hash("GENESIS", "e1", "act", true, "sha", "NONE", "Proposed", "c", 10);
        let h6 = compute_audit_hash("GENESIS", "e1", "act", false, "sha", "NONE", "Proposed", "c", 10);
        assert_ne!(h5, h6);

        let dir = std::env::temp_dir().join(format!("smk_atk02_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();
        let db_path = ops_db_path(&dir);
        let mut ops = OpsStore::open(&db_path).unwrap();
        let orig_sha = ops
            .propose_effect(
                "eff_bind",
                "idem_bind",
                "inbox.read_local",
                false,
                r#"{"folder":"inbox"}"#,
                "agent|pipe",
            )
            .unwrap();
        ops.cancel_effect("eff_bind", "review_complete", "owner|pipe")
            .unwrap();
        assert!(ops.verify_chain().unwrap().intact);
        ops.flush().unwrap();
        drop(ops);

        // Tamper 1: alter topic_action in effect_queue -> verify_chain MUST fail.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_queue SET topic_action = 'email.send_external' WHERE effect_id = 'eff_bind'",
                [],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        assert!(reopened.verify_audit_chain().is_err());
        drop(reopened);

        // Restore topic_action, Tamper 2: alter args_json directly -> verify_chain MUST fail.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_queue SET topic_action = 'inbox.read_local', args_json = '{\"folder\":\"tampered\"}' WHERE effect_id = 'eff_bind'",
                [],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        drop(reopened);

        // Tamper 3: forge BOTH args_json AND effect_queue.args_sha256 -> caught by audit binding.
        {
            let conn = Connection::open(&db_path).unwrap();
            let salt: String = conn
                .query_row(
                    "SELECT args_salt FROM effect_queue WHERE effect_id = 'eff_bind'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let forged_sha = compute_args_commitment(&salt, r#"{"folder":"tampered"}"#);
            conn.execute(
                "UPDATE effect_queue SET args_sha256 = ?1 WHERE effect_id = 'eff_bind'",
                [forged_sha],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        drop(reopened);

        // Tamper 4: forge effect_audit_log.args_sha256 too -> caught by entry_hash binding.
        {
            let conn = Connection::open(&db_path).unwrap();
            let forged_sha: String = conn
                .query_row(
                    "SELECT args_sha256 FROM effect_queue WHERE effect_id = 'eff_bind'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute(
                "UPDATE effect_audit_log SET args_sha256 = ?1 WHERE effect_id = 'eff_bind'",
                [forged_sha],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        drop(reopened);

        // Tamper 5: spoof args_erased=1 without an ArgsErased receipt -> caught fail-closed.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_audit_log SET args_sha256 = ?1 WHERE effect_id = 'eff_bind'",
                [&orig_sha],
            )
            .unwrap();
            conn.execute(
                "UPDATE effect_queue SET args_sha256 = ?1, args_json = '', args_salt = '', args_erased = 1 WHERE effect_id = 'eff_bind'",
                [&orig_sha],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        assert!(reopened.verify_on_open().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atk01_detached_wal_erasure_and_ops_args_erasure_preserve_chains() {
        let dir = std::env::temp_dir().join(format!("smk_atk01_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();

        let secret_body = "CLIENT_SECRET_PAYLOAD_9876543218_MUST_VANISH";
        let item1 = WalWriteItem {
            op: "upsert".into(),
            doc_id: "keep_1".into(),
            rel_path: "notes/keep.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Retained Notice".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: "Public retained policy alpha.".into(),
            tags: vec!["policy".into()],
            links: vec![],
        };
        let item2 = WalWriteItem {
            op: "upsert".into(),
            doc_id: "erase_2".into(),
            rel_path: "notes/client.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Client Intake".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: secret_body.into(),
            tags: vec!["client".into()],
            links: vec![],
        };
        let item3_dup = WalWriteItem {
            doc_id: "erase_3".into(),
            rel_path: "notes/client2.md".into(),
            ..item2.clone()
        };

        append_wal_events(&dir, &[item1, item2, item3_dup]).unwrap();

        // 1. Plaintext body must NOT appear anywhere in events.jsonl even before erasure.
        let wal_raw = fs::read_to_string(journal_file_path(&dir)).unwrap();
        assert!(!wal_raw.contains(secret_body));

        // 2. Identical plaintext bodies must produce distinct salted commitments.
        let lines: Vec<WalEvent> = wal_raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_ne!(lines[1].body_commitment, lines[2].body_commitment);

        // 3. Tampering with a detached blob breaks verify_wal_journal fail-closed.
        let blobs_db = wal_blobs_db_path(&dir);
        {
            let conn = Connection::open(&blobs_db).unwrap();
            conn.execute(
                "UPDATE wal_payload_blobs SET body_text = 'tampered' WHERE seq = 2",
                [],
            )
            .unwrap();
        }
        let bad = verify_wal_journal(&dir).unwrap();
        assert!(!bad.intact);
        assert_eq!(bad.first_broken_seq, Some(2));
        assert!(replay_wal_to_index(&dir).is_err());

        // Restore detached blob before legitimate erasure.
        {
            let conn = Connection::open(&blobs_db).unwrap();
            conn.execute(
                "UPDATE wal_payload_blobs SET body_text = ?1 WHERE seq = 2",
                [secret_body],
            )
            .unwrap();
        }
        assert!(verify_wal_journal(&dir).unwrap().intact);

        // 4. Legally erase both seq 2 and seq 3 -> chain stays VALID, zero plaintext bytes left.
        let er2 = erase_wal_payload(&dir, 2, "pipeda_client_request", "clinic-admin").unwrap();
        assert_eq!(er2.seq, 4);
        assert_eq!(er2.op, ERASE_WAL_OP);
        let er3 = erase_wal_payload(&dir, 3, "pipeda_client_request", "clinic-admin").unwrap();
        assert_eq!(er3.seq, 5);
        assert!(erase_wal_payload(&dir, 2, "duplicate", "clinic-admin").is_err());

        let vrep = verify_wal_journal(&dir).unwrap();
        assert!(vrep.intact, "chain must stay intact after erasure: {:?}", vrep.error);
        assert_eq!(vrep.entries, 5);
        assert_eq!(vrep.erased_payloads, 2);

        let wal_bytes = fs::read(journal_file_path(&dir)).unwrap();
        let blobs_bytes = fs::read(&blobs_db).unwrap();
        assert!(!String::from_utf8_lossy(&wal_bytes).contains(secret_body));
        assert!(!String::from_utf8_lossy(&blobs_bytes).contains(secret_body));

        // 5. Empty-DB crash replay rebuilds only non-erased docs and never resurrects erased text.
        let idx_db = crate::index::index_db_path(&dir);
        let _ = fs::remove_file(&idx_db);
        let rrep = replay_wal_to_index(&dir).unwrap();
        assert_eq!(rrep.events_replayed, 5);
        assert_eq!(rrep.docs_indexed, 1);
        let idx_bytes = fs::read(&idx_db).unwrap();
        assert!(!String::from_utf8_lossy(&idx_bytes).contains(secret_body));

        let eng = crate::index::RamEngine::load(&dir).unwrap();
        let res = eng.search_fast("alpha", 10, None, None, None).unwrap();
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].doc_id, "keep_1");

        // 6. OpsStore effect args erasure preserves audit chain and scrubs ops.sqlite bytes.
        let ops_path = ops_db_path(&dir);
        let mut ops = OpsStore::open(&ops_path).unwrap();
        let args_secret = "OPS_ARGS_CLIENT_MARKER_Z9Y8X7";
        ops.propose_effect(
            "eff_erase_1",
            "idem_erase_1",
            "email.send_external",
            true,
            &format!(r#"{{"note":"{args_secret}"}}"#),
            "inbox-agent",
        )
        .unwrap();
        // Cannot erase args while still Proposed (non-terminal).
        assert!(ops
            .erase_effect_args("eff_erase_1", "too_early", "clinic-admin")
            .is_err());
        ops.cancel_effect("eff_erase_1", "denied", "clinic-reviewer")
            .unwrap();
        ops.erase_effect_args("eff_erase_1", "gdpr_art17", "clinic-admin")
            .unwrap();

        let chain = ops.verify_chain().unwrap();
        assert!(chain.intact);
        assert_eq!(chain.total, 3);
        assert_eq!(chain.verified_prefix, 3);
        assert!(ops.verify_on_open().unwrap().chain_verified);
        ops.flush().unwrap();
        drop(ops);

        let ops_bytes = fs::read(&ops_path).unwrap();
        assert!(!String::from_utf8_lossy(&ops_bytes).contains(args_secret));
        let ops_wal = PathBuf::from(format!("{}-wal", ops_path.display()));
        if ops_wal.exists() {
            let wal_b = fs::read(&ops_wal).unwrap();
            assert!(!String::from_utf8_lossy(&wal_b).contains(args_secret));
        }

        let reopened = OpsStore::open(&ops_path).unwrap();
        assert!(reopened.verify_chain().unwrap().intact);
        assert!(reopened.verify_on_open().unwrap().chain_verified);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_wal_crash_recovery_reserved_op_and_sidecar_guards() {
        let dir = std::env::temp_dir().join(format!("smk_p1_wal_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();

        // P2 #1: verify_wal_journal acquires/creates wal.lock even before first append.
        assert!(!wal_lock_path(&dir).exists());
        assert!(verify_wal_journal(&dir).unwrap().intact);
        assert!(wal_lock_path(&dir).exists());

        // P1 #2: append_wal_events rejects reserved erase_payload op without writing WAL.
        let bad_op_item = WalWriteItem {
            op: ERASE_WAL_OP.into(),
            doc_id: "bad".into(),
            rel_path: "notes/bad.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Bad".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: "nope".into(),
            tags: vec![],
            links: vec![],
        };
        let err = append_wal_events(&dir, &[bad_op_item]).unwrap_err();
        assert!(err.contains("wal_reserved_op_disallowed"));
        assert_eq!(verify_wal_journal(&dir).unwrap().entries, 0);

        // Append two valid items.
        let secret_a = "CRASH_PENDING_ERASE_A_111";
        let secret_b = "CRASH_PENDING_ERASE_B_222";
        let mk = |doc_id: &str, body: &str| WalWriteItem {
            op: "upsert".into(),
            doc_id: doc_id.into(),
            rel_path: format!("notes/{doc_id}.md"),
            parent_dir: "notes".into(),
            depth: 1,
            title: format!("Title {doc_id}"),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: body.into(),
            tags: vec![],
            links: vec![],
        };
        append_wal_events(&dir, &[mk("keep", "Keep me alpha."), mk("ea", secret_a), mk("eb", secret_b)]).unwrap();

        // Helper to simulate crash right after fullfsync of erase_payload receipt in events.jsonl.
        let append_receipt_only = |target_seq: u64, actor_reason: &str| {
            let jpath = journal_file_path(&dir);
            let lines: Vec<WalEvent> = fs::read_to_string(&jpath)
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let target = lines.iter().find(|e| e.seq == target_seq).unwrap().clone();
            let last = lines.last().unwrap().clone();
            let blob_id = target.body_blob_id.clone().unwrap();
            let seq = last.seq + 1;
            let payload_sha256 = compute_erasure_payload_commitment(
                target_seq,
                &blob_id,
                &target.body_commitment,
                actor_reason,
            );
            let event_hash = compute_wal_event_hash(
                &last.event_hash,
                seq,
                ERASE_WAL_OP,
                &target.doc_id,
                &target.rel_path,
                &payload_sha256,
            );
            let ev = WalEvent {
                seq,
                ts_utc: now_iso8601(),
                op: ERASE_WAL_OP.into(),
                doc_id: target.doc_id,
                rel_path: target.rel_path,
                parent_dir: target.parent_dir,
                depth: target.depth,
                title: "[ERASED]".into(),
                stage: target.stage,
                trust: target.trust,
                privacy_class: target.privacy_class,
                body_text: String::new(),
                body_commitment: target.body_commitment,
                body_blob_id: None,
                payload_erased: true,
                erased_target_seq: Some(target_seq),
                erased_blob_id: Some(blob_id),
                erasure_reason: Some(actor_reason.into()),
                tags: Vec::new(),
                links: Vec::new(),
                payload_sha256,
                prev_hash: last.event_hash,
                event_hash,
            };
            let mut f = OpenOptions::new().append(true).open(&jpath).unwrap();
            serde_json::to_writer(&mut f, &ev).unwrap();
            f.write_all(b"\n").unwrap();
            f.sync_all().unwrap();
        };

        // P1 #1a: Crash after receipt for seq 2 -> verify/replay/append MUST fail closed,
        // then complete_pending_wal_erasures recovers cleanly.
        append_receipt_only(2, "admin:crash_a");
        let v_bad = verify_wal_journal(&dir).unwrap();
        assert!(!v_bad.intact);
        assert!(v_bad.error.unwrap_or_default().contains("erased detached blob still present"));
        assert!(replay_wal_to_index(&dir).is_err());
        assert!(append_wal_events(&dir, &[mk("blocked", "Should fail")]).is_err());
        assert_eq!(complete_pending_wal_erasures(&dir).unwrap(), 1);
        assert!(verify_wal_journal(&dir).unwrap().intact);
        let blobs_raw = fs::read(wal_blobs_db_path(&dir)).unwrap();
        assert!(!String::from_utf8_lossy(&blobs_raw).contains(secret_a));

        // P1 #1b: Crash after receipt for seq 3 -> re-running erase_wal_payload is idempotent.
        append_receipt_only(3, "admin:crash_b");
        assert!(!verify_wal_journal(&dir).unwrap().intact);
        let recovered = erase_wal_payload(&dir, 3, "crash_b", "admin").unwrap();
        assert_eq!(recovered.erased_target_seq, Some(3));
        assert!(verify_wal_journal(&dir).unwrap().intact);
        let blobs_raw = fs::read(wal_blobs_db_path(&dir)).unwrap();
        assert!(!String::from_utf8_lossy(&blobs_raw).contains(secret_b));
        // Once blob is already gone, repeat erase returns wal_payload_already_erased.
        let dup_err = erase_wal_payload(&dir, 3, "repeat", "admin").unwrap_err();
        assert!(dup_err.contains("wal_payload_already_erased"));

        // P2 #2: -journal symlink on blobs.sqlite fails closed.
        let bjournal = PathBuf::from(format!("{}-journal", wal_blobs_db_path(&dir).display()));
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("nowhere"), &bjournal).unwrap();
        assert!(verify_wal_journal(&dir).is_err());
        let _ = fs::remove_file(&bjournal);

        // complete_pending_wal_erasures still fails closed on real blob tampering.
        let bpath = wal_blobs_db_path(&dir);
        {
            let conn = Connection::open(&bpath).unwrap();
            conn.execute(
                "UPDATE wal_payload_blobs SET body_text = 'tampered' WHERE seq = 1",
                [],
            )
            .unwrap();
        }
        assert!(complete_pending_wal_erasures(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_ops_reverse_erasure_state_irrev_and_busy_checkpoint() {
        let dir = std::env::temp_dir().join(format!("smk_p1_ops_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::vault::init_vault_layout(&dir).unwrap();
        let db_path = ops_db_path(&dir);
        let mut ops = OpsStore::open(&db_path).unwrap();

        let args_json = r#"{"secret":"P1_OPS_MARKER_42"}"#;
        ops.propose_effect("eff_p1", "idem_p1", "email.send_external", true, args_json, "agent")
            .unwrap();

        // P1 #5a: Direct flip of state Proposed -> Approved fails verify_chain & verify_on_open.
        ops.flush().unwrap();
        drop(ops);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_queue SET state = 'Approved' WHERE effect_id = 'eff_p1'",
                [],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        assert!(reopened.verify_on_open().is_err());
        drop(reopened);

        // P1 #5b: Restore state, flip irreversible 1 -> 0 in effect_queue only.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_queue SET state = 'Proposed', irreversible = 0 WHERE effect_id = 'eff_p1'",
                [],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        assert!(reopened.verify_on_open().is_err());
        drop(reopened);

        // P1 #5c: Flip irreversible 1 -> 0 in BOTH effect_queue and effect_audit_log -> hash mismatch.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_audit_log SET irreversible = 0 WHERE effect_id = 'eff_p1'",
                [],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        assert!(reopened.verify_on_open().is_err());
        drop(reopened);

        // Restore irreversible=1 and capture original salt & sha for P1 #3.
        let (orig_salt, orig_sha): (String, String) = {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_queue SET irreversible = 1 WHERE effect_id = 'eff_p1'",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE effect_audit_log SET irreversible = 1 WHERE effect_id = 'eff_p1'",
                [],
            )
            .unwrap();
            conn.query_row(
                "SELECT args_salt, args_sha256 FROM effect_queue WHERE effect_id = 'eff_p1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };

        let mut ops = OpsStore::open(&db_path).unwrap();
        assert!(ops.verify_on_open().unwrap().chain_verified);
        ops.cancel_effect("eff_p1", "denied", "reviewer").unwrap();

        // P1 #4: Holding an open reader transaction causes wal_checkpoint(TRUNCATE) to return busy=1,
        // and erase_effect_args MUST return Err instead of silently returning Ok(()).
        {
            let reader = Connection::open(&db_path).unwrap();
            reader.execute_batch("BEGIN; SELECT COUNT(*) FROM effect_queue;").unwrap();
            let busy_err = ops
                .erase_effect_args("eff_p1", "gdpr_art17", "admin")
                .unwrap_err();
            assert!(
                busy_err.contains("wal_checkpoint_incomplete"),
                "expected wal_checkpoint_incomplete, got {busy_err}"
            );
            reader.execute_batch("ROLLBACK;").unwrap();
        }
        strict_wal_checkpoint_truncate(&ops.conn, "test cleanup").unwrap();
        assert!(ops.verify_on_open().unwrap().chain_verified);
        drop(ops);

        // P1 #3: Reverse erasure check: restore args_json, args_salt, and args_erased=0 while
        // ArgsErased receipt remains -> verify_chain & verify_on_open MUST fail closed.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE effect_queue SET args_json = ?1, args_salt = ?2, args_sha256 = ?3, args_erased = 0 WHERE effect_id = 'eff_p1'",
                params![args_json, orig_salt, orig_sha],
            )
            .unwrap();
        }
        let reopened = OpsStore::open(&db_path).unwrap();
        assert!(!reopened.verify_chain().unwrap().intact);
        assert!(reopened.verify_audit_chain().is_err());
        assert!(reopened.verify_on_open().is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
