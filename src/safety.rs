//! Safety gates: SQLite >= 3.51.3 check, F_FULLFSYNC (0x33), loopback Ollama guard,
//! cloud-sync and fenced-path rejection, symlink/special-file guards, and privacy scanner.

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const MIN_SQLITE_VERSION: (u32, u32, u32) = (3, 51, 3);

#[cfg(target_os = "macos")]
const _: () = assert!(libc::F_FULLFSYNC == 0x33);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyScanOutcome {
    pub hard_blocked: bool,
    pub block_reasons: Vec<String>,
    pub unicode_tags_stripped: usize,
    pub cleaned_text: String,
}

/// Fail-closed check ensuring runtime SQLite is >= 3.51.3.
pub fn check_sqlite_version(conn: &Connection) -> Result<String, String> {
    let ver: String = conn
        .query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .map_err(|e| format!("sqlite_version query failed: {e}"))?;
    parse_and_verify_sqlite_version(&ver)
}

pub fn parse_and_verify_sqlite_version(ver: &str) -> Result<String, String> {
    let p: Vec<u32> = ver
        .trim()
        .split('.')
        .take(3)
        .filter_map(|s| s.parse().ok())
        .collect();
    if p.len() < 3 {
        return Err(format!("unparseable sqlite_version: {ver}"));
    }
    if (p[0], p[1], p[2]) < MIN_SQLITE_VERSION {
        return Err(format!(
            "sqlite_version_too_old: got {ver}, require >= {}.{}.{}",
            MIN_SQLITE_VERSION.0, MIN_SQLITE_VERSION.1, MIN_SQLITE_VERSION.2
        ));
    }
    Ok(ver.trim().to_string())
}

/// Built-in fenced OS path prefixes: writes are blocked if path starts with any of these.
pub const FENCED_PREFIXES: &[&str] = &["/System/", "/usr/", "/private/var/"];

/// Generic public-interest fenced directory/path markers blocked by default.
pub const DEFAULT_FENCED_MARKERS: &[&str] = &[
    "private-vault/",
    "medical-records/",
    "donor-records/",
    "secrets/",
];

/// Rejects path when it starts with a fenced OS prefix or contains a fenced marker.
pub fn reject_fenced_path(root: &Path) -> Result<(), String> {
    check_fenced_lexical(root, false)?;
    let mut cur = root.to_path_buf();
    while !cur.exists() && cur.pop() {}
    if cur.exists() {
        if let Ok(resolved) = fs::canonicalize(&cur) {
            check_fenced_lexical(&resolved, true)?;
        }
    }
    Ok(())
}

fn check_fenced_lexical(path: &Path, is_canonical: bool) -> Result<(), String> {
    let s = path.to_string_lossy();
    for prefix in FENCED_PREFIXES {
        if s.starts_with(prefix) {
            if is_canonical
                && ((*prefix == "/private/var/" && s.starts_with("/private/var/folders/"))
                    || (*prefix == "/System/" && s.starts_with("/System/Volumes/Data/")))
            {
                continue;
            }
            return Err(format!("fenced_path_blocked: {prefix}"));
        }
    }
    let norm = s.replace('\\', "/").to_ascii_lowercase();
    for marker in DEFAULT_FENCED_MARKERS {
        let bare = marker.trim_end_matches('/');
        if norm.contains(marker)
            || norm.ends_with(&format!("/{bare}"))
            || norm == bare
        {
            return Err(format!("fenced_marker_blocked: {marker}"));
        }
    }
    Ok(())
}

/// Rejects raw or symlink-resolved paths inside cloud-sync directories or containing `..`.
pub fn reject_cloud_sync_path(path: &Path) -> Result<(), String> {
    check_cloud_components(path)?;
    let mut cur = path.to_path_buf();
    while !cur.exists() && cur.pop() {}
    if cur.exists() {
        if let Ok(resolved) = fs::canonicalize(&cur) {
            check_cloud_components(&resolved)?;
        }
    }
    Ok(())
}

fn check_cloud_components(path: &Path) -> Result<(), String> {
    for comp in path.components() {
        let s = match comp {
            Component::Normal(os) => os.to_string_lossy().to_ascii_lowercase(),
            Component::ParentDir => {
                return Err(format!("path_traversal_rejected: {}", path.display()))
            }
            _ => continue,
        };
        let is_cloud = matches!(
            s.as_str(),
            "icloud"
                | "icloud drive"
                | "clouddocs"
                | "googledrive"
                | "google drive"
                | "mobile documents"
                | "onedrive"
                | "dropbox"
        ) || s.starts_with("icloud~")
            || s.contains("com~apple~clouddocs")
            || s.starts_with("google drive");
        if is_cloud {
            return Err(format!("cloud_sync_path_rejected ({s}): {}", path.display()));
        }
    }
    Ok(())
}

/// Sibling-prefix safe containment check using path components (`Path::starts_with`).
pub fn within_root(root: &Path, candidate: &Path) -> Result<bool, String> {
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("canonicalize root {}: {e}", root.display()))?;
    let canon_cand = candidate
        .canonicalize()
        .map_err(|e| format!("canonicalize target {}: {e}", candidate.display()))?;
    Ok(canon_cand.starts_with(&canon_root))
}

/// Refuse symlinks, FIFOs, sockets, and device nodes before reading/opening.
pub fn reject_special_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("lstat {} failed: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink_refused: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let ft = meta.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
            return Err(format!("special_file_refused: {}", path.display()));
        }
    }
    if !meta.file_type().is_file() && !meta.file_type().is_dir() {
        return Err(format!("non_regular_file_refused: {}", path.display()));
    }
    Ok(())
}

/// Executes macOS F_FULLFSYNC (0x33) on an open file descriptor, or `sync_all` elsewhere.
pub fn fullfsync_file(file: &File) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } == -1 {
            return Err(format!(
                "F_FULLFSYNC (0x33) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all().map_err(|e| format!("sync_all failed: {e}"))
    }
}

pub fn probe_fullfsync(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create dir failed {}: {e}", dir.display()))?;
    let probe = dir.join(format!(".smk_fullfsync_probe_{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&probe)
        .map_err(|e| format!("open probe failed {}: {e}", probe.display()))?;
    let res = f
        .write_all(b"smk-fsync")
        .map_err(|e| e.to_string())
        .and_then(|_| fullfsync_file(&f));
    drop(f);
    let _ = fs::remove_file(&probe);
    res
}

pub const FSYNC_P95_LIMIT_MS: f64 = 25.0;

#[derive(Clone, Debug, serde::Serialize)]
pub struct FsyncProbeResult {
    pub samples: usize,
    pub latencies_ms: Vec<f64>,
    pub p95_ms: f64,
    pub within_limit: bool,
}

pub fn probe_fsync_latency(dir: &Path, samples: usize) -> Result<FsyncProbeResult, String> {
    let n = if samples == 0 { 20 } else { samples };
    fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    let probe_path = dir.join(format!(".smk_fsync_latency_probe_{}", std::process::id()));
    let mut latencies = Vec::with_capacity(n);
    for i in 0..n {
        let payload = format!("smk-fsync-probe-{i}\n");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&probe_path)
            .map_err(|e| format!("open probe: {e}"))?;
        f.write_all(payload.as_bytes()).map_err(|e| e.to_string())?;
        let t0 = Instant::now();
        fullfsync_file(&f)?;
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        latencies.push(elapsed);
        drop(f);
    }
    let _ = fs::remove_file(&probe_path);
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95_idx = ((n as f64) * 0.95).ceil() as usize;
    let p95 = latencies.get(p95_idx.min(n) - 1).copied().unwrap_or(0.0);
    let p95_rounded = (p95 * 1000.0).round() / 1000.0;
    Ok(FsyncProbeResult {
        samples: n,
        latencies_ms: latencies,
        p95_ms: p95_rounded,
        within_limit: p95_rounded <= FSYNC_P95_LIMIT_MS,
    })
}

pub fn write_atomic_fsync(target: &Path, bytes: &[u8]) -> Result<(), String> {
    reject_cloud_sync_path(target)?;
    reject_fenced_path(target)?;
    let parent = target
        .parent()
        .ok_or_else(|| format!("missing parent for {}", target.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("create_dir_all {} failed: {e}", parent.display()))?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(
        ".{fname}.tmp.{}.{}",
        std::process::id(),
        now_unix_nanos()
    ));
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| format!("open temp {} (O_NOFOLLOW) failed: {e}", tmp.display()))?
    };
    #[cfg(not(unix))]
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("open temp {} failed: {e}", tmp.display()))?;
    if let Err(e) = f
        .write_all(bytes)
        .map_err(|e| e.to_string())
        .and_then(|_| fullfsync_file(&f))
    {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write/fsync {} failed: {e}", tmp.display()));
    }
    drop(f);
    if target.is_symlink() {
        let _ = fs::remove_file(&tmp);
        return Err(format!("symlink refused at target: {}", target.display()));
    }
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {} failed: {e}", tmp.display(), target.display())
    })?;
    let dir_fd = fs::File::open(parent)
        .map_err(|e| format!("open parent dir {}: {e}", parent.display()))?;
    fullfsync_file(&dir_fd).map_err(|e| format!("fsync parent dir {}: {e}", parent.display()))
}

/// Batch-write multiple files atomically with deferred directory fsync.
pub fn write_atomic_batch_fsync(items: &[(&Path, &[u8])]) -> Result<(), String> {
    use std::collections::HashSet;
    let mut dirs_to_sync: HashSet<PathBuf> = HashSet::new();

    for &(target, bytes) in items {
        reject_cloud_sync_path(target)?;
        reject_fenced_path(target)?;
        let parent = target
            .parent()
            .ok_or_else(|| format!("missing parent for {}", target.display()))?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all {} failed: {e}", parent.display()))?;
        let fname = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let tmp = parent.join(format!(
            ".{fname}.tmp.{}.{}",
            std::process::id(),
            now_unix_nanos()
        ));
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| format!("open temp {} (O_NOFOLLOW) failed: {e}", tmp.display()))?
        };
        #[cfg(not(unix))]
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("open temp {} failed: {e}", tmp.display()))?;
        if let Err(e) = f.write_all(bytes).map_err(|e| e.to_string()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(format!("write {} failed: {e}", tmp.display()));
        }
        drop(f);
        if target.is_symlink() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("symlink refused at target: {}", target.display()));
        }
        fs::rename(&tmp, target).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("rename {} -> {} failed: {e}", tmp.display(), target.display())
        })?;
        dirs_to_sync.insert(parent.to_path_buf());
    }

    for dir in &dirs_to_sync {
        let dir_fd = fs::File::open(dir)
            .map_err(|e| format!("open parent dir {}: {e}", dir.display()))?;
        fullfsync_file(&dir_fd).map_err(|e| format!("fsync parent dir {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Verifies local-only Ollama loopback URL, proxy-free env, disable_ollama_cloud=true, and non-cloud model.
pub fn verify_ollama_local(
    url: &str,
    model: &str,
    server_json_override: Option<&Path>,
) -> Result<(String, u16), String> {
    let vars: Vec<(String, String)> = std::env::vars().collect();
    verify_ollama_local_with_env(
        url,
        model,
        server_json_override,
        vars.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    )
}

/// Same as `verify_ollama_local`, checking proxy env vars from an explicit iterator.
pub fn verify_ollama_local_with_env<'a, I>(
    url: &str,
    model: &str,
    server_json_override: Option<&Path>,
    env_vars: I,
) -> Result<(String, u16), String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    for (k, v) in env_vars {
        if (k.eq_ignore_ascii_case("HTTP_PROXY")
            || k.eq_ignore_ascii_case("HTTPS_PROXY")
            || k.eq_ignore_ascii_case("ALL_PROXY"))
            && !v.trim().is_empty()
        {
            return Err(format!("ollama_proxy_env_rejected: {k}"));
        }
    }
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("ollama_non_http_rejected: {trimmed}"))?;
    if rest.contains('@') {
        return Err("ollama_userinfo_rejected".into());
    }
    let hp = rest.split('/').next().unwrap_or("");
    let (host, port) = if let Some(ab) = hp.strip_prefix('[') {
        let (h, p) = ab
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 host: {hp}"))?;
        let port = p
            .strip_prefix(':')
            .map(|s| s.parse::<u16>())
            .transpose()
            .map_err(|_| format!("invalid port: {hp}"))?
            .unwrap_or(11434);
        (h.to_ascii_lowercase(), port)
    } else if let Some((h, p)) = hp.rsplit_once(':') {
        (
            h.to_ascii_lowercase(),
            p.parse::<u16>().map_err(|_| format!("invalid port: {hp}"))?,
        )
    } else {
        (hp.to_ascii_lowercase(), 11434)
    };
    if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return Err(format!("ollama_non_loopback_rejected: {host}"));
    }
    let cfg_path = match server_json_override {
        Some(p) => p.to_path_buf(),
        None => {
            PathBuf::from(std::env::var_os("HOME").ok_or("missing HOME")?).join(".ollama/server.json")
        }
    };
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("unreadable {}: {e}", cfg_path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON {}: {e}", cfg_path.display()))?;
    if val.get("disable_ollama_cloud").and_then(|v| v.as_bool()) != Some(true) {
        return Err(format!("ollama_cloud_not_disabled in {}", cfg_path.display()));
    }
    let m = model.trim().to_ascii_lowercase();
    if m.is_empty() || m.contains(":cloud") || m.ends_with("-cloud") {
        return Err(format!("ollama_invalid_or_cloud_model: {model}"));
    }
    Ok((host, port))
}

const HEX_LUT: &[u8; 512] = {
    const fn build() -> [u8; 512] {
        let hex = b"0123456789abcdef";
        let mut t = [0u8; 512];
        let mut i = 0u16;
        while i < 256 {
            t[i as usize * 2] = hex[(i >> 4) as usize];
            t[i as usize * 2 + 1] = hex[(i & 0xf) as usize];
            i += 1;
        }
        t
    }
    &{ build() }
};

fn digest_to_hex(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in digest {
        let idx = (b as usize) * 2;
        out.push(HEX_LUT[idx] as char);
        out.push(HEX_LUT[idx + 1] as char);
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    digest_to_hex(&h.finalize())
}

/// Stream-hash a regular non-symlink file in 64 KiB chunks.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    reject_special_file(path)?;
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(digest_to_hex(&h.finalize()))
}

pub fn sha256_prefix(bytes: &[u8], len: usize) -> String {
    let full = sha256_hex(bytes);
    full[..len.min(full.len())].to_string()
}

/// Read the last `max_bytes` of a regular (non-symlink) file, returning complete lines.
pub fn tail_lines(path: &Path, max_bytes: u64) -> Result<(Vec<String>, u64, u64, bool), String> {
    use std::io::{Read, Seek, SeekFrom};
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink refused: {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    let file_size = meta.len();
    if file_size == 0 {
        return Ok((Vec::new(), 0, 0, false));
    }
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let truncated = file_size > max_bytes;
    let read_start = if truncated { file_size - max_bytes } else { 0 };
    if truncated {
        file.seek(SeekFrom::Start(read_start))
            .map_err(|e| format!("seek {}: {e}", path.display()))?;
    }
    let to_read = (file_size - read_start) as usize;
    let mut buf = vec![0u8; to_read];
    let mut total_read = 0;
    while total_read < to_read {
        let n = file
            .read(&mut buf[total_read..])
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total_read += n;
    }
    let bytes_read = total_read as u64;
    let text = String::from_utf8_lossy(&buf[..total_read]);
    let lines: Vec<String> = if truncated {
        text.split_once('\n')
            .map(|x| x.1)
            .unwrap_or("")
            .lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect()
    } else {
        text.lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect()
    };
    Ok((lines, file_size, bytes_read, truncated))
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub fn now_iso8601() -> String {
    format_unix_iso8601(now_unix_secs())
}

pub fn format_unix_iso8601(secs: i64) -> String {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = (yoe as i64) + era * 400 + if m <= 2 { 1 } else { 0 };
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub fn parse_iso8601_to_epoch(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Ok(n) = t.parse::<i64>() {
        return Some(n);
    }
    let y: i64 = t.get(0..4)?.parse().ok()?;
    let m: u64 = t.get(5..7)?.parse().ok()?;
    let d: u64 = t.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468;
    let (hh, mm, ss) = if t.len() >= 19 && t.as_bytes()[10] == b'T' {
        (
            t.get(11..13)?.parse().ok()?,
            t.get(14..16)?.parse().ok()?,
            t.get(17..19)?.parse().ok()?,
        )
    } else {
        (0i64, 0i64, 0i64)
    };
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Fail-closed linear-time privacy & Unicode-Tag scanner.
pub fn scan_privacy(text: &str) -> PrivacyScanOutcome {
    let mut cleaned = String::with_capacity(text.len());
    let mut tag_decoded = String::new();
    let mut stripped = 0usize;
    for ch in text.chars() {
        let code = ch as u32;
        if (0xE0000..=0xE007F).contains(&code) {
            stripped += 1;
            if (0xE0020..=0xE007E).contains(&code) {
                tag_decoded.push((code - 0xE0000) as u8 as char);
            }
        } else {
            cleaned.push(ch);
        }
    }
    let mut reasons = Vec::new();
    scan_block(&cleaned, &mut reasons);
    if !tag_decoded.is_empty() {
        let before = reasons.len();
        scan_block(&tag_decoded, &mut reasons);
        if reasons.len() > before {
            reasons.push("unicode_tag_hidden_payload".into());
        }
    }
    reasons.sort();
    reasons.dedup();
    PrivacyScanOutcome {
        hard_blocked: !reasons.is_empty(),
        block_reasons: reasons,
        unicode_tags_stripped: stripped,
        cleaned_text: cleaned,
    }
}

pub fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return needle.is_empty();
    }
    (0..=haystack.len() - needle.len())
        .any(|i| haystack[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

fn scan_block(s: &str, reasons: &mut Vec<String>) {
    if has_pem_private_key(s) {
        reasons.push("pem_private_key".into());
    }
    for (label, prefix, min_tail, mode) in [
        ("secret_sk", "sk-", 6usize, 0u8),
        ("secret_aiza", "AIza", 8, 0),
        ("secret_akia", "AKIA", 8, 1),
        ("secret_ghp", "ghp_", 8, 2),
        ("secret_github_pat", "github_pat_", 8, 3),
        ("secret_xoxb", "xoxb-", 8, 0),
        ("secret_xoxp", "xoxp-", 8, 0),
    ] {
        if has_prefixed_secret(s, prefix, min_tail, mode) {
            reasons.push(label.into());
        }
    }
    let sb = s.as_bytes();
    let sin_ctx = contains_ascii_ci(sb, b"sin")
        || contains_ascii_ci(sb, b"social insurance")
        || contains_ascii_ci(sb, b"cra")
        || contains_ascii_ci(sb, b"t4")
        || contains_ascii_ci(sb, b"t5");
    let card_ctx = contains_ascii_ci(sb, b"card")
        || contains_ascii_ci(sb, b"visa")
        || contains_ascii_ci(sb, b"mastercard")
        || contains_ascii_ci(sb, b"amex")
        || contains_ascii_ci(sb, b"pan")
        || contains_ascii_ci(sb, b"credit")
        || contains_ascii_ci(sb, b"debit");
    for run in extract_digit_runs(s.as_bytes()) {
        let digits = run.digits();
        if digits.len() == 10 && digits[0] == b'9' && is_valid_bc_phn(digits) {
            reasons.push("bc_phn_mod11".into());
        } else if digits.len() == 9 && (run.grouped || sin_ctx) && is_valid_canadian_sin(digits) {
            reasons.push("canadian_sin_luhn".into());
        } else if (13..=19).contains(&digits.len())
            && is_valid_luhn_digits(digits)
            && (card_ctx || has_major_card_iin(digits))
        {
            reasons.push("payment_card_luhn".into());
        }
    }
}

struct DigitRun {
    buf: [u8; 20],
    len: u8,
    grouped: bool,
}

impl DigitRun {
    fn digits(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

fn extract_digit_runs(b: &[u8]) -> Vec<DigitRun> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() || (i > 0 && b[i - 1].is_ascii_digit()) {
            i += 1;
            continue;
        }
        let mut buf = [0u8; 20];
        let mut dlen: usize = 0;
        let mut sep: Option<u8> = None;
        let mut j = i;
        let mut last_sep = false;
        while j < b.len() && dlen <= 20 {
            if b[j].is_ascii_digit() {
                if dlen < 20 {
                    buf[dlen] = b[j];
                }
                dlen += 1;
                last_sep = false;
                j += 1;
            } else if !last_sep && (b[j] == b'-' || b[j] == b' ') {
                if sep.is_some_and(|p| p != b[j]) {
                    break;
                }
                sep = Some(b[j]);
                last_sep = true;
                j += 1;
            } else {
                break;
            }
        }
        if last_sep {
            j -= 1;
        }
        let prev_bad = i > 0
            && ((b[i - 1].is_ascii_hexdigit() && b[i - 1].is_ascii_alphabetic())
                || b[i - 1] == b'.'
                || b[i - 1] == b'_');
        let next_bad = j < b.len()
            && (b[j].is_ascii_digit()
                || (b[j].is_ascii_hexdigit() && b[j].is_ascii_alphabetic())
                || b[j] == b'.'
                || b[j] == b'_');
        if !prev_bad && !next_bad && (9..=19).contains(&dlen) {
            out.push(DigitRun {
                buf,
                len: dlen as u8,
                grouped: sep.is_some(),
            });
        }
        i = j.max(i + 1);
    }
    out
}

fn has_pem_private_key(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while let Some(pos) = find_ascii_case(bytes, i, b"-----begin ") {
        let after = pos + b"-----begin ".len();
        if let Some(end_rel) = find_ascii_case(bytes, after, b"private key-----") {
            let mid = &bytes[after..end_rel];
            if mid.len() <= 32
                && mid
                    .iter()
                    .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
            {
                return true;
            }
        }
        i = after;
    }
    false
}

fn find_ascii_case(hay: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > hay.len() {
        return None;
    }
    let first = needle[0];
    let end = hay.len() - needle.len();
    let mut i = start;
    while i <= end {
        if hay[i].to_ascii_lowercase() != first {
            i += 1;
            continue;
        }
        if hay[i..i + needle.len()]
            .iter()
            .zip(needle)
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn has_prefixed_secret(s: &str, prefix: &str, min_tail: usize, mode: u8) -> bool {
    let (b, pb) = (s.as_bytes(), prefix.as_bytes());
    if pb.is_empty() || b.len() < pb.len() + min_tail {
        return false;
    }
    let first = pb[0];
    let end = b.len() - pb.len() - min_tail;
    let mut i = 0;
    while i <= end {
        if b[i] != first {
            i += 1;
            continue;
        }
        if &b[i..i + pb.len()] == pb
            && (i == 0
                || (!b[i - 1].is_ascii_alphanumeric() && b[i - 1] != b'_' && b[i - 1] != b'-'))
        {
            let cnt = b[i + pb.len()..]
                .iter()
                .take_while(|&&c| match mode {
                    0 => c.is_ascii_alphanumeric() || c == b'_' || c == b'-',
                    1 => c.is_ascii_uppercase() || c.is_ascii_digit(),
                    2 => c.is_ascii_alphanumeric(),
                    _ => c.is_ascii_alphanumeric() || c == b'_',
                })
                .count();
            if cnt >= min_tail {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub fn is_valid_canadian_sin(digits: &[u8]) -> bool {
    if digits.len() != 9 || digits[0] == b'8' || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    const W: [u32; 9] = [1, 2, 1, 2, 1, 2, 1, 2, 1];
    digits
        .iter()
        .zip(W)
        .map(|(&d, w)| {
            let p = (d - b'0') as u32 * w;
            p / 10 + p % 10
        })
        .sum::<u32>()
        % 10
        == 0
}

pub fn is_valid_bc_phn(digits: &[u8]) -> bool {
    if digits.len() != 10 || digits[0] != b'9' {
        return false;
    }
    const W: [u32; 8] = [2, 4, 8, 5, 10, 9, 7, 3];
    let rem = digits[1..9]
        .iter()
        .zip(W)
        .map(|(&d, w)| (d - b'0') as u32 * w)
        .sum::<u32>()
        % 11;
    rem != 1 && (digits[9] - b'0') as u32 == if rem == 0 { 0 } else { 11 - rem }
}

pub fn is_valid_luhn_digits(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    const DOUBLE: [u32; 10] = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];
    let mut sum = 0u32;
    for (i, &d) in digits.iter().rev().enumerate() {
        let v = (d - b'0') as usize;
        sum += if i % 2 == 1 { DOUBLE[v] } else { v as u32 };
    }
    sum.is_multiple_of(10)
}

pub fn has_major_card_iin(d: &[u8]) -> bool {
    let (n, p2) = (d.len(), (d[0] - b'0') * 10 + (d[1] - b'0'));
    let p4 = (p2 as u16) * 100 + ((d[2] - b'0') as u16) * 10 + (d[3] - b'0') as u16;
    (d[0] == b'4' && matches!(n, 13 | 16 | 19))
        || (n == 16
            && ((51..=55).contains(&p2)
                || (2221..=2720).contains(&p4)
                || p4 == 6011
                || p2 == 65))
        || (n == 15 && (p2 == 34 || p2 == 37))
}

/// Check that `path`'s canonical form stays inside `root`'s canonical form.
pub fn enforce_path_fence(root: &Path, path: &Path) -> Result<(), String> {
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("canonicalize root: {e}"))?;
    let canon_path = path
        .canonicalize()
        .map_err(|e| format!("canonicalize path: {e}"))?;
    if canon_path.starts_with(&canon_root) {
        Ok(())
    } else {
        Err(format!(
            "path escapes root fence: {} is outside {}",
            canon_path.display(),
            canon_root.display()
        ))
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct RedactedErrorResult {
    pub message: String,
    pub exit_code: i32,
}

fn is_home_path_prefix(rest: &str) -> bool {
    let mac_home = ["/", "Us", "ers/"].concat();
    rest.starts_with(&mac_home) || rest.starts_with("/home/")
}

pub fn redacted_error(raw: &str, exit_code: i32) -> RedactedErrorResult {
    let mut msg = raw.to_string();
    let mut result = String::new();
    let mut i = 0;
    let bytes = msg.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && is_home_path_prefix(&msg[i..]) {
            result.push_str("<REDACTED_PATH>");
            while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\n' && bytes[i] != b'\t' {
                i += 1;
            }
            continue;
        }
        result.push(bytes[i] as char);
        i += 1;
    }
    msg = result;

    let mut cleaned = String::new();
    let mut j = 0;
    let chars: Vec<char> = msg.chars().collect();
    while j < chars.len() {
        if chars[j].is_ascii_hexdigit() {
            let start = j;
            while j < chars.len() && chars[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - start >= 32 {
                cleaned.push_str("<REDACTED_TOKEN>");
            } else {
                for c in &chars[start..j] {
                    cleaned.push(*c);
                }
            }
        } else {
            cleaned.push(chars[j]);
            j += 1;
        }
    }

    RedactedErrorResult {
        message: cleaned,
        exit_code,
    }
}

pub const SECRET_PREFLIGHT_ERROR_CODE: i32 = 77;

#[derive(Clone, Debug, serde::Serialize)]
pub struct SecretPreflightResult {
    pub blocked: bool,
    pub error_code: i32,
    pub pattern_label: String,
}

const SECRET_PATTERNS: &[(&str, &str, usize, u8)] = &[
    ("api_key_sk", "sk-", 20, 0),
    ("api_key_aiza", "AIza", 20, 0),
    ("api_key_akia", "AKIA", 16, 1),
    ("api_key_ghp", "ghp_", 20, 2),
    ("api_key_github_pat", "github_pat_", 20, 3),
    ("api_key_xoxb", "xoxb-", 20, 0),
    ("api_key_xoxp", "xoxp-", 20, 0),
    ("api_key_gsk", "gsk_", 20, 2),
    ("api_key_pk_live", "pk_live_", 16, 2),
    ("api_key_sk_live", "sk_live_", 16, 2),
    ("api_key_bearer", "Bearer ", 20, 0),
];

pub fn secret_preflight(text: &str) -> SecretPreflightResult {
    for (label, prefix, min_tail, mode) in SECRET_PATTERNS {
        if has_prefixed_secret(text, prefix, *min_tail, *mode) {
            return SecretPreflightResult {
                blocked: true,
                error_code: SECRET_PREFLIGHT_ERROR_CODE,
                pattern_label: label.to_string(),
            };
        }
    }
    if has_pem_private_key(text) {
        return SecretPreflightResult {
            blocked: true,
            error_code: SECRET_PREFLIGHT_ERROR_CODE,
            pattern_label: "pem_private_key".to_string(),
        };
    }
    SecretPreflightResult {
        blocked: false,
        error_code: 0,
        pattern_label: String::new(),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RootConfinementResult {
    pub confined: bool,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violation: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SafePathResult {
    pub safe: bool,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violation: Option<String>,
}

/// Fail-closed validation for relative vault paths.
pub fn validate_safe_path(path: &Path) -> SafePathResult {
    let s = path.to_string_lossy().to_string();
    if s.is_empty() {
        return SafePathResult {
            safe: false,
            path: s,
            violation: Some("path is empty".into()),
        };
    }
    if s.contains('\0') {
        return SafePathResult {
            safe: false,
            path: s,
            violation: Some("path contains NUL byte".into()),
        };
    }
    if path.is_absolute() {
        return SafePathResult {
            safe: false,
            path: s,
            violation: Some("path is absolute".into()),
        };
    }
    if s.contains("..") {
        return SafePathResult {
            safe: false,
            path: s,
            violation: Some("path contains traversal (..)".into()),
        };
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return SafePathResult {
            safe: false,
            path: s,
            violation: Some("path contains drive-letter prefix".into()),
        };
    }
    let segments: Vec<&str> = s.split(&['/', '\\'][..]).collect();
    for seg in &segments {
        if seg.is_empty() && segments.len() > 1 {
            return SafePathResult {
                safe: false,
                path: s,
                violation: Some("path contains empty segment".into()),
            };
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            let v = format!("segment ends with dot or space: {seg}");
            return SafePathResult {
                safe: false,
                path: s,
                violation: Some(v),
            };
        }
    }
    SafePathResult {
        safe: true,
        path: s,
        violation: None,
    }
}

/// Reject '..' traversals and paths escaping root (using component-wise starts_with).
pub fn root_confinement_check(root: &str, path: &str) -> RootConfinementResult {
    let root_p = normalize_lexical(Path::new(root));
    let target = Path::new(path);

    if path.contains("..") {
        return RootConfinementResult {
            confined: false,
            path: path.to_string(),
            violation: Some("path contains '..' traversal".to_string()),
        };
    }

    let resolved = if target.is_absolute() {
        normalize_lexical(target)
    } else {
        normalize_lexical(&root_p.join(target))
    };

    if !resolved.starts_with(&root_p) {
        return RootConfinementResult {
            confined: false,
            path: path.to_string(),
            violation: Some(format!("path escapes root: {}", resolved.display())),
        };
    }

    RootConfinementResult {
        confined: true,
        path: path.to_string(),
        violation: None,
    }
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

pub const SF_DATALESS: u32 = 0x4000_0000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct DatalessCheckResult {
    pub path: String,
    pub is_dataless: bool,
    pub flags: u32,
}

pub fn check_dataless(path: &Path) -> Result<DatalessCheckResult, String> {
    let path_str = path.to_string_lossy().to_string();
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        let meta = fs::metadata(path).map_err(|e| format!("stat {path_str}: {e}"))?;
        let flags = meta.st_flags();
        let is_dataless = (flags & SF_DATALESS) != 0;
        Ok(DatalessCheckResult {
            path: path_str,
            is_dataless,
            flags,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _meta = fs::metadata(path).map_err(|e| format!("stat {path_str}: {e}"))?;
        Ok(DatalessCheckResult {
            path: path_str,
            is_dataless: false,
            flags: 0,
        })
    }
}

pub fn reject_dataless(path: &Path) -> Result<(), String> {
    let result = check_dataless(path)?;
    if result.is_dataless {
        Err(format!(
            "SF_DATALESS: file '{}' is cloud-evicted (flags=0x{:08x}); materialize before reading",
            result.path, result.flags
        ))
    } else {
        Ok(())
    }
}

pub fn load_no_hold_paths(root: &Path) -> std::collections::HashSet<String> {
    let ledger = root.join(".kernel").join("no_hold_ledger.jsonl");
    let mut held = std::collections::HashSet::new();
    if let Ok(contents) = fs::read_to_string(&ledger) {
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if let Some(p) = v.get("path").and_then(|p| p.as_str()) {
                    held.insert(p.to_string());
                }
            }
        }
    }
    held
}

pub fn reject_if_held(root: &Path, rel_path: &str) -> Result<(), String> {
    let held = load_no_hold_paths(root);
    if held.contains(rel_path) {
        Err(format!(
            "NO_HOLD: path '{}' is held by no_hold_ledger.jsonl; writes blocked",
            rel_path
        ))
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub is_symlink: bool,
}

pub fn file_identity(path: &Path) -> Result<FileIdentity, String> {
    use std::os::unix::fs::MetadataExt;
    let sym_meta =
        fs::symlink_metadata(path).map_err(|e| format!("lstat {}: {e}", path.display()))?;
    let is_symlink = sym_meta.file_type().is_symlink();
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    Ok(FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
        is_symlink,
    })
}

pub fn capture_swap_check(path: &Path, before: &FileIdentity) -> Result<(), String> {
    let after = file_identity(path)?;
    if before.is_symlink {
        return Err(format!(
            "capture_swap_rejected: {} is a symlink",
            path.display()
        ));
    }
    if after.is_symlink {
        return Err(format!(
            "capture_swap_rejected: {} became a symlink after open",
            path.display()
        ));
    }
    if before.dev != after.dev || before.ino != after.ino {
        return Err(format!(
            "capture_swap_rejected: {} inode changed ({}:{} -> {}:{})",
            path.display(),
            before.dev,
            before.ino,
            after.dev,
            after.ino
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct FsGuardResult {
    pub path: String,
    pub allowed: bool,
    pub reason: String,
}

pub fn fs_guard_read(path: &Path) -> Result<String, FsGuardResult> {
    let deny = |reason: &str| FsGuardResult {
        path: path.display().to_string(),
        allowed: false,
        reason: reason.to_string(),
    };
    match path.symlink_metadata() {
        Err(_) => return Err(deny("path does not exist")),
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(deny("symlink refused"));
            }
            if !m.is_file() {
                return Err(deny("not a regular file"));
            }
        }
    }
    match fs::read_to_string(path) {
        Ok(content) => Ok(content),
        Err(e) => Err(deny(&format!("read error: {e}"))),
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct IdValidationResult {
    pub id: String,
    pub valid: bool,
    pub reason: Option<String>,
}

pub fn validate_id(id: &str) -> IdValidationResult {
    if id.is_empty() || id.trim().is_empty() {
        return IdValidationResult {
            id: id.into(),
            valid: false,
            reason: Some("blank ID".into()),
        };
    }
    if id.contains('/') || id.contains('\\') {
        return IdValidationResult {
            id: id.into(),
            valid: false,
            reason: Some("contains path separator".into()),
        };
    }
    if id.contains('\0') || id.chars().any(|c| c.is_control()) {
        return IdValidationResult {
            id: id.into(),
            valid: false,
            reason: Some("contains control character".into()),
        };
    }
    if id.starts_with('.') {
        return IdValidationResult {
            id: id.into(),
            valid: false,
            reason: Some("starts with dot".into()),
        };
    }
    IdValidationResult {
        id: id.into(),
        valid: true,
        reason: None,
    }
}

pub const DENY_PATH_TRAVERSAL: &str = "PATH_TRAVERSAL";
pub const DENY_SYMLINK: &str = "SYMLINK_REFUSED";
pub const DENY_OUTSIDE_ROOT: &str = "OUTSIDE_ROOT";
pub const DENY_CLOUD_SYNC: &str = "CLOUD_SYNC_PATH";
pub const DENY_CONTROL_CHAR: &str = "CONTROL_CHAR";
pub const DENY_EMPTY_PATH: &str = "EMPTY_PATH";
pub const DENY_DOT_PREFIX: &str = "DOT_PREFIX";

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Deny { code: String, reason: String },
}

impl Verdict {
    pub fn allow() -> Self {
        Verdict::Allow
    }
    pub fn deny(code: &str, reason: &str) -> Self {
        Verdict::Deny {
            code: code.into(),
            reason: reason.into(),
        }
    }
    pub fn is_allowed(&self) -> bool {
        matches!(self, Verdict::Allow)
    }
    pub fn is_denied(&self) -> bool {
        matches!(self, Verdict::Deny { .. })
    }
    pub fn denial_code(&self) -> Option<&str> {
        match self {
            Verdict::Deny { code, .. } => Some(code),
            _ => None,
        }
    }
}

pub fn verdict_for_path(path: &str, root: &str) -> Verdict {
    if path.contains("..") {
        return Verdict::deny(DENY_PATH_TRAVERSAL, "path contains ..");
    }
    if !Path::new(path).starts_with(Path::new(root)) {
        return Verdict::deny(DENY_OUTSIDE_ROOT, "path is outside vault root");
    }
    Verdict::allow()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_version_gate_enforced() {
        let conn = Connection::open_in_memory().unwrap();
        let ver = check_sqlite_version(&conn).unwrap();
        assert!(ver.starts_with("3."));
        assert!(parse_and_verify_sqlite_version("3.50.0").is_err());
        assert!(parse_and_verify_sqlite_version("3.51.3").is_ok());
    }

    #[test]
    fn fenced_markers_and_os_prefixes_blocked() {
        assert!(reject_fenced_path(Path::new("/home/test/vault")).is_ok());
        assert!(reject_fenced_path(Path::new("/System/Library/test")).is_err());
        assert!(reject_fenced_path(Path::new("/usr/local/vault")).is_err());
        assert!(reject_fenced_path(Path::new("/private/var/db/test")).is_err());
        for marker in [
            "/tmp/private-vault/note.md",
            "/tmp/org/medical-records/patient.md",
            "/tmp/org/donor-records/list.md",
            "/tmp/repo/secrets/key.txt",
        ] {
            assert!(
                reject_fenced_path(Path::new(marker)).is_err(),
                "expected {marker} to be blocked"
            );
        }
    }

    #[test]
    fn cloud_sync_paths_and_symlinks_rejected() {
        for bad in [
            "/tmp/iCloud/vault",
            "/tmp/Mobile Documents/vault",
            "/tmp/Google Drive/vault",
            "/tmp/OneDrive/vault",
            "/tmp/Dropbox/vault",
            "/tmp/foo/../bar",
        ] {
            assert!(
                reject_cloud_sync_path(Path::new(bad)).is_err(),
                "expected {bad} rejection"
            );
        }

        let dir = std::env::temp_dir().join(format!("smk_cloud_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cloud = dir.join("Google Drive");
        fs::create_dir_all(&cloud).unwrap();
        let link = dir.join("safe-alias");
        std::os::unix::fs::symlink(&cloud, &link).unwrap();
        assert!(reject_cloud_sync_path(&link).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn within_root_blocks_sibling_prefix_escape() {
        let dir = std::env::temp_dir().join(format!("smk_within_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("vault");
        let sibling = dir.join("vault-evil");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        let inside = root.join("note.md");
        let outside = sibling.join("note.md");
        fs::write(&inside, "ok").unwrap();
        fs::write(&outside, "evil").unwrap();

        assert!(within_root(&root, &inside).unwrap());
        assert!(!within_root(&root, &outside).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ollama_loopback_and_proxy_guards() {
        let dir = std::env::temp_dir().join(format!("smk_ollama_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("server.json");
        fs::write(&cfg, r#"{"disable_ollama_cloud": true}"#).unwrap();

        assert!(verify_ollama_local_with_env(
            "http://127.0.0.1:11434",
            "nomic-embed-text",
            Some(&cfg),
            std::iter::empty(),
        )
        .is_ok());
        assert!(verify_ollama_local_with_env(
            "http://127.0.0.1:11434",
            "nomic-embed-text",
            Some(&cfg),
            [("HTTP_PROXY", "http://proxy.example:8080")],
        )
        .is_err());
        assert!(verify_ollama_local_with_env(
            "http://10.0.0.5:11434",
            "nomic-embed-text",
            Some(&cfg),
            std::iter::empty(),
        )
        .is_err());
        assert!(verify_ollama_local_with_env(
            "http://127.0.0.1:11434",
            "llama3:cloud",
            Some(&cfg),
            std::iter::empty(),
        )
        .is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redacted_error_strips_home_and_hex_tokens() {
        let mac_sample = ["/", "Us", "ers/alice/secret/file.db"].concat();
        let r1 = redacted_error(&format!("failed: {mac_sample}"), 1);
        assert!(!r1.message.contains("alice"));
        assert!(r1.message.contains("<REDACTED_PATH>"));

        let token = "a".repeat(40);
        let r2 = redacted_error(&format!("key={token} done"), 2);
        assert!(!r2.message.contains(&token));
        assert!(r2.message.contains("<REDACTED_TOKEN>"));
    }

    #[test]
    fn secret_preflight_and_unicode_tag_blocks() {
        let secret = ["sk_", "live_", "abcdefghijklmnopqrstuvwx"].concat();
        let pre = secret_preflight(&secret);
        assert!(pre.blocked);
        assert_eq!(pre.error_code, SECRET_PREFLIGHT_ERROR_CODE);

        let hidden: String = ["sk-", "abcdefghijklmnopqrstuvwxyz"].concat()
            .chars()
            .map(|c| char::from_u32(0xE0000 + c as u32).unwrap())
            .collect();
        let outcome = scan_privacy(&format!("hello {hidden} world"));
        assert!(outcome.hard_blocked);
        assert!(outcome
            .block_reasons
            .iter()
            .any(|r| r == "unicode_tag_hidden_payload"));
    }

    #[test]
    fn fsync_and_atomic_write_refuse_symlinks() {
        let dir = std::env::temp_dir().join(format!("smk_fsync_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let probe = probe_fsync_latency(&dir, 5).unwrap();
        assert_eq!(probe.samples, 5);

        let real = dir.join("real.txt");
        fs::write(&real, b"orig").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(write_atomic_fsync(&link, b"bad").is_err());
        assert_eq!(fs::read_to_string(&real).unwrap(), "orig");
        let _ = fs::remove_dir_all(&dir);
    }
}
