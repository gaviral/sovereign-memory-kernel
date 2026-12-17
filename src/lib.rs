//! Sovereign Memory Kernel: local-first auditable memory engine in Rust.
//!
//! Combines human-readable plain Markdown trees as the canonical source of truth,
//! an append-only chained SHA-256 `F_FULLFSYNC` WAL (`journal/` + `ops.sqlite`),
//! SQLite FTS5/BM25 + contiguous int8 RAM indexing (`rusqlite` >= 3.51.3),
//! bi-temporal decision superseding, and fail-closed privacy & PII redaction gates.

pub mod bench;
pub mod bitemporal;
pub mod embed;
pub mod index;
pub mod index_bm25;
pub mod index_fusion;
pub mod index_ram;
pub mod index_tokenize;
pub mod ops;
pub mod safety;
pub mod safety_redaction;
pub mod vault;
pub mod vault_parse;
pub mod vault_serialize;

use std::path::PathBuf;

pub const ENV_KEY: &str = "SMK_ROOT";

#[derive(Clone, Debug, serde::Serialize)]
pub struct CliRootResult {
    pub canonical: String,
    pub exists: bool,
    pub is_dir: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct RootResolveResult {
    pub path: String,
    pub source: String,
    pub valid: bool,
    pub reason: Option<String>,
}

pub fn resolve_vault_root(explicit: Option<&str>, env_val: Option<&str>, default: &str) -> PathBuf {
    if let Some(e) = explicit {
        if !e.is_empty() {
            return PathBuf::from(e);
        }
    }
    if let Some(v) = env_val {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    PathBuf::from(default)
}

pub fn resolve_root(
    explicit_arg: Option<&str>,
    env_val: Option<&str>,
    default_dir: &str,
) -> RootResolveResult {
    if let Some(arg) = explicit_arg {
        if arg.trim().is_empty() {
            return RootResolveResult {
                path: String::new(),
                source: "arg".into(),
                valid: false,
                reason: Some("blank --root value".into()),
            };
        }
        return RootResolveResult {
            path: arg.to_string(),
            source: "arg".into(),
            valid: true,
            reason: None,
        };
    }
    if let Some(env) = env_val {
        if env.trim().is_empty() {
            return RootResolveResult {
                path: String::new(),
                source: "env".into(),
                valid: false,
                reason: Some("blank SMK_ROOT env".into()),
            };
        }
        return RootResolveResult {
            path: env.to_string(),
            source: "env".into(),
            valid: true,
            reason: None,
        };
    }
    RootResolveResult {
        path: default_dir.to_string(),
        source: "default".into(),
        valid: true,
        reason: None,
    }
}

pub fn cli_root_canonicalize(raw: &str) -> CliRootResult {
    if raw.trim().is_empty() {
        return CliRootResult {
            canonical: String::new(),
            exists: false,
            is_dir: false,
            error: Some("--root is empty".into()),
        };
    }
    let p = PathBuf::from(raw);
    let canonical = match std::fs::canonicalize(&p) {
        Ok(c) => c,
        Err(e) => {
            return CliRootResult {
                canonical: p.to_string_lossy().into(),
                exists: false,
                is_dir: false,
                error: Some(format!("cannot canonicalize: {e}")),
            };
        }
    };
    let exists = canonical.exists();
    let is_dir = canonical.is_dir();
    let error = if !exists {
        Some("path does not exist".into())
    } else if !is_dir {
        Some("path is not a directory".into())
    } else {
        None
    };
    CliRootResult {
        canonical: canonical.to_string_lossy().into(),
        exists,
        is_dir,
        error,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum VersionSkewStatus {
    Ok,
    Mismatch { binary: i64, schema: i64 },
    Unknown,
}

pub fn version_skew_check(
    binary_schema_version: i64,
    disk_schema_version: Option<i64>,
) -> VersionSkewStatus {
    match disk_schema_version {
        None => VersionSkewStatus::Unknown,
        Some(v) if v == binary_schema_version => VersionSkewStatus::Ok,
        Some(v) => VersionSkewStatus::Mismatch {
            binary: binary_schema_version,
            schema: v,
        },
    }
}
