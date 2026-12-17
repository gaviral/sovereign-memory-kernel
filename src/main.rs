//! Minimal CLI for the Sovereign Memory Kernel: `init`, `capture`, `search`, `doctor`, `bench`.

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use sovereign_memory_kernel::bench::run_kernel_benchmark;
use sovereign_memory_kernel::embed::{EmbedMode, DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL};
use sovereign_memory_kernel::index::{index_db_path, init_index_db, reindex_vault_files, vault_fsck, RamEngine};
use sovereign_memory_kernel::ops::{
    append_wal_events, journal_file_path, ops_db_path, ops_wal_size_status, replay_wal_to_index,
    verify_wal_journal, OpsHealth, OpsStore, WalVerifyReport, WalWriteItem,
};
use sovereign_memory_kernel::safety::{
    check_sqlite_version, probe_fullfsync, reject_cloud_sync_path, reject_fenced_path,
    verify_ollama_local,
};
use sovereign_memory_kernel::vault::{
    capture_note_with_options, init_vault_layout, parse_markdown_doc, PrivacyClass, Stage, Trust,
};
use sovereign_memory_kernel::{resolve_vault_root, ENV_KEY};
use std::path::{Path, PathBuf};
use std::process;

#[derive(Serialize)]
struct DoctorReport {
    healthy: bool,
    root: String,
    sqlite_version: String,
    fullfsync_0x33_ok: bool,
    cloud_sync_free: bool,
    fenced_path_free: bool,
    ollama_local_only_ok: bool,
    index_quick_check: String,
    docs_count: usize,
    wal: WalVerifyReport,
    ops_wal_bytes: u64,
    fsck_clean: bool,
    ops: OpsHealth,
}

fn opt(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    for (i, a) in args.iter().enumerate() {
        if let Some(v) = a.strip_prefix(&prefix) {
            return Some(v.to_string());
        }
        if a == flag {
            if let Some(next) = args.get(i + 1) {
                return Some(next.clone());
            }
        }
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn multi_opt(args: &[String], flag: &str) -> Vec<String> {
    let prefix = format!("{flag}=");
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = args[i].strip_prefix(&prefix) {
            out.push(v.to_string());
        } else if args[i] == flag {
            if let Some(next) = args.get(i + 1) {
                out.push(next.clone());
                i += 1;
            }
        }
        i += 1;
    }
    out
}

fn resolve_root_arg(args: &[String]) -> PathBuf {
    let explicit = opt(args, "--root");
    let env_val = std::env::var(ENV_KEY).ok();
    resolve_vault_root(explicit.as_deref(), env_val.as_deref(), "./vault")
}

fn print_help() {
    println!(
        "sovereign-memory-kernel CLI

USAGE:
  sovereign-memory-kernel <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
  init     --root <DIR>
  capture  --root <DIR> --topic <PATH> --title <STR> --body <STR> [--stage raw|draft|verified|canonical] [--trust T|U] [--privacy Zone0|Zone1|Zone2] [--tag <TAG>]
  search   --root <DIR> --query <STR> [--limit N] [--mode fast|hybrid]
  doctor   --root <DIR> [--repair-wal]
  bench    --root <DIR> [--counts 1000,10000]"
    );
}

fn cmd_init(args: &[String]) -> Result<String, String> {
    let root = resolve_root_arg(args);
    init_vault_layout(&root)?;
    let ops = OpsStore::open(&ops_db_path(&root))?;
    let idx_conn = init_index_db(&index_db_path(&root))?;
    let ver = check_sqlite_version(&idx_conn)?;
    let out = serde_json::json!({
        "status": "ok",
        "root": root.display().to_string(),
        "sqlite_version": ver,
        "ops_sqlite_version": ops.sqlite_version,
        "fullfsync_0x33_ok": true,
    });
    Ok(serde_json::to_string_pretty(&out).unwrap())
}

fn cmd_capture(args: &[String]) -> Result<String, String> {
    let root = resolve_root_arg(args);
    let topic = opt(args, "--topic").ok_or("missing --topic")?;
    let title = opt(args, "--title").ok_or("missing --title")?;
    let body = opt(args, "--body").ok_or("missing --body")?;
    let stage = match opt(args, "--stage") {
        Some(s) => Stage::parse(&s)?,
        None => Stage::Raw,
    };
    let trust = match opt(args, "--trust") {
        Some(t) => Trust::parse(&t)?,
        None => Trust::T,
    };
    let privacy = match opt(args, "--privacy") {
        Some(p) => PrivacyClass::parse_fail_closed(&p),
        None => PrivacyClass::Public,
    };
    let tags = multi_opt(args, "--tag");

    let cap = capture_note_with_options(
        &root,
        &topic,
        &title,
        &body,
        stage,
        trust,
        &tags,
        Some(privacy),
    )?;

    let (wal_seq, event_hash) = if !cap.duplicate {
        let raw = std::fs::read_to_string(&cap.abs_path)
            .map_err(|e| format!("read captured note: {e}"))?;
        let parsed = parse_markdown_doc(&cap.rel_path, &raw, 0);
        let parent_dir = Path::new(&cap.rel_path)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("")
            .to_string();
        let depth = cap.rel_path.matches('/').count();
        let ev = append_wal_events(
            &root,
            &[WalWriteItem {
                op: "upsert".into(),
                doc_id: parsed.doc_id,
                rel_path: cap.rel_path.clone(),
                parent_dir,
                depth,
                title: parsed.title,
                stage: parsed.stage.as_str().to_string(),
                trust: parsed.trust.as_str().to_string(),
                privacy_class: parsed.privacy_class,
                body_text: parsed.body_text,
                tags: parsed.tags,
                links: parsed.links,
            }],
        )?;
        let _ = reindex_vault_files(
            &root,
            EmbedMode::Hash,
            "hash",
            std::slice::from_ref(&cap.rel_path),
        )?;
        (Some(ev.seq), Some(ev.event_hash))
    } else {
        (None, None)
    };

    let out = serde_json::json!({
        "status": "ok",
        "doc_id": cap.doc_id,
        "rel_path": cap.rel_path,
        "duplicate": cap.duplicate,
        "tags_stripped": cap.tags_stripped,
        "privacy_class": privacy.as_zone_str(),
        "wal_seq": wal_seq,
        "event_hash": event_hash,
    });
    Ok(serde_json::to_string_pretty(&out).unwrap())
}

fn cmd_search(args: &[String]) -> Result<String, String> {
    let root = resolve_root_arg(args);
    reject_cloud_sync_path(&root)?;
    reject_fenced_path(&root)?;
    let query = opt(args, "--query").ok_or("missing --query")?;
    let limit: usize = opt(args, "--limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let mode = opt(args, "--mode").unwrap_or_else(|| "hybrid".into());

    if !index_db_path(&root).exists() && journal_file_path(&root).exists() {
        let _ = replay_wal_to_index(&root)?;
    }
    let eng = RamEngine::load(&root)?;
    let outcome = match mode.as_str() {
        "fast" => eng.search_fast(&query, limit, None, None, None)?,
        "hybrid" => eng.search(&root, &query, limit, EmbedMode::Hash, "hash", None, None, None)?,
        other => return Err(format!("unknown --mode: {other} (expected fast|hybrid)")),
    };
    Ok(serde_json::to_string_pretty(&outcome).unwrap())
}

fn cmd_doctor(args: &[String]) -> Result<String, String> {
    let root = resolve_root_arg(args);
    reject_cloud_sync_path(&root)?;
    reject_fenced_path(&root)?;
    probe_fullfsync(&root.join(".kernel"))?;

    let repair_wal = has_flag(args, "--repair-wal");
    let wal_report = verify_wal_journal(&root)?;
    if repair_wal && wal_report.intact {
        let _ = replay_wal_to_index(&root)?;
    }

    let ops_store = OpsStore::open(&ops_db_path(&root))?;
    ops_store.verify_on_open()?;
    let ops = ops_store.health()?;
    let ops_wal_bytes = ops_wal_size_status(&root)?.wal_bytes;

    let idx_path = index_db_path(&root);
    let idx_conn = if idx_path.exists() {
        let c = Connection::open_with_flags(&idx_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| e.to_string())?;
        check_sqlite_version(&c)?;
        c
    } else {
        init_index_db(&idx_path)?
    };
    let qc: String = idx_conn
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let docs_count: i64 = idx_conn
        .query_row("SELECT COUNT(*) FROM docs", [], |r| r.get(0))
        .unwrap_or(0);
    drop(idx_conn);

    let fsck = vault_fsck(&root)?;
    let ollama_ok = verify_ollama_local(DEFAULT_OLLAMA_URL, DEFAULT_OLLAMA_MODEL, None).is_ok();
    let healthy = qc == "ok" && wal_report.intact && ops.fullfsync_pragma == 1;

    let report = DoctorReport {
        healthy,
        root: root.display().to_string(),
        sqlite_version: ops.sqlite_version.clone(),
        fullfsync_0x33_ok: true,
        cloud_sync_free: true,
        fenced_path_free: true,
        ollama_local_only_ok: ollama_ok,
        index_quick_check: qc,
        docs_count: docs_count.max(0) as usize,
        wal: wal_report,
        ops_wal_bytes,
        fsck_clean: fsck.clean,
        ops,
    };
    Ok(serde_json::to_string_pretty(&report).unwrap())
}

fn cmd_bench(args: &[String]) -> Result<String, String> {
    let root = resolve_root_arg(args);
    let counts_str = opt(args, "--counts").unwrap_or_else(|| "100,1000".into());
    let counts: Vec<usize> = counts_str
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if counts.is_empty() {
        return Err("invalid --counts list".into());
    }
    let rows = run_kernel_benchmark(&root, &counts)?;
    Ok(serde_json::to_string_pretty(&rows).unwrap())
}

pub fn run_cli(args: &[String]) -> Result<String, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return Ok(String::new());
    };
    match cmd {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(String::new())
        }
        "init" => cmd_init(&args[1..]),
        "capture" => cmd_capture(&args[1..]),
        "search" => cmd_search(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        other => Err(format!("unknown subcommand: {other} (run --help)")),
    }
}

fn main() {
    let mut args = Vec::new();
    for raw in std::env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => {
                eprintln!("error: non-UTF-8 argument: {}", bad.to_string_lossy());
                process::exit(2);
            }
        }
    }
    match run_cli(&args) {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}
