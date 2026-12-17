//! Benchmark and profiling helpers for the sovereign memory kernel.
//! Measures p50/p95/p99 latencies for WAL append ACK, RAM lookups, SQLite FTS5,
//! chained SHA-256 WAL replay on an empty DB, and snapshot load.

use crate::index::{query_fts5_bm25, RamEngine};
use crate::ops::{append_wal_events, replay_wal_to_index, WalWriteItem};
use crate::safety::{reject_cloud_sync_path, reject_fenced_path};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::time::Instant;

#[derive(Clone, Debug, Serialize)]
pub struct BenchSample {
    pub label: String,
    pub latency_us: Vec<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PercentileSummary {
    pub label: String,
    pub count: usize,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub min_us: u64,
    pub max_us: u64,
    pub mean_us: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct BenchMetricsResult {
    pub summaries: Vec<PercentileSummary>,
    pub tsv: String,
    pub json: String,
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn bench_metrics_summary(sample: &BenchSample) -> PercentileSummary {
    let mut sorted = sample.latency_us.clone();
    sorted.sort();
    let count = sorted.len();
    let min_us = sorted.first().copied().unwrap_or(0);
    let max_us = sorted.last().copied().unwrap_or(0);
    let sum: u64 = sorted.iter().sum();
    let mean_us = if count > 0 {
        sum as f64 / count as f64
    } else {
        0.0
    };

    PercentileSummary {
        label: sample.label.clone(),
        count,
        p50_us: percentile(&sorted, 50.0),
        p95_us: percentile(&sorted, 95.0),
        p99_us: percentile(&sorted, 99.0),
        min_us,
        max_us,
        mean_us,
    }
}

pub fn bench_metrics(samples: &[BenchSample]) -> BenchMetricsResult {
    let summaries: Vec<PercentileSummary> = samples.iter().map(bench_metrics_summary).collect();

    let mut tsv = String::from("label\tcount\tp50_us\tp95_us\tp99_us\tmin_us\tmax_us\tmean_us\n");
    for s in &summaries {
        tsv.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.1}\n",
            s.label, s.count, s.p50_us, s.p95_us, s.p99_us, s.min_us, s.max_us, s.mean_us
        ));
    }

    let json = serde_json::to_string_pretty(&summaries).unwrap_or_default();

    BenchMetricsResult {
        summaries,
        tsv,
        json,
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct KernelBenchRow {
    pub entity_count: usize,
    pub ram_lookup_p95_us: u64,
    pub fts5_p95_us: u64,
    pub mutation_ack_p95_us: u64,
    pub wal_replay_ms: u128,
    pub snapshot_load_ms: u128,
    pub rss_bytes: i64,
}

fn sorted_p95(samples: &[u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() as f64) * 0.95).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

pub fn get_rss_bytes() -> i64 {
    #[cfg(target_os = "macos")]
    {
        use std::mem;
        let mut info: libc::rusage = unsafe { mem::zeroed() };
        let ret = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut info) };
        if ret == 0 {
            return info.ru_maxrss;
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::mem;
        let mut info: libc::rusage = unsafe { mem::zeroed() };
        let ret = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut info) };
        if ret == 0 {
            return info.ru_maxrss * 1024;
        }
    }
    0
}

/// Run an isolated synthetic benchmark across `counts` entities inside `root`.
pub fn run_kernel_benchmark(root: &Path, counts: &[usize]) -> Result<Vec<KernelBenchRow>, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;

    let mut rows = Vec::with_capacity(counts.len());
    for &count in counts {
        if count == 0 {
            continue;
        }
        let bdir = root.join(format!("bench_{count}"));
        let _ = fs::remove_dir_all(&bdir);
        crate::vault::init_vault_layout(&bdir)?;

        let items: Vec<WalWriteItem> = (0..count)
            .map(|i| WalWriteItem {
                op: "upsert".into(),
                doc_id: format!("bench_{i}"),
                rel_path: format!("notes/bench_{i}.md"),
                parent_dir: "notes".into(),
                depth: 1,
                title: format!("Synthetic Entity {i}"),
                stage: "verified".into(),
                trust: "T".into(),
                privacy_class: "Zone0".into(),
                body_text: format!("Local memory kernel record number {i} for FTS5 and RAM checks."),
                tags: vec!["bench".into()],
                links: vec![],
            })
            .collect();

        append_wal_events(&bdir, &items)?;
        replay_wal_to_index(&bdir)?;

        let ack_samples_n = count.min(20);
        let mut ack_us = Vec::with_capacity(ack_samples_n);
        for i in 0..ack_samples_n {
            let item = WalWriteItem {
                op: "upsert".into(),
                doc_id: format!("ack_{i}"),
                rel_path: format!("notes/ack_{i}.md"),
                parent_dir: "notes".into(),
                depth: 1,
                title: format!("Ack Entity {i}"),
                stage: "verified".into(),
                trust: "T".into(),
                privacy_class: "Zone0".into(),
                body_text: format!("Single-writer fsync ack latency sample {i}."),
                tags: vec![],
                links: vec![],
            };
            let t = Instant::now();
            append_wal_events(&bdir, &[item])?;
            ack_us.push(t.elapsed().as_micros() as u64);
        }
        replay_wal_to_index(&bdir)?;
        let mutation_ack_p95_us = sorted_p95(&ack_us);

        let eng = RamEngine::load(&bdir)?;
        let lookup_n = count.min(500);
        let mut lookup_us = Vec::with_capacity(lookup_n);
        for i in 0..lookup_n {
            let key = format!("bench_{i}");
            let t = Instant::now();
            let slot = eng.id_to_slot.get(&key).copied();
            std::hint::black_box(slot);
            lookup_us.push(t.elapsed().as_micros() as u64);
        }
        let ram_lookup_p95_us = sorted_p95(&lookup_us);

        let db_path = crate::index::index_db_path(&bdir);
        let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| e.to_string())?;
        let fts_n = count.min(50);
        let mut fts_us = Vec::with_capacity(fts_n);
        for i in 0..fts_n {
            let q = format!("Entity {i}");
            let t = Instant::now();
            let hits = query_fts5_bm25(&conn, &q, &eng.id_to_slot, 10)?;
            std::hint::black_box(hits);
            fts_us.push(t.elapsed().as_micros() as u64);
        }
        let fts5_p95_us = sorted_p95(&fts_us);
        drop(conn);
        drop(eng);

        let rss_bytes = get_rss_bytes();

        for suffix in ["", "-wal", "-shm"] {
            let p = bdir.join(".kernel").join(format!("index.sqlite{suffix}"));
            let _ = fs::remove_file(&p);
        }

        let replay_t = Instant::now();
        replay_wal_to_index(&bdir)?;
        let wal_replay_ms = replay_t.elapsed().as_millis();

        let snap_t = Instant::now();
        let _snap = RamEngine::load(&bdir)?;
        let snapshot_load_ms = snap_t.elapsed().as_millis();

        rows.push(KernelBenchRow {
            entity_count: count,
            ram_lookup_p95_us,
            fts5_p95_us,
            mutation_ack_p95_us,
            wal_replay_ms,
            snapshot_load_ms,
            rss_bytes,
        });
    }

    Ok(rows)
}

#[cfg(test)]
mod bench_metrics_tests {
    use super::*;

    fn sample(label: &str, data: &[u64]) -> BenchSample {
        BenchSample {
            label: label.into(),
            latency_us: data.to_vec(),
        }
    }

    #[test]
    fn bench_metrics_computes_percentiles_and_formats() {
        let data: Vec<u64> = (1..=100).collect();
        let s = sample("fts5_search", &data);
        let r = bench_metrics(&[s]);
        assert_eq!(r.summaries[0].p99_us, 99);
        assert!(r.tsv.starts_with("label\t"));
        assert!(r.json.contains("\"label\": \"fts5_search\""));
    }

    #[test]
    fn kernel_benchmark_runs_small_synthetic_cohort() {
        let dir = std::env::temp_dir().join(format!("smk_bench_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rows = run_kernel_benchmark(&dir, &[25]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entity_count, 25);
        let _ = fs::remove_dir_all(&dir);
    }
}
