# Benchmarks

## Upstream Baseline Reference (Apple Silicon M5, Commit `2962bd4`)

- **Hardware:** Apple Silicon M5 (10 cores, 16 GiB RAM, APFS SSD)
- **Toolchain:** `rustc 1.100.1`, release build (`cargo build --frozen --release`)
- **Durability configuration:** `PRAGMA synchronous=NORMAL` on the disposable SQLite projection, single-creation parent-directory `fsync` when opening new journal files, and mandatory `file.sync_all()` / `F_FULLFSYNC` (0x33) barrier on every journal append.

| Entity Count | RAM Lookup p95 (`<1 ms`) | SQLite FTS5 p95 (`<50 ms`) | Mutation ACK p95 (`<5 ms`) | Empty-DB WAL Replay (`<2 s`) | Snapshot Load (`<1 s`) | Resident RSS |
|---:|---:|---:|---:|---:|---:|---:|
| `1,000` | `13 us` (`0.013 ms`) | `84 us` (`0.084 ms`) | `4.998 ms` (`4,998 us`) | `25 ms` | `2 ms` | `15.95 MiB` (`16,728,064 B`) |
| `10,000` | `7 us` (`0.007 ms`) | `46 us` (`0.046 ms`) | `4.234 ms` (`4,234 us`) | `146 ms` | `9 ms` | `75.56 MiB` (`79,233,024 B`) |
| `100,000` | `4 us` (`0.004 ms`) | `46 us` (`0.046 ms`) | `4.078 ms` (`4,078 us`) | `1,590 ms` (`1.59 s`) | `103 ms` | `618.84 MiB` (`648,904,704 B`) |

## Summary Notes

- **RAM Lookup (`p95 < 1 ms`):** `4 to 13 us` across `1k` to `100k` entities (`77x to 250x` faster than target).
- **SQLite FTS5 Search (`p95 < 50 ms`):** `46 to 84 us` across `1k` to `100k` entities (`595x to 1,086x` faster than target).
- **Local Mutation ACK (`p95 < 5 ms`):** `4.08 to 4.998 ms` after mandatory WAL append flush (`F_FULLFSYNC`), improved from the earlier `7.89 to 8.91 ms` dual-barrier baseline by limiting directory `fsync` to file creation while keeping per-append file `sync_all`.
- **Empty-DB WAL Replay (`< 2 s`):** `1,590 ms` (`1.59 s`) for `100,000` chained SHA-256 verified events replayed inside a single transaction.
- **Snapshot Load (`< 1 s`):** `103 ms` at `100,000` entities; resident RAM footprint `618.84 MiB`.
- **Local Portability Check:** Export and `restore.verify` over `4,747` entities completed in `9 ms` locally with `0` mismatches and `fts_smoke_ok: true`.

## Reproducing Locally in This Crate

Run the standalone release benchmark harness on synthetic fixtures:

```bash
cargo run --release -- bench --root /tmp/smk-bench --counts 1000,10000,100000
```

Each scale runs in an isolated subdirectory (`bench_<N>`), appends synthetic entities to `.kernel/journal/events.jsonl`, measures per-mutation `F_FULLFSYNC` ACK latency, RAM slot lookup p95, SQLite FTS5 BM25 p95, deletes `index.sqlite*` to measure empty-DB chained SHA-256 WAL replay, and measures `RamEngine::load` snapshot time and resident RSS.
