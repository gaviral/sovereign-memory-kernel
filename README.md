# Sovereign Memory Kernel

Local-first, auditable memory engine in Rust (`MIT OR Apache-2.0`) built for sovereign AI agents, community archives, and long-lived personal or public-interest knowledge bases.

Plain Markdown trees remain the 20-year human-readable source of truth, backed by a crash-safe chained SHA-256 `F_FULLFSYNC` WAL (`journal/events.jsonl`), an auditable SQLite effect ledger (`ops.sqlite`), SQLite FTS5/BM25 + int8 RAM hybrid retrieval (`rusqlite 0.43.0`, SQLite `>= 3.51.3`), and fail-closed privacy and PII redaction gates.

## Architecture

```text
+-----------------------------------------------------------------------+
|                         CLI / Library Callers                         |
|         init   |   capture   |   search   |   doctor   |   bench      |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                   Fail-Closed Safety & Privacy Gate                   |
|  - Reject cloud-sync folders (iCloud, CloudDocs, Google Drive, ...)   |
|  - Reject fenced prefixes & markers (private-vault/, medical-records/)|
|  - Reject symlinks / special files (O_NOFOLLOW, within_root)          |
|  - Block / redact secrets, PEM keys, SSN, SIN, BC PHN, PAN, cards     |
|  - Enforce loopback-only local model endpoints (no proxies, no :cloud)|
+-------------------+-----------------------------------+---------------+
                    |                                   |
                    v                                   v
+-----------------------------------+   +-------------------------------+
|    Canonical Markdown Storage     |   |    Single-Writer Audit WAL    |
|  - Plain YAML frontmatter + body  |   |  - .kernel/journal/           |
|  - PrivacyZone fail-closed (Zone2)|   |    events.jsonl (SHA-256)     |
|  - Atomic temp + F_FULLFSYNC      |   |  - F_FULLFSYNC (0x33) barrier |
|  - CAS + .conflict.md resolution  |   |  - .kernel/ops.sqlite         |
+-------------------+---------------+   +---------------+---------------+
                    |                                   |
                    +-----------------+-----------------+
                                      |
                                      v
+-----------------------------------------------------------------------+
|             Disposable Derived Index & Hybrid Retrieval               |
|  - .kernel/index.sqlite (WAL, FTS5 porter unicode61, int8 vectors)    |
|  - RamEngine + RamFastIndex (BM25 + int8 cosine + 1-hop RRF k=60)     |
|  - Empty-DB crash replay reconstructs 100% of index from WAL          |
+-----------------------------------------------------------------------+
```

## Quickstart

Build and run all unit and integration tests sequentially:

```bash
cargo test -q -- --test-threads=1
```

Initialize a vault, capture a note, search, verify health, and run a local synthetic benchmark:

```bash
# 1. Initialize a clean vault directory
cargo run -- init --root /tmp/my-sovereign-vault

# 2. Capture a plain Markdown note (writes .md + WAL event + FTS5 index)
cargo run -- capture \
  --root /tmp/my-sovereign-vault \
  --topic notes/governance \
  --title "20-Year Markdown Durability" \
  --body "Human-readable Markdown backed by chained SHA-256 WAL replay." \
  --stage verified \
  --privacy Zone0 \
  --tag durability

# 3. Search via RAM BM25 + SQLite FTS5 + int8 cosine RRF
cargo run -- search --root /tmp/my-sovereign-vault --query "Markdown WAL" --mode hybrid

# 4. Run integrity diagnostics (F_FULLFSYNC 0x33, SQLite >= 3.51.3, WAL & fsck)
cargo run -- doctor --root /tmp/my-sovereign-vault

# 5. Run synthetic benchmark (e.g., 1,000 and 10,000 entities)
cargo run -- bench --root /tmp/my-sovereign-bench --counts 1000,10000
```

## Verified 100k-Entity Apple Silicon Benchmarks

Measured on the upstream prototype baseline (`commit 2962bd4`, `rustc 1.100.1`) on Apple Silicon M5 (10 cores, 16 GiB RAM, APFS SSD) with `PRAGMA synchronous=NORMAL`, single-creation directory `fsync`, and mandatory `file.sync_all()` (`F_FULLFSYNC` 0x33) on every WAL append:

| Entity Count | RAM Lookup p95 (`<1 ms`) | SQLite FTS5 p95 (`<50 ms`) | Mutation ACK p95 (`<5 ms`) | Empty-DB WAL Replay (`<2 s`) | Snapshot Load (`<1 s`) | Resident RSS |
|---:|---:|---:|---:|---:|---:|---:|
| `1,000` | `13 us` (`0.013 ms`) | `84 us` (`0.084 ms`) | `4.998 ms` | `25 ms` | `2 ms` | `15.95 MiB` |
| `10,000` | `7 us` (`0.007 ms`) | `46 us` (`0.046 ms`) | `4.234 ms` | `146 ms` | `9 ms` | `75.56 MiB` |
| `100,000` | `4 us` (`0.004 ms`) | `46 us` (`0.046 ms`) | `4.078 ms` | `1,590 ms` (`1.59 s`) | `103 ms` | `618.84 MiB` |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full details on crash recovery, privacy guarantees, and measurement methodology.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
