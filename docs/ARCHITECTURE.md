# Architecture

`sovereign-memory-kernel` separates long-lived human-readable memory from disposable query accelerators while enforcing fail-closed privacy checks before any read, index, or outbound call runs.

## Core Design Principles

1. **Markdown as 20-Year Source of Truth (`src/vault.rs`, `src/vault_parse.rs`, `src/vault_serialize.rs`)**
   - Every captured record lives in standard `.md` files with YAML frontmatter (`id`, `title`, `stage`, `created`, `trust`, `privacy_class`, `tags`, `links`) organized up to depth 4.
   - Frontmatter parsing fails closed to `Zone2` (`Private`) on duplicate keys, unclosed fences, nested key injection, or oversized payloads (`MAX_CONTENT_BYTES = 2 MiB`).
   - Optimistic compare-and-swap (`cas_edit`, `import_note`) uses `flock` + SHA-256 checks and writes `.conflict.md` on mismatch instead of silently clobbering edits.

2. **Single-Writer Append-Only WAL & Audit Ledger (`src/ops.rs`)**
   - `.kernel/journal/events.jsonl` stores chained SHA-256 records (`GENESIS` -> `prev_hash` -> `event_hash` + `payload_sha256`), opened with `O_NOFOLLOW` and `0600` permissions, guarded by advisory `flock`, and flushed with `F_FULLFSYNC` (0x33 on macOS, `sync_all` elsewhere).
   - Parent directory `fsync` runs when creating a new journal file; subsequent appends require only a single file barrier so mutation ACKs stay under `5 ms` on APFS SSDs.
   - `.kernel/ops.sqlite` maintains a fail-closed `effect_queue` (`Proposed -> Approved -> Claimed -> Started -> Done|Unknown|Failed|Cancelled`), hash-chained `effect_audit_log`, and `no_hold_ledger` with `PRAGMA fullfsync = ON` and SQLite version verification (`>= 3.51.3`).
   - `replay_wal_to_index` verifies every hash link from `GENESIS` before reconstructing `docs`, `doc_tags`, `doc_links`, and `docs_fts` inside a single `BEGIN IMMEDIATE` transaction.

3. **Disposable Hybrid Index & RAM Search (`src/index.rs`, `src/index_ram.rs`, `src/index_bm25.rs`, `src/index_fusion.rs`, `src/index_tokenize.rs`, `src/embed.rs`)**
   - `.kernel/index.sqlite` is completely rebuildable from Markdown files or the WAL.
   - `RamEngine` loads docs, links, contiguous int8-quantized 768-dim vectors (`f32` fallback when quantization error exceeds `0.02`), and a pre-sanitized inverted BM25 index (`RamFastIndex`).
   - Retrieval fuses SQLite FTS5 (`porter unicode61`) / RAM BM25 ranks with int8 cosine similarity via Reciprocal Rank Fusion (`k = 60`), 1-hop graph propagation, stage boosts, and ACT-R recency decay.
   - Search and context assembly strictly filter to `Zone0`/`Zone1` and non-`superseded` items; `Zone2`, `Private`, and unparsed entries never enter snippets or results.

4. **Fail-Closed Privacy Firewall & PII Redaction (`src/safety.rs`, `src/safety_redaction.rs`)**
   - **Cloud-sync rejection (`reject_cloud_sync_path`)**: blocks raw and symlink-resolved paths inside `iCloud`, `iCloud Drive`, `CloudDocs`, `Mobile Documents`, `Google Drive`, `OneDrive`, `Dropbox`, and `..` traversals.
   - **Fenced path & marker rejection (`reject_fenced_path`)**: blocks OS system prefixes (`/System/`, `/usr/`, `/private/var/`) and default sensitive markers (`private-vault/`, `medical-records/`, `donor-records/`, `secrets/`).
   - **Symlink & special file guards (`within_root`, `reject_special_file`, `fs_guard_read`)**: prevents sibling-prefix escapes (`/vault` vs `/vault-evil`), symlink TOCTOU swaps (`file_identity` + `capture_swap_check`), FIFOs, sockets, and `SF_DATALESS` cloud-evicted files.
   - **PII & secret scanning (`scan_privacy`, `redact_sensitive_patterns`, `secret_preflight`)**: detects and redacts PEM keys, API token prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xoxb-`, `sk_live_`, `Bearer`), US SSNs, Luhn-valid Canadian SINs, mod-11 BC PHNs, Indian PANs, payment cards, and hidden Unicode Tag smuggling (`U+E0000..=U+E007F`).
   - **Local model endpoint gate (`verify_ollama_local`)**: enforces loopback hosts (`127.0.0.1`, `localhost`, `::1`), empty proxy env vars, `disable_ollama_cloud: true`, and rejects `:cloud` / `-cloud` models.

5. **Bi-Temporal Versioning (`src/bitemporal.rs`)**
   - End-dates superseded decisions with `valid_to` and `superseded_by` while preserving full point-in-time query history and disjoint valid-time range merging.

## Repository Layout

- `src/safety.rs`: Durability probes (`F_FULLFSYNC`), SQLite version gate, cloud-sync/fenced path guards, symlink/special-file checks, local Ollama verification, privacy scanner.
- `src/safety_redaction.rs`: PII and secret detection/redaction (`SSN`, `SIN`, `BC PHN`, `Indian PAN`, cards, API keys, Bearer tokens).
- `src/vault.rs`, `src/vault_parse.rs`, `src/vault_serialize.rs`: Canonical Markdown storage, fail-closed YAML frontmatter parser, lossless serializer, CAS edits, conflict emission.
- `src/ops.rs`: Single-writer chained SHA-256 WAL (`journal/events.jsonl`), crash replay, and `ops.sqlite` effect/audit ledger.
- `src/index.rs`, `src/index_ram.rs`, `src/index_bm25.rs`, `src/index_fusion.rs`, `src/index_tokenize.rs`, `src/embed.rs`: SQLite FTS5, contiguous int8 vector matrix, RRF fusion, Unicode folding/NFKC normalization, `RamEngine`.
- `src/bitemporal.rs`: Bi-temporal decision superseding and valid-time range helpers.
- `src/bench.rs`: Percentile latency computation and synthetic kernel benchmark runner.
- `src/main.rs`: Minimal CLI (`init`, `capture`, `search`, `doctor`, `bench`).
- `tests/integration_kernel.rs`: End-to-end synthetic integration tests.
