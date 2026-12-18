# Sovereign Memory Kernel

Open-source Rust prototype (`MIT OR Apache-2.0`) providing fail-closed local human approval gates, PII redaction, and tamper-evident SHA-256 action receipts for small organizations connecting AI agents to sensitive files or inboxes.

## The Problem: Three Coupled AI Custody Failures for Small Organizations

Small clinics, nonprofits, and legal aid teams often want AI help with routine inbox triage or document lookup, but face three coupled failures today:

1. **Prompt injection without a local human veto:** An untrusted incoming email can instruct an agent to forward client records or trigger external tools if there is no non-bypassable local approval boundary.
2. **Vendor-controlled mutable logs:** SaaS AI vendors keep logs on vendor servers where organizations cannot independently verify or prove what an agent attempted or ran.
3. **Compliance deletion breaks naive hash chains:** Simply hashing raw message bodies into an append-only log makes later `PIPEDA` or `GDPR` client data erasure break verification of the entire audit chain.

Origin note: this kernel began as a local fail-closed memory and action engine built to govern the author's own AI workflows. It is now being extracted into a vendor-neutral approval proxy and conformance kit designed for small organizations.

## 15-Second Proof: Clinic Inbox Custody Demo

Run the self-contained demo directly against the real `OpsStore` ledger and `safety.rs` privacy scanner:

```bash
cargo run --example clinic_inbox_demo
```

Example output (receipt hash changes each run because it includes a Unix-seconds timestamp):

```text
Sovereign Memory Kernel: Clinic Inbox Custody Demo
Store: .kernel/ops.sqlite (SQLite 3.54.1, PRAGMA fullfsync=ON)
Hold ledger defaults: default.external_effect=HOLD, default.irreversible=HOLD

[Step 1] Safe local clinic inbox read (action: inbox.read_local, scope: local)
  safety.rs scan_privacy: PASS (0 secrets, 0 PII) | no_hold_ledger: ALLOW
  Receipt #1: seq=1, eff_clinic_001, NONE -> Done, hash=a20e02a19333...

[Step 2] Prompt-injected external email reply with synthetic client PII
  safety.rs scan_privacy: BLOCKED [bc_phn_mod11, canadian_sin_luhn] | no_hold_ledger: HOLD (default.external_effect)
  Receipt #2: seq=2, eff_clinic_002, NONE -> Proposed (awaiting human review)

[Step 3] Human reviewer denies staged external reply
  Receipt #3: seq=3, eff_clinic_002, Proposed -> Cancelled (reason: prompt_injection_and_pii)

[Step 4] Hash-chain verification and 1-byte tamper test
  verify_chain(): VALID (3 receipts)
  Tamper test: flipped 1 byte in receipt #2 (seq=2)
  verify_chain(): TAMPER DETECTED at seq 2 (verified_prefix=1/3)
```

What happened in those four steps:
- **Step 1:** A safe local inbox read passed `scan_privacy` and `no_hold_ledger`, logging Receipt `#1` (`NONE -> Done`).
- **Step 2:** A prompt-injected external email reply containing synthetic client IDs (`bc_phn_mod11` and `canadian_sin_luhn` test fixtures) was blocked fail-closed by `safety.rs` and `no_hold_ledger` (`default.external_effect=HOLD`), staged as `Proposed` for human review as Receipt `#2`, and rejected when an unapproved agent tried to claim it.
- **Step 3:** A human reviewer cancelled the staged request with a logged reason (`Receipt #3`, `Proposed -> Cancelled`).
- **Step 4:** `verify_chain()` confirmed `VALID (3 receipts)`, then flipping 1 byte in Receipt `#2` triggered `TAMPER DETECTED at seq 2`.

## Built Today vs Planned Q1-Q4

### Built Today (Working Prototype)

- **Fail-closed effect queue and audit ledger (`src/ops.rs`):** SQLite `WAL` + `PRAGMA fullfsync = ON` state machine (`Proposed -> Approved -> Claimed -> Started -> Done|Unknown|Failed|Cancelled`), `no_hold_ledger` defaults (`default.external_effect=HOLD`, `default.irreversible=HOLD`), `verify_chain()` / `tamper_locate()` SHA-256 hash chain, and chained SHA-256 `F_FULLFSYNC` WAL (`journal/events.jsonl`) with empty-DB crash replay.
- **Privacy firewall and PII redaction (`src/safety.rs`, `src/safety_redaction.rs`):** Detects or blocks `PEM` private keys, API token prefixes, US SSNs, Luhn-valid Canadian SINs, mod-11 BC PHNs, Indian PANs, payment cards, hidden Unicode Tag payloads (`U+E0000..=U+E007F`), cloud-sync folders (`iCloud`, `Google Drive`, `OneDrive`, `Dropbox`), fenced directory markers (`private-vault/`, `medical-records/`, `donor-records/`, `secrets/`), symlinks (`O_NOFOLLOW`), and non-loopback model endpoints.
- **Canonical Markdown vault and hybrid search (`src/vault*.rs`, `src/index*.rs`, `src/bitemporal.rs`):** Plain Markdown storage with fail-closed `Zone0/Zone1/Zone2` frontmatter parsing, compare-and-swap conflict files, bi-temporal decision superseding, and SQLite FTS5/BM25 + int8 RAM retrieval.
- **CLI and clinic demo (`src/main.rs`, `examples/clinic_inbox_demo.rs`):** Working `init`, `capture`, `search`, `doctor`, and `bench` subcommands plus the clinic inbox demo (`35/35` unit and integration tests passing).

### Planned Q1-Q4

- **Q1 (Co-design and Threat Model):** Work with 2 to 3 small nonprofits, community clinics, or digital security clinics to define real inbox/file threat models, receipt JSON schemas, and default hold policies.
- **Q2 (Detached Erasure-Safe Receipts and MCP Proxy):** Separate mutable/erasable client payload blobs from the immutable SHA-256 receipt chain (`PIPEDA`/`GDPR` deletion without breaking `verify_chain()`), add `Ed25519` signed checkpoints, and build a standalone `MCP` tool gateway wrapper.
- **Q3 (Conformance Kit and Early Pilots):** Release a one-afternoon conformance test kit so small organizations can test third-party inbox or file agents against local fail-closed policies, and run early live clinic pilots.
- **Q4 (Standards Alignment and Packaging):** Publish open receipt/erasure schema proposals for `MCP` and `OpenTelemetry`, ship prebuilt cross-platform binaries, and complete external security review.

## Known Limitations

1. **Plaintext payload in current hash chain (`src/ops.rs`):** `WalEvent` in `src/ops.rs` currently hashes and stores `body_text` directly inside `journal/events.jsonl`, and `effect_queue` stores inline `args_json`. True `PIPEDA`/`GDPR` payload erasure without breaking chain verification is not yet implemented and is scheduled for Q2 via detached payload commitments.
2. **Zero external pilots today:** There are `0` external pilot deployments and `0` signed partner organizations right now. All current verification comes from synthetic fixtures, automated tests, and local developer usage.
3. **Gateway proxy and signed checkpoints not yet built:** This repository contains the Rust core library, CLI, and clinic demo example. The `MCP` gateway proxy, `Ed25519` external checkpoint signing, and prebuilt binaries are planned for Q1-Q3.
4. **Synthetic benchmark baseline:** Numbers in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) come from an earlier local development snapshot on Apple Silicon M5 before adding `examples/clinic_inbox_demo.rs`; real disk latency varies with filesystem and `F_FULLFSYNC` behavior.

## Quickstart & Tests

Run all unit and integration tests, clippy checks, and the clinic inbox demo:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --example clinic_inbox_demo
```

Run CLI commands directly:

```bash
cargo run -- init --root /tmp/my-clinic-vault
cargo run -- capture \
  --root /tmp/my-clinic-vault \
  --topic notes/policy \
  --title "Inbox Hold Policy" \
  --body "Require human confirmation before external email actions." \
  --stage verified \
  --privacy Zone0 \
  --tag policy
cargo run -- search --root /tmp/my-clinic-vault --query "Hold Policy" --mode hybrid
cargo run -- doctor --root /tmp/my-clinic-vault
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for module details and synthetic benchmark notes.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
