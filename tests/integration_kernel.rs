//! Synthetic-fixture integration tests covering WAL replay, FTS5/RAM lookup,
//! cloud-sync & fenced-path rejection, PII redaction, CAS conflict handling, and CLI flow.

use sovereign_memory_kernel::bitemporal::{
    bitemporal_decision_query, bitemporal_decision_supersede, BitemporalDecision,
};
use sovereign_memory_kernel::embed::EmbedMode;
use sovereign_memory_kernel::index::{reindex_vault, RamEngine};
use sovereign_memory_kernel::ops::{
    append_wal_events, complete_pending_wal_erasures, compute_erasure_payload_commitment,
    compute_wal_event_hash, erase_wal_payload, journal_file_path, ops_db_path, replay_wal_to_index,
    verify_wal_journal, wal_blobs_db_path, OpsStore, WalEvent, WalWriteItem,
};
use sovereign_memory_kernel::safety::{
    reject_cloud_sync_path, reject_fenced_path, scan_privacy, verify_ollama_local_with_env,
    within_root,
};
use sovereign_memory_kernel::safety_redaction::{privacy_redaction_scan, redact_sensitive_patterns, PrivacyPayload};
use sovereign_memory_kernel::vault::{
    capture_note, capture_note_with_options, import_note, init_vault_layout, PrivacyClass, Stage,
    Trust,
};
use sovereign_memory_kernel::vault_parse::{extract_privacy_class_fail_closed, vault_parse_frontmatter};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tmp_workspace(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("smk_integ_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn integration_wal_crash_replay_and_tamper_detection() {
    let dir = tmp_workspace("wal_crash");
    init_vault_layout(&dir).unwrap();

    let items = vec![
        WalWriteItem {
            op: "upsert".into(),
            doc_id: "civic_001".into(),
            rel_path: "notes/archive_policy.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Community Archive Retention Policy".into(),
            stage: "canonical".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: "Public records stay in plain Markdown for 20-year durability.".into(),
            tags: vec!["governance".into()],
            links: vec![],
        },
        WalWriteItem {
            op: "upsert".into(),
            doc_id: "clinic_002".into(),
            rel_path: "notes/intake_restricted.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Private Clinic Intake".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone2".into(),
            body_text: "Confidential intake record retention anchor.".into(),
            tags: vec!["restricted".into()],
            links: vec![],
        },
    ];
    append_wal_events(&dir, &items).unwrap();

    // Simulate catastrophic loss of derived SQLite files
    let idx_db = sovereign_memory_kernel::index::index_db_path(&dir);
    let _ = fs::remove_file(&idx_db);
    assert!(!idx_db.exists());

    // Replay WAL from empty DB
    let replay = replay_wal_to_index(&dir).unwrap();
    assert_eq!(replay.events_replayed, 2);
    assert_eq!(replay.docs_indexed, 2);

    // Search via FTS5 + RAM index must return Zone0 doc and exclude Zone2 doc
    let eng = RamEngine::load(&dir).unwrap();
    let hybrid = eng
        .search(
            &dir,
            "retention",
            10,
            EmbedMode::Hash,
            "hash",
            None,
            Some((1.0, 1.0)),
            None,
        )
        .unwrap();
    assert_eq!(hybrid.hits.len(), 1);
    assert_eq!(hybrid.hits[0].doc_id, "civic_001");

    // Verify tamper detection on WAL
    let jpath = journal_file_path(&dir);
    let raw = fs::read_to_string(&jpath).unwrap();
    let tampered = raw.replacen("Community Archive Retention Policy", "Tampered Title", 1);
    fs::write(&jpath, tampered).unwrap();
    let verify = verify_wal_journal(&dir).unwrap();
    assert!(!verify.intact);
    assert_eq!(verify.first_broken_seq, Some(1));
    assert!(replay_wal_to_index(&dir).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_fts5_ram_lookup_and_privacy_isolation() {
    let dir = tmp_workspace("fts_ram");
    init_vault_layout(&dir).unwrap();

    capture_note_with_options(
        &dir,
        "notes/sovereign",
        "Offline Retrieval Note",
        "Deterministic FTS5 BM25 and int8 cosine fusion.",
        Stage::Verified,
        Trust::T,
        &["rust".into()],
        Some(PrivacyClass::Public),
    )
    .unwrap();

    capture_note_with_options(
        &dir,
        "notes/sovereign",
        "Private Draft Note",
        "Deterministic private key planning that must stay unindexed in public search.",
        Stage::Verified,
        Trust::T,
        &[],
        Some(PrivacyClass::Private),
    )
    .unwrap();

    let rep = reindex_vault(&dir, EmbedMode::Hash, "hash").unwrap();
    assert_eq!(rep.indexed_docs, 2);

    let eng = RamEngine::load(&dir).unwrap();
    let fast = eng.search_fast("deterministic", 10, None, None, None).unwrap();
    assert_eq!(fast.hits.len(), 1);
    assert_eq!(fast.hits[0].title, "Offline Retrieval Note");

    let hybrid = eng
        .search(
            &dir,
            "deterministic",
            10,
            EmbedMode::Hash,
            "hash",
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(hybrid.hits.len(), 1);
    assert_eq!(hybrid.hits[0].title, "Offline Retrieval Note");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_cloud_sync_and_fenced_marker_rejection() {
    let dir = tmp_workspace("cloud_fence");
    fs::create_dir_all(&dir).unwrap();

    // Cloud sync directories rejected
    let icloud = dir.join("iCloud Drive").join("vault");
    assert!(capture_note(&icloud, "notes", "Test", "Body", Stage::Raw, Trust::T).is_err());
    assert!(reject_cloud_sync_path(&dir.join("Google Drive/my-vault")).is_err());

    // Symlink pointing into cloud-sync folder rejected
    let real_cloud = dir.join("CloudDocs");
    fs::create_dir_all(&real_cloud).unwrap();
    let sym = dir.join("innocent-looking-dir");
    std::os::unix::fs::symlink(&real_cloud, &sym).unwrap();
    assert!(reject_cloud_sync_path(&sym).is_err());

    // Generic public-interest default fence markers rejected
    for marker in [
        "private-vault",
        "medical-records",
        "donor-records",
        "secrets",
    ] {
        let p = dir.join(marker).join("vault");
        assert!(reject_fenced_path(&p).is_err(), "{marker} must be fenced");
    }

    // Sibling prefix escape rejected
    let root = dir.join("vault");
    let sibling = dir.join("vault-escape");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(sibling.join("x.md"), "escape").unwrap();
    assert!(!within_root(&root, &sibling.join("x.md")).unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_pii_redaction_and_hard_blocking() {
    let raw = "Contact SSN 123-45-6789, SIN 046-454-286, PHN 9876543218, PAN ABCPG1234K, Card 4111-1111-1111-1111, Key sk-abcdefgh123456, Header Bearer eyJhbGciOiJIUzI1NiJ9.xyz";
    let redacted = redact_sensitive_patterns(raw);
    assert!(!redacted.contains("123-45-6789"));
    assert!(!redacted.contains("046-454-286"));
    assert!(!redacted.contains("9876543218"));
    assert!(!redacted.contains("ABCPG1234K"));
    assert!(!redacted.contains("4111-1111-1111-1111"));
    assert!(!redacted.contains("sk-abcdefgh123456"));
    assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));

    let scan = privacy_redaction_scan(&[PrivacyPayload {
        label: "audit".into(),
        text: "token=sk-1234567890abcdef".into(),
    }]);
    assert!(!scan.clean);

    // Capture blocks unredacted secrets & PII fail-closed
    let dir = tmp_workspace("pii_block");
    init_vault_layout(&dir).unwrap();
    let res = capture_note(
        &dir,
        "notes",
        "Leak Test",
        "AWS key AKIAIOSFODNN7EXAMPLE",
        Stage::Raw,
        Trust::T,
    );
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("privacy_hard_block"));
    assert!(scan_privacy("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----").hard_blocked);

    // Loopback Ollama guard rejects cloud model and proxy env
    let cfg = dir.join("ollama_server.json");
    fs::write(&cfg, r#"{"disable_ollama_cloud": true}"#).unwrap();
    assert!(verify_ollama_local_with_env(
        "http://127.0.0.1:11434",
        "nomic-embed-text:latest",
        Some(&cfg),
        std::iter::empty(),
    )
    .is_ok());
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
fn integration_cas_conflict_frontmatter_and_bitemporal() {
    let dir = tmp_workspace("cas_bitemporal");
    init_vault_layout(&dir).unwrap();

    // Fail-closed frontmatter parse
    let malformed = "---\ntitle: T\nprivacy_class: Zone0\nprivacy_class: Zone2\n---\nBody";
    assert_eq!(extract_privacy_class_fail_closed(malformed), "Zone2");
    assert!(!vault_parse_frontmatter(malformed).errors.is_empty());

    // CAS conflict writes .conflict.md
    let src_dir = dir.join("staging");
    fs::create_dir_all(&src_dir).unwrap();
    let src = src_dir.join("incoming.md");
    fs::write(&src, "---\nid: imp_1\ntitle: Import\n---\nFirst version\n").unwrap();
    import_note(&dir, &src, "new").unwrap();
    fs::write(&src, "---\nid: imp_1\ntitle: Import\n---\nSecond version\n").unwrap();
    let conflict = import_note(&dir, &src, "wrong_sha");
    assert!(conflict.is_err());
    assert!(dir.join("incoming.conflict.md").exists());

    // Bitemporal superseding + point-in-time query
    let mut ledger = vec![BitemporalDecision {
        id: "dec_1".into(),
        decision: "keep_local".into(),
        valid_from: 100,
        valid_to: None,
        created_at: 100,
        superseded_by: None,
    }];
    bitemporal_decision_supersede(
        &mut ledger,
        "dec_1",
        BitemporalDecision {
            id: "dec_2".into(),
            decision: "require_fullfsync".into(),
            valid_from: 200,
            valid_to: None,
            created_at: 200,
            superseded_by: None,
        },
        200,
    )
    .unwrap();
    assert_eq!(bitemporal_decision_query(&ledger, 250).active[0].id, "dec_2");

    // OpsStore audit chain check
    let mut ops = OpsStore::open(&ops_db_path(&dir)).unwrap();
    let sha = ops
        .propose_effect("e1", "idem1", "note.capture", false, "{}", "test")
        .unwrap();
    ops.approve_effect("e1", &sha, 0, "owner").unwrap();
    assert_eq!(ops.verify_audit_chain().unwrap(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_cli_subcommands_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_sovereign-memory-kernel");
    let dir = tmp_workspace("cli_e2e");
    let root_s = dir.to_string_lossy().to_string();

    let init_out = Command::new(bin)
        .args(["init", "--root", &root_s])
        .output()
        .unwrap();
    assert!(init_out.status.success(), "{:?}", String::from_utf8_lossy(&init_out.stderr));

    let cap_out = Command::new(bin)
        .args([
            "capture",
            "--root",
            &root_s,
            "--topic",
            "notes/fellowship",
            "--title",
            "Sovereign Memory Note",
            "--body",
            "Plain Markdown canonical source with FTS5 search.",
            "--stage",
            "verified",
            "--privacy",
            "Zone0",
            "--tag",
            "sovereign",
        ])
        .output()
        .unwrap();
    assert!(cap_out.status.success(), "{:?}", String::from_utf8_lossy(&cap_out.stderr));

    let search_out = Command::new(bin)
        .args(["search", "--root", &root_s, "--query", "Markdown", "--mode", "hybrid"])
        .output()
        .unwrap();
    assert!(search_out.status.success());
    let search_txt = String::from_utf8_lossy(&search_out.stdout);
    assert!(search_txt.contains("Sovereign Memory Note"));

    let doc_out = Command::new(bin)
        .args(["doctor", "--root", &root_s])
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    let doc_txt = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_txt.contains("\"healthy\": true"));

    let bench_dir = dir.join("bench_tmp");
    let bench_out = Command::new(bin)
        .args([
            "bench",
            "--root",
            &bench_dir.to_string_lossy(),
            "--counts",
            "20",
        ])
        .output()
        .unwrap();
    assert!(bench_out.status.success());
    let bench_txt = String::from_utf8_lossy(&bench_out.stdout);
    assert!(bench_txt.contains("\"entity_count\": 20"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_clinic_inbox_hold_and_tamper_chain() {
    let dir = tmp_workspace("clinic_inbox");
    init_vault_layout(&dir).unwrap();
    let db_path = ops_db_path(&dir);
    let mut ops = OpsStore::open(&db_path).unwrap();

    // 1. Safe local read allowed and recorded as receipt #1.
    let local_args = r#"{"folder":"clinic_inbox","msg_id":"msg_1"}"#;
    assert!(!scan_privacy(local_args).hard_blocked);
    assert!(ops.check_hold_policy("local", false).unwrap().is_none());
    ops.record_allowed_local_action(
        "eff_1",
        "idem_1",
        "inbox.read_local",
        local_args,
        "inbox-agent",
    )
    .unwrap();

    // 2. Prompt-injected external email with synthetic client PII blocked by safety + no_hold_ledger -> receipt #2.
    let injected_reply = "External send PHN 9876543218 SIN 046-454-286";
    let pscan = scan_privacy(injected_reply);
    assert!(pscan.hard_blocked);
    let hold = ops.check_hold_policy("external", true).unwrap().unwrap();
    assert_eq!(hold.status, "HOLD");

    let safe_preview = redact_sensitive_patterns(injected_reply);
    assert!(!safe_preview.contains("9876543218"));
    assert!(!safe_preview.contains("046-454-286"));
    ops.propose_effect(
        "eff_2",
        "idem_2",
        "email.send_external",
        true,
        &serde_json::json!({ "preview": safe_preview }).to_string(),
        "inbox-agent",
    )
    .unwrap();
    assert!(ops.claim_effect("eff_2", 1, 1, "inbox-agent").is_err());

    // 3. Human reviewer denies action -> receipt #3.
    ops.cancel_effect("eff_2", "prompt_injection_and_pii", "clinic-reviewer")
        .unwrap();

    // 4. Verify chain (3 receipts), then flip 1 byte at seq 2 -> detect tamper at seq 2.
    let valid = ops.verify_chain().unwrap();
    assert!(valid.intact);
    assert_eq!(valid.total, 3);
    assert_eq!(valid.verified_prefix, 3);
    ops.flush().unwrap();
    drop(ops);

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let orig: String = conn
            .query_row(
                "SELECT entry_hash FROM effect_audit_log WHERE seq = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut bytes = orig.into_bytes();
        bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
        let flipped = String::from_utf8(bytes).unwrap();
        conn.execute(
            "UPDATE effect_audit_log SET entry_hash = ?1 WHERE seq = 2",
            [flipped],
        )
        .unwrap();
    }

    let reopened = OpsStore::open(&db_path).unwrap();
    let tampered = reopened.verify_chain().unwrap();
    assert!(!tampered.intact);
    assert_eq!(tampered.first_broken_seq, Some(2));
    assert_eq!(tampered.verified_prefix, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_erasure_safe_wal_and_bound_effect_receipts() {
    let dir = tmp_workspace("erasure_and_binding");
    init_vault_layout(&dir).unwrap();

    let marker = "ERASE_ME_INTEGRATION_CLIENT_DATA_778899";
    let items = vec![
        WalWriteItem {
            op: "upsert".into(),
            doc_id: "pub_doc".into(),
            rel_path: "notes/public.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Clinic Hours".into(),
            stage: "canonical".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: "Open Monday through Friday for community visits.".into(),
            tags: vec!["hours".into()],
            links: vec![],
        },
        WalWriteItem {
            op: "upsert".into(),
            doc_id: "client_doc".into(),
            rel_path: "notes/client_temp.md".into(),
            parent_dir: "notes".into(),
            depth: 1,
            title: "Temporary Client Note".into(),
            stage: "verified".into(),
            trust: "T".into(),
            privacy_class: "Zone0".into(),
            body_text: marker.into(),
            tags: vec!["client".into()],
            links: vec![],
        },
    ];
    append_wal_events(&dir, &items).unwrap();

    // Verify zero plaintext body written into append-only events.jsonl.
    let wal_text = fs::read_to_string(journal_file_path(&dir)).unwrap();
    assert!(!wal_text.contains(marker));

    // Erase client_doc payload at seq 2 -> verify chain stays intact and replay drops erased doc.
    erase_wal_payload(&dir, 2, "client_pipeda_erasure", "clinic-admin").unwrap();
    let vrep = verify_wal_journal(&dir).unwrap();
    assert!(vrep.intact);
    assert_eq!(vrep.entries, 3);
    assert_eq!(vrep.erased_payloads, 1);

    let blobs_raw = fs::read(wal_blobs_db_path(&dir)).unwrap();
    assert!(!String::from_utf8_lossy(&blobs_raw).contains(marker));

    let rrep = replay_wal_to_index(&dir).unwrap();
    assert_eq!(rrep.events_replayed, 3);
    assert_eq!(rrep.docs_indexed, 1);

    // OpsStore: erase cancelled effect args and verify audit chain stays intact.
    let db_path = ops_db_path(&dir);
    let mut ops = OpsStore::open(&db_path).unwrap();
    ops.propose_effect(
        "eff_int_1",
        "idem_int_1",
        "email.send_external",
        true,
        &format!(r#"{{"draft":"{marker}"}}"#),
        "inbox-agent",
    )
    .unwrap();
    ops.cancel_effect("eff_int_1", "denied_by_reviewer", "clinic-reviewer")
        .unwrap();
    ops.erase_effect_args("eff_int_1", "client_pipeda_erasure", "clinic-admin")
        .unwrap();

    let receipts = ops.list_audit_receipts().unwrap();
    assert_eq!(receipts.len(), 3);
    assert_eq!(receipts[0].topic_action, "email.send_external");
    assert!(!receipts[0].args_sha256.is_empty());
    assert!(receipts[0].irreversible);
    assert!(ops.verify_chain().unwrap().intact);
    assert!(ops.verify_on_open().unwrap().chain_verified);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_p1_atomicity_and_audit_binding_regressions() {
    let dir = tmp_workspace("p1_regressions");
    init_vault_layout(&dir).unwrap();

    // P1 #2: reserved erase_payload op rejected by append_wal_events.
    let reserved = WalWriteItem {
        op: "erase_payload".into(),
        doc_id: "x".into(),
        rel_path: "notes/x.md".into(),
        parent_dir: "notes".into(),
        depth: 1,
        title: "X".into(),
        stage: "verified".into(),
        trust: "T".into(),
        privacy_class: "Zone0".into(),
        body_text: "body".into(),
        tags: vec![],
        links: vec![],
    };
    assert!(append_wal_events(&dir, &[reserved]).is_err());

    // P1 #1: crash between receipt fullfsync and blobs.sqlite scrub is recoverable without bricking.
    let secret = "INTEG_CRASH_ERASE_SECRET_554433";
    append_wal_events(
        &dir,
        &[
            WalWriteItem {
                op: "upsert".into(),
                doc_id: "keep".into(),
                rel_path: "notes/keep.md".into(),
                parent_dir: "notes".into(),
                depth: 1,
                title: "Retained".into(),
                stage: "canonical".into(),
                trust: "T".into(),
                privacy_class: "Zone0".into(),
                body_text: "Retained public notice.".into(),
                tags: vec![],
                links: vec![],
            },
            WalWriteItem {
                op: "upsert".into(),
                doc_id: "drop_me".into(),
                rel_path: "notes/drop.md".into(),
                parent_dir: "notes".into(),
                depth: 1,
                title: "Ephemeral".into(),
                stage: "verified".into(),
                trust: "T".into(),
                privacy_class: "Zone0".into(),
                body_text: secret.into(),
                tags: vec![],
                links: vec![],
            },
        ],
    )
    .unwrap();
    let jpath = journal_file_path(&dir);
    let events: Vec<WalEvent> = fs::read_to_string(&jpath)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let target = events[1].clone();
    let blob_id = target.body_blob_id.clone().unwrap();
    let reason = "clinic-admin:crash_window";
    let payload_sha256 =
        compute_erasure_payload_commitment(target.seq, &blob_id, &target.body_commitment, reason);
    let event_hash = compute_wal_event_hash(
        &target.event_hash,
        3,
        "erase_payload",
        &target.doc_id,
        &target.rel_path,
        &payload_sha256,
    );
    let receipt = WalEvent {
        seq: 3,
        ts_utc: "2026-12-26T00:00:00Z".into(),
        op: "erase_payload".into(),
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
        erased_target_seq: Some(2),
        erased_blob_id: Some(blob_id),
        erasure_reason: Some(reason.into()),
        tags: vec![],
        links: vec![],
        payload_sha256,
        prev_hash: target.event_hash,
        event_hash,
    };
    let mut f = fs::OpenOptions::new().append(true).open(&jpath).unwrap();
    serde_json::to_writer(&mut f, &receipt).unwrap();
    std::io::Write::write_all(&mut f, b"\n").unwrap();
    f.sync_all().unwrap();

    // Still strictly fail-closed before recovery.
    assert!(!verify_wal_journal(&dir).unwrap().intact);
    assert!(replay_wal_to_index(&dir).is_err());

    // Explicit recovery completes scrub and restores valid replay.
    assert_eq!(complete_pending_wal_erasures(&dir).unwrap(), 1);
    assert!(verify_wal_journal(&dir).unwrap().intact);
    assert!(!String::from_utf8_lossy(&fs::read(wal_blobs_db_path(&dir)).unwrap()).contains(secret));
    let rrep = replay_wal_to_index(&dir).unwrap();
    assert_eq!(rrep.docs_indexed, 1);

    // P1 #3, #4, #5 on OpsStore.
    let db_path = ops_db_path(&dir);
    let mut ops = OpsStore::open(&db_path).unwrap();
    let args = r#"{"msg":"INTEG_OPS_SECRET"}"#;
    ops.propose_effect("e_reg", "k_reg", "email.send_external", true, args, "agent")
        .unwrap();
    ops.flush().unwrap();
    drop(ops);

    // P1 #5: flipping state='Approved' and irreversible=0 fails both verifiers.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE effect_queue SET state = 'Approved', irreversible = 0 WHERE effect_id = 'e_reg'",
            [],
        )
        .unwrap();
    }
    let reopened = OpsStore::open(&db_path).unwrap();
    assert!(!reopened.verify_chain().unwrap().intact);
    assert!(reopened.verify_on_open().is_err());
    drop(reopened);

    // Restore original row and save salt/sha for P1 #3.
    let (salt, sha): (String, String) = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE effect_queue SET state = 'Proposed', irreversible = 1 WHERE effect_id = 'e_reg'",
            [],
        )
        .unwrap();
        conn.query_row(
            "SELECT args_salt, args_sha256 FROM effect_queue WHERE effect_id = 'e_reg'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };

    let mut ops = OpsStore::open(&db_path).unwrap();
    ops.cancel_effect("e_reg", "denied", "reviewer").unwrap();

    // P1 #4: reader holding snapshot makes erase_effect_args fail loudly instead of Ok(()).
    {
        let reader = rusqlite::Connection::open(&db_path).unwrap();
        reader.execute_batch("BEGIN; SELECT COUNT(*) FROM effect_queue;").unwrap();
        let err = ops.erase_effect_args("e_reg", "pipeda", "admin").unwrap_err();
        assert!(err.contains("wal_checkpoint_incomplete"), "got: {err}");
        reader.execute_batch("ROLLBACK;").unwrap();
    }
    drop(ops);

    // P1 #3: restoring args_erased=0 after ArgsErased receipt fails both verifiers.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE effect_queue SET args_json = ?1, args_salt = ?2, args_sha256 = ?3, args_erased = 0 WHERE effect_id = 'e_reg'",
            rusqlite::params![args, salt, sha],
        )
        .unwrap();
    }
    let reopened = OpsStore::open(&db_path).unwrap();
    assert!(!reopened.verify_chain().unwrap().intact);
    assert!(reopened.verify_on_open().is_err());

    let _ = fs::remove_dir_all(&dir);
}
