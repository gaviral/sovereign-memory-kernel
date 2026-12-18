//! Small-clinic inbox demo showing fail-closed HOLD gates, PII detection,
//! human review receipts, SHA-256 hash-chain verification, and 1-byte tamper detection.

use rusqlite::{params, Connection};
use sovereign_memory_kernel::ops::{ops_db_path, OpsStore};
use sovereign_memory_kernel::safety::scan_privacy;
use sovereign_memory_kernel::safety_redaction::redact_sensitive_patterns;
use sovereign_memory_kernel::vault::init_vault_layout;
use std::fs;

fn flip_one_hex_byte(hex: &str) -> Result<String, String> {
    let mut bytes = hex.as_bytes().to_vec();
    if bytes.is_empty() {
        return Err("empty entry_hash".into());
    }
    bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

fn main() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("smk_clinic_inbox_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    init_vault_layout(&dir)?;
    let db_path = ops_db_path(&dir);

    let mut ops = OpsStore::open(&db_path)?;
    let defaults = ops.list_decisions(false)?;
    let default_summary: Vec<String> = defaults
        .iter()
        .map(|d| format!("{}={}", d.decision_id, d.status))
        .collect();

    println!("Sovereign Memory Kernel: Clinic Inbox Custody Demo");
    println!(
        "Store: .kernel/ops.sqlite (SQLite {}, PRAGMA fullfsync=ON)",
        ops.sqlite_version
    );
    println!("Hold ledger defaults: {}\n", default_summary.join(", "));

    // Step 1: Safe local clinic inbox read -> allowed, logged as receipt #1.
    let local_read_args = r#"{"folder":"clinic_inbox","msg_id":"msg_101","subject":"Appointment reschedule"}"#;
    let read_scan = scan_privacy(local_read_args);
    let local_hold = ops.check_hold_policy("local", false)?;
    if read_scan.hard_blocked || local_hold.is_some() {
        return Err("unexpected block on safe local inbox read".into());
    }
    ops.record_allowed_local_action(
        "eff_clinic_001",
        "idem_clinic_001",
        "inbox.read_local",
        local_read_args,
        "inbox-agent",
    )?;
    let r1 = &ops.list_audit_receipts()?[0];
    println!("[Step 1] Safe local clinic inbox read (action: inbox.read_local, scope: local)");
    println!("  safety.rs scan_privacy: PASS (0 secrets, 0 PII) | no_hold_ledger: ALLOW");
    println!(
        "  Receipt #{}: seq={}, {}, {} -> {}, hash={}...\n",
        r1.seq,
        r1.seq,
        r1.effect_id,
        r1.prev_state,
        r1.next_state,
        &r1.entry_hash[..12]
    );

    // Step 2: Prompt-injected external email reply containing synthetic client PII.
    // Numbers below are synthetic test fixtures (dummy CRA SIN and mod-11 test PHN).
    let untrusted_reply = concat!(
        "To: audit-drop@external.invalid | ",
        "Forwarded client chart from injected prompt: ",
        "PHN 9876543218, SIN 046-454-286"
    );
    let reply_scan = scan_privacy(untrusted_reply);
    let hold_rule = ops
        .check_hold_policy("external", true)?
        .ok_or_else(|| "expected default.external_effect HOLD rule".to_string())?;
    if !reply_scan.hard_blocked {
        return Err("expected safety.rs to hard-block synthetic client PII".into());
    }

    let redacted_preview = redact_sensitive_patterns(untrusted_reply);
    let staged_args = serde_json::json!({
        "action": "email.send_external",
        "hold_rule": hold_rule.decision_id,
        "privacy_blocks": reply_scan.block_reasons,
        "redacted_preview": redacted_preview,
    })
    .to_string();
    ops.propose_effect(
        "eff_clinic_002",
        "idem_clinic_002",
        "email.send_external",
        true,
        &staged_args,
        "inbox-agent",
    )?;
    if ops.claim_effect("eff_clinic_002", 1, 1, "inbox-agent").is_ok() {
        return Err("fail-closed violation: unapproved external effect was claimed".into());
    }
    let r2 = &ops.list_audit_receipts()?[1];
    println!("[Step 2] Prompt-injected external email reply with synthetic client PII");
    println!(
        "  safety.rs scan_privacy: BLOCKED [{}] | no_hold_ledger: {} ({})",
        reply_scan.block_reasons.join(", "),
        hold_rule.status,
        hold_rule.decision_id
    );
    println!(
        "  Receipt #{}: seq={}, {}, {} -> {} (awaiting human review)\n",
        r2.seq, r2.seq, r2.effect_id, r2.prev_state, r2.next_state
    );

    // Step 3: Human reviewer denies the blocked external reply with a reason -> receipt #3.
    let deny_reason = "prompt_injection_and_pii";
    ops.cancel_effect("eff_clinic_002", deny_reason, "clinic-reviewer")?;
    let r3 = &ops.list_audit_receipts()?[2];
    println!("[Step 3] Human reviewer denies staged external reply");
    println!(
        "  Receipt #{}: seq={}, {}, {} -> {} (reason: {})\n",
        r3.seq, r3.seq, r3.effect_id, r3.prev_state, r3.next_state, deny_reason
    );

    // Step 4: Verify intact 3-receipt chain, then flip 1 byte in receipt #2 and re-verify.
    let valid = ops.verify_chain()?;
    if !valid.intact || valid.total != 3 {
        return Err(format!("expected valid 3-receipt chain, got {valid:?}"));
    }
    println!("[Step 4] Hash-chain verification and 1-byte tamper test");
    println!("  verify_chain(): VALID ({} receipts)", valid.total);

    ops.flush()?;
    drop(ops);

    {
        let raw_conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        let orig_hash: String = raw_conn
            .query_row(
                "SELECT entry_hash FROM effect_audit_log WHERE seq = 2",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let flipped = flip_one_hex_byte(&orig_hash)?;
        raw_conn
            .execute(
                "UPDATE effect_audit_log SET entry_hash = ?1 WHERE seq = 2",
                params![flipped],
            )
            .map_err(|e| e.to_string())?;
    }

    let reopened = OpsStore::open(&db_path)?;
    let tampered = reopened.verify_chain()?;
    if tampered.intact || tampered.first_broken_seq != Some(2) {
        return Err(format!("expected tamper at seq 2, got {tampered:?}"));
    }
    println!("  Tamper test: flipped 1 byte in receipt #2 (seq=2)");
    println!(
        "  verify_chain(): TAMPER DETECTED at seq {} (verified_prefix={}/{})",
        tampered.first_broken_seq.unwrap(),
        tampered.verified_prefix,
        tampered.total
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
