//! Privacy and PII redaction scanner for logs, traces, and payloads.

const PRIVACY_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "token=",
    "token:",
    "bearer ",
    "credential",
    "private_key",
    "access_key",
    "auth_token",
];

#[derive(Clone, Debug, serde::Serialize)]
pub struct PrivacyPayload {
    pub label: String,
    pub text: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct PrivacyLeak {
    pub label: String,
    pub pattern: String,
    pub snippet: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct PrivacyRedactionResult {
    pub leaks: Vec<PrivacyLeak>,
    pub leak_count: usize,
    pub clean: bool,
}

/// Check if text contains a SIN-like pattern (NNN-NNN-NNN).
pub fn has_sin_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 11 {
        return false;
    }
    for i in 0..=(bytes.len() - 11) {
        if bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6].is_ascii_digit()
            && bytes[i + 7] == b'-'
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
            && bytes[i + 10].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

#[inline]
fn is_pan_entity_code(b: u8) -> bool {
    matches!(
        b,
        b'A' | b'B' | b'C' | b'F' | b'G' | b'H' | b'L' | b'J' | b'P' | b'T'
    )
}

/// Check if a 10-byte slice matches Indian PAN format `[A-Z]{5}[0-9]{4}[A-Z]`
/// with an ITD entity code in `{A, B, C, F, G, H, L, J, P, T}` at index 3.
pub fn is_valid_indian_pan(bytes: &[u8]) -> bool {
    bytes.len() == 10
        && bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2].is_ascii_uppercase()
        && is_pan_entity_code(bytes[3])
        && bytes[4].is_ascii_uppercase()
        && bytes[5].is_ascii_digit()
        && bytes[6].is_ascii_digit()
        && bytes[7].is_ascii_digit()
        && bytes[8].is_ascii_digit()
        && bytes[9].is_ascii_uppercase()
}

#[inline]
fn is_pan_at(bytes: &[u8], i: usize) -> bool {
    if i + 10 > bytes.len() {
        return false;
    }
    if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
        return false;
    }
    if i + 10 < bytes.len() && bytes[i + 10].is_ascii_alphanumeric() {
        return false;
    }
    is_valid_indian_pan(&bytes[i..i + 10])
}

pub fn has_pan_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    for i in 0..=(bytes.len() - 10) {
        if is_pan_at(bytes, i) {
            return true;
        }
    }
    false
}

/// Scan payloads for sensitive tokens that should never leak into logs/traces.
pub fn privacy_redaction_scan(payloads: &[PrivacyPayload]) -> PrivacyRedactionResult {
    let mut leaks = Vec::new();
    for p in payloads {
        let lower = p.text.to_ascii_lowercase();
        for kw in PRIVACY_KEYWORDS {
            if lower.contains(kw) {
                leaks.push(PrivacyLeak {
                    label: p.label.clone(),
                    pattern: (*kw).to_string(),
                    snippet: (*kw).to_string(),
                });
            }
        }
        if has_sin_pattern(&p.text) {
            leaks.push(PrivacyLeak {
                label: p.label.clone(),
                pattern: "SIN-pattern".into(),
                snippet: "NNN-NNN-NNN".into(),
            });
        }
        if has_pan_pattern(&p.text) {
            leaks.push(PrivacyLeak {
                label: p.label.clone(),
                pattern: "PAN-pattern".into(),
                snippet: "AAAAA9999A".into(),
            });
        }
    }
    let leak_count = leaks.len();
    PrivacyRedactionResult {
        leaks,
        leak_count,
        clean: leak_count == 0,
    }
}

const REDACT_SECRET_PREFIXES: &[(&str, usize, u8)] = &[
    ("github_pat_", 8, 3),
    ("sk_live_", 8, 2),
    ("pk_live_", 8, 2),
    ("sk_test_", 8, 2),
    ("pk_test_", 8, 2),
    ("glpat-", 8, 0),
    ("xoxb-", 8, 0),
    ("xoxp-", 8, 0),
    ("xoxa-", 8, 0),
    ("xoxr-", 8, 0),
    ("ghp_", 8, 2),
    ("gho_", 8, 2),
    ("ghu_", 8, 2),
    ("ghs_", 8, 2),
    ("ghr_", 8, 2),
    ("AIza", 8, 0),
    ("AKIA", 8, 1),
    ("ASIA", 8, 1),
    ("gsk_", 8, 2),
    ("hf_", 8, 2),
    ("sk-", 6, 0),
];

fn match_secret_tail_len(rest: &[u8], min_tail: usize, mode: u8) -> Option<usize> {
    let cnt = rest
        .iter()
        .take_while(|&&c| match mode {
            0 => c.is_ascii_alphanumeric() || c == b'_' || c == b'-',
            1 => c.is_ascii_uppercase() || c.is_ascii_digit(),
            2 => c.is_ascii_alphanumeric(),
            3 => c.is_ascii_alphanumeric() || c == b'_',
            _ => {
                c.is_ascii_alphanumeric()
                    || matches!(c, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
            }
        })
        .count();
    if cnt >= min_tail {
        Some(cnt)
    } else {
        None
    }
}

fn is_token_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0
        || (!bytes[idx - 1].is_ascii_alphanumeric()
            && bytes[idx - 1] != b'_'
            && bytes[idx - 1] != b'-')
}

fn is_digit_run_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0
        || (!bytes[idx - 1].is_ascii_digit()
            && !(bytes[idx - 1].is_ascii_hexdigit() && bytes[idx - 1].is_ascii_alphabetic())
            && bytes[idx - 1] != b'.'
            && bytes[idx - 1] != b'_')
}

fn is_digit_run_boundary_after(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len()
        || (!bytes[idx].is_ascii_digit()
            && !(bytes[idx].is_ascii_hexdigit() && bytes[idx].is_ascii_alphabetic())
            && bytes[idx] != b'.'
            && bytes[idx] != b'_')
}

/// Replace US SSNs, Luhn-valid Canadian SINs, mod-11 BC PHNs, Indian PANs,
/// payment cards, and common API token/secret prefixes with redacted placeholders.
pub fn redact_sensitive_patterns(payload: &str) -> String {
    if payload.is_empty() {
        return String::new();
    }

    let low = payload.to_ascii_lowercase();
    let card_ctx = ["card", "visa", "mastercard", "amex", "pan", "credit", "debit"]
        .iter()
        .any(|k| low.contains(k));

    let mut result = String::with_capacity(payload.len());
    let bytes = payload.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if !bytes[i].is_ascii() {
            let ch = payload[i..].chars().next().unwrap();
            result.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if i + 7 < len
            && is_token_boundary_before(bytes, i)
            && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ")
        {
            if let Some(tail_len) = match_secret_tail_len(&bytes[i + 7..], 8, 4) {
                result.push_str(&payload[i..i + 7]);
                result.push_str("[REDACTED_TOKEN]");
                i += 7 + tail_len;
                continue;
            }
        }

        if is_token_boundary_before(bytes, i) {
            let mut matched_secret = None;
            for &(prefix, min_tail, mode) in REDACT_SECRET_PREFIXES {
                let pb = prefix.as_bytes();
                if i + pb.len() + min_tail <= len && &bytes[i..i + pb.len()] == pb {
                    if let Some(tail_len) =
                        match_secret_tail_len(&bytes[i + pb.len()..], min_tail, mode)
                    {
                        matched_secret = Some(pb.len() + tail_len);
                        break;
                    }
                }
            }
            if let Some(total_len) = matched_secret {
                result.push_str("[REDACTED_SECRET]");
                i += total_len;
                continue;
            }
        }

        if i + 10 < len
            && is_digit_run_boundary_before(bytes, i)
            && bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6] == b'-'
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
            && bytes[i + 10].is_ascii_digit()
            && (i + 11 == len || (!bytes[i + 11].is_ascii_digit() && bytes[i + 11] != b'-'))
        {
            result.push_str("***-**-****");
            i += 11;
            continue;
        }

        if bytes[i].is_ascii_digit() && is_digit_run_boundary_before(bytes, i) {
            let mut digits = Vec::with_capacity(20);
            let mut sep: Option<u8> = None;
            let mut j = i;
            let mut last_sep = false;
            while j < len && digits.len() <= 20 {
                if bytes[j].is_ascii_digit() {
                    digits.push(bytes[j]);
                    last_sep = false;
                    j += 1;
                } else if !last_sep && (bytes[j] == b'-' || bytes[j] == b' ') {
                    if sep.is_some_and(|p| p != bytes[j]) {
                        break;
                    }
                    sep = Some(bytes[j]);
                    last_sep = true;
                    j += 1;
                } else {
                    break;
                }
            }
            if last_sep {
                j -= 1;
            }

            if is_digit_run_boundary_after(bytes, j) {
                if (13..=19).contains(&digits.len())
                    && crate::safety::is_valid_luhn_digits(&digits)
                    && (card_ctx || crate::safety::has_major_card_iin(&digits))
                {
                    result.push_str("[REDACTED_CARD]");
                    i = j;
                    continue;
                }
                if digits.len() == 10
                    && digits[0] == b'9'
                    && crate::safety::is_valid_bc_phn(&digits)
                {
                    result.push_str("[REDACTED_PHN]");
                    i = j;
                    continue;
                }
                if digits.len() == 9 && crate::safety::is_valid_canadian_sin(&digits) {
                    let valid_sin_shape = match sep {
                        None => j - i == 9,
                        Some(s) => j - i == 11 && bytes[i + 3] == s && bytes[i + 7] == s,
                    };
                    if valid_sin_shape {
                        result.push_str("***-***-***");
                        i = j;
                        continue;
                    }
                }
            }
        }

        if is_pan_at(bytes, i) {
            result.push_str("[REDACTED_PAN]");
            i += 10;
            continue;
        }

        result.push(bytes[i] as char);
        i += 1;
    }

    result
}

#[cfg(test)]
mod safety_redaction_tests {
    use super::*;

    fn payload(label: &str, text: &str) -> PrivacyPayload {
        PrivacyPayload {
            label: label.into(),
            text: text.into(),
        }
    }

    #[test]
    fn privacy_redaction_scan_detects_secrets_and_ids() {
        assert!(privacy_redaction_scan(&[payload("ok", "normal text")]).clean);
        assert!(!privacy_redaction_scan(&[payload("pw", r#"{"password":"x"}"#)]).clean);
        assert!(!privacy_redaction_scan(&[payload("sin", "alice\t123-456-789")]).clean);
        assert!(!privacy_redaction_scan(&[payload("pan", "PAN: ABCPG1234K")]).clean);
    }

    #[test]
    fn safety_redaction_ssns_sins_phns_cards_and_tokens() {
        assert_eq!(
            redact_sensitive_patterns("ssn: 123-45-6789"),
            "ssn: ***-**-****"
        );
        assert_eq!(
            redact_sensitive_patterns("日本語 123-45-6789 漢字"),
            "日本語 ***-**-**** 漢字"
        );
        assert_eq!(
            redact_sensitive_patterns("sin=046-454-286"),
            "sin=***-***-***"
        );
        assert_eq!(redact_sensitive_patterns("800-000-002"), "800-000-002");
        assert_eq!(
            redact_sensitive_patterns("phn: 9876543218"),
            "phn: [REDACTED_PHN]"
        );
        assert_eq!(
            redact_sensitive_patterns("pay 4111-1111-1111-1111 now"),
            "pay [REDACTED_CARD] now"
        );
        assert_eq!(
            redact_sensitive_patterns("aws=AKIAIOSFODNN7EXAMPLE"),
            "aws=[REDACTED_SECRET]"
        );
        assert_eq!(
            redact_sensitive_patterns("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc"),
            "Authorization: Bearer [REDACTED_TOKEN]"
        );
        assert_eq!(redact_sensitive_patterns("ABCPG1234K"), "[REDACTED_PAN]");
        assert_eq!(redact_sensitive_patterns("ABCDE1234F"), "ABCDE1234F");
    }
}
