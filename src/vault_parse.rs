//! Frontmatter parsing and fail-closed validation.

use serde::Serialize;
use std::collections::HashSet;

pub const MAX_CONTENT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_FRONTMATTER_BYTES: usize = 64 * 1024;
pub const MAX_FRONTMATTER_LINES: usize = 512;
pub const MAX_TITLE_LEN: usize = 512;
pub const MAX_TAG_LEN: usize = 128;
pub const MAX_TAGS: usize = 100;
const MAX_RAW_TAG_ITEMS: usize = 20_000;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Frontmatter {
    pub title: Option<String>,
    pub tags: Vec<String>,
    pub stage: Option<String>,
    pub privacy_class: Option<String>,
    pub trust: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultParseResult {
    pub frontmatter: Frontmatter,
    pub body: String,
    pub has_frontmatter: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

fn fail_closed_result(err: impl Into<String>) -> VaultParseResult {
    VaultParseResult {
        frontmatter: Frontmatter {
            privacy_class: Some("Zone2".to_string()),
            ..Default::default()
        },
        body: String::new(),
        has_frontmatter: false,
        errors: vec![err.into()],
    }
}

fn strip_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'#' && !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &raw[..i];
        }
    }
    raw
}

fn parse_yaml_scalar(raw: &str) -> Result<Option<String>, String> {
    let no_comment = strip_inline_comment(raw).trim();
    if no_comment.is_empty() {
        return Ok(None);
    }
    if no_comment.starts_with('"') {
        if no_comment.len() < 2 || !no_comment.ends_with('"') {
            return Err("unbalanced double quote in frontmatter value".into());
        }
        let inner = serde_json::from_str::<String>(no_comment)
            .map_err(|_| "invalid double-quoted frontmatter string".to_string())?;
        return Ok(Some(inner));
    }
    if no_comment.starts_with('\'') {
        if no_comment.len() < 2 || !no_comment.ends_with('\'') {
            return Err("unbalanced single quote in frontmatter value".into());
        }
        let body = &no_comment[1..no_comment.len() - 1];
        let mut out = String::with_capacity(body.len());
        let bytes = body.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                return Err("unescaped single quote inside single-quoted string".into());
            }
            let ch = body[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        return Ok(Some(out));
    }
    if no_comment.ends_with('"') || no_comment.ends_with('\'') {
        return Err("unbalanced trailing quote in frontmatter value".into());
    }
    if matches!(no_comment.to_ascii_lowercase().as_str(), "null" | "~" | "none") {
        return Ok(None);
    }
    Ok(Some(no_comment.to_string()))
}

fn split_csv_respecting_quotes(raw: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let bytes = raw.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b',' && !in_single && !in_double {
            items.push(&raw[start..i]);
            start = i + 1;
            if items.len() >= MAX_RAW_TAG_ITEMS {
                return items;
            }
        }
    }
    items.push(&raw[start..]);
    items
}

fn push_normalized_tag(
    raw_item: &str,
    tags: &mut Vec<String>,
    seen_tags: &mut HashSet<String>,
    errors: &mut Vec<String>,
) {
    if tags.len() >= MAX_TAGS {
        return;
    }
    let parsed = match parse_yaml_scalar(raw_item) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(e) => {
            errors.push(e);
            return;
        }
    };
    let norm = parsed.trim().trim_start_matches('#').to_ascii_lowercase();
    if norm.is_empty() {
        return;
    }
    if norm.len() > MAX_TAG_LEN {
        errors.push(format!("tag exceeds max length ({MAX_TAG_LEN} bytes)"));
        return;
    }
    if seen_tags.insert(norm.clone()) {
        tags.push(norm);
    }
}

fn parse_inline_tags(
    raw_val: &str,
    tags: &mut Vec<String>,
    seen_tags: &mut HashSet<String>,
    errors: &mut Vec<String>,
) {
    let trimmed = strip_inline_comment(raw_val).trim();
    if trimmed.is_empty() {
        return;
    }
    let inner = if trimmed.starts_with('[') || trimmed.ends_with(']') {
        if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
            errors.push("unbalanced brackets in tags flow list".into());
            return;
        }
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let parts = split_csv_respecting_quotes(inner);
    if parts.len() >= MAX_RAW_TAG_ITEMS {
        errors.push(format!("tag list exceeded raw item cap ({MAX_RAW_TAG_ITEMS})"));
    }
    for part in parts {
        if tags.len() >= MAX_TAGS {
            errors.push(format!("tag count capped at {MAX_TAGS}"));
            break;
        }
        push_normalized_tag(part, tags, seen_tags, errors);
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if s.len() <= max_bytes {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn is_known_metadata_key(key: &str) -> bool {
    matches!(
        key,
        "id" | "doc_id"
            | "created"
            | "links"
            | "speaker"
            | "source_type"
            | "device"
            | "uuid"
            | "topic"
            | "kind"
            | "basis"
            | "why"
            | "favorite"
            | "expires_at"
    )
}

/// Parse YAML frontmatter delimited by `---` with strict end-of-line checks.
pub fn vault_parse_frontmatter(content: &str) -> VaultParseResult {
    if content.len() > MAX_CONTENT_BYTES {
        return fail_closed_result(format!("content exceeds max size ({MAX_CONTENT_BYTES} bytes)"));
    }

    let text = content.strip_prefix('\u{feff}').unwrap_or(content);
    if !text.starts_with("---") {
        return VaultParseResult {
            frontmatter: Frontmatter::default(),
            body: text.to_string(),
            has_frontmatter: false,
            errors: Vec::new(),
        };
    }

    let Some(first_nl) = text.find('\n') else {
        let line = text.trim_end_matches('\r').trim_end_matches([' ', '\t']);
        if line == "---" {
            return fail_closed_result("unclosed frontmatter");
        }
        return VaultParseResult {
            frontmatter: Frontmatter::default(),
            body: text.to_string(),
            has_frontmatter: false,
            errors: Vec::new(),
        };
    };

    let first_line = text[..first_nl]
        .trim_end_matches('\r')
        .trim_end_matches([' ', '\t']);
    if first_line != "---" {
        return VaultParseResult {
            frontmatter: Frontmatter::default(),
            body: text.to_string(),
            has_frontmatter: false,
            errors: Vec::new(),
        };
    }

    let fm_start = first_nl + 1;
    let mut pos = fm_start;
    let mut line_count = 0usize;
    let mut fm_end = None;
    let mut body_start = None;

    while pos <= text.len() {
        if pos == text.len() {
            break;
        }
        let rel_nl = text[pos..].find('\n');
        let (line_end, next_pos) = match rel_nl {
            Some(idx) => (pos + idx, pos + idx + 1),
            None => (text.len(), text.len()),
        };
        let line = text[pos..line_end].trim_end_matches('\r');
        if line.trim_end_matches([' ', '\t']) == "---" {
            fm_end = Some(pos);
            body_start = Some(next_pos);
            break;
        }
        line_count += 1;
        if line_count > MAX_FRONTMATTER_LINES || (line_end - fm_start) > MAX_FRONTMATTER_BYTES {
            return fail_closed_result("frontmatter exceeds line or byte limit");
        }
        pos = next_pos;
    }

    let (Some(fm_end), Some(body_start)) = (fm_end, body_start) else {
        return fail_closed_result("unclosed frontmatter");
    };

    let fm_text = &text[fm_start..fm_end];
    let body = text[body_start..].to_string();

    let mut fm = Frontmatter::default();
    let mut errors = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut seen_tags = HashSet::new();
    let mut in_tags_block = false;
    let mut in_unknown_block = false;

    for raw_line in fm_text.lines() {
        let trimmed_all = raw_line.trim();
        if trimmed_all.is_empty() || trimmed_all.starts_with('#') {
            continue;
        }

        let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if is_indented {
            if in_tags_block {
                if let Some(item) = trimmed_all.strip_prefix("- ") {
                    if fm.tags.len() >= MAX_TAGS {
                        errors.push(format!("tag count capped at {MAX_TAGS}"));
                    } else {
                        push_normalized_tag(item, &mut fm.tags, &mut seen_tags, &mut errors);
                    }
                    continue;
                }
                if trimmed_all == "-" {
                    continue;
                }
            }
            if in_unknown_block {
                if trimmed_all.contains(':') {
                    errors.push("nested frontmatter key rejected".into());
                }
                continue;
            }
            errors.push("unexpected indented frontmatter line".into());
            continue;
        }

        if in_tags_block && (trimmed_all.starts_with("- ") || trimmed_all == "-") {
            if let Some(item) = trimmed_all.strip_prefix("- ") {
                if fm.tags.len() >= MAX_TAGS {
                    errors.push(format!("tag count capped at {MAX_TAGS}"));
                } else {
                    push_normalized_tag(item, &mut fm.tags, &mut seen_tags, &mut errors);
                }
            }
            continue;
        }

        in_tags_block = false;
        in_unknown_block = false;

        let Some((raw_key, raw_val)) = raw_line.split_once(':') else {
            errors.push(format!(
                "malformed frontmatter line: {}",
                trimmed_all.chars().take(64).collect::<String>()
            ));
            continue;
        };

        let key = raw_key.trim().to_ascii_lowercase();
        if key.is_empty() || key.contains(char::is_whitespace) {
            errors.push("invalid frontmatter key".into());
            continue;
        }

        if !seen_keys.insert(key.clone()) {
            errors.push(format!("duplicate frontmatter key: {key}"));
            continue;
        }

        if key == "tags" {
            let val_clean = strip_inline_comment(raw_val).trim();
            if val_clean.is_empty() {
                in_tags_block = true;
            } else {
                parse_inline_tags(raw_val, &mut fm.tags, &mut seen_tags, &mut errors);
            }
            continue;
        }

        if is_known_metadata_key(&key) {
            let val_clean = strip_inline_comment(raw_val).trim();
            if val_clean.is_empty() {
                in_unknown_block = true;
            }
            continue;
        }

        match key.as_str() {
            "title" => match parse_yaml_scalar(raw_val) {
                Ok(Some(mut v)) => {
                    if v.len() > MAX_TITLE_LEN {
                        errors.push(format!("title exceeds max length ({MAX_TITLE_LEN} bytes)"));
                        let cut = floor_char_boundary(&v, MAX_TITLE_LEN);
                        v.truncate(cut);
                    }
                    fm.title = Some(v);
                }
                Ok(None) => {}
                Err(e) => errors.push(e),
            },
            "stage" => match parse_yaml_scalar(raw_val) {
                Ok(Some(v)) => fm.stage = Some(v),
                Ok(None) => {}
                Err(e) => errors.push(e),
            },
            "privacy_class" => match parse_yaml_scalar(raw_val) {
                Ok(Some(v)) => {
                    if v.trim().is_empty() {
                        errors.push("privacy_class: empty value".into());
                        fm.privacy_class = Some("Zone2".to_string());
                    } else {
                        fm.privacy_class = Some(v);
                    }
                }
                Ok(None) => {
                    errors.push("privacy_class: missing or null value".into());
                    fm.privacy_class = Some("Zone2".to_string());
                }
                Err(e) => {
                    errors.push(format!("privacy_class: {e}"));
                    fm.privacy_class = Some("Zone2".to_string());
                }
            },
            "trust" => match parse_yaml_scalar(raw_val) {
                Ok(Some(v)) => fm.trust = Some(v),
                Ok(None) => {}
                Err(e) => errors.push(e),
            },
            _ => {
                errors.push(format!("unknown frontmatter key: {key}"));
                if strip_inline_comment(raw_val).trim().is_empty() {
                    in_unknown_block = true;
                }
            }
        }
    }

    VaultParseResult {
        frontmatter: fm,
        body,
        has_frontmatter: true,
        errors,
    }
}

pub fn vault_parse_validate(fm: &Frontmatter) -> Result<(), String> {
    let title = fm
        .title
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "frontmatter: title is required".to_string())?;
    if title.len() > MAX_TITLE_LEN {
        return Err(format!("frontmatter: title exceeds {MAX_TITLE_LEN} bytes"));
    }

    if let Some(ref stage) = fm.stage {
        let s = stage.trim().to_ascii_lowercase();
        if !matches!(
            s.as_str(),
            "raw" | "draft" | "verified" | "canonical" | "superseded"
        ) {
            return Err(format!("frontmatter: invalid stage '{stage}'"));
        }
    }

    if let Some(ref pc) = fm.privacy_class {
        let p = pc.trim().to_ascii_lowercase();
        if !matches!(
            p.as_str(),
            "zone0"
                | "zone1"
                | "zone2"
                | "public"
                | "internal"
                | "private"
                | "secret"
                | "restricted"
        ) {
            return Err(format!("frontmatter: invalid privacy_class '{pc}'"));
        }
    }

    if let Some(ref trust) = fm.trust {
        let t = trust.trim().to_ascii_uppercase();
        if !matches!(t.as_str(), "T" | "U") {
            return Err(format!("frontmatter: invalid trust '{trust}'"));
        }
    }

    if fm.tags.len() > MAX_TAGS {
        return Err(format!("frontmatter: tag count {} exceeds {MAX_TAGS}", fm.tags.len()));
    }
    for tag in &fm.tags {
        if tag.trim().is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(format!("frontmatter: invalid tag '{tag}'"));
        }
    }

    Ok(())
}

pub fn vault_parse_validate_result(res: &VaultParseResult) -> Result<(), String> {
    if !res.errors.is_empty() {
        return Err(format!("frontmatter parse errors: {}", res.errors.join("; ")));
    }
    vault_parse_validate(&res.frontmatter)
}

/// Parse frontmatter and resolve `privacy_class` fail-closed.
/// Any parse error escalates to `"Zone2"`.
pub fn extract_privacy_class_fail_closed(raw: &str) -> String {
    let res = vault_parse_frontmatter(raw);
    if !res.errors.is_empty() {
        return "Zone2".to_string();
    }
    res.frontmatter
        .privacy_class
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Zone0".to_string())
}

#[cfg(test)]
mod vault_parse_tests {
    use super::*;

    #[test]
    fn vault_parse_roundtrip_and_fail_closed() {
        let content = "---\ntitle: Test Note\ntags: a, b\nstage: Raw\n---\nBody text here.";
        let r = vault_parse_frontmatter(content);
        assert!(r.has_frontmatter);
        assert!(r.errors.is_empty());
        assert_eq!(r.frontmatter.title, Some("Test Note".into()));
        assert_eq!(r.frontmatter.tags, vec!["a", "b"]);

        let dup = "---\nprivacy_class: secret\nprivacy_class: public\ntitle: T\n---\nBody";
        assert_eq!(extract_privacy_class_fail_closed(dup), "Zone2");

        let unclosed = "---\ntitle: T\nprivacy_class: secret\nBody without end";
        let r2 = vault_parse_frontmatter(unclosed);
        assert!(!r2.has_frontmatter);
        assert!(r2.body.is_empty());
        assert_eq!(r2.frontmatter.privacy_class, Some("Zone2".into()));

        let nested = "---\nunknown:\n  title: Evil\n---\nBody";
        assert_eq!(extract_privacy_class_fail_closed(nested), "Zone2");
    }
}
