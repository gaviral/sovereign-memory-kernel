//! Canonical frontmatter serialization with lossless round-trip for quoted and multiline values.

use std::collections::BTreeMap;

#[derive(Clone, Debug, serde::Serialize)]
pub struct FrontmatterSerializeResult {
    pub yaml_text: String,
    pub field_count: usize,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct FrontmatterParseResult {
    pub fields: BTreeMap<String, String>,
    pub field_count: usize,
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn needs_quoting(v: &str) -> bool {
    v.contains('"')
        || v.contains('\\')
        || v.contains(':')
        || v.contains('#')
        || v.contains('\r')
        || v.starts_with(' ')
        || v.ends_with(' ')
        || v.starts_with('\t')
        || v.ends_with('\t')
        || v.starts_with('|')
        || v.starts_with('>')
        || v.starts_with('\'')
}

pub fn serialize_frontmatter(fields: &BTreeMap<String, String>) -> FrontmatterSerializeResult {
    let mut yaml_text = String::from("---\n");
    for (k, v) in fields {
        if v.contains('\n') && !v.contains('\r') {
            yaml_text.push_str(k);
            yaml_text.push_str(": |\n");
            for line in v.split('\n') {
                yaml_text.push_str("  ");
                yaml_text.push_str(line);
                yaml_text.push('\n');
            }
        } else if v.contains('\n') || needs_quoting(v) {
            yaml_text.push_str(k);
            yaml_text.push_str(": \"");
            yaml_text.push_str(&escape_quoted(v));
            yaml_text.push_str("\"\n");
        } else {
            yaml_text.push_str(k);
            yaml_text.push_str(": ");
            yaml_text.push_str(v);
            yaml_text.push('\n');
        }
    }
    yaml_text.push_str("---\n");
    FrontmatterSerializeResult {
        field_count: fields.len(),
        yaml_text,
    }
}

pub fn parse_frontmatter(text: &str) -> FrontmatterParseResult {
    let mut fields = BTreeMap::new();
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() || lines[0].trim() != "---" {
        return FrontmatterParseResult {
            fields,
            field_count: 0,
        };
    }
    let mut i = 1;
    while i < lines.len() {
        let line = lines[i];
        if line.trim() == "---" {
            break;
        }
        if let Some(colon_pos) = line.find(':') {
            let key = line[..colon_pos].trim().to_string();
            let after = line[colon_pos + 1..].trim();
            if after == "|" {
                let mut val_lines = Vec::new();
                i += 1;
                while i < lines.len() && lines[i].starts_with("  ") {
                    val_lines.push(&lines[i][2..]);
                    i += 1;
                }
                fields.insert(key, val_lines.join("\n"));
                continue;
            } else if after.starts_with('"') && after.ends_with('"') && after.len() >= 2 {
                let inner = &after[1..after.len() - 1];
                fields.insert(key, unescape_quoted(inner));
            } else {
                fields.insert(key, after.to_string());
            }
        }
        i += 1;
    }
    let count = fields.len();
    FrontmatterParseResult {
        fields,
        field_count: count,
    }
}

#[cfg(test)]
mod vault_serialize_tests {
    use super::*;

    #[test]
    fn round_trip_quoted_multiline_and_escapes() {
        let mut fields = BTreeMap::new();
        fields.insert("title".into(), "Hello World".into());
        fields.insert("desc".into(), "has: colons and \"quotes\"".into());
        fields.insert("body".into(), "line one\nline two".into());
        fields.insert("pipe".into(), "|".into());
        fields.insert("path".into(), "C:\\Users\\alice\\notes".into());
        fields.insert("crlf".into(), "line1\r\nline2\r\n".into());

        let ser = serialize_frontmatter(&fields);
        let parsed = parse_frontmatter(&ser.yaml_text);
        assert_eq!(parsed.fields.get("title").unwrap(), "Hello World");
        assert_eq!(
            parsed.fields.get("desc").unwrap(),
            "has: colons and \"quotes\""
        );
        assert_eq!(parsed.fields.get("body").unwrap(), "line one\nline two");
        assert_eq!(parsed.fields.get("pipe").unwrap(), "|");
        assert_eq!(parsed.fields.get("path").unwrap(), "C:\\Users\\alice\\notes");
        assert_eq!(parsed.fields.get("crlf").unwrap(), "line1\r\nline2\r\n");
    }
}
