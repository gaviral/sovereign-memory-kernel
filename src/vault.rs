//! Canonical Markdown vault storage (depth <= 4, YAML frontmatter, #tags, [[links]]),
//! deterministic atomic note capture, CAS edits, and conflict handling.

use crate::safety::{
    format_unix_iso8601, fullfsync_file, now_iso8601, now_unix_nanos, now_unix_secs,
    parse_iso8601_to_epoch, probe_fullfsync, reject_cloud_sync_path, reject_fenced_path,
    scan_privacy, sha256_hex, write_atomic_fsync,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MAX_ZONE1_DEPTH: usize = 4;
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;
pub const DEFAULT_CAPTURE_MAX_BYTES: usize = 10 * 1024 * 1024;
pub const KERNEL_STATE_SUBDIRS: &[&str] = &["journal", "state", "cache", "locks"];

pub fn kernel_state_dir(root: &Path) -> PathBuf {
    root.join(".kernel")
}

/// Initialize a sovereign memory vault directory safely (rejecting cloud-sync & fenced paths).
pub fn init_vault_layout(root: &Path) -> Result<(), String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    let state = kernel_state_dir(root);
    fs::create_dir_all(&state).map_err(|e| format!("mkdir {}: {e}", state.display()))?;
    for sub in KERNEL_STATE_SUBDIRS {
        fs::create_dir_all(state.join(sub))
            .map_err(|e| format!("mkdir {sub}: {e}"))?;
    }
    fs::create_dir_all(root.join("notes"))
        .map_err(|e| format!("mkdir notes: {e}"))?;
    probe_fullfsync(&state)?;
    Ok(())
}

/// Fail-closed privacy class enum (defaults to `Private` / `Zone2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PrivacyClass {
    Public,
    Internal,
    #[default]
    Private,
}

impl PrivacyClass {
    pub fn as_zone_str(self) -> &'static str {
        match self {
            PrivacyClass::Public => "Zone0",
            PrivacyClass::Internal => "Zone1",
            PrivacyClass::Private => "Zone2",
        }
    }

    /// Strict fail-closed parser: unknown or empty strings resolve to `Private` (`Zone2`).
    pub fn parse_fail_closed(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zone0" | "public" => PrivacyClass::Public,
            "zone1" | "internal" => PrivacyClass::Internal,
            _ => PrivacyClass::Private,
        }
    }

    pub fn is_searchable(self) -> bool {
        matches!(self, PrivacyClass::Public | PrivacyClass::Internal)
    }
}

pub fn normalize_stdin_bytes(buf: &[u8]) -> Result<String, String> {
    if buf.len() > MAX_STDIN_BYTES {
        return Err(format!(
            "stdin too large: {} > {} bytes",
            buf.len(),
            MAX_STDIN_BYTES
        ));
    }
    let text = std::str::from_utf8(buf).map_err(|e| format!("stdin not UTF-8: {e}"))?;
    Ok(text.replace("\r\n", "\n"))
}

pub fn validate_why_basis(why: &str) -> Result<(), String> {
    if why.trim().is_empty() {
        return Err("capture_requires_why_basis: empty or whitespace-only why/basis rejected".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum DurabilityMode {
    Immediate,
    Group,
}

impl DurabilityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DurabilityMode::Immediate => "immediate",
            DurabilityMode::Group => "group",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "immediate" => Ok(DurabilityMode::Immediate),
            "group" => Ok(DurabilityMode::Group),
            other => Err(format!("invalid durability mode: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Raw,
    Draft,
    Verified,
    Canonical,
    Superseded,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Raw => "raw",
            Stage::Draft => "draft",
            Stage::Verified => "verified",
            Stage::Canonical => "canonical",
            Stage::Superseded => "superseded",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "raw" => Ok(Stage::Raw),
            "draft" => Ok(Stage::Draft),
            "verified" => Ok(Stage::Verified),
            "canonical" => Ok(Stage::Canonical),
            "superseded" => Ok(Stage::Superseded),
            other => Err(format!("invalid stage: {other}")),
        }
    }
    pub fn marker(self) -> &'static str {
        match self {
            Stage::Raw => "[RAW]",
            Stage::Canonical => "[CANONICAL]",
            _ => "",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    T,
    U,
}

impl Trust {
    pub fn as_str(self) -> &'static str {
        match self {
            Trust::T => "T",
            Trust::U => "U",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "T" => Ok(Trust::T),
            "U" => Ok(Trust::U),
            other => Err(format!("invalid trust: {other}")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedDoc {
    pub doc_id: String,
    pub title: String,
    pub stage: Stage,
    pub created: String,
    pub created_epoch: i64,
    pub trust: Trust,
    pub privacy_class: String,
    pub tags: Vec<String>,
    pub links: Vec<(String, String)>,
    pub body_text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CaptureResult {
    pub doc_id: String,
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub tags_stripped: usize,
    pub duplicate: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct CaptureDryRunResult {
    pub doc_id: String,
    pub content_sha256: String,
    pub rel_path: String,
    pub abs_path: String,
    pub duplicate: bool,
}

/// Validates a relative Zone 1 topic directory path (`1 <= depth <= 4`).
pub fn validate_topic_path(topic: &str) -> Result<Vec<String>, String> {
    let raw: Vec<&str> = topic
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if raw.is_empty() || raw.len() > MAX_ZONE1_DEPTH {
        return Err(format!(
            "topic depth must be 1..={MAX_ZONE1_DEPTH}, got {} for {topic:?}",
            raw.len()
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for seg in raw {
        if seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(format!("invalid topic segment: {seg:?}"));
        }
        let clean = slugify(seg, 48);
        if clean.is_empty() {
            return Err(format!("empty topic segment: {seg:?}"));
        }
        out.push(clean);
    }
    Ok(out)
}

pub fn slugify(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    let mut prev_sep = false;
    for ch in s.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if matches!(ch, '_' | '-' | ' ' | '.') && !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') || out.ends_with('-') {
        out.pop();
    }
    out
}

pub fn solo_speaker_guard(body: &str) -> Result<(), String> {
    let blocked = [
        "speaker ",
        "speaker\t",
        "participant ",
        "participant\t",
        "interviewer:",
        "interviewer]:",
        "interviewee:",
        "interviewee]:",
        "host:",
        "host]:",
        "guest:",
        "guest]:",
    ];
    let owner = ["me:", "me]:", "self:", "self]:", "owner:", "owner]:"];
    let mut found_blocked = Vec::new();
    let mut owner_labels = HashSet::new();
    for line in body.lines() {
        let t = line.trim_start().trim_start_matches('[').to_lowercase();
        for &b in &blocked {
            if t.starts_with(b) {
                found_blocked.push(line.trim().to_string());
                break;
            }
        }
        for &o in &owner {
            if t.starts_with(o) {
                owner_labels.insert(o.split(':').next().unwrap_or("").to_string());
            }
        }
    }
    if !found_blocked.is_empty() {
        return Err(format!(
            "solo_capture_violation: non-owner speaker labels found: {}",
            found_blocked.join("; ")
        ));
    }
    if owner_labels.len() > 1 {
        return Err("solo_capture_violation: multiple distinct speaker labels detected".into());
    }
    Ok(())
}

pub fn capture_note(
    root: &Path,
    topic: &str,
    title: &str,
    body: &str,
    stage: Stage,
    trust: Trust,
) -> Result<CaptureResult, String> {
    capture_note_with_tags(root, topic, title, body, stage, trust, &[])
}

pub fn capture_note_with_tags(
    root: &Path,
    topic: &str,
    title: &str,
    body: &str,
    stage: Stage,
    trust: Trust,
    extra_tags: &[String],
) -> Result<CaptureResult, String> {
    capture_note_with_options(root, topic, title, body, stage, trust, extra_tags, None)
}

#[allow(clippy::too_many_arguments)]
pub fn capture_note_with_options(
    root: &Path,
    topic: &str,
    title: &str,
    body: &str,
    stage: Stage,
    trust: Trust,
    extra_tags: &[String],
    privacy_class: Option<PrivacyClass>,
) -> Result<CaptureResult, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    solo_speaker_guard(body)?;
    let segments = validate_topic_path(topic)?;
    let (st, sb) = (scan_privacy(title), scan_privacy(body));
    if st.hard_blocked || sb.hard_blocked {
        let mut reasons = st.block_reasons;
        reasons.extend(sb.block_reasons);
        reasons.sort();
        reasons.dedup();
        return Err(format!("privacy_hard_block: {}", reasons.join(", ")));
    }
    let clean_title = st.cleaned_text.trim().to_string();
    if clean_title.is_empty() {
        return Err("title cannot be empty".into());
    }
    let content_sha =
        sha256_hex(format!("{topic}\n{clean_title}\n{}", sb.cleaned_text).as_bytes());
    let topic_dir = root.join(segments.join("/"));
    if topic_dir.is_dir() {
        for entry in walk_md_files(&topic_dir).unwrap_or_default() {
            if let Ok(raw) = fs::read_to_string(&entry) {
                let parsed = parse_markdown_doc(&entry.to_string_lossy(), &raw, 0);
                let existing_sha = sha256_hex(
                    format!(
                        "{topic}\n{}\n{}",
                        scan_privacy(&parsed.title).cleaned_text.trim(),
                        scan_privacy(&parsed.body_text).cleaned_text
                    )
                    .as_bytes(),
                );
                if existing_sha == content_sha {
                    let rel = entry
                        .strip_prefix(root)
                        .unwrap_or(&entry)
                        .to_string_lossy()
                        .to_string();
                    return Ok(CaptureResult {
                        doc_id: parsed.doc_id,
                        rel_path: rel,
                        abs_path: entry,
                        tags_stripped: 0,
                        duplicate: true,
                    });
                }
            }
        }
    }
    let created = now_iso8601();
    let ts = now_unix_secs();
    let short_hash = &sha256_hex(
        format!("{topic}\n{clean_title}\n{}\n{ts}", sb.cleaned_text).as_bytes(),
    )[..8];
    let doc_id = format!("note_{ts}_{short_hash}");
    let slug = slugify(&clean_title, 48);
    let fname = if slug.is_empty() {
        doc_id.clone()
    } else {
        format!("{slug}_{short_hash}")
    };
    let rel_path = format!("{}/{fname}.md", segments.join("/"));
    let abs_path = root.join(&rel_path);
    for t in extra_tags {
        if t.trim().is_empty() {
            return Err("empty tag value rejected".into());
        }
    }
    let (mut tags, links) = extract_inline_tags_and_links(&sb.cleaned_text);
    for t in extra_tags {
        let v = t.trim().to_string();
        if !tags.contains(&v) {
            tags.push(v);
        }
    }
    tags.sort();
    tags.dedup();
    let pc_str = privacy_class.map(|p| p.as_zone_str());
    let rendered = render_markdown_with_privacy(
        &doc_id,
        &clean_title,
        stage,
        &created,
        trust,
        &tags,
        &links,
        &sb.cleaned_text,
        pc_str,
    );
    write_atomic_fsync(&abs_path, rendered.as_bytes())?;
    Ok(CaptureResult {
        doc_id,
        rel_path,
        abs_path,
        tags_stripped: st.unicode_tags_stripped + sb.unicode_tags_stripped,
        duplicate: false,
    })
}

pub fn capture_dry_run(
    root: &Path,
    topic: &str,
    title: &str,
    body: &str,
    _stage: Stage,
    _trust: Trust,
) -> Result<CaptureDryRunResult, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    solo_speaker_guard(body)?;
    let segments = validate_topic_path(topic)?;
    let (st, sb) = (scan_privacy(title), scan_privacy(body));
    if st.hard_blocked || sb.hard_blocked {
        let mut reasons = st.block_reasons;
        reasons.extend(sb.block_reasons);
        reasons.sort();
        reasons.dedup();
        return Err(format!("privacy_hard_block: {}", reasons.join(", ")));
    }
    let clean_title = st.cleaned_text.trim().to_string();
    if clean_title.is_empty() {
        return Err("title cannot be empty".into());
    }
    let content_sha =
        sha256_hex(format!("{topic}\n{clean_title}\n{}", sb.cleaned_text).as_bytes());
    let ts = now_unix_secs();
    let short_hash = &sha256_hex(
        format!("{topic}\n{clean_title}\n{}\n{ts}", sb.cleaned_text).as_bytes(),
    )[..8];
    let doc_id = format!("note_{ts}_{short_hash}");
    let slug = slugify(&clean_title, 48);
    let fname = if slug.is_empty() {
        doc_id.clone()
    } else {
        format!("{slug}_{short_hash}")
    };
    let rel_path = format!("{}/{fname}.md", segments.join("/"));
    let abs_path = root.join(&rel_path);
    Ok(CaptureDryRunResult {
        doc_id,
        content_sha256: content_sha,
        rel_path,
        abs_path: abs_path.to_string_lossy().to_string(),
        duplicate: false,
    })
}

pub fn capture_batch(
    root: &Path,
    items: &[(&str, &str, &str, Stage, Trust)],
    mode: DurabilityMode,
) -> Result<Vec<CaptureResult>, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    if items.is_empty() {
        return Ok(Vec::new());
    }
    match mode {
        DurabilityMode::Immediate => items
            .iter()
            .map(|(topic, title, body, stage, trust)| {
                capture_note(root, topic, title, body, *stage, *trust)
            })
            .collect(),
        DurabilityMode::Group => capture_batch_group(root, items),
    }
}

fn capture_batch_group(
    root: &Path,
    items: &[(&str, &str, &str, Stage, Trust)],
) -> Result<Vec<CaptureResult>, String> {
    struct PreparedItem {
        parent: PathBuf,
        abs_path: PathBuf,
        rendered: String,
        result: CaptureResult,
    }
    let mut prepared = Vec::with_capacity(items.len());
    for (topic, title, body, stage, trust) in items {
        solo_speaker_guard(body)?;
        let segments = validate_topic_path(topic)?;
        let (st, sb) = (scan_privacy(title), scan_privacy(body));
        if st.hard_blocked || sb.hard_blocked {
            let mut reasons = st.block_reasons;
            reasons.extend(sb.block_reasons);
            reasons.sort();
            reasons.dedup();
            return Err(format!("privacy_hard_block: {}", reasons.join(", ")));
        }
        let clean_title = st.cleaned_text.trim().to_string();
        if clean_title.is_empty() {
            return Err("title cannot be empty".into());
        }
        let created = now_iso8601();
        let ts = now_unix_secs();
        let short_hash = &sha256_hex(
            format!("{topic}\n{clean_title}\n{}\n{ts}", sb.cleaned_text).as_bytes(),
        )[..8];
        let doc_id = format!("note_{ts}_{short_hash}");
        let slug = slugify(&clean_title, 48);
        let fname = if slug.is_empty() {
            doc_id.clone()
        } else {
            format!("{slug}_{short_hash}")
        };
        let rel_path = format!("{}/{fname}.md", segments.join("/"));
        let abs_path = root.join(&rel_path);
        let parent = abs_path
            .parent()
            .ok_or_else(|| format!("missing parent for {}", abs_path.display()))?
            .to_path_buf();
        let (tags, links) = extract_inline_tags_and_links(&sb.cleaned_text);
        let rendered = render_markdown(
            &doc_id,
            &clean_title,
            *stage,
            &created,
            *trust,
            &tags,
            &links,
            &sb.cleaned_text,
        );
        prepared.push(PreparedItem {
            parent,
            abs_path: abs_path.clone(),
            rendered,
            result: CaptureResult {
                doc_id,
                rel_path,
                abs_path,
                tags_stripped: st.unicode_tags_stripped + sb.unicode_tags_stripped,
                duplicate: false,
            },
        });
    }
    let mut results = Vec::with_capacity(prepared.len());
    let mut parent_dirs: HashSet<PathBuf> = HashSet::new();
    let mut pending: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(prepared.len());
    for item in prepared {
        if let Err(e) = fs::create_dir_all(&item.parent) {
            for (tmp, _) in &pending {
                let _ = fs::remove_file(tmp);
            }
            return Err(format!("create_dir_all {} failed: {e}", item.parent.display()));
        }
        let tmp = match write_temp_no_fsync(&item.abs_path, item.rendered.as_bytes()) {
            Ok(t) => t,
            Err(e) => {
                for (prev, _) in &pending {
                    let _ = fs::remove_file(prev);
                }
                return Err(e);
            }
        };
        pending.push((tmp, item.abs_path));
        parent_dirs.insert(item.parent);
        results.push(item.result);
    }
    for (idx, (tmp, target)) in pending.iter().enumerate() {
        if let Err(e) = fs::rename(tmp, target) {
            for (rem, _) in &pending[idx..] {
                let _ = fs::remove_file(rem);
            }
            return Err(format!(
                "rename {} -> {} failed: {e}",
                tmp.display(),
                target.display()
            ));
        }
    }
    for dir in &parent_dirs {
        let f = fs::OpenOptions::new()
            .read(true)
            .open(dir)
            .map_err(|e| format!("open dir {} for fsync: {e}", dir.display()))?;
        fullfsync_file(&f)?;
    }
    Ok(results)
}

fn write_temp_no_fsync(target: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("missing parent for {}", target.display()))?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(
        ".{fname}.tmp.{}.{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("open temp {} failed: {e}", tmp.display()))?;
    if let Err(e) = f.write_all(bytes) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {} failed: {e}", tmp.display()));
    }
    drop(f);
    Ok(tmp)
}

#[allow(clippy::too_many_arguments)]
pub fn render_markdown(
    doc_id: &str,
    title: &str,
    stage: Stage,
    created: &str,
    trust: Trust,
    tags: &[String],
    links: &[(String, String)],
    body: &str,
) -> String {
    render_markdown_with_privacy(doc_id, title, stage, created, trust, tags, links, body, None)
}

#[allow(clippy::too_many_arguments)]
pub fn render_markdown_with_privacy(
    doc_id: &str,
    title: &str,
    stage: Stage,
    created: &str,
    trust: Trust,
    tags: &[String],
    links: &[(String, String)],
    body: &str,
    privacy_class: Option<&str>,
) -> String {
    let title_j = serde_json::to_string(title).unwrap_or_else(|_| "\"Untitled\"".into());
    let tags_j: Vec<String> = tags
        .iter()
        .map(|t| {
            serde_json::to_string(&if t.starts_with('#') {
                t.clone()
            } else {
                format!("#{t}")
            })
            .unwrap_or_default()
        })
        .collect();
    let links_j: Vec<String> = links
        .iter()
        .map(|(r, d)| {
            serde_json::to_string(&if r == "references" {
                d.clone()
            } else {
                format!("{r}:{d}")
            })
            .unwrap_or_default()
        })
        .collect();
    let pc_line = match privacy_class {
        Some(pc) => format!("privacy_class: {pc}\n"),
        None => String::new(),
    };
    format!(
        "---\nid: {doc_id}\ntitle: {title_j}\nstage: {}\ncreated: {created}\ntrust: {}\n{pc_line}tags: [{}]\nlinks: [{}]\n---\n\n{}\n",
        stage.as_str(),
        trust.as_str(),
        tags_j.join(", "),
        links_j.join(", "),
        body.trim_end()
    )
}

pub fn parse_markdown_doc(rel_path: &str, raw_text: &str, fallback_mtime: i64) -> ParsedDoc {
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    let (fm_block, body) = split_frontmatter(text);
    let (mut id, mut title, mut stage, mut created, mut trust) =
        (None, None, Stage::Raw, None, Trust::T);
    let mut privacy_class = crate::vault_parse::extract_privacy_class_fail_closed(text);
    let (mut tags_set, mut links_set) = (BTreeSet::new(), BTreeSet::new());

    if let Some(fm) = fm_block {
        let mut list_mode: Option<&str> = None;
        for line in fm.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some(item) = t.strip_prefix("- ") {
                let val = unquote_yaml(item);
                match list_mode {
                    Some("tags") => {
                        let n = normalize_tag(&val);
                        if !n.is_empty() {
                            tags_set.insert(n);
                        }
                    }
                    Some("links") => {
                        if let Some(p) = parse_link_spec(&val) {
                            links_set.insert(p);
                        }
                    }
                    _ => {}
                }
                continue;
            }
            list_mode = None;
            let Some((k, v)) = t.split_once(':') else {
                continue;
            };
            let (key, val) = (k.trim().to_ascii_lowercase(), v.trim());
            match key.as_str() {
                "id" => id = Some(unquote_yaml(val)),
                "title" => title = Some(unquote_yaml(val)),
                "stage" => {
                    if let Ok(st) = Stage::parse(&unquote_yaml(val)) {
                        stage = st;
                    }
                }
                "created" => created = Some(unquote_yaml(val)),
                "trust" => {
                    if let Ok(tr) = Trust::parse(&unquote_yaml(val)) {
                        trust = tr;
                    }
                }
                "privacy_class" => {
                    let u = unquote_yaml(val);
                    if !u.trim().is_empty() {
                        privacy_class = u;
                    }
                }
                "tags" => {
                    if val.is_empty() {
                        list_mode = Some("tags");
                    } else {
                        for x in parse_yaml_inline_list(val) {
                            let n = normalize_tag(&x);
                            if !n.is_empty() {
                                tags_set.insert(n);
                            }
                        }
                    }
                }
                "links" => {
                    if val.is_empty() {
                        list_mode = Some("links");
                    } else {
                        for x in parse_yaml_inline_list(val) {
                            if let Some(p) = parse_link_spec(&x) {
                                links_set.insert(p);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let (itags, ilinks) = extract_inline_tags_and_links(body);
    tags_set.extend(itags);
    links_set.extend(ilinks);
    let doc_id = id
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("doc_{}", &sha256_hex(rel_path.as_bytes())[..16]));
    let doc_title = title
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| first_heading_or_stem(body, rel_path));
    let created_str = created.unwrap_or_else(|| format_unix_iso8601(fallback_mtime));
    let created_epoch = parse_iso8601_to_epoch(&created_str).unwrap_or(fallback_mtime);
    ParsedDoc {
        doc_id,
        title: doc_title,
        stage,
        created: created_str,
        created_epoch,
        trust,
        privacy_class,
        tags: tags_set.into_iter().collect(),
        links: links_set.into_iter().collect(),
        body_text: body.trim().to_string(),
    }
}

fn split_frontmatter(text: &str) -> (Option<&str>, &str) {
    let Some(rest) = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))
    else {
        return (None, text);
    };
    if let Some(idx) = rest.find("\n---") {
        let body = rest[idx + 4..]
            .strip_prefix('\r')
            .unwrap_or(&rest[idx + 4..]);
        return (Some(&rest[..idx]), body.strip_prefix('\n').unwrap_or(body));
    }
    (None, text)
}

fn unquote_yaml(s: &str) -> String {
    let t = s.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        return serde_json::from_str::<String>(t)
            .unwrap_or_else(|_| t[1..t.len() - 1].to_string());
    }
    if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        return t[1..t.len() - 1].replace("''", "'");
    }
    t.to_string()
}

fn parse_yaml_inline_list(val: &str) -> Vec<String> {
    let t = val.trim();
    if t.starts_with('[') && t.ends_with(']') {
        return serde_json::from_str::<Vec<String>>(t).unwrap_or_else(|_| {
            t[1..t.len() - 1]
                .split(',')
                .map(unquote_yaml)
                .filter(|x| !x.is_empty())
                .collect()
        });
    }
    vec![unquote_yaml(t)]
}

fn normalize_tag(raw: &str) -> String {
    raw.trim().trim_start_matches('#').to_ascii_lowercase()
}

fn parse_link_spec(raw: &str) -> Option<(String, String)> {
    let clean = raw
        .trim()
        .trim_start_matches("[[")
        .trim_end_matches("]]")
        .trim();
    if clean.is_empty() {
        return None;
    }
    if let Some((r, d)) = clean.split_once(':') {
        let (rl, dt) = (r.trim().to_ascii_lowercase(), d.trim());
        if !rl.is_empty() && !dt.is_empty() {
            return Some((rl, dt.to_string()));
        }
    }
    Some(("references".to_string(), clean.to_string()))
}

pub fn extract_inline_tags_and_links(text: &str) -> (Vec<String>, Vec<(String, String)>) {
    let (mut tags, mut links, b) = (BTreeSet::new(), BTreeSet::new(), text.as_bytes());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'#'
            && (i == 0
                || b[i - 1].is_ascii_whitespace()
                || matches!(b[i - 1], b'(' | b'[' | b',' | b';'))
            && i + 1 < b.len()
            && b[i + 1].is_ascii_alphabetic()
        {
            let mut end = i + 1;
            while end < b.len()
                && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'_' | b'-' | b'.'))
            {
                end += 1;
            }
            let tag = text[i + 1..end].trim_end_matches('.').to_ascii_lowercase();
            if tag.len() >= 2 {
                tags.insert(tag);
            }
            i = end;
        } else if i + 1 < b.len() && b[i] == b'[' && b[i + 1] == b'[' {
            if let Some(rel) = text[i + 2..].find("]]") {
                let inner = &text[i + 2..i + 2 + rel];
                if !inner.contains('\n') {
                    if let Some(p) = parse_link_spec(inner) {
                        links.insert(p);
                    }
                }
                i += rel + 4;
            } else {
                i += 2;
            }
        } else {
            i += 1;
        }
    }
    (tags.into_iter().collect(), links.into_iter().collect())
}

fn first_heading_or_stem(body: &str, rel_path: &str) -> String {
    body.lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("# ")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| {
            Path::new(rel_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("untitled")
                .to_string()
        })
}

pub(crate) fn walk_md_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    walk_md_recurse(root, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_md_recurse(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {} failed: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if path.is_symlink() {
            continue;
        }
        if path.is_dir() {
            walk_md_recurse(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("md") {
            out.push(path);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportResult {
    pub doc_id: String,
    pub abs_path: PathBuf,
    pub conflict: bool,
}

/// Import a Markdown file with optimistic CAS (`expected_sha`) and conflict file emission.
pub fn import_note(root: &Path, file: &Path, expected_sha: &str) -> Result<ImportResult, String> {
    reject_cloud_sync_path(root)?;
    reject_cloud_sync_path(file)?;
    reject_fenced_path(root)?;
    crate::safety::reject_dataless(file)?;
    let raw = fs::read_to_string(file).map_err(|e| format!("read {} failed: {e}", file.display()))?;
    let scan = scan_privacy(&raw);
    if scan.hard_blocked {
        return Err(format!("privacy_hard_block: {}", scan.block_reasons.join(", ")));
    }
    let rel = file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("missing filename")?;
    let parsed = parse_markdown_doc(rel, &scan.cleaned_text, now_unix_secs());
    let stem = Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("import");
    let target = root.join(format!("{}.md", slugify(stem, 64)));
    if target.exists() {
        let existing = fs::read(&target).map_err(|e| format!("read target failed: {e}"))?;
        let actual_sha = sha256_hex(&existing);
        if actual_sha != expected_sha {
            let conflict_path = root.join(format!("{}.conflict.md", slugify(stem, 64)));
            write_atomic_fsync(&conflict_path, scan.cleaned_text.as_bytes())?;
            return Err(format!(
                "cas_mismatch: expected {expected_sha}, found {actual_sha}; conflict written to {}",
                conflict_path.display()
            ));
        }
    } else if expected_sha != "new" && !expected_sha.is_empty() {
        return Err(format!(
            "cas_mismatch: target does not exist but expected_sha={expected_sha}"
        ));
    }
    write_atomic_fsync(&target, scan.cleaned_text.as_bytes())?;
    Ok(ImportResult {
        doc_id: parsed.doc_id,
        abs_path: target,
        conflict: false,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct PromoteResult {
    pub doc_id: String,
    pub rel_path: String,
    pub old_stage: String,
    pub new_stage: String,
}

pub fn promote_note(root: &Path, doc_id: &str) -> Result<PromoteResult, String> {
    reject_fenced_path(root)?;
    reject_cloud_sync_path(root)?;
    let files = walk_md_files(root)?;
    let (mut found_path, mut found_raw): (Option<PathBuf>, Option<String>) = (None, None);
    for f in &files {
        crate::safety::reject_dataless(f)?;
        let raw = fs::read_to_string(f).map_err(|e| e.to_string())?;
        let rel = f
            .strip_prefix(root)
            .unwrap_or(f)
            .to_string_lossy()
            .to_string();
        let p = parse_markdown_doc(&rel, &raw, 0);
        if p.doc_id == doc_id {
            found_path = Some(f.clone());
            found_raw = Some(raw);
            break;
        }
    }
    let (fp, raw) = match (found_path, found_raw) {
        (Some(p), Some(r)) => (p, r),
        _ => return Err(format!("doc_id not found: {doc_id}")),
    };
    let rel = fp
        .strip_prefix(root)
        .unwrap_or(&fp)
        .to_string_lossy()
        .to_string();
    let parsed = parse_markdown_doc(&rel, &raw, 0);
    if parsed.stage != Stage::Raw {
        return Err(format!(
            "only raw notes can be promoted, found: {}",
            parsed.stage.as_str()
        ));
    }
    let scan = scan_privacy(&parsed.body_text);
    if scan.hard_blocked {
        return Err(format!(
            "privacy fence blocks promotion: {:?}",
            scan.block_reasons
        ));
    }
    let body_sha = sha256_hex(parsed.body_text.trim().as_bytes());
    for f2 in &files {
        if *f2 == fp {
            continue;
        }
        let r2 = fs::read_to_string(f2).unwrap_or_default();
        let rel2 = f2
            .strip_prefix(root)
            .unwrap_or(f2)
            .to_string_lossy()
            .to_string();
        let p2 = parse_markdown_doc(&rel2, &r2, 0);
        if p2.stage == Stage::Canonical && sha256_hex(p2.body_text.trim().as_bytes()) == body_sha {
            return Err(format!("duplicate of canonical doc: {}", p2.doc_id));
        }
    }
    let promoted = render_markdown(
        &parsed.doc_id,
        &parsed.title,
        Stage::Canonical,
        &parsed.created,
        parsed.trust,
        &parsed.tags,
        &parsed.links,
        &parsed.body_text,
    );
    write_atomic_fsync(&fp, promoted.as_bytes())?;
    Ok(PromoteResult {
        doc_id: parsed.doc_id,
        rel_path: rel,
        old_stage: "raw".into(),
        new_stage: "canonical".into(),
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct CasEditResult {
    pub doc_id: String,
    pub rel_path: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub bytes_written: usize,
}

fn yaml_frontmatter_end_offset(raw: &str) -> usize {
    let bom_len = if raw.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let s = &raw[bom_len..];
    let open_len = if s.starts_with("---\r\n") {
        5
    } else if s.starts_with("---\n") {
        4
    } else {
        return bom_len;
    };
    let rest = &s[open_len..];
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        offset += line.len();
        if line.trim_end_matches(&['\r', '\n'][..]) == "---" {
            return bom_len + open_len + offset;
        }
    }
    bom_len
}

struct FlockGuard {
    file: fs::File,
}

impl FlockGuard {
    fn lock_exclusive(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir lock dir {}: {e}", parent.display()))?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
            .map_err(|e| format!("open lock {}: {e}", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            loop {
                let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("flock {}: {err}", lock_path.display()));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

fn resolve_doc_path_for_id(root: &Path, doc_id: &str) -> Result<(PathBuf, String), String> {
    for f in walk_md_files(root)? {
        let raw = fs::read_to_string(&f).map_err(|e| e.to_string())?;
        let rel = f
            .strip_prefix(root)
            .unwrap_or(&f)
            .to_string_lossy()
            .to_string();
        let p = parse_markdown_doc(&rel, &raw, 0);
        if p.doc_id == doc_id {
            return Ok((f, rel));
        }
    }
    Err(format!("doc_id not found: {doc_id}"))
}

pub fn cas_edit(
    root: &Path,
    doc_id: &str,
    new_body: &str,
    expect_sha: Option<&str>,
) -> Result<CasEditResult, String> {
    reject_cloud_sync_path(root)?;
    reject_fenced_path(root)?;
    let Some(es) = expect_sha.filter(|s| !s.trim().is_empty()) else {
        return Err("CAS_SHA_REQUIRED: expect_sha is required for cas_edit".into());
    };
    let scan = scan_privacy(new_body);
    if scan.hard_blocked {
        return Err(format!("privacy_hard_block: {}", scan.block_reasons.join(", ")));
    }
    let (target_path, rel) = resolve_doc_path_for_id(root, doc_id)?;
    let lock_path = kernel_state_dir(root)
        .join("locks")
        .join(format!("cas_{}.lock", sha256_hex(rel.as_bytes())));
    let _guard = FlockGuard::lock_exclusive(&lock_path)?;
    crate::safety::reject_dataless(&target_path)?;
    let raw = fs::read_to_string(&target_path).map_err(|e| e.to_string())?;
    let p = parse_markdown_doc(&rel, &raw, 0);
    if p.doc_id != doc_id {
        return Err(format!(
            "doc_id changed under lock: expected {doc_id}, got {}",
            p.doc_id
        ));
    }
    let old_sha = sha256_hex(raw.as_bytes());
    if es != old_sha {
        return Err(format!("CAS_CONFLICT expected={es} disk={old_sha}"));
    }
    let body_offset = yaml_frontmatter_end_offset(&raw);
    let prefix = &raw[..body_offset];
    let sep = if !prefix.is_empty() && !prefix.ends_with('\n') {
        "\n"
    } else {
        ""
    };
    let clean_new = scan.cleaned_text.trim_end_matches(&['\r', '\n'][..]);
    let new_raw = if clean_new.is_empty() {
        format!("{prefix}{sep}")
    } else {
        format!("{prefix}{sep}{clean_new}\n")
    };
    let new_sha = sha256_hex(new_raw.as_bytes());
    let len = new_raw.len();
    write_atomic_fsync(&target_path, new_raw.as_bytes())?;
    Ok(CasEditResult {
        doc_id: doc_id.into(),
        rel_path: rel,
        old_sha256: old_sha,
        new_sha256: new_sha,
        bytes_written: len,
    })
}

pub fn capture_check_size(body_len: usize, max_bytes: usize) -> Result<(), String> {
    if body_len > max_bytes {
        return Err(format!(
            "capture rejected: {} bytes exceeds limit {}",
            body_len, max_bytes
        ));
    }
    Ok(())
}

pub fn symlink_fence_check(path: &Path, vault_root: &Path) -> Result<(), String> {
    let canonical_root = vault_root
        .canonicalize()
        .map_err(|e| format!("cannot resolve vault root: {e}"))?;
    let canonical_path = path
        .canonicalize()
        .map_err(|e| format!("cannot resolve path: {e}"))?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(format!(
            "path escapes vault root: {}",
            canonical_path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod vault_tests {
    use super::*;

    #[test]
    fn privacy_class_defaults_fail_closed() {
        assert_eq!(PrivacyClass::default(), PrivacyClass::Private);
        assert_eq!(PrivacyClass::parse_fail_closed(""), PrivacyClass::Private);
        assert_eq!(
            PrivacyClass::parse_fail_closed("unknown"),
            PrivacyClass::Private
        );
        assert_eq!(PrivacyClass::parse_fail_closed("Zone0"), PrivacyClass::Public);
        assert_eq!(
            PrivacyClass::parse_fail_closed("zone1"),
            PrivacyClass::Internal
        );
    }

    #[test]
    fn capture_cas_edit_and_promote_roundtrip() {
        let dir = std::env::temp_dir().join(format!("smk_vault_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        init_vault_layout(&dir).unwrap();

        let cap = capture_note(
            &dir,
            "notes/architecture",
            "Local Kernel Spec",
            "Durable #rust storage with [[doc_ref]] links.",
            Stage::Raw,
            Trust::T,
        )
        .unwrap();
        assert!(!cap.duplicate);
        assert!(cap.abs_path.exists());

        let old_sha = sha256_hex(&fs::read(&cap.abs_path).unwrap());
        let cas = cas_edit(&dir, &cap.doc_id, "Updated #rust body.", Some(&old_sha)).unwrap();
        assert_ne!(cas.old_sha256, cas.new_sha256);

        assert!(cas_edit(&dir, &cap.doc_id, "Stale", Some(&old_sha)).is_err());

        let prom = promote_note(&dir, &cap.doc_id).unwrap();
        assert_eq!(prom.new_stage, "canonical");
        let _ = fs::remove_dir_all(&dir);
    }
}
