//! Embedding generation (loopback Ollama + deterministic hash fallback) and int8 quantization.

use crate::safety::verify_ollama_local;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub const DEFAULT_EMBED_DIM: usize = 768;
pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
pub const DEFAULT_OLLAMA_MODEL: &str = "nomic-embed-text:latest";
pub const DEFAULT_CHUNK_TOKENS: usize = 256;
pub const INT8_COMPACTION_TOMBSTONE_THRESHOLD: f32 = 0.20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EmbedFingerprint {
    pub model: String,
    pub dim: usize,
}

impl EmbedFingerprint {
    pub fn new(model: &str, dim: usize) -> Self {
        Self {
            model: model.to_string(),
            dim,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbedMode {
    Ollama,
    Hash,
}

impl EmbedMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ollama" => Ok(EmbedMode::Ollama),
            "hash" => Ok(EmbedMode::Hash),
            other => Err(format!("invalid embed-mode: {other}")),
        }
    }
}

#[derive(Deserialize)]
struct OllamaEmbedResp {
    embeddings: Vec<Vec<f32>>,
}

pub fn validate_embed_dimension(vec: &[i8], expected_dim: usize) -> Result<(), String> {
    if vec.len() != expected_dim {
        return Err(format!(
            "embed dimension mismatch: expected {expected_dim}, actual {}",
            vec.len()
        ));
    }
    Ok(())
}

pub type QuantizedBatch = (usize, Vec<(Vec<i8>, f32)>);
pub type QuantizedF32Batch = (usize, Vec<(Vec<i8>, f32, Vec<f32>)>);

pub fn embed_texts(
    texts: &[&str],
    mode: EmbedMode,
    model: &str,
    hash_dim: usize,
) -> Result<QuantizedBatch, String> {
    if texts.is_empty() {
        return Ok((hash_dim, Vec::new()));
    }
    let floats: Vec<Vec<f32>> = match mode {
        EmbedMode::Hash => texts.iter().map(|t| hash_embed_f32(t, hash_dim)).collect(),
        EmbedMode::Ollama => ollama_embed_all(DEFAULT_OLLAMA_URL, model, texts)?,
    };
    let dim = floats.first().map(|v| v.len()).unwrap_or(hash_dim);
    if dim == 0 {
        return Err("embedding model returned 0-dim vector".into());
    }
    Ok((dim, floats.into_iter().map(|v| quantize_f32_to_i8(&v)).collect()))
}

pub fn embed_texts_with_f32(
    texts: &[&str],
    mode: EmbedMode,
    model: &str,
    hash_dim: usize,
) -> Result<QuantizedF32Batch, String> {
    if texts.is_empty() {
        return Ok((hash_dim, Vec::new()));
    }
    let floats: Vec<Vec<f32>> = match mode {
        EmbedMode::Hash => texts.iter().map(|t| hash_embed_f32(t, hash_dim)).collect(),
        EmbedMode::Ollama => ollama_embed_all(DEFAULT_OLLAMA_URL, model, texts)?,
    };
    let dim = floats.first().map(|v| v.len()).unwrap_or(hash_dim);
    if dim == 0 {
        return Err("embedding model returned 0-dim vector".into());
    }
    Ok((
        dim,
        floats
            .into_iter()
            .map(|v| {
                let (qi8, scale) = quantize_f32_to_i8(&v);
                (qi8, scale, v)
            })
            .collect(),
    ))
}

pub fn quantization_max_error(qi8: &[i8], scale: f32, original: &[f32]) -> f32 {
    if original.is_empty() {
        return 0.0;
    }
    let norm = original.iter().map(|&x| x * x).sum::<f32>().sqrt();
    if norm <= 1e-12 {
        return 0.0;
    }
    qi8.iter()
        .zip(original.iter())
        .map(|(&q, &o)| {
            let dequant = q as f32 * scale * norm;
            (dequant - o).abs()
        })
        .fold(0.0f32, f32::max)
}

pub fn quantize_f32_to_i8(vec: &[f32]) -> (Vec<i8>, f32) {
    let norm = vec.iter().map(|&x| x * x).sum::<f32>().sqrt();
    if norm <= 1e-12 {
        return (vec![0i8; vec.len()], 1.0);
    }
    let unit: Vec<f32> = vec.iter().map(|&x| x / norm).collect();
    let scale = unit.iter().map(|x| x.abs()).fold(1e-8f32, f32::max) / 127.0;
    let q = unit
        .into_iter()
        .map(|u| (u / scale).round().clamp(-127.0, 127.0) as i8)
        .collect();
    (q, scale)
}

pub fn tokenize(text: &str) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), String::new());
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if cur.len() >= 2 {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 {
        out.push(cur);
    }
    out
}

pub fn hash_embed_f32(text: &str, dim: usize) -> Vec<f32> {
    let tokens = tokenize(text);
    let mut acc = vec![0.0f32; dim];
    for (idx, tok) in tokens.iter().enumerate() {
        add_feat(&mut acc, tok.as_bytes(), 1.0);
        if idx + 1 < tokens.len() {
            add_feat(&mut acc, format!("{tok}_{}", tokens[idx + 1]).as_bytes(), 0.7);
        }
    }
    let norm = acc.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-12 {
        for x in &mut acc {
            *x /= norm;
        }
    }
    acc
}

fn add_feat(acc: &mut [f32], bytes: &[u8], w: f32) {
    let (dim, h1, h2) = (
        acc.len(),
        fnv1a(bytes.iter().copied()) as usize,
        fnv1a(bytes.iter().rev().copied()) as usize,
    );
    acc[h1 % dim] += if (h1 >> 31) & 1 == 0 { w } else { -w };
    acc[(h2 >> 3) % dim] += if (h2 >> 30) & 1 == 0 { w * 0.7 } else { -w * 0.7 };
}

fn fnv1a(bytes: impl Iterator<Item = u8>) -> u64 {
    bytes.fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100000001b3)
    })
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    s.char_indices().nth(max_chars).map_or(s, |(idx, _)| &s[..idx])
}

fn ollama_embed_all(url: &str, model: &str, texts: &[&str]) -> Result<Vec<Vec<f32>>, String> {
    let (host, port) = verify_ollama_local(url, model, None)?;
    let mut all = Vec::with_capacity(texts.len());
    for chunk in texts.chunks(16) {
        let trimmed: Vec<&str> = chunk.iter().map(|t| truncate_chars(t, 6000)).collect();
        match post_ollama_embed(&host, port, model, &trimmed) {
            Ok(mut vecs) if vecs.len() == chunk.len() => all.append(&mut vecs),
            Ok(vecs) => {
                return Err(format!(
                    "ollama count mismatch: {} vs {}",
                    chunk.len(),
                    vecs.len()
                ))
            }
            Err(_) => {
                for &item in chunk {
                    let mut last_err = String::new();
                    let mut got = None;
                    for cap in [3000usize, 1500, 750, 350] {
                        match post_ollama_embed(&host, port, model, &[truncate_chars(item, cap)]) {
                            Ok(mut v) if !v.is_empty() => {
                                got = Some(v.swap_remove(0));
                                break;
                            }
                            Ok(_) => last_err = "empty embeddings".into(),
                            Err(e) => last_err = e,
                        }
                    }
                    all.push(got.ok_or(last_err)?);
                }
            }
        }
    }
    Ok(all)
}

fn post_ollama_embed(
    host: &str,
    port: u16,
    model: &str,
    inputs: &[&str],
) -> Result<Vec<Vec<f32>>, String> {
    let addr: SocketAddr = if host == "::1" {
        ([0, 0, 0, 0, 0, 0, 0, 1], port).into()
    } else {
        ([127, 0, 0, 1], port).into()
    };
    let payload = serde_json::json!({ "model": model, "input": inputs }).to_string();
    let req = format!(
        "POST /api/embed HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("ollama connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("ollama write: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("ollama read: {e}"))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let headers = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(&raw[split + 4..])?
    } else {
        raw[split + 4..].to_vec()
    };
    if status != 200 {
        return Err(format!(
            "ollama HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice::<OllamaEmbedResp>(&body)
        .map_err(|e| format!("ollama JSON: {e}"))?
        .embeddings)
}

fn decode_chunked(mut src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(pos) = src.windows(2).position(|w| w == b"\r\n") {
        let hex = std::str::from_utf8(&src[..pos])
            .map_err(|e| e.to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size =
            usize::from_str_radix(hex, 16).map_err(|e| format!("chunk size {hex:?}: {e}"))?;
        src = &src[pos + 2..];
        if size == 0 {
            break;
        }
        if src.len() < size {
            return Err("truncated HTTP chunk".into());
        }
        out.extend_from_slice(&src[..size]);
        src = src.get(size + 2..).unwrap_or(&[]);
    }
    Ok(out)
}

pub fn chunk_text(text: &str, max_tokens: usize) -> Vec<String> {
    chunk_text_overlap(text, max_tokens, 0)
        .into_iter()
        .map(|(s, _)| s)
        .collect()
}

pub fn chunk_text_overlap(
    text: &str,
    max_tokens: usize,
    overlap: usize,
) -> Vec<(String, usize)> {
    if overlap >= max_tokens || max_tokens == 0 {
        return Vec::new();
    }
    let tokens = tokenize(text);
    if tokens.len() <= max_tokens {
        return vec![(text.to_string(), 0)];
    }
    let step = max_tokens - overlap;
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    while pos < tokens.len() {
        let end = (pos + max_tokens).min(tokens.len());
        chunks.push((tokens[pos..end].join(" "), pos));
        pos += step;
        if pos >= tokens.len() {
            break;
        }
    }
    chunks
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na < 1e-12 || nb < 1e-12 {
        return 0.0;
    }
    dot / (na * nb)
}

#[derive(Clone, Debug, Serialize)]
pub struct NearIdenticalPair {
    pub doc_a: String,
    pub doc_b: String,
    pub cosine: f32,
}

pub fn near_identical_pairs(docs: &[(String, Vec<f32>)], threshold: f32) -> Vec<NearIdenticalPair> {
    let mut pairs = Vec::new();
    for i in 0..docs.len() {
        for j in (i + 1)..docs.len() {
            let cos = cosine_similarity(&docs[i].1, &docs[j].1);
            if cos >= threshold {
                pairs.push(NearIdenticalPair {
                    doc_a: docs[i].0.clone(),
                    doc_b: docs[j].0.clone(),
                    cosine: (cos * 100_000.0).round() / 100_000.0,
                });
            }
        }
    }
    pairs.sort_by(|a, b| {
        b.cosine
            .partial_cmp(&a.cosine)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    pairs
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Int8ScaledEmbedding {
    pub id: String,
    pub dim: usize,
    pub scale: f32,
    pub quantized: Vec<i8>,
}

impl Int8ScaledEmbedding {
    pub fn from_f32(id: &str, values: &[f32]) -> Self {
        let dim = values.len();
        if dim == 0 {
            return Self {
                id: id.to_string(),
                dim: 0,
                scale: 1.0,
                quantized: Vec::new(),
            };
        }
        let max_abs = values.iter().map(|v| v.abs()).fold(0.0f32, f32::max);
        let scale = if max_abs < 1e-12 {
            1.0
        } else {
            max_abs / 127.0
        };
        let quantized: Vec<i8> = values
            .iter()
            .map(|v| (v / scale).round().clamp(-127.0, 127.0) as i8)
            .collect();
        Self {
            id: id.to_string(),
            dim,
            scale,
            quantized,
        }
    }

    pub fn to_f32(&self) -> Vec<f32> {
        self.quantized.iter().map(|&q| q as f32 * self.scale).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionEntry {
    pub id: String,
    pub values: Vec<f32>,
    pub tombstoned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Int8CompactionResult {
    pub input_count: usize,
    pub tombstone_removed: usize,
    pub quantized_count: usize,
    pub max_cosine_error: f32,
    pub compacted: bool,
}

pub fn int8_compaction_reindex(entries: &[CompactionEntry]) -> Int8CompactionResult {
    let input_count = entries.len();
    let tombstone_count = entries.iter().filter(|e| e.tombstoned).count();
    let tombstone_ratio = if input_count == 0 {
        0.0
    } else {
        tombstone_count as f32 / input_count as f32
    };

    if tombstone_ratio < INT8_COMPACTION_TOMBSTONE_THRESHOLD {
        return Int8CompactionResult {
            input_count,
            tombstone_removed: 0,
            quantized_count: input_count,
            max_cosine_error: 0.0,
            compacted: false,
        };
    }

    let live: Vec<&CompactionEntry> = entries.iter().filter(|e| !e.tombstoned).collect();
    let mut max_error: f32 = 0.0;
    for entry in &live {
        let quantized = Int8ScaledEmbedding::from_f32(&entry.id, &entry.values);
        let decoded = quantized.to_f32();
        let cos_orig = cosine_similarity(&entry.values, &entry.values);
        let cos_quant = cosine_similarity(&entry.values, &decoded);
        let error = (cos_orig - cos_quant).abs();
        if error > max_error {
            max_error = error;
        }
    }

    Int8CompactionResult {
        input_count,
        tombstone_removed: tombstone_count,
        quantized_count: live.len(),
        max_cosine_error: max_error,
        compacted: true,
    }
}

#[cfg(test)]
mod embed_tests {
    use super::*;

    #[test]
    fn hash_embed_and_int8_roundtrip() {
        let v = hash_embed_f32("local memory kernel wal sqlite fts5", DEFAULT_EMBED_DIM);
        assert_eq!(v.len(), DEFAULT_EMBED_DIM);
        let (qi8, scale) = quantize_f32_to_i8(&v);
        assert_eq!(qi8.len(), DEFAULT_EMBED_DIM);
        assert!(quantization_max_error(&qi8, scale, &v) < 0.01);
    }

    #[test]
    fn compaction_triggers_at_twenty_percent_tombstones() {
        let entries = vec![
            CompactionEntry { id: "a".into(), values: vec![1.0, 0.0], tombstoned: false },
            CompactionEntry { id: "b".into(), values: vec![0.0, 1.0], tombstoned: false },
            CompactionEntry { id: "c".into(), values: vec![1.0, 1.0], tombstoned: true },
        ];
        let res = int8_compaction_reindex(&entries);
        assert!(res.compacted);
        assert_eq!(res.tombstone_removed, 1);
        assert_eq!(res.quantized_count, 2);
    }
}
