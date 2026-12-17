//! Tokenization and document-chunk framing helpers.

use serde::Serialize;

pub use crate::index::{
    unicode_fold_char, unicode_fold_str, unicode_nfkc_normalize, unicode_nfkc_terms,
    unicode_normalize_tokens,
};

#[derive(Debug, Clone, Serialize)]
pub struct FramedChunk {
    pub chunk_id: String,
    pub doc_id: String,
    pub offset: usize,
    pub length: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChunkFrameResult {
    pub doc_id: String,
    pub chunks: Vec<FramedChunk>,
    pub total_chars: usize,
}

/// Split a document body into fixed-size chunks with stable chunk IDs (`{doc_id}:c{index}`).
pub fn frame_document_chunks(doc_id: &str, body: &str, max_chars: usize) -> ChunkFrameResult {
    let max = if max_chars == 0 { 512 } else { max_chars };
    let total_chars = body.len();
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    let mut idx = 0usize;
    while offset < total_chars {
        let mut end = (offset + max).min(total_chars);
        while end > offset && !body.is_char_boundary(end) {
            end -= 1;
        }
        if end == offset {
            end = offset + body[offset..].chars().next().map_or(0, |c| c.len_utf8());
        }
        let text = &body[offset..end];
        chunks.push(FramedChunk {
            chunk_id: format!("{doc_id}:c{idx}"),
            doc_id: doc_id.to_string(),
            offset,
            length: text.len(),
            text: text.to_string(),
        });
        offset = end;
        idx += 1;
    }
    ChunkFrameResult {
        doc_id: doc_id.to_string(),
        chunks,
        total_chars,
    }
}

/// Tokenize and normalize a chunk's text using NFKC + case folding.
pub fn tokenize_chunk(text: &str) -> Vec<String> {
    let folded = unicode_fold_str(text);
    folded
        .split_whitespace()
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect()
}

#[cfg(test)]
mod index_tokenize_tests {
    use super::*;

    #[test]
    fn frame_and_fold_utf8_safe() {
        let r = frame_document_chunks("u", "caf\u{00e9}\u{1f389}test", 4);
        let joined: String = r.chunks.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(joined, "caf\u{00e9}\u{1f389}test");
        assert_eq!(tokenize_chunk("café résumé"), vec!["cafe", "resume"]);
    }
}
