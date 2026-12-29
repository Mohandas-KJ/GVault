//! Chunk and sequential pack-file records for independently verified `.valv` packages.
//!
//! Supports BOTH:
//! - Sequential pack layout (`data/pack_000001.gvp` with byte `offset` per chunk)
//! - Legacy per-chunk layout (`data/chunk_000001` with `offset = 0`)

use serde::{Deserialize, Serialize};

use crate::compression::CompressionAlgorithm;

/// Canonical chunk filename for legacy per-chunk layout (1-based, e.g. `chunk_000001`).
pub fn chunk_filename(chunk_id: u64) -> String {
    format!("chunk_{:06}", chunk_id)
}

/// Canonical sequential pack shard filename (1-based, e.g. `pack_000001.gvp`).
pub fn pack_filename(pack_id: u32) -> String {
    format!("pack_{:06}.gvp", pack_id)
}

/// True when `filename` refers to a sequential pack shard (`.gvp`) rather than a single chunk file.
pub fn is_pack_filename(name: &str) -> bool {
    name.ends_with(".gvp")
}

/// Strictly validate that a manifest chunk/pack filename cannot traverse directories.
pub fn is_safe_chunk_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['/', '\\', '\0'])
        && name != "."
        && name != ".."
        && !name.contains("..")
}

/// Mapping from a contiguous region of a source file into a decompressed chunk payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChunkSlice {
    /// 1-based chunk ID matching `ChunkRecord::id`.
    pub chunk_id: u64,
    /// Byte offset inside the decompressed chunk payload where this file slice starts.
    pub offset_in_chunk: u64,
    /// Number of raw bytes belonging to this file in that chunk.
    pub length: u64,
}

/// Integrity, compression, and byte-location record for a single stored chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRecord {
    pub id: u64,
    /// File under `data/` holding this chunk's bytes (`pack_000001.gvp` or legacy `chunk_000001`).
    pub filename: String,
    /// Byte offset inside `data/<filename>` where this chunk starts (`0` for legacy chunk files).
    #[serde(default)]
    pub offset: u64,
    /// Effective algorithm used for THIS chunk (falls back to `none` if compression expanded it).
    pub algorithm: CompressionAlgorithm,
    /// Original uncompressed byte length of the chunk payload.
    pub raw_size: u64,
    /// Actual stored byte length written inside `data/<filename>` at `offset`.
    pub stored_size: u64,
    /// BLAKE3 digest (hex) of the uncompressed chunk bytes (verified on restore).
    pub raw_blake3: String,
    /// BLAKE3 digest (hex) of the stored bytes on disk (verified on write, resume & verify).
    pub stored_blake3: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_and_pack_names_are_canonical_and_safe() {
        assert_eq!(chunk_filename(1), "chunk_000001");
        assert_eq!(pack_filename(1), "pack_000001.gvp");
        assert!(is_pack_filename("pack_000001.gvp"));
        assert!(!is_pack_filename("chunk_000001"));
        assert!(is_safe_chunk_filename("pack_000001.gvp"));
        assert!(is_safe_chunk_filename("chunk_000001"));
        assert!(!is_safe_chunk_filename("../pack_000001.gvp"));
        assert!(!is_safe_chunk_filename("data/pack_000001.gvp"));
        assert!(!is_safe_chunk_filename("pack\\001.gvp"));
    }
}
