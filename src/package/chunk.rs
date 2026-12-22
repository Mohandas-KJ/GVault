//! Chunk naming and metadata records for independently verified `.valv` packages.

use serde::{Deserialize, Serialize};

use crate::compression::CompressionAlgorithm;

/// Canonical chunk filename (1-based zero-padded, e.g. `chunk_000001`).
pub fn chunk_filename(chunk_id: u64) -> String {
    format!("chunk_{:06}", chunk_id)
}

/// Strictly validate that a manifest chunk filename cannot traverse directories.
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

/// Integrity and compression record for a single stored chunk file under `data/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRecord {
    pub id: u64,
    pub filename: String,
    /// Effective algorithm used for THIS chunk (falls back to `none` if compression expanded it).
    pub algorithm: CompressionAlgorithm,
    /// Original uncompressed byte length of the chunk payload.
    pub raw_size: u64,
    /// Actual byte length written on disk at `data/<filename>`.
    pub stored_size: u64,
    /// BLAKE3 digest (hex) of the uncompressed chunk bytes (verified on restore).
    pub raw_blake3: String,
    /// BLAKE3 digest (hex) of the stored bytes on disk (verified on write & resume).
    pub stored_blake3: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_names_are_canonical_and_safe() {
        assert_eq!(chunk_filename(1), "chunk_000001");
        assert_eq!(chunk_filename(123456), "chunk_123456");
        assert_eq!(chunk_filename(1234567), "chunk_1234567");
        assert!(is_safe_chunk_filename("chunk_000001"));
        assert!(!is_safe_chunk_filename("../chunk_000001"));
        assert!(!is_safe_chunk_filename("data/chunk_000001"));
        assert!(!is_safe_chunk_filename("chunk\\001"));
    }
}
