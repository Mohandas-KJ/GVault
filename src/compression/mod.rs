//! Lossless compression engines (Zstandard & LZ4) and representative ratio estimation.

pub mod estimator;
pub mod lz4;
pub mod zstd;

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Selected transfer / compression strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionAlgorithm {
    /// Zstandard — storage optimization (default level 3).
    Zstd,
    /// LZ4 — high-speed, low-CPU compression.
    Lz4,
    /// Direct Transfer — raw uncompressed bytes (no compression overhead).
    None,
}

impl CompressionAlgorithm {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Zstd => "Zstandard",
            Self::Lz4 => "LZ4",
            Self::None => "Direct Transfer",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Lz4 => "lz4",
            Self::None => "none",
        }
    }
}

/// Output of `compress_if_smaller`, preventing incompressible chunks from expanding.
#[derive(Debug, Clone)]
pub struct EncodedChunk {
    pub algorithm: CompressionAlgorithm,
    pub data: Vec<u8>,
}

/// Compress a raw byte slice using the requested algorithm.
pub fn compress_bytes(input: &[u8], algo: CompressionAlgorithm, zstd_level: i32) -> Result<Vec<u8>> {
    match algo {
        CompressionAlgorithm::Zstd => zstd::compress(input, zstd_level),
        CompressionAlgorithm::Lz4 => Ok(lz4::compress(input)),
        CompressionAlgorithm::None => Ok(input.to_vec()),
    }
}

/// Decompress a byte slice previously produced by `compress_bytes`.
pub fn decompress_bytes(input: &[u8], algo: CompressionAlgorithm) -> Result<Vec<u8>> {
    decompress_bytes_with_hint(input, algo, 0)
}

/// Decompress a byte slice with a pre-allocation hint for `raw_size` to avoid Vec growth.
pub fn decompress_bytes_with_hint(
    input: &[u8],
    algo: CompressionAlgorithm,
    raw_size_hint: usize,
) -> Result<Vec<u8>> {
    match algo {
        CompressionAlgorithm::Zstd => zstd::decompress_with_hint(input, raw_size_hint),
        CompressionAlgorithm::Lz4 => lz4::decompress(input),
        CompressionAlgorithm::None => Ok(input.to_vec()),
    }
}

/// Compress `input`, falling back cleanly to `CompressionAlgorithm::None` if
/// compression fails to reduce size (prevents bloating incompressible game files).
pub fn compress_if_smaller(
    input: &[u8],
    algo: CompressionAlgorithm,
    zstd_level: i32,
) -> Result<EncodedChunk> {
    if algo == CompressionAlgorithm::None || input.is_empty() {
        return Ok(EncodedChunk {
            algorithm: CompressionAlgorithm::None,
            data: input.to_vec(),
        });
    }
    let compressed = compress_bytes(input, algo, zstd_level)?;
    if compressed.len() < input.len() {
        Ok(EncodedChunk {
            algorithm: algo,
            data: compressed,
        })
    } else {
        Ok(EncodedChunk {
            algorithm: CompressionAlgorithm::None,
            data: input.to_vec(),
        })
    }
}
