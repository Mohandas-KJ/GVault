//! Lossless Zstandard (Zstd) compression wrapper.

use std::io::{Cursor, Read};

use anyhow::{Context, Result};

pub const MIN_LEVEL: i32 = 1;
pub const MAX_LEVEL: i32 = 19;
pub const DEFAULT_LEVEL: i32 = 3;

/// Clamp user-configured Zstd compression level to a safe supported range.
pub fn clamp_level(level: i32) -> i32 {
    level.clamp(MIN_LEVEL, MAX_LEVEL)
}

/// Compress `input` using Zstandard at `level` (clamped to `1..=19`).
pub fn compress(input: &[u8], level: i32) -> Result<Vec<u8>> {
    let clamped = clamp_level(level);
    ::zstd::bulk::compress(input, clamped)
        .with_context(|| format!("Zstandard compression failed (level {})", clamped))
}

/// Decompress a Zstandard frame stream losslessly back to its exact original bytes.
pub fn decompress(input: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ::zstd::stream::read::Decoder::new(Cursor::new(input))
        .context("failed to initialize Zstandard decoder")?;
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .context("Zstandard decompression failed (data may be truncated or corrupted)")?;
    Ok(out)
}

/// Measure the compressed byte size of `input` without retaining the output buffer.
pub fn compressed_size(input: &[u8], level: i32) -> Result<usize> {
    Ok(compress(input, level)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_text_empty_and_binary() {
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"single line".to_vec(),
            "F1_25 shader cache config=true\n".repeat(4000).into_bytes(),
            (0u32..10_000).flat_map(|i| i.wrapping_mul(2654435761).to_le_bytes()).collect(),
        ];

        for data in cases {
            let enc = compress(&data, DEFAULT_LEVEL).unwrap();
            let dec = decompress(&enc).unwrap();
            assert_eq!(dec, data, "Zstd round-trip must be byte-for-byte identical");
        }
    }

    #[test]
    fn clamps_out_of_range_levels() {
        assert_eq!(clamp_level(-5), MIN_LEVEL);
        assert_eq!(clamp_level(99), MAX_LEVEL);
        assert_eq!(clamp_level(3), 3);
    }

    #[test]
    fn rejects_corrupted_stream() {
        let mut enc = compress(&b"integrity check payload ".repeat(100), 3).unwrap();
        let last = enc.len() - 1;
        enc[last] ^= 0xFF;
        assert!(decompress(&enc).is_err());
    }
}
