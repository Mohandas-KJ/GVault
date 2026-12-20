//! Lossless LZ4 block compression wrapper (size-prepended for safe decoding).

use anyhow::{Context, Result};

/// Compress `input` into a self-describing, size-prepended LZ4 block.
pub fn compress(input: &[u8]) -> Vec<u8> {
    lz4_flex::compress_prepend_size(input)
}

/// Decompress a size-prepended LZ4 block losslessly back to its exact original bytes.
pub fn decompress(input: &[u8]) -> Result<Vec<u8>> {
    lz4_flex::decompress_size_prepended(input)
        .context("LZ4 decompression failed (data may be truncated or corrupted)")
}

/// Measure the compressed byte size of `input` without retaining the output buffer.
pub fn compressed_size(input: &[u8]) -> usize {
    compress(input).len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_text_empty_and_binary() {
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"tiny".to_vec(),
            "UE5_GAME_ASSET_TABLE_ENTRY\0".repeat(4000).into_bytes(),
            (0u32..10_000).flat_map(|i| i.wrapping_mul(2654435761).to_le_bytes()).collect(),
        ];

        for data in cases {
            let enc = compress(&data);
            let dec = decompress(&enc).unwrap();
            assert_eq!(dec, data, "LZ4 round-trip must be byte-for-byte identical");
        }
    }

    #[test]
    fn rejects_truncated_block() {
        let enc = compress(&b"integrity payload ".repeat(50));
        let truncated = &enc[..enc.len() / 2];
        assert!(decompress(truncated).is_err());
    }
}
