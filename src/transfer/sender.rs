//! Strictly read-only streaming file reader that packs game files into bounded
//! fixed-size raw chunks while computing single-pass per-file BLAKE3 digests.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::sync::mpsc;

use crate::package::chunk::FileChunkSlice;
use crate::package::manifest::ManifestFileEntry;
use crate::scanner::enumerator::FileEntry;
use crate::utils::hashing::hash_bytes;

/// Uncompressed chunk emitted by the streaming reader into the bounded pipeline channel.
pub struct RawChunk {
    pub id: u64,
    pub data: Vec<u8>,
    pub raw_blake3: String,
}

/// Compute the deterministic total number of chunks for a given total byte count.
pub fn expected_chunk_count(total_raw_bytes: u64, chunk_size: u64) -> u64 {
    if total_raw_bytes == 0 || chunk_size == 0 {
        return 0;
    }
    total_raw_bytes.div_ceil(chunk_size)
}

/// Stream all files in `files` (already sorted deterministically) into `chunk_tx`
/// and emit completed `ManifestFileEntry` records (with whole-file BLAKE3 digests)
/// into `file_tx`.
///
/// Safety guarantees:
/// - Opens every source file strictly read-only (`File::open`).
/// - Checks that each file's bytes read match its enumerated size (detects files
///   modified mid-transfer by a running game or launcher).
/// - Uses bounded channel backpressure (`blocking_send`) so memory never grows unbounded.
pub fn stream_source_chunks(
    source_root: &Path,
    files: &[FileEntry],
    chunk_size: u64,
    chunk_tx: mpsc::Sender<RawChunk>,
    file_tx: mpsc::Sender<ManifestFileEntry>,
    cancel: Arc<AtomicBool>,
) -> Result<()> {
    let chunk_cap = chunk_size.max(1024) as usize;
    let mut chunk_buf: Vec<u8> = Vec::with_capacity(chunk_cap);
    let mut next_chunk_id: u64 = 1;

    for entry in files {
        if cancel.load(Ordering::Relaxed) {
            return Ok(());
        }

        let abs_path = entry.resolve_path(source_root);
        let mut slices: Vec<FileChunkSlice> = Vec::new();
        let mut hasher = blake3::Hasher::new();
        let mut bytes_read_total: u64 = 0;

        if entry.size > 0 {
            let mut fh = File::open(&abs_path).with_context(|| {
                format!(
                    "failed to open source file '{}' for read-only streaming",
                    entry.relative_path
                )
            })?;

            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Ok(());
                }

                let space = chunk_cap - chunk_buf.len();
                let start_len = chunk_buf.len();
                chunk_buf.resize(start_len + space, 0);

                let n = fh.read(&mut chunk_buf[start_len..]).with_context(|| {
                    format!("failed reading source file '{}'", entry.relative_path)
                })?;
                chunk_buf.truncate(start_len + n);

                if n == 0 {
                    break;
                }

                hasher.update(&chunk_buf[start_len..start_len + n]);
                bytes_read_total = bytes_read_total.saturating_add(n as u64);

                slices.push(FileChunkSlice {
                    chunk_id: next_chunk_id,
                    offset_in_chunk: start_len as u64,
                    length: n as u64,
                });

                if chunk_buf.len() == chunk_cap {
                    let data = std::mem::replace(&mut chunk_buf, Vec::with_capacity(chunk_cap));
                    let raw_blake3 = hash_bytes(&data);
                    let raw_chunk = RawChunk {
                        id: next_chunk_id,
                        data,
                        raw_blake3,
                    };
                    next_chunk_id += 1;
                    if chunk_tx.blocking_send(raw_chunk).is_err() {
                        // Downstream aborted or cancelled
                        return Ok(());
                    }
                }
            }
        }

        if bytes_read_total != entry.size {
            bail!(
                "source file '{}' changed size during transfer (expected {} bytes, read {} bytes). \
                 Ensure the game/launcher is closed and retry.",
                entry.relative_path,
                entry.size,
                bytes_read_total
            );
        }

        let file_digest = hasher.finalize().to_hex().to_string();
        let manifest_entry = ManifestFileEntry {
            relative_path: entry.relative_path.clone(),
            size: entry.size,
            blake3: file_digest,
            metadata: entry.metadata.clone(),
            slices,
        };
        if file_tx.blocking_send(manifest_entry).is_err() {
            return Ok(());
        }
    }

    // Flush trailing partial chunk
    if !chunk_buf.is_empty() && !cancel.load(Ordering::Relaxed) {
        let raw_blake3 = hash_bytes(&chunk_buf);
        let raw_chunk = RawChunk {
            id: next_chunk_id,
            data: chunk_buf,
            raw_blake3,
        };
        let _ = chunk_tx.blocking_send(raw_chunk);
    }

    Ok(())
}
