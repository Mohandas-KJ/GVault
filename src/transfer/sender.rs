//! Strictly read-only streaming file reader that packs game files into bounded
//! fixed-size raw chunks while computing single-pass per-file BLAKE3 digests.
//!
//! Chunk-level `raw_blake3` hashing is intentionally offloaded to the parallel
//! Stage 2 compression workers so the single reader thread never hashes bytes twice.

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

/// Uncompressed chunk emitted by the streaming reader into the bounded pipeline channel.
pub struct RawChunk {
    pub id: u64,
    pub data: Vec<u8>,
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
/// Recycled `Vec<u8>` buffers are pulled from `pool_rx` when available to eliminate
/// repeated multi-MB allocation / zero-fill page-fault churn.
///
/// Safety guarantees:
/// - Opens every source file strictly read-only (`File::open`).
/// - Sizes each read window to `min(remaining_file_bytes, remaining_chunk_space)`,
///   eliminating wasted multi-MB zero-fills on small game files.
/// - Checks that each file's exact byte count matches its enumerated size (detects
///   both shrinking and growing files modified mid-transfer by a running game/launcher).
/// - Uses bounded channel backpressure (`blocking_send`) so memory never grows unbounded.
pub fn stream_source_chunks(
    source_root: &Path,
    files: &[FileEntry],
    chunk_size: u64,
    chunk_tx: mpsc::Sender<RawChunk>,
    file_tx: mpsc::Sender<ManifestFileEntry>,
    pool_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    cancel: Arc<AtomicBool>,
) -> Result<()> {
    let chunk_cap = chunk_size.max(1024) as usize;
    let mut chunk_buf: Vec<u8> = pool_rx
        .try_recv()
        .unwrap_or_else(|_| Vec::with_capacity(chunk_cap));
    chunk_buf.clear();
    if chunk_buf.capacity() < chunk_cap {
        chunk_buf.reserve(chunk_cap - chunk_buf.capacity());
    }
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

                let remaining_file = entry.size.saturating_sub(bytes_read_total);
                if remaining_file == 0 {
                    // 1-byte EOF probe catches a file that grew mid-transfer without wasting RAM.
                    let mut extra = [0u8; 1];
                    if fh.read(&mut extra).with_context(|| {
                        format!("failed reading EOF check for '{}'", entry.relative_path)
                    })? > 0
                    {
                        bail!(
                            "source file '{}' grew during transfer (expected {} bytes). \
                             Ensure the game/launcher is closed and retry.",
                            entry.relative_path,
                            entry.size
                        );
                    }
                    break;
                }

                let space = chunk_cap - chunk_buf.len();
                let to_read = (remaining_file as usize).min(space);
                let start_len = chunk_buf.len();
                chunk_buf.resize(start_len + to_read, 0);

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
                    let mut next_buf = pool_rx
                        .try_recv()
                        .unwrap_or_else(|_| Vec::with_capacity(chunk_cap));
                    next_buf.clear();
                    if next_buf.capacity() < chunk_cap {
                        next_buf.reserve(chunk_cap - next_buf.capacity());
                    }
                    let data = std::mem::replace(&mut chunk_buf, next_buf);
                    let raw_chunk = RawChunk {
                        id: next_chunk_id,
                        data,
                    };
                    next_chunk_id += 1;
                    if chunk_tx.blocking_send(raw_chunk).is_err() {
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
        let raw_chunk = RawChunk {
            id: next_chunk_id,
            data: chunk_buf,
        };
        let _ = chunk_tx.blocking_send(raw_chunk);
    }

    Ok(())
}
