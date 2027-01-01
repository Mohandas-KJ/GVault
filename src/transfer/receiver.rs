//! Sequential pack-file writer (matches raw SMB sequential copy speed),
//! pipelined read-ahead package verifier, and atomic package finalizer.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::sync_channel;

use anyhow::{bail, Context, Result};

use crate::compression::CompressionAlgorithm;
use crate::package::chunk::{is_safe_chunk_filename, pack_filename, ChunkRecord};
use crate::package::manifest::{Manifest, PackagePaths};
use crate::utils::filesystem::{atomic_write_file, SeqPackReader, SeqPackWriter};
use crate::utils::hashing::{verify_bytes, verify_file_slice_hash};

/// Roll to a new pack shard at 4 GiB to stay friendly across SMB shares and filesystems.
pub const MAX_PACK_SHARD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Bounded read-ahead queue depth for pipelined final verification.
const VERIFY_PIPE_DEPTH: usize = 4;

/// Result of appending one chunk to `PackWriter`, including the crash-safe completion watermark.
pub struct AppendOutcome {
    pub record: ChunkRecord,
    /// True when the previous pack shard was fully drained & fsynced before opening a new shard.
    pub rolled_previous_shard: bool,
    /// Highest contiguous byte offset acknowledged by the OS/SMB stack in the active shard.
    pub completed_offset: u64,
}

/// Sequential pack-shard writer keeping ONE open async overlapped handle on SMB (Windows)
/// or a 4 MiB `BufWriter<File>` fallback on Linux/Unix.
///
/// Eliminates both per-chunk `Create`/`Close`/`Rename` overhead and synchronous write
/// stalls while preserving independent per-chunk compression, BLAKE3 checksums, and
/// strictly crash-safe resume via the monotonic `completed_offset` watermark.
pub struct PackWriter {
    data_dir: PathBuf,
    shard_id: u32,
    current_filename: String,
    current_path: PathBuf,
    current_offset: u64,
    writer: SeqPackWriter,
}

impl PackWriter {
    /// Open a pack shard writer, optionally resuming cleanly at `resume_end_offset`
    /// (truncating any orphaned half-written tail bytes from an abrupt interruption).
    pub fn open(data_dir: &Path, shard_id: u32, resume_end_offset: u64) -> Result<Self> {
        fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create '{}'", data_dir.display()))?;
        let filename = pack_filename(shard_id);
        let path = data_dir.join(&filename);
        let writer = SeqPackWriter::open(&path, resume_end_offset).with_context(|| {
            format!(
                "failed to open pack shard '{}' at offset {}",
                path.display(),
                resume_end_offset
            )
        })?;

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            shard_id,
            current_filename: filename,
            current_path: path,
            current_offset: resume_end_offset,
            writer,
        })
    }

    /// Append a compressed chunk sequentially into the active pack shard.
    /// Rolls to the next shard if the current shard would exceed `MAX_PACK_SHARD_BYTES`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_chunk(
        &mut self,
        id: u64,
        algorithm: CompressionAlgorithm,
        raw_size: u64,
        raw_blake3: String,
        stored_blake3: String,
        bytes: &[u8],
        verify_after_write: bool,
        sync_per_chunk: bool,
    ) -> Result<AppendOutcome> {
        let stored_size = bytes.len() as u64;
        let mut rolled_previous_shard = false;

        // Roll shard cleanly before exceeding max shard size (drains & fsyncs previous shard).
        if self.current_offset > 0 && self.current_offset + stored_size > MAX_PACK_SHARD_BYTES {
            self.finish_current_shard()?;
            rolled_previous_shard = true;
            let next_id = self.shard_id + 1;
            let next_name = pack_filename(next_id);
            let next_path = self.data_dir.join(&next_name);
            let next_writer = SeqPackWriter::open(&next_path, 0)
                .with_context(|| format!("failed to open pack shard '{}'", next_path.display()))?;
            self.shard_id = next_id;
            self.current_filename = next_name;
            self.current_path = next_path;
            self.current_offset = 0;
            self.writer = next_writer;
        }

        let offset = self.current_offset;
        self.writer
            .write_all(bytes)
            .with_context(|| format!("failed writing chunk {} to pack '{}'", id, self.current_filename))?;
        self.current_offset = self
            .current_offset
            .checked_add(stored_size)
            .context("pack offset overflow")?;

        let completed_offset = if sync_per_chunk {
            self.writer.sync_all()?
        } else if verify_after_write {
            self.writer.drain_all()?
        } else {
            self.writer.poll_completed_offset()?
        };

        if verify_after_write {
            let valid = verify_file_slice_hash(
                &self.current_path,
                offset,
                stored_size,
                &stored_blake3,
            )
            .with_context(|| format!("per-chunk BLAKE3 check failed for chunk {}", id))?;
            if !valid {
                bail!(
                    "integrity mismatch after writing chunk {} to '{}' offset {}",
                    id,
                    self.current_filename,
                    offset
                );
            }
        }

        Ok(AppendOutcome {
            record: ChunkRecord {
                id,
                filename: self.current_filename.clone(),
                offset,
                algorithm,
                raw_size,
                stored_size,
                raw_blake3,
                stored_blake3,
            },
            rolled_previous_shard,
            completed_offset,
        })
    }

    fn finish_current_shard(&mut self) -> Result<()> {
        let _ = self.writer.sync_all()?;
        Ok(())
    }

    /// Flush all in-flight async writes and fsync the active pack shard before verification.
    pub fn finish(mut self) -> Result<()> {
        self.finish_current_shard()
    }
}

/// Remove any leftover `.tmp` fragments inside `data_dir` from an abrupt crash.
pub fn cleanup_orphan_temp_files(data_dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(data_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && name.ends_with(".tmp") {
            if fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// Pipelined read-ahead package verifier:
/// Groups chunks by pack shard sorted by offset, opens each file **once**, and overlaps
/// sequential SMB reads with BLAKE3 hashing via a bounded `sync_channel`.
pub fn verify_complete_package_chunks<F>(
    data_dir: &Path,
    manifest: &Manifest,
    already_verified_ids: &HashSet<u64>,
    verify_all_bytes: bool,
    mut on_progress: F,
) -> Result<()>
where
    F: FnMut(usize, usize),
{
    let total = manifest.chunks.len();

    // Group chunks by filename and sort by byte offset for pure sequential reads.
    let mut by_file: BTreeMap<&str, Vec<&ChunkRecord>> = BTreeMap::new();
    for chunk in &manifest.chunks {
        if !is_safe_chunk_filename(&chunk.filename) {
            bail!("unsafe chunk filename '{}'", chunk.filename);
        }
        by_file.entry(chunk.filename.as_str()).or_default().push(chunk);
    }
    for list in by_file.values_mut() {
        list.sort_by_key(|c| c.offset);
    }

    // Fast path when `per_chunk` already verified every chunk in this run: confirm bounds only.
    if !verify_all_bytes {
        let mut done = 0usize;
        for (fname, chunks) in by_file {
            let path = data_dir.join(fname);
            let meta = fs::metadata(&path)
                .with_context(|| format!("missing pack/chunk file {}", path.display()))?;
            let file_len = meta.len();
            for chunk in chunks {
                let end = chunk.offset.checked_add(chunk.stored_size).ok_or_else(|| {
                    anyhow::anyhow!("chunk {} offset overflow", chunk.id)
                })?;
                if file_len < end {
                    bail!(
                        "chunk {} extends past end of '{}' ({} > {})",
                        chunk.id,
                        fname,
                        end,
                        file_len
                    );
                }
                if !already_verified_ids.contains(&chunk.id) {
                    let ok = verify_file_slice_hash(&path, chunk.offset, chunk.stored_size, &chunk.stored_blake3)
                        .with_context(|| format!("failed reading chunk {} during verification", chunk.id))?;
                    if !ok {
                        bail!("chunk {} failed final BLAKE3 verification — package NOT finalized", chunk.id);
                    }
                }
                done += 1;
                on_progress(done, total);
            }
        }
        return Ok(());
    }

    // Pipelined sequential read-ahead + recycled buffer pool + BLAKE3 hashing
    let work_items: Vec<(&str, Vec<&ChunkRecord>)> = by_file.into_iter().collect();

    std::thread::scope(|scope| -> Result<()> {
        let (tx, rx) = sync_channel::<Result<(u64, String, Vec<u8>)>>(VERIFY_PIPE_DEPTH);
        let (pool_tx, pool_rx) = sync_channel::<Vec<u8>>(VERIFY_PIPE_DEPTH + 1);
        for _ in 0..(VERIFY_PIPE_DEPTH + 1) {
            let _ = pool_tx.send(Vec::new());
        }

        let reader = scope.spawn(move || {
            for (fname, chunks) in work_items {
                let path = data_dir.join(fname);
                let mut shard = match SeqPackReader::open(&path)
                    .with_context(|| format!("missing pack/chunk file {}", path.display()))
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        return;
                    }
                };
                let file_len = shard.len();

                for chunk in chunks {
                    let end = chunk.offset.checked_add(chunk.stored_size);
                    if !matches!(end, Some(v) if v <= file_len) {
                        let _ = tx.send(Err(anyhow::anyhow!(
                            "chunk {} exceeds '{}' bounds (file len {})",
                            chunk.id,
                            fname,
                            file_len
                        )));
                        return;
                    }
                    // Reuse a recycled buffer to avoid per-chunk VirtualAlloc/memset(0)/page-fault churn.
                    let mut buf = pool_rx.recv().unwrap_or_default();
                    let needed = chunk.stored_size as usize;
                    if buf.capacity() < needed {
                        buf.reserve(needed - buf.capacity());
                    }
                    buf.resize(needed, 0);

                    if let Err(e) = shard.read_exact_at(chunk.offset, &mut buf).with_context(|| {
                        format!("failed reading chunk {} from '{}'", chunk.id, fname)
                    }) {
                        let _ = tx.send(Err(e));
                        return;
                    }

                    if tx
                        .send(Ok((chunk.id, chunk.stored_blake3.clone(), buf)))
                        .is_err()
                    {
                        return;
                    }
                }
            }
        });

        let mut verified = 0usize;
        let mut first_err: Option<anyhow::Error> = None;

        for msg in rx {
            match msg {
                Ok((id, expected_hash, buf)) => {
                    let ok = verify_bytes(&buf, &expected_hash);
                    let _ = pool_tx.try_send(buf);
                    if !ok {
                        first_err = Some(anyhow::anyhow!(
                            "chunk {} failed final BLAKE3 verification — package NOT finalized",
                            id
                        ));
                        break;
                    }
                    verified += 1;
                    on_progress(verified, total);
                }
                Err(e) => {
                    first_err = Some(e);
                    break;
                }
            }
        }

        let _ = reader.join();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    })
}

/// Finalize a verified `.partial/` directory into its permanent `<package>.valv/` name
/// using a same-directory rename so incomplete packages are never exposed as complete.
pub fn finalize_package(paths: &PackagePaths, manifest: &Manifest, info_json: &[u8]) -> Result<()> {
    if paths.final_dir.exists() {
        bail!(
            "destination package '{}' already exists; refusing to overwrite",
            paths.final_dir.display()
        );
    }

    fs::create_dir_all(paths.partial_metadata_dir())?;
    atomic_write_file(&paths.partial_info_path(), info_json)
        .context("failed to write package metadata summary")?;
    manifest.write_atomic(&paths.partial_manifest_path())?;

    let cp_path = paths.partial_checkpoint_path();
    if cp_path.exists() {
        let _ = fs::remove_file(&cp_path);
    }

    fs::rename(&paths.partial_dir, &paths.final_dir).with_context(|| {
        format!(
            "failed to rename '{}' to '{}'",
            paths.partial_dir.display(),
            paths.final_dir.display()
        )
    })?;

    Ok(())
}
