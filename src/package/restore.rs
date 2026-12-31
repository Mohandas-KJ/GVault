//! Verified, bounded-memory pipelined package restoration and deep integrity auditing (Phase 4.2).
//!
//! 3-stage bounded pipeline overlapping SMB I/O, CPU verify/decompress, and SSD writes:
//! ```text
//! [Stage 1: SMB Reader]      sequential chunk reads (bounded sync_channel)
//!          |
//!          v
//! [Stage 2: Verify/Decode]   stored BLAKE3 -> pre-sized decompress -> raw BLAKE3 (bounded sync_channel)
//!          |
//!          v
//! [Stage 3: SSD Writer]      BufWriter<File> + open-handle set_modified() on EOF
//!          |
//!          v
//! WHOLE-FILE BLAKE3 VERIFICATION + readonly / Unix mode restoration
//! ```

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::compression::decompress_bytes_with_hint;
use crate::package::chunk::is_safe_chunk_filename;
use crate::package::manifest::{Manifest, MANIFEST_FILENAME};
use crate::scanner::enumerator::{validate_relative_path, FileMetadataSnapshot};
use crate::utils::filesystem::open_sequential_read;
use crate::utils::hashing::{verify_bytes, verify_file_hash};

const RESTORE_PIPE_DEPTH: usize = 4;
const RESTORE_READ_BUF_BYTES: usize = 4 * 1024 * 1024; // 4 MiB sequential SMB read buffer
const RESTORE_BUF_WRITER_BYTES: usize = 256 * 1024; // 256 KB buffered SSD writes

/// Cooperative cancellation handle for restore/verify operations.
#[derive(Clone, Default)]
pub struct RestoreCancel(Arc<AtomicBool>);

impl RestoreCancel {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Real-time progress events emitted during restoration.
#[derive(Debug, Clone)]
pub enum RestoreEvent {
    Started {
        total_chunks: usize,
        total_files: usize,
        total_raw_bytes: u64,
    },
    ChunkProgress {
        completed_chunks: usize,
        total_chunks: usize,
        raw_bytes_done: u64,
        stored_bytes_done: u64,
        total_raw_bytes: u64,
        elapsed: Duration,
    },
    VerifyingFiles {
        verified: usize,
        total: usize,
    },
}

/// Final result of a restore operation.
#[derive(Debug, Clone)]
pub struct RestoreResult {
    pub dest_dir: PathBuf,
    pub game_name: String,
    pub files_restored: usize,
    pub empty_dirs_restored: usize,
    pub chunks_verified: usize,
    pub symlinks_noted: usize,
    pub total_raw_bytes: u64,
    pub total_stored_bytes: u64,
    pub restore_elapsed: Duration,
    pub verify_elapsed: Duration,
    pub elapsed: Duration,
    pub cancelled: bool,
}

/// Result of a read-only deep integrity audit (`verify_package_deep`).
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub package_dir: PathBuf,
    pub game_name: String,
    pub chunks_verified: usize,
    pub files_declared: usize,
    pub total_raw_bytes: u64,
    pub total_stored_bytes: u64,
    pub elapsed: Duration,
}

struct TargetWrite {
    file_idx: usize,
    file_offset: u64,
    offset_in_chunk: u64,
    length: u64,
}

struct DecodedChunk {
    id: u64,
    raw_size: u64,
    stored_size: u64,
    raw_bytes: Vec<u8>,
}

/// Safely resolve a validated relative path inside `dest_root`.
fn safe_join_dest(dest_root: &Path, relative_path: &str) -> Result<PathBuf> {
    if let Err(reason) = validate_relative_path(relative_path) {
        bail!(
            "refusing unsafe restoration path '{}': {}",
            relative_path,
            reason
        );
    }
    let mut out = dest_root.to_path_buf();
    for segment in relative_path.split(['/', '\\']) {
        if segment.is_empty() {
            continue;
        }
        if segment == ".." || segment == "." {
            bail!("refusing traversal segment in '{}'", relative_path);
        }
        out.push(segment);
    }
    if !out.starts_with(dest_root) {
        bail!(
            "resolved path '{}' escaped destination directory '{}'",
            out.display(),
            dest_root.display()
        );
    }
    Ok(out)
}

/// Restore a finalized `.valv/` package to `dest_dir` using a bounded 3-stage pipeline,
/// verifying every chunk (stored + raw BLAKE3) and every reconstructed file (whole-file BLAKE3).
pub fn restore_package<F>(
    package_dir: &Path,
    dest_dir: &Path,
    cancel: &RestoreCancel,
    mut on_event: F,
) -> Result<RestoreResult>
where
    F: FnMut(RestoreEvent),
{
    let started = Instant::now();
    let manifest = Manifest::load_and_validate(&package_dir.join(MANIFEST_FILENAME))?;
    if !manifest.verified {
        bail!(
            "package '{}' is not marked verified; refusing to restore",
            package_dir.display()
        );
    }

    // Pre-validate every output path and chunk filename before writing a single byte!
    for chunk in &manifest.chunks {
        if !is_safe_chunk_filename(&chunk.filename) {
            bail!("unsafe chunk filename '{}'", chunk.filename);
        }
    }
    for file in &manifest.files {
        let _ = safe_join_dest(dest_dir, &file.relative_path)?;
    }
    for dir in &manifest.empty_dirs {
        let _ = safe_join_dest(dest_dir, dir)?;
    }

    fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed to create destination '{}'", dest_dir.display()))?;

    on_event(RestoreEvent::Started {
        total_chunks: manifest.chunks.len(),
        total_files: manifest.files.len(),
        total_raw_bytes: manifest.total_raw_bytes,
    });

    // Build inverted index: chunk_id -> ordered slices to write out.
    let mut chunk_targets: BTreeMap<u64, Vec<TargetWrite>> = BTreeMap::new();
    let mut remaining_bytes: Vec<u64> = Vec::with_capacity(manifest.files.len());
    for (file_idx, file) in manifest.files.iter().enumerate() {
        remaining_bytes.push(file.size);
        let mut running_offset = 0u64;
        for slice in &file.slices {
            chunk_targets
                .entry(slice.chunk_id)
                .or_default()
                .push(TargetWrite {
                    file_idx,
                    file_offset: running_offset,
                    offset_in_chunk: slice.offset_in_chunk,
                    length: slice.length,
                });
            running_offset = running_offset.saturating_add(slice.length);
        }
    }

    let data_dir = package_dir.join("data");
    let mut mtime_applied: Vec<bool> = vec![false; manifest.files.len()];
    let mut chunks_verified = 0usize;
    let mut raw_bytes_done = 0u64;
    let mut stored_bytes_done = 0u64;
    let mut cancelled = false;

    // Sort read order strictly by `(filename, offset)` so SMB reads stream linearly
    // byte 0 -> EOF even when chunks were written out of order by parallel compressors.
    let mut read_order: Vec<usize> = (0..manifest.chunks.len()).collect();
    read_order.sort_by(|&a, &b| {
        let ca = &manifest.chunks[a];
        let cb = &manifest.chunks[b];
        ca.filename.cmp(&cb.filename).then_with(|| ca.offset.cmp(&cb.offset))
    });

    // 3-stage bounded pipeline: Sequential SMB Read -> Verify + Decompress -> Seek-Safe SSD Write
    let pipeline_res: Result<()> = std::thread::scope(|scope| {
        let (stored_tx, stored_rx) = sync_channel::<Result<(usize, Vec<u8>)>>(RESTORE_PIPE_DEPTH);
        let (decoded_tx, decoded_rx) = sync_channel::<Result<DecodedChunk>>(RESTORE_PIPE_DEPTH);
        let (pool_tx, pool_rx) = sync_channel::<Vec<u8>>(RESTORE_PIPE_DEPTH + 1);
        for _ in 0..(RESTORE_PIPE_DEPTH + 1) {
            let _ = pool_tx.send(Vec::new());
        }

        let chunks_ref = &manifest.chunks;
        let read_order_ref = &read_order;
        let data_dir_ref = &data_dir;
        let cancel_r = cancel;
        let reader_handle = scope.spawn(move || {
            // Keep one FILE_FLAG_SEQUENTIAL_SCAN + 4 MiB BufReader handle open per pack shard.
            let mut open_pack: Option<(String, BufReader<File>, u64)> = None;
            for &idx in read_order_ref {
                if cancel_r.is_cancelled() {
                    break;
                }
                let chunk = &chunks_ref[idx];
                let read_res: Result<Vec<u8>> = (|| {
                    let need_open = open_pack
                        .as_ref()
                        .map(|(name, _, _)| name != &chunk.filename)
                        .unwrap_or(true);
                    if need_open {
                        let chunk_path = data_dir_ref.join(&chunk.filename);
                        let fh = open_sequential_read(&chunk_path).with_context(|| {
                            format!("failed opening vault file '{}'", chunk_path.display())
                        })?;
                        let br = BufReader::with_capacity(RESTORE_READ_BUF_BYTES, fh);
                        open_pack = Some((chunk.filename.clone(), br, 0));
                    }
                    let (_, br, cur_pos) = open_pack.as_mut().expect("pack handle open");
                    if *cur_pos != chunk.offset {
                        br.seek(SeekFrom::Start(chunk.offset))?;
                        *cur_pos = chunk.offset;
                    }
                    let mut buf = pool_rx.recv().unwrap_or_default();
                    let needed = chunk.stored_size as usize;
                    if buf.capacity() < needed {
                        buf.reserve(needed - buf.capacity());
                    }
                    buf.resize(needed, 0);
                    br.read_exact(&mut buf).with_context(|| {
                        format!(
                            "failed reading chunk {} from '{}' at offset {}",
                            chunk.id, chunk.filename, chunk.offset
                        )
                    })?;
                    *cur_pos = cur_pos.saturating_add(chunk.stored_size);
                    Ok(buf)
                })();
                let failed = read_res.is_err();
                if stored_tx.send(read_res.map(|b| (idx, b))).is_err() || failed {
                    break;
                }
            }
        });

        let cancel_d = cancel;
        let decoder_handle = scope.spawn(move || {
            for msg in stored_rx {
                if cancel_d.is_cancelled() {
                    break;
                }
                let (idx, stored_bytes) = match msg {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = decoded_tx.send(Err(err));
                        break;
                    }
                };
                let chunk = &chunks_ref[idx];
                let decoded_res: Result<DecodedChunk> = (|| {
                    if stored_bytes.len() as u64 != chunk.stored_size {
                        bail!(
                            "chunk {} stored size mismatch ({} != {})",
                            chunk.id,
                            stored_bytes.len(),
                            chunk.stored_size
                        );
                    }
                    if !verify_bytes(&stored_bytes, &chunk.stored_blake3) {
                        bail!(
                            "chunk {} failed stored BLAKE3 checksum — data corruption detected!",
                            chunk.id
                        );
                    }
                    let raw_bytes = decompress_bytes_with_hint(
                        &stored_bytes,
                        chunk.algorithm,
                        chunk.raw_size as usize,
                    )
                    .with_context(|| {
                        format!(
                            "failed decompressing chunk {} ({})",
                            chunk.id,
                            chunk.algorithm.display_name()
                        )
                    })?;
                    if raw_bytes.len() as u64 != chunk.raw_size {
                        bail!(
                            "chunk {} decompressed size mismatch ({} != {})",
                            chunk.id,
                            raw_bytes.len(),
                            chunk.raw_size
                        );
                    }
                    if !verify_bytes(&raw_bytes, &chunk.raw_blake3) {
                        bail!(
                            "chunk {} failed raw BLAKE3 checksum after decompression — corruption detected!",
                            chunk.id
                        );
                    }
                    Ok(DecodedChunk {
                        id: chunk.id,
                        raw_size: chunk.raw_size,
                        stored_size: chunk.stored_size,
                        raw_bytes,
                    })
                })();
                // Immediately recycle compressed chunk buffer back to the SMB reader thread!
                let _ = pool_tx.try_send(stored_bytes);

                let failed = decoded_res.is_err();
                if decoded_tx.send(decoded_res).is_err() || failed {
                    break;
                }
            }
        });

        // Stage 3: seek-safe buffered SSD writer with open-handle mtime restoration
        let mut active_writer: Option<(usize, BufWriter<File>, u64)> = None;
        let mut write_err: Option<anyhow::Error> = None;

        for msg in decoded_rx {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            let decoded = match msg {
                Ok(d) => d,
                Err(err) => {
                    write_err = Some(err);
                    break;
                }
            };

            if let Some(targets) = chunk_targets.get(&decoded.id) {
                for target in targets {
                    let s = target.offset_in_chunk as usize;
                    let e = s + target.length as usize;
                    let slice = &decoded.raw_bytes[s..e];

                    let need_open = active_writer
                        .as_ref()
                        .map(|(idx, _, _)| *idx != target.file_idx)
                        .unwrap_or(true);

                    if need_open {
                        if let Some((prev_idx, mut prev_writer, _)) = active_writer.take() {
                            if let Err(err) = prev_writer.flush() {
                                write_err = Some(err.into());
                                break;
                            }
                            if remaining_bytes[prev_idx] == 0 {
                                if let Some(st) =
                                    meta_to_system_time(&manifest.files[prev_idx].metadata)
                                {
                                    if prev_writer.get_ref().set_modified(st).is_ok() {
                                        mtime_applied[prev_idx] = true;
                                    }
                                }
                            }
                        }
                        let file_entry = &manifest.files[target.file_idx];
                        let out_path = match safe_join_dest(dest_dir, &file_entry.relative_path) {
                            Ok(p) => p,
                            Err(err) => {
                                write_err = Some(err);
                                break;
                            }
                        };
                        if let Some(parent) = out_path.parent() {
                            if let Err(err) = fs::create_dir_all(parent).with_context(|| {
                                format!("failed creating directory '{}'", parent.display())
                            }) {
                                write_err = Some(err);
                                break;
                            }
                        }
                        let mut fh = match OpenOptions::new()
                            .create(true)
                            .write(true)
                            .read(false)
                            .open(&out_path)
                            .with_context(|| {
                                format!("failed opening output file '{}'", out_path.display())
                            }) {
                            Ok(f) => f,
                            Err(err) => {
                                write_err = Some(err);
                                break;
                            }
                        };
                        if let Err(err) = fh.seek(SeekFrom::Start(target.file_offset)) {
                            write_err = Some(err.into());
                            break;
                        }
                        active_writer = Some((
                            target.file_idx,
                            BufWriter::with_capacity(RESTORE_BUF_WRITER_BYTES, fh),
                            target.file_offset,
                        ));
                    }

                    if let Some((_, ref mut bw, ref mut cur_pos)) = active_writer {
                        // Explicit seek whenever out-of-order chunk slices land non-contiguously.
                        if *cur_pos != target.file_offset {
                            if let Err(err) = bw.seek(SeekFrom::Start(target.file_offset)) {
                                write_err = Some(err.into());
                                break;
                            }
                            *cur_pos = target.file_offset;
                        }
                        if let Err(err) = bw.write_all(slice) {
                            write_err = Some(err.into());
                            break;
                        }
                        *cur_pos = cur_pos.saturating_add(target.length);
                        remaining_bytes[target.file_idx] =
                            remaining_bytes[target.file_idx].saturating_sub(target.length);
                    }
                }
            }

            if write_err.is_some() {
                break;
            }

            chunks_verified += 1;
            raw_bytes_done = raw_bytes_done.saturating_add(decoded.raw_size);
            stored_bytes_done = stored_bytes_done.saturating_add(decoded.stored_size);
            on_event(RestoreEvent::ChunkProgress {
                completed_chunks: chunks_verified,
                total_chunks: manifest.chunks.len(),
                raw_bytes_done,
                stored_bytes_done,
                total_raw_bytes: manifest.total_raw_bytes,
                elapsed: started.elapsed(),
            });
        }

        // Flush & apply mtime on the very last open writer
        if let Some((last_idx, mut last_writer, _)) = active_writer.take() {
            if let Err(err) = last_writer.flush() {
                if write_err.is_none() {
                    write_err = Some(err.into());
                }
            }
            if remaining_bytes[last_idx] == 0 {
                if let Some(st) = meta_to_system_time(&manifest.files[last_idx].metadata) {
                    if last_writer.get_ref().set_modified(st).is_ok() {
                        mtime_applied[last_idx] = true;
                    }
                }
            }
            let _ = last_writer.get_ref().sync_all();
        }

        let _ = reader_handle.join();
        let _ = decoder_handle.join();

        if let Some(err) = write_err {
            return Err(err);
        }
        Ok(())
    });

    pipeline_res?;

    if cancelled || cancel.is_cancelled() {
        return Ok(RestoreResult {
            dest_dir: dest_dir.to_path_buf(),
            game_name: manifest.game_name,
            files_restored: 0,
            empty_dirs_restored: 0,
            chunks_verified,
            symlinks_noted: manifest.symlinks.len(),
            total_raw_bytes: manifest.total_raw_bytes,
            total_stored_bytes: manifest.total_stored_bytes,
            restore_elapsed: started.elapsed(),
            verify_elapsed: Duration::ZERO,
            elapsed: started.elapsed(),
            cancelled: true,
        });
    }

    // 2. Recreate 0-byte files (not represented in chunk slices)
    for (idx, file_entry) in manifest.files.iter().enumerate() {
        if file_entry.size == 0 {
            let out_path = safe_join_dest(dest_dir, &file_entry.relative_path)?;
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let fh = File::create(&out_path)
                .with_context(|| format!("failed creating empty file '{}'", out_path.display()))?;
            if let Some(st) = meta_to_system_time(&file_entry.metadata) {
                if fh.set_modified(st).is_ok() {
                    mtime_applied[idx] = true;
                }
            }
        }
    }

    // 3. Recreate empty directories preserved from the original game
    for rel_dir in &manifest.empty_dirs {
        let dir_path = safe_join_dest(dest_dir, rel_dir)?;
        fs::create_dir_all(&dir_path)
            .with_context(|| format!("failed creating empty directory '{}'", dir_path.display()))?;
    }

    let restore_elapsed = started.elapsed();

    // 4. Whole-file BLAKE3 verification + remaining metadata (readonly / Unix mode)
    let verify_started = Instant::now();
    let total_files = manifest.files.len();
    for (idx, file_entry) in manifest.files.iter().enumerate() {
        if cancel.is_cancelled() {
            return Ok(RestoreResult {
                dest_dir: dest_dir.to_path_buf(),
                game_name: manifest.game_name,
                files_restored: idx,
                empty_dirs_restored: manifest.empty_dirs.len(),
                chunks_verified,
                symlinks_noted: manifest.symlinks.len(),
                total_raw_bytes: manifest.total_raw_bytes,
                total_stored_bytes: manifest.total_stored_bytes,
                restore_elapsed,
                verify_elapsed: verify_started.elapsed(),
                elapsed: started.elapsed(),
                cancelled: true,
            });
        }

        let out_path = safe_join_dest(dest_dir, &file_entry.relative_path)?;
        let meta = fs::metadata(&out_path)
            .with_context(|| format!("missing restored file '{}'", out_path.display()))?;
        if meta.len() != file_entry.size {
            bail!(
                "restored file '{}' size mismatch ({} != {})",
                file_entry.relative_path,
                meta.len(),
                file_entry.size
            );
        }
        let ok = verify_file_hash(&out_path, &file_entry.blake3).with_context(|| {
            format!("failed hashing restored file '{}'", file_entry.relative_path)
        })?;
        if !ok {
            bail!(
                "restored file '{}' failed final whole-file BLAKE3 verification!",
                file_entry.relative_path
            );
        }

        // Only re-open for mtime if it wasn't already applied on the open writer handle
        apply_remaining_metadata(&out_path, &file_entry.metadata, mtime_applied[idx]);

        on_event(RestoreEvent::VerifyingFiles {
            verified: idx + 1,
            total: total_files,
        });
    }
    let verify_elapsed = verify_started.elapsed();

    Ok(RestoreResult {
        dest_dir: dest_dir.to_path_buf(),
        game_name: manifest.game_name,
        files_restored: total_files,
        empty_dirs_restored: manifest.empty_dirs.len(),
        chunks_verified,
        symlinks_noted: manifest.symlinks.len(),
        total_raw_bytes: manifest.total_raw_bytes,
        total_stored_bytes: manifest.total_stored_bytes,
        restore_elapsed,
        verify_elapsed,
        elapsed: started.elapsed(),
        cancelled: false,
    })
}

/// Read-only deep integrity audit of a finalized `.valv/` package.
/// Verifies manifest schema, every chunk's stored BLAKE3, lossless decompression,
/// and decompressed raw BLAKE3 checksum without modifying or extracting files.
pub fn verify_package_deep<F>(package_dir: &Path, mut on_progress: F) -> Result<VerifyReport>
where
    F: FnMut(usize, usize),
{
    let started = Instant::now();
    let manifest = Manifest::load_and_validate(&package_dir.join(MANIFEST_FILENAME))?;
    if !manifest.verified {
        bail!("package manifest is not marked verified");
    }

    let data_dir = package_dir.join("data");
    let total = manifest.chunks.len();

    // Sort strictly by `(filename, offset)` and reuse a single buffer + 4 MiB sequential handle.
    let mut read_order: Vec<usize> = (0..manifest.chunks.len()).collect();
    read_order.sort_by(|&a, &b| {
        let ca = &manifest.chunks[a];
        let cb = &manifest.chunks[b];
        ca.filename.cmp(&cb.filename).then_with(|| ca.offset.cmp(&cb.offset))
    });

    let mut open_pack: Option<(String, BufReader<File>, u64)> = None;
    let mut stored_bytes = Vec::new();

    for (done_idx, &chunk_idx) in read_order.iter().enumerate() {
        let chunk = &manifest.chunks[chunk_idx];
        if !is_safe_chunk_filename(&chunk.filename) {
            bail!("unsafe chunk filename '{}'", chunk.filename);
        }
        let need_open = open_pack
            .as_ref()
            .map(|(name, _, _)| name != &chunk.filename)
            .unwrap_or(true);
        if need_open {
            let chunk_path = data_dir.join(&chunk.filename);
            let fh = open_sequential_read(&chunk_path).with_context(|| {
                format!("missing or unreadable vault file '{}'", chunk_path.display())
            })?;
            open_pack = Some((
                chunk.filename.clone(),
                BufReader::with_capacity(RESTORE_READ_BUF_BYTES, fh),
                0,
            ));
        }
        let (_, br, cur_pos) = open_pack.as_mut().expect("pack handle open");
        if *cur_pos != chunk.offset {
            br.seek(SeekFrom::Start(chunk.offset))?;
            *cur_pos = chunk.offset;
        }
        let needed = chunk.stored_size as usize;
        if stored_bytes.capacity() < needed {
            stored_bytes.reserve(needed - stored_bytes.capacity());
        }
        stored_bytes.resize(needed, 0);
        br.read_exact(&mut stored_bytes).with_context(|| {
            format!(
                "missing or truncated chunk {} in '{}' at offset {}",
                chunk.id, chunk.filename, chunk.offset
            )
        })?;
        *cur_pos = cur_pos.saturating_add(chunk.stored_size);
        if !verify_bytes(&stored_bytes, &chunk.stored_blake3) {
            bail!("chunk {} stored BLAKE3 mismatch — corrupted!", chunk.id);
        }
        let raw_bytes = decompress_bytes_with_hint(
            &stored_bytes,
            chunk.algorithm,
            chunk.raw_size as usize,
        )
        .with_context(|| format!("chunk {} decompression failed", chunk.id))?;
        if raw_bytes.len() as u64 != chunk.raw_size {
            bail!(
                "chunk {} raw size mismatch ({} != {})",
                chunk.id,
                raw_bytes.len(),
                chunk.raw_size
            );
        }
        if !verify_bytes(&raw_bytes, &chunk.raw_blake3) {
            bail!("chunk {} raw BLAKE3 mismatch after decompression!", chunk.id);
        }
        on_progress(done_idx + 1, total);
    }

    Ok(VerifyReport {
        package_dir: package_dir.to_path_buf(),
        game_name: manifest.game_name,
        chunks_verified: total,
        files_declared: manifest.total_files,
        total_raw_bytes: manifest.total_raw_bytes,
        total_stored_bytes: manifest.total_stored_bytes,
        elapsed: started.elapsed(),
    })
}

fn meta_to_system_time(meta: &FileMetadataSnapshot) -> Option<SystemTime> {
    let secs = meta.modified_unix_secs?;
    let nanos = meta.modified_nanos.unwrap_or(0);
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(secs as u64, nanos))
    } else {
        UNIX_EPOCH.checked_sub(Duration::new((-secs) as u64, nanos))
    }
}

/// Apply fallback mtime (only if not already set on open handle), Unix mode, and read-only flag.
fn apply_remaining_metadata(path: &Path, meta: &FileMetadataSnapshot, mtime_already_set: bool) {
    if !mtime_already_set {
        if let Some(st) = meta_to_system_time(meta) {
            if let Ok(fh) = OpenOptions::new().write(true).open(path) {
                let _ = fh.set_modified(st);
            }
        }
    }

    #[cfg(unix)]
    if let Some(mode) = meta.unix_mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }

    if meta.readonly {
        if let Ok(mut perms) = fs::metadata(path).map(|m| m.permissions()) {
            perms.set_readonly(true);
            let _ = fs::set_permissions(path, perms);
        }
    }
}
