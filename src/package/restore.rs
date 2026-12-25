//! Verified, bounded-memory package restoration and deep integrity auditing (Phase 4.2).
//!
//! Pipeline (exact reverse of Phase 3 streaming transfer):
//! ```text
//! SERVER STORAGE (.valv/data/chunk_NNNNNN)
//!       |
//!       v
//! CHUNK READER (single-pass, bounded memory — 1 chunk at a time)
//!       |
//!       v
//! STORED BLAKE3 VERIFICATION
//!       |
//!       v
//! LOSSLESS DECOMPRESSION (Zstd / LZ4 / None) + RAW BLAKE3 VERIFICATION
//!       |
//!       v
//! FILE RECONSTRUCTION (traversal-guarded, creates empty dirs & 0-byte files)
//!       |
//!       v
//! WHOLE-FILE BLAKE3 VERIFICATION + METADATA RESTORATION (mtime, readonly, Unix mode)
//! ```

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::compression::decompress_bytes;
use crate::package::chunk::is_safe_chunk_filename;
use crate::package::manifest::{Manifest, MANIFEST_FILENAME};
use crate::scanner::enumerator::{validate_relative_path, FileMetadataSnapshot};
use crate::utils::hashing::{verify_bytes, verify_file_hash};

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

/// Restore a finalized `.valv/` package to `dest_dir` with full chunk + whole-file
/// BLAKE3 verification and restoration of empty directories and file metadata.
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

    // Pre-validate every output path before writing a single byte to disk!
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
    // Ensures every chunk is read from SMB, BLAKE3-verified, and decompressed EXACTLY ONCE.
    let mut chunk_targets: BTreeMap<u64, Vec<TargetWrite>> = BTreeMap::new();
    for (file_idx, file) in manifest.files.iter().enumerate() {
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
    let mut chunks_verified = 0usize;
    let mut raw_bytes_done = 0u64;
    let mut active_writer: Option<(usize, File)> = None;

    // 1. Stream chunks sequentially (bounded memory: 1 chunk at a time)
    for chunk in &manifest.chunks {
        if cancel.is_cancelled() {
            drop(active_writer);
            return Ok(RestoreResult {
                dest_dir: dest_dir.to_path_buf(),
                game_name: manifest.game_name,
                files_restored: 0,
                empty_dirs_restored: 0,
                chunks_verified,
                symlinks_noted: manifest.symlinks.len(),
                total_raw_bytes: manifest.total_raw_bytes,
                elapsed: started.elapsed(),
                cancelled: true,
            });
        }

        if !is_safe_chunk_filename(&chunk.filename) {
            bail!("unsafe chunk filename '{}'", chunk.filename);
        }
        let chunk_path = data_dir.join(&chunk.filename);
        let stored_bytes = fs::read(&chunk_path).with_context(|| {
            format!("failed reading chunk '{}' from vault", chunk_path.display())
        })?;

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

        let raw_bytes = decompress_bytes(&stored_bytes, chunk.algorithm).with_context(|| {
            format!("failed decompressing chunk {} ({})", chunk.id, chunk.algorithm.display_name())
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

        if let Some(targets) = chunk_targets.get(&chunk.id) {
            for target in targets {
                let s = target.offset_in_chunk as usize;
                let e = s + target.length as usize;
                let slice = &raw_bytes[s..e];

                let need_open = active_writer
                    .as_ref()
                    .map(|(idx, _)| *idx != target.file_idx)
                    .unwrap_or(true);

                if need_open {
                    if let Some((_, mut prev)) = active_writer.take() {
                        prev.flush()?;
                    }
                    let file_entry = &manifest.files[target.file_idx];
                    let out_path = safe_join_dest(dest_dir, &file_entry.relative_path)?;
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent).with_context(|| {
                            format!("failed creating directory '{}'", parent.display())
                        })?;
                    }
                    let mut fh = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .read(false)
                        .open(&out_path)
                        .with_context(|| {
                            format!("failed opening output file '{}'", out_path.display())
                        })?;
                    fh.seek(SeekFrom::Start(target.file_offset))?;
                    active_writer = Some((target.file_idx, fh));
                }

                if let Some((_, ref mut fh)) = active_writer {
                    fh.seek(SeekFrom::Start(target.file_offset))?;
                    fh.write_all(slice)?;
                }
            }
        }

        chunks_verified += 1;
        raw_bytes_done = raw_bytes_done.saturating_add(chunk.raw_size);
        on_event(RestoreEvent::ChunkProgress {
            completed_chunks: chunks_verified,
            total_chunks: manifest.chunks.len(),
            raw_bytes_done,
            total_raw_bytes: manifest.total_raw_bytes,
            elapsed: started.elapsed(),
        });
    }

    if let Some((_, mut fh)) = active_writer.take() {
        fh.flush()?;
        fh.sync_all()?;
    }

    // 2. Recreate 0-byte files (not represented in chunk slices)
    for file_entry in &manifest.files {
        if file_entry.size == 0 {
            let out_path = safe_join_dest(dest_dir, &file_entry.relative_path)?;
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            File::create(&out_path)
                .with_context(|| format!("failed creating empty file '{}'", out_path.display()))?;
        }
    }

    // 3. Recreate empty directories preserved from the original game
    for rel_dir in &manifest.empty_dirs {
        let dir_path = safe_join_dest(dest_dir, rel_dir)?;
        fs::create_dir_all(&dir_path)
            .with_context(|| format!("failed creating empty directory '{}'", dir_path.display()))?;
    }

    // 4. Whole-file BLAKE3 verification + metadata restoration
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

        apply_file_metadata(&out_path, &file_entry.metadata);

        on_event(RestoreEvent::VerifyingFiles {
            verified: idx + 1,
            total: total_files,
        });
    }

    Ok(RestoreResult {
        dest_dir: dest_dir.to_path_buf(),
        game_name: manifest.game_name,
        files_restored: total_files,
        empty_dirs_restored: manifest.empty_dirs.len(),
        chunks_verified,
        symlinks_noted: manifest.symlinks.len(),
        total_raw_bytes: manifest.total_raw_bytes,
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

    for (idx, chunk) in manifest.chunks.iter().enumerate() {
        if !is_safe_chunk_filename(&chunk.filename) {
            bail!("unsafe chunk filename '{}'", chunk.filename);
        }
        let chunk_path = data_dir.join(&chunk.filename);
        let stored_bytes = fs::read(&chunk_path)
            .with_context(|| format!("missing or unreadable chunk '{}'", chunk_path.display()))?;
        if stored_bytes.len() as u64 != chunk.stored_size {
            bail!(
                "chunk {} size mismatch ({} != {})",
                chunk.id,
                stored_bytes.len(),
                chunk.stored_size
            );
        }
        if !verify_bytes(&stored_bytes, &chunk.stored_blake3) {
            bail!("chunk {} stored BLAKE3 mismatch — corrupted!", chunk.id);
        }
        let raw_bytes = decompress_bytes(&stored_bytes, chunk.algorithm).with_context(|| {
            format!("chunk {} decompression failed", chunk.id)
        })?;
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
        on_progress(idx + 1, total);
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

/// Best-effort restoration of modification time, Unix permission bits, and read-only flag.
/// Applies `readonly` last so timestamps and writes always succeed first.
fn apply_file_metadata(path: &Path, meta: &FileMetadataSnapshot) {
    if let Some(secs) = meta.modified_unix_secs {
        let nanos = meta.modified_nanos.unwrap_or(0);
        let target_time = if secs >= 0 {
            UNIX_EPOCH.checked_add(Duration::new(secs as u64, nanos))
        } else {
            UNIX_EPOCH.checked_sub(Duration::new((-secs) as u64, nanos))
        };
        if let Some(st) = target_time {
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

/// Suppress unused import warnings on platforms where `SystemTime` is only needed indirectly.
#[allow(dead_code)]
fn _assert_system_time_type(_: SystemTime) {}
