//! Safe server-side chunk writer, integrity verifier, and atomic package finalizer.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use uuid::Uuid;

use crate::package::chunk::{is_safe_chunk_filename, ChunkRecord};
use crate::package::manifest::{Manifest, PackagePaths};
use crate::utils::filesystem::atomic_write_file;
use crate::utils::hashing::verify_file_hash;

/// Atomically write a chunk file under `data_dir` (temp file -> flush -> [optional sync_all]
/// -> rename) and optionally re-read it back to verify its BLAKE3 digest.
///
/// Metadata files (`checkpoint.json`, `manifest.json`, `package_info.json`) always
/// use hard `sync_all()` via `atomic_write_file`.
pub fn write_and_verify_chunk(
    data_dir: &Path,
    record: &ChunkRecord,
    bytes: &[u8],
    verify_after_write: bool,
    sync_per_chunk: bool,
    max_retries: u32,
) -> Result<()> {
    if !is_safe_chunk_filename(&record.filename) {
        bail!("refusing to write unsafe chunk filename '{}'", record.filename);
    }
    if bytes.len() as u64 != record.stored_size {
        bail!(
            "chunk {} byte length mismatch before write ({} != {})",
            record.id,
            bytes.len(),
            record.stored_size
        );
    }

    let final_path = data_dir.join(&record.filename);
    let attempts = max_retries.max(1);
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 1..=attempts {
        let res = write_chunk_once(
            &final_path,
            data_dir,
            &record.filename,
            bytes,
            &record.stored_blake3,
            verify_after_write,
            sync_per_chunk,
        );
        match res {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < attempts {
                    thread::sleep(Duration::from_millis(150 * u64::from(attempt)));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed writing chunk {}", record.id)))
}

fn write_chunk_once(
    final_path: &Path,
    data_dir: &Path,
    filename: &str,
    bytes: &[u8],
    expected_blake3: &str,
    verify_after_write: bool,
    sync_per_chunk: bool,
) -> Result<()> {
    let temp_path = data_dir.join(format!(".{}.{}.tmp", filename, Uuid::new_v4().simple()));

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&temp_path)
            .with_context(|| format!("failed to create temp chunk {}", temp_path.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("failed to write temp chunk {}", temp_path.display()))?;
        f.flush()?;
        if sync_per_chunk {
            f.sync_all()?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    // Move temp chunk into canonical location (handle Windows replace cleanly)
    if let Err(rename_err) = fs::rename(&temp_path, final_path) {
        #[cfg(windows)]
        if final_path.exists() {
            let _ = fs::remove_file(final_path);
            if let Err(e2) = fs::rename(&temp_path, final_path) {
                let _ = fs::remove_file(&temp_path);
                return Err(e2).with_context(|| {
                    format!("failed to replace chunk {}", final_path.display())
                });
            }
        } else {
            let _ = fs::remove_file(&temp_path);
            return Err(rename_err).with_context(|| {
                format!("failed to rename temp chunk to {}", final_path.display())
            });
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(&temp_path);
            return Err(rename_err).with_context(|| {
                format!("failed to rename temp chunk to {}", final_path.display())
            });
        }
    }

    if verify_after_write {
        let valid = verify_file_hash(final_path, expected_blake3).with_context(|| {
            format!("read-back BLAKE3 check failed for {}", final_path.display())
        })?;
        if !valid {
            let _ = fs::remove_file(final_path);
            bail!(
                "integrity mismatch after writing chunk '{}': read-back BLAKE3 did not match",
                filename
            );
        }
    }

    Ok(())
}

/// Remove any leftover `.tmp` chunk files inside `data_dir` from an abrupt crash.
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

/// Verify chunks listed in `manifest` exist under `data_dir` with exact stored byte length,
/// and BLAKE3-verify either every chunk (`verify_all_bytes = true`) or any chunk not present
/// in `already_verified_ids`.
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
    for (idx, chunk) in manifest.chunks.iter().enumerate() {
        if !is_safe_chunk_filename(&chunk.filename) {
            bail!("unsafe chunk filename '{}'", chunk.filename);
        }
        let path = data_dir.join(&chunk.filename);
        let meta = fs::metadata(&path)
            .with_context(|| format!("missing chunk file {}", path.display()))?;
        if meta.len() != chunk.stored_size {
            bail!(
                "chunk {} size mismatch ({} != {})",
                chunk.id,
                meta.len(),
                chunk.stored_size
            );
        }
        if verify_all_bytes || !already_verified_ids.contains(&chunk.id) {
            let ok = verify_file_hash(&path, &chunk.stored_blake3)
                .with_context(|| format!("failed reading chunk {} during verification", chunk.id))?;
            if !ok {
                bail!(
                    "chunk {} failed final BLAKE3 verification — package NOT finalized",
                    chunk.id
                );
            }
        }
        on_progress(idx + 1, total);
    }
    Ok(())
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

    // Remove temporary resume checkpoint only after manifest is safely on disk.
    let cp_path = paths.partial_checkpoint_path();
    if cp_path.exists() {
        let _ = fs::remove_file(&cp_path);
    }

    // Same-directory rename: exposes the complete package atomically.
    fs::rename(&paths.partial_dir, &paths.final_dir).with_context(|| {
        format!(
            "failed to rename '{}' to '{}'",
            paths.partial_dir.display(),
            paths.final_dir.display()
        )
    })?;

    Ok(())
}
