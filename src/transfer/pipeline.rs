//! Bounded-memory concurrent streaming transfer pipeline (Phase 3).
//!
//! Coordinates:
//! - Stage 1: Read-only streaming chunk reader + single-pass per-file BLAKE3
//! - Stage 2: Parallel compression pool (parallel `raw_blake3` + Zstd/LZ4/raw fallback)
//! - Stage 3: Parallel atomic SMB chunk writer (configurable `sync_per_chunk` & `verify_mode`)
//! - Lock-free-I/O periodic checkpoints with verified resume & duplicate chunk detection
//! - Final verification pass (single-pass or paranoid) + atomic `.partial/` -> `.valv/` rename

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::compression::{compress_if_smaller, CompressionAlgorithm};
use crate::config::{TransferConfig, VerifyMode};
use crate::package::chunk::{chunk_filename, ChunkRecord};
use crate::package::manifest::{Manifest, ManifestFileEntry, PackagePaths};
use crate::scanner::analyzer::TransferPlan;
use crate::transfer::checkpoint::{verify_resumable_chunk, TransferCheckpoint};
use crate::transfer::receiver::{
    cleanup_orphan_temp_files, finalize_package, verify_complete_package_chunks,
    write_and_verify_chunk,
};
use crate::transfer::sender::{expected_chunk_count, stream_source_chunks};
use crate::utils::hashing::hash_bytes;

const CHECKPOINT_SAVE_INTERVAL: Duration = Duration::from_secs(5);

/// Cooperative cancellation handle (used by Ctrl+C handler to pause & checkpoint cleanly).
#[derive(Clone, Default)]
pub struct TransferCancel(Arc<AtomicBool>);

impl TransferCancel {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub fn inner(&self) -> Arc<AtomicBool> {
        self.0.clone()
    }
}

/// Result of inspecting the destination vault for existing `.valv/` or `.partial/` packages.
#[derive(Debug, Clone)]
pub enum ExistingPackageState {
    None,
    CompletedExists(PathBuf),
    PartialCompatible(TransferCheckpoint),
    PartialIncompatible(String),
}

/// Inspect `<vault_root>` for an existing finalized or interrupted package.
pub fn inspect_existing_package(
    vault_root: &Path,
    plan: &TransferPlan,
    transfer_cfg: &TransferConfig,
) -> ExistingPackageState {
    let paths = PackagePaths::new(vault_root, &plan.package_name);
    if paths.final_dir.exists() {
        return ExistingPackageState::CompletedExists(paths.final_dir);
    }
    if !paths.partial_dir.exists() {
        return ExistingPackageState::None;
    }

    let cp_path = paths.partial_checkpoint_path();
    match TransferCheckpoint::load(&cp_path) {
        Ok(Some(cp)) => {
            if cp.is_compatible_with(plan, transfer_cfg.chunk_size_bytes()) {
                ExistingPackageState::PartialCompatible(cp)
            } else {
                ExistingPackageState::PartialIncompatible(
                    "existing partial transfer was created from different source files or chunk settings"
                        .into(),
                )
            }
        }
        Ok(None) => ExistingPackageState::PartialIncompatible(
            "existing partial directory has no checkpoint.json".into(),
        ),
        Err(err) => ExistingPackageState::PartialIncompatible(err.to_string()),
    }
}

/// Real-time progress events emitted during transfer.
#[derive(Debug, Clone)]
pub enum TransferEvent {
    Started {
        total_chunks: u64,
        total_raw_bytes: u64,
        resumable_chunks: usize,
    },
    ChunkProgress {
        completed_chunks: u64,
        total_chunks: u64,
        resumed_chunks: u64,
        raw_bytes_done: u64,
        stored_bytes_done: u64,
        total_raw_bytes: u64,
        elapsed: Duration,
    },
    Verifying {
        verified: usize,
        total: usize,
    },
    Finalizing,
}

/// Final outcome of `execute_transfer`.
#[derive(Debug, Clone)]
pub enum TransferResult {
    Completed {
        package_dir: PathBuf,
        package_uuid: Uuid,
        total_files: usize,
        total_chunks: usize,
        resumed_chunks: u64,
        total_raw_bytes: u64,
        total_stored_bytes: u64,
        verify_mode: VerifyMode,
        transfer_elapsed: Duration,
        verify_elapsed: Duration,
        elapsed: Duration,
    },
    Cancelled {
        partial_dir: PathBuf,
        saved_chunks: usize,
        total_chunks: u64,
    },
}

struct PreparedChunk {
    record: ChunkRecord,
    bytes: Vec<u8>,
}

/// Execute a full bounded-memory, verified, resumable transfer into `vault_root`.
///
/// The original source directory is NEVER modified or deleted.
#[allow(clippy::too_many_arguments)]
pub async fn execute_transfer<F>(
    vault_root: &Path,
    vault_uuid: Option<Uuid>,
    plan: &TransferPlan,
    transfer_cfg: &TransferConfig,
    resume_checkpoint: Option<TransferCheckpoint>,
    discard_existing_partial: bool,
    cancel: TransferCancel,
    mut on_event: F,
) -> Result<TransferResult>
where
    F: FnMut(TransferEvent) + Send + 'static,
{
    let paths = PackagePaths::new(vault_root, &plan.package_name);
    if paths.final_dir.exists() {
        bail!(
            "package '{}' already exists in vault; refusing to overwrite",
            paths.final_dir.display()
        );
    }

    if discard_existing_partial && paths.partial_dir.exists() {
        fs::remove_dir_all(&paths.partial_dir).with_context(|| {
            format!(
                "failed to remove previous partial directory '{}'",
                paths.partial_dir.display()
            )
        })?;
    }

    fs::create_dir_all(paths.partial_data_dir())
        .with_context(|| format!("failed to create '{}'", paths.partial_data_dir().display()))?;
    fs::create_dir_all(paths.partial_metadata_dir()).with_context(|| {
        format!(
            "failed to create '{}'",
            paths.partial_metadata_dir().display()
        )
    })?;

    // Clean leftover `.tmp` chunk fragments from any prior interrupted run.
    let _ = cleanup_orphan_temp_files(&paths.partial_data_dir());

    let chunk_size = transfer_cfg.chunk_size_bytes();
    let total_chunks = expected_chunk_count(plan.snapshot.total_bytes, chunk_size);
    let total_raw_bytes = plan.snapshot.total_bytes;
    let verify_mode = transfer_cfg.verify_mode;
    let verify_per_chunk = verify_mode.verify_per_chunk();
    let sync_per_chunk = transfer_cfg.sync_per_chunk;

    let initial_cp = match resume_checkpoint {
        Some(cp) if cp.is_compatible_with(plan, chunk_size) => cp,
        _ => TransferCheckpoint::new(plan, chunk_size),
    };
    let resumable_count = initial_cp.completed_chunks.len();
    let package_uuid = initial_cp.package_uuid;
    let created_at = initial_cp.started_at;

    // Persist initial checkpoint immediately so partial dir is always self-describing.
    initial_cp.save_atomic(&paths.partial_checkpoint_path())?;

    let started = Instant::now();
    on_event(TransferEvent::Started {
        total_chunks,
        total_raw_bytes,
        resumable_chunks: resumable_count,
    });

    // Bounded channels guarantee strict memory ceiling.
    let raw_cap = transfer_cfg.max_buffer_chunks.max(2);
    let write_cap = (transfer_cfg.transfer_concurrency.max(1) * 2).max(2);
    let (raw_tx, mut raw_rx) = mpsc::channel(raw_cap);
    let (file_tx, mut file_rx) = mpsc::channel::<ManifestFileEntry>(128);
    let (write_tx, mut write_rx) = mpsc::channel::<PreparedChunk>(write_cap);

    // Stage 1: streaming read-only file reader (single-pass per-file BLAKE3 only)
    let source_root = plan.snapshot.root_path.clone();
    let files_owned = plan.snapshot.files.clone();
    let reader_cancel = cancel.inner();
    let reader_handle = tokio::task::spawn_blocking(move || {
        stream_source_chunks(
            &source_root,
            &files_owned,
            chunk_size,
            raw_tx,
            file_tx,
            reader_cancel,
        )
    });

    // Collect ManifestFileEntry records concurrently
    let files_collector = tokio::spawn(async move {
        let mut collected = Vec::new();
        while let Some(entry) = file_rx.recv().await {
            collected.push(entry);
        }
        collected
    });

    // Shared checkpoint, verified chunk IDs, & progress state
    let cp_shared = Arc::new(Mutex::new(initial_cp));
    let verified_ids = Arc::new(Mutex::new(HashSet::<u64>::new()));
    let raw_done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let stored_done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let chunks_done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let resumed_done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let last_cp_save = Arc::new(Mutex::new(Instant::now()));
    let event_cb = Arc::new(Mutex::new(on_event));

    // Stage 2: bounded parallel compression pool (computes `raw_blake3` in parallel!)
    let comp_workers = transfer_cfg.effective_compression_workers();
    let comp_sem = Arc::new(Semaphore::new(comp_workers));
    let algo = plan.strategy.algorithm;
    let zstd_level = plan.strategy.zstd_level;
    let data_dir_for_comp = paths.partial_data_dir();
    let comp_cancel = cancel.clone();
    let cp_for_comp = cp_shared.clone();
    let verified_ids_c = verified_ids.clone();
    let raw_done_c = raw_done.clone();
    let stored_done_c = stored_done.clone();
    let chunks_done_c = chunks_done.clone();
    let resumed_done_c = resumed_done.clone();
    let event_cb_c = event_cb.clone();

    let compressor_handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        let mut first_err: Option<anyhow::Error> = None;

        while let Some(raw_chunk) = raw_rx.recv().await {
            if comp_cancel.is_cancelled() || first_err.is_some() {
                break;
            }

            let candidate_existing = {
                let guard = cp_for_comp.lock().await;
                guard.completed_chunks.get(&raw_chunk.id).cloned()
            };

            let permit = comp_sem.clone().acquire_owned().await?;
            let data_dir = data_dir_for_comp.clone();
            let write_tx_c = write_tx.clone();
            let verified_ids_t = verified_ids_c.clone();
            let raw_done_t = raw_done_c.clone();
            let stored_done_t = stored_done_c.clone();
            let chunks_done_t = chunks_done_c.clone();
            let resumed_done_t = resumed_done_c.clone();
            let event_cb_t = event_cb_c.clone();

            tasks.spawn(async move {
                let _permit = permit;

                // Compute raw chunk BLAKE3 + check verified resume or compress in parallel
                enum Stage2Out {
                    Resumed(ChunkRecord),
                    Prepared(PreparedChunk),
                }

                let stage2 = tokio::task::spawn_blocking(move || -> Result<Stage2Out> {
                    let raw_blake3 = hash_bytes(&raw_chunk.data);

                    // Resume verification: NEVER skip unless file exists, size matches,
                    // stored BLAKE3 matches, AND source raw_blake3 still matches!
                    if let Some(existing_rec) = candidate_existing {
                        if verify_resumable_chunk(&data_dir, &existing_rec, &raw_blake3) {
                            return Ok(Stage2Out::Resumed(existing_rec));
                        }
                    }

                    let raw_size = raw_chunk.data.len() as u64;
                    let encoded = compress_if_smaller(&raw_chunk.data, algo, zstd_level)?;
                    let stored_size = encoded.data.len() as u64;
                    let stored_blake3 = hash_bytes(&encoded.data);
                    let record = ChunkRecord {
                        id: raw_chunk.id,
                        filename: chunk_filename(raw_chunk.id),
                        algorithm: encoded.algorithm,
                        raw_size,
                        stored_size,
                        raw_blake3,
                        stored_blake3,
                    };
                    Ok(Stage2Out::Prepared(PreparedChunk {
                        record,
                        bytes: encoded.data,
                    }))
                })
                .await
                .map_err(|e| anyhow::anyhow!("compression worker panicked: {}", e))??;

                match stage2 {
                    Stage2Out::Resumed(existing_rec) => {
                        verified_ids_t.lock().await.insert(existing_rec.id);
                        let r_done = raw_done_t.fetch_add(existing_rec.raw_size, Ordering::Relaxed)
                            + existing_rec.raw_size;
                        let s_done =
                            stored_done_t.fetch_add(existing_rec.stored_size, Ordering::Relaxed)
                                + existing_rec.stored_size;
                        let c_done = chunks_done_t.fetch_add(1, Ordering::Relaxed) + 1;
                        let res_done = resumed_done_t.fetch_add(1, Ordering::Relaxed) + 1;

                        let mut cb = event_cb_t.lock().await;
                        cb(TransferEvent::ChunkProgress {
                            completed_chunks: c_done,
                            total_chunks,
                            resumed_chunks: res_done,
                            raw_bytes_done: r_done,
                            stored_bytes_done: s_done,
                            total_raw_bytes,
                            elapsed: started.elapsed(),
                        });
                    }
                    Stage2Out::Prepared(prepared) => {
                        write_tx_c
                            .send(prepared)
                            .await
                            .map_err(|_| anyhow::anyhow!("writer channel closed unexpectedly"))?;
                    }
                }
                Ok(())
            });

            while let Some(res) = tasks.try_join_next() {
                if let Err(e) = res.unwrap_or_else(|je| Err(anyhow::anyhow!("{}", je))) {
                    first_err = Some(e);
                    comp_cancel.cancel();
                    break;
                }
            }
        }

        drop(write_tx);

        while let Some(res) = tasks.join_next().await {
            if let Err(e) = res.unwrap_or_else(|je| Err(anyhow::anyhow!("{}", je))) {
                if first_err.is_none() {
                    first_err = Some(e);
                    comp_cancel.cancel();
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok::<(), anyhow::Error>(())
    });

    // Stage 3: bounded parallel SMB chunk writer
    let writer_concurrency = transfer_cfg.transfer_concurrency.max(1);
    let writer_sem = Arc::new(Semaphore::new(writer_concurrency));
    let max_retries = transfer_cfg.max_chunk_retries;
    let data_dir_for_write = paths.partial_data_dir();
    let cp_path_for_write = paths.partial_checkpoint_path();
    let writer_cancel = cancel.clone();
    let cp_for_write = cp_shared.clone();
    let verified_ids_w = verified_ids.clone();
    let last_save_w = last_cp_save.clone();
    let event_cb_w = event_cb.clone();
    let resumed_done_w = resumed_done.clone();

    let writer_handle = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        let mut first_err: Option<anyhow::Error> = None;

        while let Some(prepared) = write_rx.recv().await {
            if writer_cancel.is_cancelled() || first_err.is_some() {
                break;
            }
            let permit = writer_sem.clone().acquire_owned().await?;
            let data_dir = data_dir_for_write.clone();
            let cp_path = cp_path_for_write.clone();
            let cp_t = cp_for_write.clone();
            let verified_ids_t = verified_ids_w.clone();
            let last_save_t = last_save_w.clone();
            let raw_done_t = raw_done.clone();
            let stored_done_t = stored_done.clone();
            let chunks_done_t = chunks_done.clone();
            let resumed_done_t = resumed_done_w.clone();
            let event_cb_t = event_cb_w.clone();

            tasks.spawn(async move {
                let _permit = permit;
                let rec_write = prepared.record.clone();
                let bytes = prepared.bytes;

                tokio::task::spawn_blocking(move || {
                    write_and_verify_chunk(
                        &data_dir,
                        &rec_write,
                        &bytes,
                        verify_per_chunk,
                        sync_per_chunk,
                        max_retries,
                    )
                })
                .await
                .map_err(|e| anyhow::anyhow!("writer worker panicked: {}", e))??;

                if verify_per_chunk {
                    verified_ids_t.lock().await.insert(prepared.record.id);
                }

                // Clone checkpoint under lock, DROP lock, THEN perform SMB checkpoint I/O!
                let (r_size, s_size) = (prepared.record.raw_size, prepared.record.stored_size);
                let snapshot_to_save = {
                    let mut cp = cp_t.lock().await;
                    let inserted = cp.record_verified_chunk(prepared.record);
                    let mut last = last_save_t.lock().await;
                    if inserted && last.elapsed() >= CHECKPOINT_SAVE_INTERVAL {
                        *last = Instant::now();
                        Some(cp.clone())
                    } else {
                        None
                    }
                };
                if let Some(cp_snap) = snapshot_to_save {
                    let _ = tokio::task::spawn_blocking(move || cp_snap.save_atomic(&cp_path))
                        .await;
                }

                let r_done = raw_done_t.fetch_add(r_size, Ordering::Relaxed) + r_size;
                let s_done = stored_done_t.fetch_add(s_size, Ordering::Relaxed) + s_size;
                let c_done = chunks_done_t.fetch_add(1, Ordering::Relaxed) + 1;
                let res_done = resumed_done_t.load(Ordering::Relaxed);

                let mut cb = event_cb_t.lock().await;
                cb(TransferEvent::ChunkProgress {
                    completed_chunks: c_done,
                    total_chunks,
                    resumed_chunks: res_done,
                    raw_bytes_done: r_done,
                    stored_bytes_done: s_done,
                    total_raw_bytes,
                    elapsed: started.elapsed(),
                });
                Ok::<(), anyhow::Error>(())
            });

            while let Some(res) = tasks.try_join_next() {
                if let Err(e) = res.unwrap_or_else(|je| Err(anyhow::anyhow!("{}", je))) {
                    first_err = Some(e);
                    writer_cancel.cancel();
                    break;
                }
            }
        }

        while let Some(res) = tasks.join_next().await {
            if let Err(e) = res.unwrap_or_else(|je| Err(anyhow::anyhow!("{}", je))) {
                if first_err.is_none() {
                    first_err = Some(e);
                    writer_cancel.cancel();
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok::<(), anyhow::Error>(())
    });

    // Wait for all 3 pipeline stages to finish
    let reader_res = reader_handle
        .await
        .map_err(|e| anyhow::anyhow!("reader task panicked: {}", e))?;
    let comp_res = compressor_handle
        .await
        .map_err(|e| anyhow::anyhow!("compressor task panicked: {}", e))?;
    let writer_res = writer_handle
        .await
        .map_err(|e| anyhow::anyhow!("writer task panicked: {}", e))?;
    let manifest_files = files_collector
        .await
        .map_err(|e| anyhow::anyhow!("file collector panicked: {}", e))?;

    let transfer_elapsed = started.elapsed();

    // Always flush the latest checkpoint immediately on cancel or error!
    let final_cp = cp_shared.lock().await.clone();
    if cancel.is_cancelled() || reader_res.is_err() || comp_res.is_err() || writer_res.is_err() {
        let _ = final_cp.save_atomic(&paths.partial_checkpoint_path());
        reader_res?;
        comp_res?;
        writer_res?;
        return Ok(TransferResult::Cancelled {
            partial_dir: paths.partial_dir,
            saved_chunks: final_cp.completed_chunks.len(),
            total_chunks,
        });
    }

    // Strict completeness checks BEFORE finalizing
    if manifest_files.len() != plan.snapshot.file_count() {
        let _ = final_cp.save_atomic(&paths.partial_checkpoint_path());
        bail!(
            "file count mismatch before finalization ({} != {}); package NOT finalized",
            manifest_files.len(),
            plan.snapshot.file_count()
        );
    }
    if final_cp.completed_chunks.len() as u64 != total_chunks {
        let _ = final_cp.save_atomic(&paths.partial_checkpoint_path());
        bail!(
            "chunk count mismatch before finalization ({} != {}); package NOT finalized",
            final_cp.completed_chunks.len(),
            total_chunks
        );
    }

    let chunks_vec: Vec<ChunkRecord> = final_cp.completed_chunks.values().cloned().collect();
    let manifest = Manifest::new_completed(
        package_uuid,
        vault_uuid,
        plan.game_name.clone(),
        plan.package_name.clone(),
        plan.strategy.algorithm,
        plan.strategy.zstd_level,
        chunk_size,
        plan.snapshot.empty_dirs.clone(),
        plan.snapshot.symlinks.clone(),
        manifest_files,
        chunks_vec,
        created_at,
    );
    manifest.validate()?;

    // Final verification pass: avoids duplicate read-back according to `verify_mode`!
    let verify_started = Instant::now();
    let already_verified = verified_ids.lock().await.clone();
    let verify_all_bytes = verify_mode.verify_final_pass_bytes();
    let data_dir_verify = paths.partial_data_dir();
    let manifest_verify = manifest.clone();
    let cb_verify = event_cb.clone();
    tokio::task::spawn_blocking(move || {
        verify_complete_package_chunks(
            &data_dir_verify,
            &manifest_verify,
            &already_verified,
            verify_all_bytes,
            |done, total| {
                let mut cb = cb_verify.blocking_lock();
                cb(TransferEvent::Verifying {
                    verified: done,
                    total,
                });
            },
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("verification task panicked: {}", e))??;
    let verify_elapsed = verify_started.elapsed();

    {
        let mut cb = event_cb.lock().await;
        cb(TransferEvent::Finalizing);
    }

    let info_json = serde_json::to_vec_pretty(&serde_json::json!({
        "package_uuid": package_uuid,
        "game_name": plan.game_name,
        "package_name": plan.package_name,
        "requested_algorithm": plan.strategy.algorithm,
        "zstd_level": plan.strategy.zstd_level,
        "chunk_size": chunk_size,
        "verify_mode": verify_mode,
        "total_files": manifest.total_files,
        "total_raw_bytes": manifest.total_raw_bytes,
        "total_stored_bytes": manifest.total_stored_bytes,
        "estimated_savings_bytes": match plan.strategy.algorithm {
            CompressionAlgorithm::Zstd => plan.estimate.zstd.estimated_savings_bytes,
            CompressionAlgorithm::Lz4 => plan.estimate.lz4.estimated_savings_bytes,
            CompressionAlgorithm::None => 0,
        },
        "completed_at": manifest.completed_at,
    }))?;

    let paths_final = paths.clone();
    let manifest_final = manifest.clone();
    tokio::task::spawn_blocking(move || finalize_package(&paths_final, &manifest_final, &info_json))
        .await
        .map_err(|e| anyhow::anyhow!("finalization task panicked: {}", e))??;

    Ok(TransferResult::Completed {
        package_dir: paths.final_dir,
        package_uuid,
        total_files: manifest.total_files,
        total_chunks: manifest.chunks.len(),
        resumed_chunks: resumed_done.load(Ordering::Relaxed),
        total_raw_bytes: manifest.total_raw_bytes,
        total_stored_bytes: manifest.total_stored_bytes,
        verify_mode,
        transfer_elapsed,
        verify_elapsed,
        elapsed: started.elapsed(),
    })
}
