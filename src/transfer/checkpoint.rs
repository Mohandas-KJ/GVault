//! Persistent transfer checkpoints for safe, verified transfer resumption.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::compression::CompressionAlgorithm;
use crate::package::chunk::{is_safe_chunk_filename, ChunkRecord};
use crate::scanner::analyzer::TransferPlan;
use crate::utils::filesystem::atomic_write_file;
use crate::utils::hashing::verify_file_slice_hash;

pub const CHECKPOINT_FORMAT_VERSION: u32 = 1;

/// Captures the exact parameters under which a `.partial/` transfer was started.
/// Prevents silently resuming stale chunks if the source game or chunk settings changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFingerprint {
    pub package_name: String,
    pub total_files: usize,
    pub total_raw_bytes: u64,
    pub chunk_size: u64,
    pub requested_algorithm: CompressionAlgorithm,
    pub zstd_level: i32,
}

impl SourceFingerprint {
    pub fn from_plan(plan: &TransferPlan, chunk_size: u64) -> Self {
        Self {
            package_name: plan.package_name.clone(),
            total_files: plan.snapshot.file_count(),
            total_raw_bytes: plan.snapshot.total_bytes,
            chunk_size,
            requested_algorithm: plan.strategy.algorithm,
            zstd_level: plan.strategy.zstd_level,
        }
    }
}

/// Persistent checkpoint stored inside `<package>.valv.partial/metadata/checkpoint.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferCheckpoint {
    pub format_version: u32,
    pub package_uuid: Uuid,
    pub game_name: String,
    pub fingerprint: SourceFingerprint,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Verified chunks stored in `<package>.valv.partial/data/`, keyed by 1-based chunk ID.
    pub completed_chunks: BTreeMap<u64, ChunkRecord>,
}

impl TransferCheckpoint {
    pub fn new(plan: &TransferPlan, chunk_size: u64) -> Self {
        let now = Utc::now();
        Self {
            format_version: CHECKPOINT_FORMAT_VERSION,
            package_uuid: Uuid::new_v4(),
            game_name: plan.game_name.clone(),
            fingerprint: SourceFingerprint::from_plan(plan, chunk_size),
            started_at: now,
            updated_at: now,
            completed_chunks: BTreeMap::new(),
        }
    }

    pub fn is_compatible_with(&self, plan: &TransferPlan, chunk_size: u64) -> bool {
        self.format_version == CHECKPOINT_FORMAT_VERSION
            && self.fingerprint == SourceFingerprint::from_plan(plan, chunk_size)
    }

    /// Record a verified chunk, returning `false` only if the exact same chunk ID,
    /// location (`filename`, `offset`), and hashes were already recorded.
    pub fn record_verified_chunk(&mut self, record: ChunkRecord) -> bool {
        self.updated_at = Utc::now();
        if let Some(existing) = self.completed_chunks.get(&record.id) {
            if existing.filename == record.filename
                && existing.offset == record.offset
                && existing.stored_blake3 == record.stored_blake3
                && existing.raw_blake3 == record.raw_blake3
            {
                return false;
            }
        }
        self.completed_chunks.insert(record.id, record);
        true
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read checkpoint {}", path.display()))?;
        let cp: Self = serde_json::from_str(&raw)
            .with_context(|| format!("corrupted checkpoint JSON {}", path.display()))?;
        Ok(Some(cp))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self).context("failed to serialize checkpoint")?;
        atomic_write_file(path, json.as_bytes())
            .with_context(|| format!("failed to persist checkpoint {}", path.display()))
    }
}

/// Strictly verify that a previously checkpointed chunk still exists inside its pack
/// (or legacy chunk file) at the exact expected byte range with matching BLAKE3 digest.
pub fn verify_resumable_chunk(data_dir: &Path, record: &ChunkRecord, expected_raw_blake3: &str) -> bool {
    if !is_safe_chunk_filename(&record.filename) {
        return false;
    }
    if record.raw_blake3 != expected_raw_blake3 {
        return false;
    }
    let Some(end) = record.offset.checked_add(record.stored_size) else {
        return false;
    };
    let chunk_path = data_dir.join(&record.filename);
    let Ok(meta) = fs::metadata(&chunk_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() < end {
        return false;
    }
    matches!(
        verify_file_slice_hash(&chunk_path, record.offset, record.stored_size, &record.stored_blake3),
        Ok(true)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::hashing::hash_bytes;

    #[test]
    fn verifies_resumable_chunk_and_detects_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let data = b"stored chunk bytes";
        let digest = hash_bytes(data);
        let chunk_path = dir.path().join("chunk_000001");
        fs::write(&chunk_path, data).unwrap();

        let record = ChunkRecord {
            id: 1,
            filename: "pack_000001.gvp".into(),
            offset: 0,
            algorithm: CompressionAlgorithm::None,
            raw_size: data.len() as u64,
            stored_size: data.len() as u64,
            raw_blake3: digest.clone(),
            stored_blake3: digest.clone(),
        };
        fs::write(dir.path().join("pack_000001.gvp"), data).unwrap();

        assert!(verify_resumable_chunk(dir.path(), &record, &digest));
        // Wrong source hash (game file changed/patched) -> must NOT reuse!
        assert!(!verify_resumable_chunk(dir.path(), &record, &hash_bytes(b"patched")));

        // Corrupt a single byte on disk -> must NOT reuse!
        let mut bad = data.to_vec();
        bad[3] ^= 0x01;
        fs::write(dir.path().join("pack_000001.gvp"), &bad).unwrap();
        assert!(!verify_resumable_chunk(dir.path(), &record, &digest));
    }
}
