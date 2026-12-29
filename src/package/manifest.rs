//! Package directory layout and strictly validated `manifest.json` schema.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::compression::CompressionAlgorithm;
use crate::package::chunk::{
    is_pack_filename, is_safe_chunk_filename, ChunkRecord, FileChunkSlice,
};
use crate::scanner::enumerator::{validate_relative_path, FileMetadataSnapshot, SymlinkEntry};
use crate::utils::filesystem::atomic_write_file;
use crate::VERSION;

pub const PACKAGE_IDENTIFIER: &str = "GVAULT_PACKAGE";
pub const PACKAGE_FORMAT_VERSION: u32 = 1;
pub const MANIFEST_FILENAME: &str = "manifest.json";
pub const CHECKPOINT_FILENAME: &str = "checkpoint.json";
pub const PACKAGE_INFO_FILENAME: &str = "package_info.json";

/// Standardized directory paths for both `.partial/` staging and finalized `.valv/` packages.
#[derive(Debug, Clone)]
pub struct PackagePaths {
    pub vault_root: PathBuf,
    pub package_name: String,
    pub final_dir: PathBuf,
    pub partial_dir: PathBuf,
}

impl PackagePaths {
    pub fn new(vault_root: &Path, package_name: &str) -> Self {
        let final_dir = vault_root.join(format!("{}.valv", package_name));
        let partial_dir = vault_root.join(format!("{}.valv.partial", package_name));
        Self {
            vault_root: vault_root.to_path_buf(),
            package_name: package_name.to_string(),
            final_dir,
            partial_dir,
        }
    }

    pub fn partial_data_dir(&self) -> PathBuf {
        self.partial_dir.join("data")
    }

    pub fn partial_metadata_dir(&self) -> PathBuf {
        self.partial_dir.join("metadata")
    }

    pub fn partial_checkpoint_path(&self) -> PathBuf {
        self.partial_metadata_dir().join(CHECKPOINT_FILENAME)
    }

    pub fn partial_manifest_path(&self) -> PathBuf {
        self.partial_dir.join(MANIFEST_FILENAME)
    }

    pub fn partial_info_path(&self) -> PathBuf {
        self.partial_metadata_dir().join(PACKAGE_INFO_FILENAME)
    }

    pub fn final_data_dir(&self) -> PathBuf {
        self.final_dir.join("data")
    }

    pub fn final_manifest_path(&self) -> PathBuf {
        self.final_dir.join(MANIFEST_FILENAME)
    }
}

/// Complete record of a single original file stored inside a `.valv` package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub relative_path: String,
    pub size: u64,
    /// Whole-file BLAKE3 digest (hex) computed during streaming read.
    pub blake3: String,
    pub metadata: FileMetadataSnapshot,
    pub slices: Vec<FileChunkSlice>,
}

/// Finalized package manifest written to `<package>.valv/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub identifier: String,
    pub format_version: u32,
    pub app_version: String,
    pub package_uuid: Uuid,
    pub vault_uuid: Option<Uuid>,
    pub game_name: String,
    pub package_name: String,
    pub requested_algorithm: CompressionAlgorithm,
    pub zstd_level: i32,
    pub chunk_size: u64,
    pub total_files: usize,
    pub total_raw_bytes: u64,
    pub total_stored_bytes: u64,
    pub empty_dirs: Vec<String>,
    pub symlinks: Vec<SymlinkEntry>,
    pub files: Vec<ManifestFileEntry>,
    pub chunks: Vec<ChunkRecord>,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub verified: bool,
}

impl Manifest {
    #[allow(clippy::too_many_arguments)]
    pub fn new_completed(
        package_uuid: Uuid,
        vault_uuid: Option<Uuid>,
        game_name: String,
        package_name: String,
        requested_algorithm: CompressionAlgorithm,
        zstd_level: i32,
        chunk_size: u64,
        empty_dirs: Vec<String>,
        symlinks: Vec<SymlinkEntry>,
        files: Vec<ManifestFileEntry>,
        mut chunks: Vec<ChunkRecord>,
        created_at: DateTime<Utc>,
    ) -> Self {
        chunks.sort_by_key(|c| c.id);
        let total_raw_bytes: u64 = files.iter().map(|f| f.size).sum();
        let total_stored_bytes: u64 = chunks.iter().map(|c| c.stored_size).sum();
        Self {
            identifier: PACKAGE_IDENTIFIER.to_string(),
            format_version: PACKAGE_FORMAT_VERSION,
            app_version: VERSION.to_string(),
            package_uuid,
            vault_uuid,
            game_name,
            package_name,
            requested_algorithm,
            zstd_level,
            chunk_size,
            total_files: files.len(),
            total_raw_bytes,
            total_stored_bytes,
            empty_dirs,
            symlinks,
            files,
            chunks,
            created_at,
            completed_at: Some(Utc::now()),
            verified: true,
        }
    }

    /// Strict structural validation preventing path traversal, corrupt slice maps,
    /// duplicate chunk IDs, or unverified manifests from ever being accepted.
    pub fn validate(&self) -> Result<()> {
        if self.identifier != PACKAGE_IDENTIFIER {
            bail!(
                "invalid package identifier '{}' (expected '{}')",
                self.identifier,
                PACKAGE_IDENTIFIER
            );
        }
        if self.format_version == 0 || self.format_version > PACKAGE_FORMAT_VERSION {
            bail!(
                "unsupported package format version {} (supported: 1..={})",
                self.format_version,
                PACKAGE_FORMAT_VERSION
            );
        }
        if self.files.len() != self.total_files {
            bail!(
                "manifest file count mismatch: declared {}, actual {}",
                self.total_files,
                self.files.len()
            );
        }

        // Validate chunk table (unique IDs, safe filenames, non-overlapping pack ranges, valid hashes)
        let mut chunk_map: BTreeMap<u64, &ChunkRecord> = BTreeMap::new();
        let mut seen_legacy_filenames = HashSet::new();
        let mut pack_ranges: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
        let mut sum_stored = 0u64;
        for chunk in &self.chunks {
            if !is_safe_chunk_filename(&chunk.filename) {
                bail!("unsafe chunk filename in manifest: '{}'", chunk.filename);
            }
            if is_pack_filename(&chunk.filename) {
                let end = chunk.offset.checked_add(chunk.stored_size).ok_or_else(|| {
                    anyhow::anyhow!("pack offset overflow on chunk {}", chunk.id)
                })?;
                pack_ranges
                    .entry(chunk.filename.as_str())
                    .or_default()
                    .push((chunk.offset, end));
            } else {
                if chunk.offset != 0 {
                    bail!(
                        "legacy chunk file '{}' must have offset 0 (found {})",
                        chunk.filename,
                        chunk.offset
                    );
                }
                if !seen_legacy_filenames.insert(chunk.filename.as_str()) {
                    bail!("duplicate chunk filename in manifest: '{}'", chunk.filename);
                }
            }
            if chunk_map.insert(chunk.id, chunk).is_some() {
                bail!("duplicate chunk id {} in manifest", chunk.id);
            }
            if chunk.raw_blake3.len() != 64 || chunk.stored_blake3.len() != 64 {
                bail!("invalid BLAKE3 digest length on chunk {}", chunk.id);
            }
            sum_stored = sum_stored.saturating_add(chunk.stored_size);
        }
        // Reject any overlapping byte ranges inside a sequential pack shard
        for (pack_name, mut ranges) in pack_ranges {
            ranges.sort_unstable_by_key(|(start, _)| *start);
            for win in ranges.windows(2) {
                if win[0].1 > win[1].0 {
                    bail!(
                        "overlapping byte ranges in pack '{}' ({} > {})",
                        pack_name,
                        win[0].1,
                        win[1].0
                    );
                }
            }
        }
        if sum_stored != self.total_stored_bytes {
            bail!(
                "manifest total_stored_bytes mismatch: declared {}, summed {}",
                self.total_stored_bytes,
                sum_stored
            );
        }

        // Validate empty directory paths
        for dir in &self.empty_dirs {
            if let Err(reason) = validate_relative_path(dir) {
                bail!("unsafe empty directory path '{}': {}", dir, reason);
            }
        }

        // Validate every file entry and every slice boundary
        let mut sum_raw = 0u64;
        let mut seen_files = HashSet::new();
        for file in &self.files {
            if let Err(reason) = validate_relative_path(&file.relative_path) {
                bail!("unsafe file path '{}': {}", file.relative_path, reason);
            }
            if !seen_files.insert(file.relative_path.as_str()) {
                bail!("duplicate file entry in manifest: '{}'", file.relative_path);
            }
            if file.blake3.len() != 64 {
                bail!("invalid file BLAKE3 digest for '{}'", file.relative_path);
            }

            let mut slice_sum = 0u64;
            for slice in &file.slices {
                let chunk = chunk_map.get(&slice.chunk_id).ok_or_else(|| {
                    anyhow::anyhow!(
                        "file '{}' references missing chunk id {}",
                        file.relative_path,
                        slice.chunk_id
                    )
                })?;
                let end = slice
                    .offset_in_chunk
                    .checked_add(slice.length)
                    .ok_or_else(|| anyhow::anyhow!("slice offset overflow on '{}'", file.relative_path))?;
                if end > chunk.raw_size {
                    bail!(
                        "file '{}' slice exceeds chunk {} raw_size ({} > {})",
                        file.relative_path,
                        chunk.id,
                        end,
                        chunk.raw_size
                    );
                }
                slice_sum = slice_sum.saturating_add(slice.length);
            }
            if slice_sum != file.size {
                bail!(
                    "file '{}' slice length sum ({}) != declared file size ({})",
                    file.relative_path,
                    slice_sum,
                    file.size
                );
            }
            sum_raw = sum_raw.saturating_add(file.size);
        }

        if sum_raw != self.total_raw_bytes {
            bail!(
                "manifest total_raw_bytes mismatch: declared {}, summed {}",
                self.total_raw_bytes,
                sum_raw
            );
        }

        if self.verified && self.completed_at.is_none() {
            bail!("manifest marked verified without completion timestamp");
        }

        Ok(())
    }

    /// Atomically serialize and write `manifest.json` after validating it.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let json = serde_json::to_string_pretty(self).context("failed to serialize manifest")?;
        atomic_write_file(path, json.as_bytes())
            .with_context(|| format!("failed to write manifest {}", path.display()))
    }

    /// Read and strictly validate `manifest.json` from disk.
    pub fn load_and_validate(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read manifest {}", path.display()))?;
        let manifest: Self = serde_json::from_str(&raw)
            .with_context(|| format!("malformed manifest JSON {}", path.display()))?;
        manifest.validate()?;
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::hashing::hash_bytes;

    fn sample_manifest() -> Manifest {
        let data = b"hello vault";
        let digest = hash_bytes(data);
        Manifest::new_completed(
            Uuid::new_v4(),
            None,
            "Test Game".into(),
            "Test_Game".into(),
            CompressionAlgorithm::None,
            3,
            8 * 1024 * 1024,
            vec!["logs".into()],
            vec![],
            vec![ManifestFileEntry {
                relative_path: "bin/test.txt".into(),
                size: data.len() as u64,
                blake3: digest.clone(),
                metadata: FileMetadataSnapshot {
                    modified_unix_secs: None,
                    modified_nanos: None,
                    readonly: false,
                    unix_mode: None,
                },
                slices: vec![FileChunkSlice {
                    chunk_id: 1,
                    offset_in_chunk: 0,
                    length: data.len() as u64,
                }],
            }],
            vec![ChunkRecord {
                id: 1,
                filename: "pack_000001.gvp".into(),
                offset: 0,
                algorithm: CompressionAlgorithm::None,
                raw_size: data.len() as u64,
                stored_size: data.len() as u64,
                raw_blake3: digest.clone(),
                stored_blake3: digest,
            }],
            Utc::now(),
        )
    }

    #[test]
    fn validates_good_manifest_and_rejects_traversal_and_bad_slices() {
        let m = sample_manifest();
        m.validate().unwrap();

        let mut bad_path = m.clone();
        bad_path.files[0].relative_path = "../escape.exe".into();
        assert!(bad_path.validate().is_err());

        let mut bad_chunk_name = m.clone();
        bad_chunk_name.chunks[0].filename = "../evil".into();
        assert!(bad_chunk_name.validate().is_err());

        let mut bad_slice = m.clone();
        bad_slice.files[0].slices[0].length += 5;
        assert!(bad_slice.validate().is_err());

        let mut dup_chunk = m;
        let clone = dup_chunk.chunks[0].clone();
        dup_chunk.chunks.push(clone);
        assert!(dup_chunk.validate().is_err());
    }
}
