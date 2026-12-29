//! Vault library enumeration and package health inspection (Phase 4.1).

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

use crate::compression::CompressionAlgorithm;
use crate::package::chunk::is_safe_chunk_filename;
use crate::package::manifest::{Manifest, CHECKPOINT_FILENAME, MANIFEST_FILENAME};
use crate::transfer::checkpoint::TransferCheckpoint;

/// Health / verification status of a discovered package directory inside a vault.
#[derive(Debug, Clone)]
pub enum LibraryStatus {
    /// Manifest validated and every referenced chunk file exists with matching stored size.
    Verified,
    /// Manifest validated, but one or more chunk files are missing or have wrong size.
    MissingChunks { missing_or_mismatch: usize, total: usize },
    /// Interrupted `.valv.partial/` transfer (cannot be restored until completed).
    IncompletePartial { saved_chunks: usize },
    /// Manifest is missing, malformed, or failed structural/security validation.
    InvalidManifest(String),
}

impl LibraryStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Verified => "Verified".to_string(),
            Self::MissingChunks {
                missing_or_mismatch,
                total,
            } => format!("Damaged ({}/{} bad)", missing_or_mismatch, total),
            Self::IncompletePartial { saved_chunks } => {
                format!("Partial ({} chunks)", saved_chunks)
            }
            Self::InvalidManifest(_) => "Invalid manifest".to_string(),
        }
    }

    pub fn is_restorable(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// Summary entry for a single `.valv/` or `.valv.partial/` package in the vault library.
#[derive(Debug, Clone)]
pub struct LibraryEntry {
    pub package_dir: PathBuf,
    pub display_name: String,
    pub package_folder_name: String,
    pub original_bytes: u64,
    pub stored_bytes: u64,
    pub file_count: usize,
    pub chunk_count: usize,
    pub algorithm: Option<CompressionAlgorithm>,
    pub created_at: Option<DateTime<Utc>>,
    pub status: LibraryStatus,
    pub manifest: Option<Manifest>,
}

impl LibraryEntry {
    pub fn savings_percent(&self) -> f64 {
        if self.original_bytes == 0 || self.stored_bytes >= self.original_bytes {
            return 0.0;
        }
        ((self.original_bytes - self.stored_bytes) as f64 / self.original_bytes as f64) * 100.0
    }
}

/// Scan `vault_root` for finalized `*.valv` packages and incomplete `*.valv.partial` transfers.
///
/// Strictly read-only — never alters any package, manifest, or chunk file.
pub fn scan_vault_library(vault_root: &Path) -> Vec<LibraryEntry> {
    let Ok(rd) = fs::read_dir(vault_root) else {
        return Vec::new();
    };

    let mut entries = Vec::new();

    for item in rd.flatten() {
        let path = item.path();
        if !path.is_dir() {
            continue;
        }
        let folder_name = item.file_name().to_string_lossy().into_owned();

        if folder_name.ends_with(".valv.partial") {
            entries.push(inspect_partial_entry(path, folder_name));
        } else if folder_name.ends_with(".valv") {
            entries.push(inspect_completed_entry(path, folder_name));
        }
    }

    // Completed packages first, alphabetically; partials at bottom.
    entries.sort_by(|a, b| {
        let a_partial = matches!(a.status, LibraryStatus::IncompletePartial { .. });
        let b_partial = matches!(b.status, LibraryStatus::IncompletePartial { .. });
        a_partial
            .cmp(&b_partial)
            .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
    });

    entries
}

fn inspect_completed_entry(package_dir: PathBuf, folder_name: String) -> LibraryEntry {
    let fallback_name = folder_name
        .strip_suffix(".valv")
        .unwrap_or(&folder_name)
        .replace('_', " ");
    let manifest_path = package_dir.join(MANIFEST_FILENAME);

    let manifest = match Manifest::load_and_validate(&manifest_path) {
        Ok(m) => m,
        Err(err) => {
            return LibraryEntry {
                package_dir,
                display_name: fallback_name,
                package_folder_name: folder_name,
                original_bytes: 0,
                stored_bytes: 0,
                file_count: 0,
                chunk_count: 0,
                algorithm: None,
                created_at: None,
                status: LibraryStatus::InvalidManifest(err.to_string()),
                manifest: None,
            };
        }
    };

    let data_dir = package_dir.join("data");
    let mut size_cache: std::collections::BTreeMap<&str, Option<u64>> =
        std::collections::BTreeMap::new();
    let mut bad_chunks = 0usize;
    for chunk in &manifest.chunks {
        if !is_safe_chunk_filename(&chunk.filename) {
            bad_chunks += 1;
            continue;
        }
        let file_len = *size_cache.entry(chunk.filename.as_str()).or_insert_with(|| {
            fs::metadata(data_dir.join(&chunk.filename))
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len())
        });
        let ok = match (file_len, chunk.offset.checked_add(chunk.stored_size)) {
            (Some(len), Some(end)) => len >= end,
            _ => false,
        };
        if !ok {
            bad_chunks += 1;
        }
    }

    let status = if !manifest.verified {
        LibraryStatus::InvalidManifest("manifest is not marked verified".into())
    } else if bad_chunks > 0 {
        LibraryStatus::MissingChunks {
            missing_or_mismatch: bad_chunks,
            total: manifest.chunks.len(),
        }
    } else {
        LibraryStatus::Verified
    };

    LibraryEntry {
        package_dir,
        display_name: manifest.game_name.clone(),
        package_folder_name: folder_name,
        original_bytes: manifest.total_raw_bytes,
        stored_bytes: manifest.total_stored_bytes,
        file_count: manifest.total_files,
        chunk_count: manifest.chunks.len(),
        algorithm: Some(manifest.requested_algorithm),
        created_at: Some(manifest.created_at),
        status,
        manifest: Some(manifest),
    }
}

fn inspect_partial_entry(package_dir: PathBuf, folder_name: String) -> LibraryEntry {
    let fallback_name = folder_name
        .strip_suffix(".valv.partial")
        .unwrap_or(&folder_name)
        .replace('_', " ");
    let cp_path = package_dir.join("metadata").join(CHECKPOINT_FILENAME);

    let (display_name, saved_chunks, total_raw, algo, created_at) =
        match TransferCheckpoint::load(&cp_path) {
            Ok(Some(cp)) => (
                cp.game_name,
                cp.completed_chunks.len(),
                cp.fingerprint.total_raw_bytes,
                Some(cp.fingerprint.requested_algorithm),
                Some(cp.started_at),
            ),
            _ => (fallback_name, 0, 0, None, None),
        };

    LibraryEntry {
        package_dir,
        display_name,
        package_folder_name: folder_name,
        original_bytes: total_raw,
        stored_bytes: 0,
        file_count: 0,
        chunk_count: saved_chunks,
        algorithm: algo,
        created_at,
        status: LibraryStatus::IncompletePartial { saved_chunks },
        manifest: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_empty_invalid_and_partial_packages() {
        let vault = tempfile::tempdir().unwrap();
        assert!(scan_vault_library(vault.path()).is_empty());

        // Malformed completed package
        let bad_pkg = vault.path().join("Broken.valv");
        fs::create_dir_all(&bad_pkg).unwrap();
        fs::write(bad_pkg.join("manifest.json"), "{corrupt").unwrap();

        // Incomplete partial package
        let partial = vault.path().join("Unfinished.valv.partial");
        fs::create_dir_all(partial.join("metadata")).unwrap();

        let entries = scan_vault_library(vault.path());
        assert_eq!(entries.len(), 2);
        assert!(matches!(entries[0].status, LibraryStatus::InvalidManifest(_)));
        assert!(!entries[0].status.is_restorable());
        assert!(matches!(
            entries[1].status,
            LibraryStatus::IncompletePartial { saved_chunks: 0 }
        ));
        assert!(!entries[1].status.is_restorable());
    }
}
