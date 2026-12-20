//! `.valv` marker creation, parsing, and verification.
//!
//! Each VAULT-managed storage root contains a `.valv` JSON file identifying
//! the directory so subsequent sessions can verify they are connected to the
//! expected destination rather than silently overwriting an unrelated folder.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::utils::filesystem::atomic_write_file;
use crate::{VAULT_FORMAT_VERSION, VAULT_MARKER_FILENAME, VAULT_MARKER_IDENTIFIER, VERSION};

/// JSON schema stored inside `<vault_root>/.valv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMarker {
    pub identifier: String,
    pub vault_uuid: Uuid,
    pub format_version: u32,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub app_version: Option<String>,
}

impl VaultMarker {
    pub fn new() -> Self {
        Self {
            identifier: VAULT_MARKER_IDENTIFIER.to_string(),
            vault_uuid: Uuid::new_v4(),
            format_version: VAULT_FORMAT_VERSION,
            created_at: Utc::now(),
            app_version: Some(VERSION.to_string()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.identifier != VAULT_MARKER_IDENTIFIER {
            anyhow::bail!(
                "unexpected marker identifier '{}' (expected '{}')",
                self.identifier,
                VAULT_MARKER_IDENTIFIER
            );
        }
        if self.format_version == 0 || self.format_version > VAULT_FORMAT_VERSION {
            anyhow::bail!(
                "unsupported vault format version {} (supported: 1..={})",
                self.format_version,
                VAULT_FORMAT_VERSION
            );
        }
        Ok(())
    }
}

impl Default for VaultMarker {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of checking `.valv` at a vault destination.
#[derive(Debug, Clone)]
pub enum MarkerCheckResult {
    /// `.valv` exists, is valid, and matches the expected UUID.
    Valid(VaultMarker),
    /// `.valv` exists and is valid, and no expected UUID was saved yet (existing vault).
    ValidExisting(VaultMarker),
    /// `.valv` does not exist in the directory.
    Missing,
    /// `.valv` exists and is valid, but its UUID differs from the saved configuration.
    Conflicting {
        existing: VaultMarker,
        expected_uuid: Uuid,
    },
    /// `.valv` exists but cannot be parsed or failed identifier/version validation.
    Malformed(String),
}

pub fn marker_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(VAULT_MARKER_FILENAME)
}

/// Read and strictly validate the `.valv` marker file inside `vault_dir`.
pub fn read_marker(vault_dir: &Path) -> Result<Option<VaultMarker>> {
    let path = marker_path(vault_dir);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read marker file {}", path.display()))?;
    let marker: VaultMarker = serde_json::from_str(&raw)
        .with_context(|| format!("malformed JSON in marker file {}", path.display()))?;
    marker.validate()?;
    Ok(Some(marker))
}

/// Verify the `.valv` marker against an optional expected UUID.
pub fn verify_marker(vault_dir: &Path, expected_uuid: Option<Uuid>) -> MarkerCheckResult {
    let path = marker_path(vault_dir);
    if !path.exists() {
        return MarkerCheckResult::Missing;
    }

    match read_marker(vault_dir) {
        Ok(Some(marker)) => match expected_uuid {
            Some(expected) if marker.vault_uuid == expected => MarkerCheckResult::Valid(marker),
            Some(expected) => MarkerCheckResult::Conflicting {
                existing: marker,
                expected_uuid: expected,
            },
            None => MarkerCheckResult::ValidExisting(marker),
        },
        Ok(None) => MarkerCheckResult::Missing,
        Err(err) => MarkerCheckResult::Malformed(err.to_string()),
    }
}

/// Write a brand-new `.valv` marker file into `vault_dir` atomically.
///
/// Fails if a marker already exists unless `allow_overwrite` is explicitly true.
pub fn create_marker(vault_dir: &Path, allow_overwrite: bool) -> Result<VaultMarker> {
    let path = marker_path(vault_dir);
    if path.exists() && !allow_overwrite {
        anyhow::bail!(
            "refusing to overwrite existing marker at {} without explicit confirmation",
            path.display()
        );
    }
    let marker = VaultMarker::new();
    let json = serde_json::to_string_pretty(&marker).context("failed to serialize .valv marker")?;
    atomic_write_file(&path, json.as_bytes())
        .with_context(|| format!("failed to write marker file {}", path.display()))?;
    Ok(marker)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_lifecycle_states() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(verify_marker(dir.path(), None), MarkerCheckResult::Missing));

        let created = create_marker(dir.path(), false).unwrap();
        assert_eq!(created.identifier, VAULT_MARKER_IDENTIFIER);
        assert_eq!(created.format_version, VAULT_FORMAT_VERSION);

        assert!(matches!(
            verify_marker(dir.path(), Some(created.vault_uuid)),
            MarkerCheckResult::Valid(_)
        ));
        assert!(matches!(
            verify_marker(dir.path(), None),
            MarkerCheckResult::ValidExisting(_)
        ));
        assert!(matches!(
            verify_marker(dir.path(), Some(Uuid::new_v4())),
            MarkerCheckResult::Conflicting { .. }
        ));

        // Refuse accidental overwrite
        assert!(create_marker(dir.path(), false).is_err());

        // Malformed marker detection
        fs::write(marker_path(dir.path()), "{not json").unwrap();
        assert!(matches!(
            verify_marker(dir.path(), Some(created.vault_uuid)),
            MarkerCheckResult::Malformed(_)
        ));
    }

    #[test]
    fn rejects_wrong_identifier_and_future_version() {
        let dir = tempfile::tempdir().unwrap();
        let bad = serde_json::json!({
            "identifier": "OTHER_APP",
            "vault_uuid": Uuid::new_v4(),
            "format_version": 1,
            "created_at": Utc::now(),
        });
        fs::write(marker_path(dir.path()), bad.to_string()).unwrap();
        assert!(matches!(
            verify_marker(dir.path(), None),
            MarkerCheckResult::Malformed(_)
        ));

        let future = serde_json::json!({
            "identifier": VAULT_MARKER_IDENTIFIER,
            "vault_uuid": Uuid::new_v4(),
            "format_version": 99,
            "created_at": Utc::now(),
        });
        fs::write(marker_path(dir.path()), future.to_string()).unwrap();
        assert!(matches!(
            verify_marker(dir.path(), None),
            MarkerCheckResult::Malformed(_)
        ));
    }
}
