//! TOML-backed settings and saved vault metadata.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::utils::filesystem::atomic_write_file;
use crate::DEFAULT_DISCOVERY_TIMEOUT_SECS;

pub const CURRENT_CONFIG_VERSION: u32 = 2;

/// Top-level client configuration persisted to `<os_config_dir>/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Schema/defaults version; used to safely migrate stale `[transfer]` defaults on upgrade.
    #[serde(default = "legacy_config_version")]
    pub config_version: u32,
    pub discovery: DiscoveryConfig,
    pub security: SecurityConfig,
    pub compression: CompressionConfig,
    pub transfer: TransferConfig,
    pub ui: UiConfig,
    pub vault: Option<SavedVault>,
}

fn legacy_config_version() -> u32 {
    1
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CURRENT_CONFIG_VERSION,
            discovery: DiscoveryConfig::default(),
            security: SecurityConfig::default(),
            compression: CompressionConfig::default(),
            transfer: TransferConfig::default(),
            ui: UiConfig::default(),
            vault: None,
        }
    }
}

/// LAN discovery parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    /// Overall LAN discovery timeout in seconds (initially 120s per project plan).
    pub timeout_secs: u64,
    /// Maximum concurrent TCP port 445 connection attempts.
    pub tcp_probe_concurrency: usize,
    /// Per-host TCP port 445 connect timeout in milliseconds.
    pub tcp_probe_timeout_ms: u64,
    /// Hard cap on addresses scanned per private subnet (e.g. /24).
    pub max_subnet_hosts: usize,
    /// Hard cap on neighbor-cache probes on link-local (169.254.0.0/16) interfaces.
    pub max_link_local_probes: usize,
    pub enable_ws_discovery: bool,
    pub enable_mdns: bool,
    pub enable_neighbor_cache: bool,
    pub enable_subnet_probe: bool,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_DISCOVERY_TIMEOUT_SECS,
            tcp_probe_concurrency: 64,
            tcp_probe_timeout_ms: 400,
            max_subnet_hosts: 512,
            max_link_local_probes: 128,
            enable_ws_discovery: true,
            enable_mdns: true,
            enable_neighbor_cache: true,
            enable_subnet_probe: true,
        }
    }
}

/// SMB security policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Prefer SMB 3.x where supported.
    pub prefer_smb3: bool,
    /// Refuse connections when SMB encryption is not negotiated (never silently downgrade).
    pub require_encryption: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            prefer_smb3: true,
            require_encryption: true,
        }
    }
}

/// Intelligent compression analysis parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressionConfig {
    /// Zstandard level (recommended 1 or 3; clamped to 1..=19).
    pub zstd_level: i32,
    /// Minimum estimated storage savings (%) before recommending compression.
    pub min_savings_percent: f64,
    /// Minimum estimated absolute savings (MB) for large directories (>= 1 GB).
    pub min_savings_mb: u64,
    /// Estimated LAN throughput in Mbps used to compare CPU time vs network transfer time.
    pub estimated_network_mbps: f64,
    /// Maximum total bytes (in MB) read while sampling files.
    pub sample_budget_mb: u64,
    /// Size of each sampled window (in KB).
    pub sample_chunk_kb: u64,
    /// Maximum number of distinct files sampled across the directory tree.
    pub max_sampled_files: usize,
    /// If Zstd saves fewer than this many extra percentage points over LZ4, prefer faster LZ4.
    pub prefer_lz4_ratio_margin_percent: f64,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            zstd_level: 3,
            min_savings_percent: 5.0,
            min_savings_mb: 64,
            estimated_network_mbps: 1000.0,
            sample_budget_mb: 24,
            sample_chunk_kb: 128,
            max_sampled_files: 48,
            prefer_lz4_ratio_margin_percent: 3.0,
        }
    }
}

/// Chunk integrity verification strategy before finalizing `.partial/` -> `.valv/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    /// Write all chunks cleanly, then perform one sequential BLAKE3 read-back pass before finalize.
    #[default]
    FinalPass,
    /// Read back and BLAKE3-verify each chunk immediately after writing; skip duplicate final read.
    PerChunk,
    /// Perform both per-chunk read-back verification and a full sequential final pass.
    Paranoid,
}

impl VerifyMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::FinalPass => "final_pass",
            Self::PerChunk => "per_chunk",
            Self::Paranoid => "paranoid",
        }
    }

    pub fn verify_per_chunk(self) -> bool {
        matches!(self, Self::PerChunk | Self::Paranoid)
    }

    pub fn verify_final_pass_bytes(self) -> bool {
        matches!(self, Self::FinalPass | Self::Paranoid)
    }
}

impl std::str::FromStr for VerifyMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "final_pass" | "final" => Ok(Self::FinalPass),
            "per_chunk" | "chunk" => Ok(Self::PerChunk),
            "paranoid" | "both" => Ok(Self::Paranoid),
            other => Err(format!(
                "invalid verify mode '{}' (expected: final-pass, per-chunk, or paranoid)",
                other
            )),
        }
    }
}

/// Streaming transfer engine configuration (Phase 3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransferConfig {
    /// Independent chunk size in MB (candidates: 8, 16, 32; clamped 1..=64).
    pub chunk_size_mb: u64,
    /// Parallel compression workers (0 = auto-detect from CPU cores).
    pub compression_workers: usize,
    /// Parallel independent chunk writes over SMB (2 balances SMB latency vs HDD seeking).
    pub transfer_concurrency: usize,
    /// Bounded raw chunk buffer count (limits peak memory usage).
    pub max_buffer_chunks: usize,
    /// Verification strategy (avoids redundant double read-back by default).
    pub verify_mode: VerifyMode,
    /// Force synchronous `sync_all()` (`SMB2 FLUSH`) on every staging chunk write.
    /// Metadata files (`checkpoint.json`, `manifest.json`, `package_info.json`) always sync.
    pub sync_per_chunk: bool,
    /// Maximum retries per chunk on transient I/O or verification failures.
    pub max_chunk_retries: u32,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            chunk_size_mb: 32,
            compression_workers: 0,
            transfer_concurrency: 1,
            max_buffer_chunks: 6,
            verify_mode: VerifyMode::FinalPass,
            sync_per_chunk: false,
            max_chunk_retries: 3,
        }
    }
}

impl TransferConfig {
    /// Safe chunk size in bytes (clamped to `1 MB ..= 64 MB`).
    pub fn chunk_size_bytes(&self) -> u64 {
        self.chunk_size_mb.clamp(1, 64) * 1024 * 1024
    }

    /// Resolve worker thread count (auto reserves 1 core on >= 4-core machines).
    pub fn effective_compression_workers(&self) -> usize {
        if self.compression_workers > 0 {
            return self.compression_workers;
        }
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        if cores >= 4 {
            (cores - 1).min(8)
        } else {
            cores.max(1)
        }
    }
}

/// Terminal UI preferences.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub no_color: bool,
}

/// Persisted metadata describing the initialized remote SMB vault location.
///
/// NOTE: Passwords are strictly forbidden here. Only the credential store key
/// (`credential_target`) and optional non-secret username are retained.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedVault {
    pub server_name: String,
    pub server_ip: Option<String>,
    pub share: String,
    pub subpath: String,
    pub unc_path: String,
    pub vault_uuid: Uuid,
    pub username: Option<String>,
    pub credential_target: String,
    pub last_connected: DateTime<Utc>,
}

impl SavedVault {
    /// Returns the share root UNC path (`\\HOST\Share` or `//host/share`).
    pub fn share_root(&self) -> String {
        #[cfg(windows)]
        {
            format!(r"\\{}\{}", self.server_name, self.share)
        }
        #[cfg(not(windows))]
        {
            format!("//{}/{}", self.server_name, self.share)
        }
    }
}

impl Config {
    /// Returns the OS-appropriate path to GVault's `config.toml`.
    pub fn default_path() -> Result<PathBuf> {
        if let Some(proj) = ProjectDirs::from("io", "gvault", "GVault") {
            return Ok(proj.config_dir().join("config.toml"));
        }
        // Fallback when OS known-folder lookup is unavailable (e.g. restricted environments).
        for var in ["APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"] {
            if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                return Ok(PathBuf::from(base).join("gvault").join("config.toml"));
            }
        }
        if let Some(home) = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|v| !v.is_empty())
        {
            return Ok(PathBuf::from(home).join(".config").join("gvault").join("config.toml"));
        }
        anyhow::bail!("unable to resolve OS application configuration directory")
    }

    /// Load configuration from the default OS location, returning defaults if absent.
    pub fn load() -> Result<(Self, PathBuf)> {
        let path = Self::default_path()?;
        let cfg = Self::load_from(&path)?;
        Ok((cfg, path))
    }

    /// Load configuration from a specific path, auto-migrating stale `[transfer]` defaults.
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut parsed: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;

        // Migrate stale v1 configs (which froze old 8 MB / 4-writer defaults on disk)
        // while keeping the user's saved vault, security, discovery, and UI settings intact.
        if parsed.config_version < CURRENT_CONFIG_VERSION {
            let old_cs = parsed.transfer.chunk_size_mb;
            let old_conc = parsed.transfer.transfer_concurrency;
            parsed.transfer = TransferConfig::default();
            parsed.config_version = CURRENT_CONFIG_VERSION;
            let _ = parsed.save_to(path);
            tracing::warn!(
                "Upgraded config.toml to v{} (chunk_size_mb: {} -> {}, transfer_concurrency: {} -> {})",
                CURRENT_CONFIG_VERSION,
                old_cs,
                parsed.transfer.chunk_size_mb,
                old_conc,
                parsed.transfer.transfer_concurrency
            );
            eprintln!(
                "[!] Upgraded stale config.toml to v{} (chunk_size_mb: {} -> {} MB, transfer_concurrency: {} -> {}).",
                CURRENT_CONFIG_VERSION,
                old_cs,
                parsed.transfer.chunk_size_mb,
                old_conc,
                parsed.transfer.transfer_concurrency
            );
        }

        Ok(parsed)
    }

    /// Atomically persist configuration to the default OS location.
    pub fn save(&self) -> Result<PathBuf> {
        let path = Self::default_path()?;
        self.save_to(&path)?;
        Ok(path)
    }

    /// Atomically persist configuration to a specific path.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        let serialized = toml::to_string_pretty(self).context("failed to serialize config")?;
        let header = "# GVault client configuration\n\
                      # Credentials are stored separately in the OS credential manager.\n\n";
        let full = format!("{}{}", header, serialized);
        atomic_write_file(path, full.as_bytes())
            .with_context(|| format!("failed to write config file {}", path.display()))
    }

    /// Remove any saved vault destination from the configuration and persist.
    pub fn clear_vault(&mut self) {
        self.vault = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_config_without_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        let mut cfg = Config::default();
        assert_eq!(cfg.config_version, CURRENT_CONFIG_VERSION);
        assert_eq!(cfg.discovery.timeout_secs, 120);
        assert_eq!(cfg.transfer.chunk_size_mb, 32);
        assert_eq!(cfg.transfer.transfer_concurrency, 1);
        assert!(cfg.security.require_encryption);

        let vault = SavedVault {
            server_name: "DELL-INSPIRON".into(),
            server_ip: Some("192.168.1.42".into()),
            share: "Storage".into(),
            subpath: "VAULT".into(),
            unc_path: r"\\DELL-INSPIRON\Storage\VAULT".into(),
            vault_uuid: Uuid::new_v4(),
            username: Some("gvault_user".into()),
            credential_target: "smb:DELL-INSPIRON".into(),
            last_connected: Utc::now(),
        };
        cfg.vault = Some(vault.clone());
        cfg.save_to(&path).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.to_lowercase().contains("password"));

        let loaded = Config::load_from(&path).unwrap();
        let loaded_vault = loaded.vault.unwrap();
        assert_eq!(loaded_vault.server_name, "DELL-INSPIRON");
        assert_eq!(loaded_vault.share, "Storage");
        assert_eq!(loaded_vault.subpath, "VAULT");
        assert_eq!(loaded_vault.vault_uuid, vault.vault_uuid);
    }

    #[test]
    fn migrates_stale_v1_transfer_defaults_without_losing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let v_uuid = Uuid::new_v4();
        let stale_v1 = format!(
            r#"[security]
prefer_smb3 = true
require_encryption = false

[transfer]
chunk_size_mb = 8
transfer_concurrency = 4
max_buffer_chunks = 8

[vault]
server_name = "DELL-INSPIRON"
share = "GameV"
subpath = ""
unc_path = '\\DELL-INSPIRON\GameV'
vault_uuid = "{v_uuid}"
credential_target = "smb:dell-inspiron"
last_connected = "2026-12-20T12:00:00Z"
"#
        );
        std::fs::write(&path, stale_v1).unwrap();

        let migrated = Config::load_from(&path).unwrap();
        assert_eq!(migrated.config_version, CURRENT_CONFIG_VERSION);
        assert_eq!(migrated.transfer.chunk_size_mb, 32);
        assert_eq!(migrated.transfer.transfer_concurrency, 1);
        assert!(!migrated.security.require_encryption);
        assert_eq!(migrated.vault.unwrap().vault_uuid, v_uuid);
    }
}
