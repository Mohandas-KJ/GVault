//! GVault — Intelligent client-side network storage and transfer utility.
//!
//! Phase 1 implements:
//! - Hackerish terminal banner with version badge
//! - Concurrent LAN SMB discovery (WS-Discovery, mDNS/DNS-SD, neighbor cache, bounded TCP:445)
//! - Secure native OS SMB session establishment with OS credential storage
//! - Persistent client-side destination configuration and `.valv` vault marker verification

pub const APP_NAME: &str = "GVault";
pub const VERSION: &str = "1.0";
pub const VAULT_MARKER_FILENAME: &str = ".valv";
pub const VAULT_MARKER_IDENTIFIER: &str = "GVAULT_STORAGE";
pub const VAULT_FORMAT_VERSION: u32 = 1;
pub const DEFAULT_DISCOVERY_TIMEOUT_SECS: u64 = 120;

pub mod cli;
pub mod compression;
pub mod config;
pub mod connection;
pub mod database;
pub mod discovery;
pub mod package;
pub mod scanner;
pub mod transfer;
pub mod utils;
pub mod vault;
