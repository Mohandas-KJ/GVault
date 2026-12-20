//! Secure credential storage backed by the OS credential manager.
//!
//! Windows: Windows Credential Manager
//! Linux:   Secret Service
//!
//! Passwords are wrapped in `Zeroizing<String>` and redacted in `Debug` output.

use std::fmt;

use anyhow::{Context, Result};
use keyring::{Entry, Error as KeyringError};
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "GVault";

/// In-memory credentials with redacted `Debug` formatting and zeroization on drop.
#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: Zeroizing<String>,
}

impl Credentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: Zeroizing::new(password.into()),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Canonical credential store target key for a given SMB server identity.
pub fn credential_target_for_host(host: &str) -> String {
    format!("smb:{}", host.trim().to_ascii_lowercase())
}

fn entry_for(target: &str, username: &str) -> Result<Entry> {
    let account = format!("{}|{}", target, username);
    Entry::new(KEYRING_SERVICE, &account).context("failed to initialize OS credential store entry")
}

/// Persist a password securely in the OS credential manager.
pub fn store_credentials(target: &str, creds: &Credentials) -> Result<()> {
    let entry = entry_for(target, &creds.username)?;
    entry
        .set_password(&creds.password)
        .with_context(|| format!("failed to save credentials for '{}' in OS credential store", target))
}

/// Retrieve stored credentials from the OS credential manager, returning `Ok(None)` if absent.
pub fn load_credentials(target: &str, username: &str) -> Result<Option<Credentials>> {
    let entry = entry_for(target, username)?;
    match entry.get_password() {
        Ok(secret) => Ok(Some(Credentials::new(username, secret))),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(err) => Err(err).with_context(|| {
            format!("failed to read credentials for '{}' from OS credential store", target)
        }),
    }
}

/// Delete stored credentials from the OS credential manager (no error if absent).
pub fn delete_credentials(target: &str, username: &str) -> Result<()> {
    let entry = entry_for(target, username)?;
    match entry.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!("failed to delete credentials for '{}' from OS credential store", target)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_password() {
        let creds = Credentials::new("alice", "super-secret-value");
        let dbg = format!("{:?}", creds);
        assert!(dbg.contains("alice"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-value"));
    }

    #[test]
    fn target_key_is_normalized() {
        assert_eq!(credential_target_for_host("  DELL-INSPIRON "), "smb:dell-inspiron");
    }
}
