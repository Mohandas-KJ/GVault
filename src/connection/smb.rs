//! Native OS SMB session management.
//!
//! Uses Windows `WNetAddConnection2W` (`mpr.dll`) directly in memory on Windows
//! (never leaking passwords onto command lines) and inspects negotiated SMB 3.x
//! dialect & encryption state via OS tools (`Get-SmbConnection` on Windows,
//! `/proc/mounts` on Linux).

use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::connection::credentials::Credentials;
use crate::discovery::SMB_PORT;
use crate::utils::filesystem::verify_directory_writable;

/// Errors returned during SMB session setup and verification.
#[derive(Debug, Error)]
pub enum SmbError {
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("share not found or unreachable: {0}")]
    ShareNotFound(String),
    #[error("host '{0}' is not reachable on TCP port 445")]
    HostUnreachable(String),
    #[error("another SMB session already exists for '{0}' with different credentials")]
    CredentialConflict(String),
    #[error("SMB encryption is required by policy, but the connection to '{0}' is not encrypted (dialect: {1}). Refusing to downgrade.")]
    EncryptionNotNegotiated(String, String),
    #[error("could not verify write permissions: {0}")]
    WritePermissionFailed(String),
    #[error("SMB operation failed ({code}): {message}")]
    OsError { code: u32, message: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Negotiated SMB session security details reported by the OS client.
#[derive(Debug, Clone)]
pub struct SmbSecurityInfo {
    pub host: String,
    pub share: String,
    /// Negotiated SMB dialect (e.g. `"3.1.1"`, `"3.0.2"`, `"2.1"`).
    pub dialect: Option<String>,
    /// `Some(true)` if SMB encryption is confirmed active; `Some(false)` if unencrypted;
    /// `None` if the OS did not expose encryption state (e.g. insufficient privileges).
    pub encrypted: Option<bool>,
    pub signed: Option<bool>,
}

impl SmbSecurityInfo {
    pub fn is_smb3(&self) -> Option<bool> {
        self.dialect.as_ref().map(|d| d.trim().starts_with('3'))
    }

    pub fn summary(&self) -> String {
        let dialect = self.dialect.as_deref().unwrap_or("unknown");
        let enc = match self.encrypted {
            Some(true) => "encrypted",
            Some(false) => "NOT encrypted",
            None => "encryption unverified",
        };
        format!("SMB {} ({})", dialect, enc)
    }
}

/// Represents an active connection to an SMB share root.
#[derive(Debug, Clone)]
pub struct SmbSession {
    pub host: String,
    pub share: String,
    pub share_root: String,
    pub security: SmbSecurityInfo,
    pub connected_by_gvault: bool,
}

/// Quick TCP port 445 reachability test for a hostname or IP address.
pub async fn probe_host_reachable(host: &str, connect_timeout: Duration) -> Result<(), SmbError> {
    let target = format!("{}:{}", host, SMB_PORT);
    let host_owned = host.to_string();
    let addrs: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
        target
            .to_socket_addrs()
            .map(|iter| iter.collect())
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    for addr in addrs {
        if matches!(timeout(connect_timeout, TcpStream::connect(addr)).await, Ok(Ok(_))) {
            return Ok(());
        }
    }
    Err(SmbError::HostUnreachable(host_owned))
}

/// Connect to an SMB share using the native OS SMB client.
///
/// If `creds` is `None`, attempts to use the user's existing/cached OS session
/// or guest access.
pub async fn connect_share(
    host: &str,
    share: &str,
    creds: Option<&Credentials>,
) -> Result<SmbSession, SmbError> {
    #[cfg(windows)]
    let share_root = format!(r"\\{}\{}", host, share);
    #[cfg(not(windows))]
    let share_root = format!("//{}/{}", host, share);

    let connected_by_gvault = {
        let root_c = share_root.clone();
        let creds_c = creds.cloned();
        tokio::task::spawn_blocking(move || os_connect_share(&root_c, creds_c.as_ref()))
            .await
            .map_err(|e| SmbError::OsError {
                code: 0,
                message: e.to_string(),
            })??
    };

    let security = inspect_security(host, share).await;
    Ok(SmbSession {
        host: host.to_string(),
        share: share.to_string(),
        share_root,
        security,
        connected_by_gvault,
    })
}

/// Disconnect an SMB share connection previously opened by GVault.
pub async fn disconnect_share(share_root: &str) -> Result<(), SmbError> {
    let root = share_root.to_string();
    tokio::task::spawn_blocking(move || os_disconnect_share(&root))
        .await
        .map_err(|e| SmbError::OsError {
            code: 0,
            message: e.to_string(),
        })?
}

/// Create the vault directory (if requested) and verify read/write/delete access.
pub async fn create_or_verify_vault_dir(vault_path: &str, create_if_missing: bool) -> Result<(), SmbError> {
    let path_owned = vault_path.to_string();
    tokio::task::spawn_blocking(move || {
        let path = Path::new(&path_owned);
        if !path.exists() {
            if !create_if_missing {
                return Err(SmbError::ShareNotFound(format!(
                    "directory does not exist: {}",
                    path.display()
                )));
            }
            fs::create_dir_all(path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    SmbError::AccessDenied(format!(
                        "cannot create directory '{}': {}",
                        path.display(),
                        e
                    ))
                } else {
                    SmbError::Io(e)
                }
            })?;
        }
        verify_directory_writable(path)
            .map_err(|e| SmbError::WritePermissionFailed(format!("{}: {}", path.display(), e)))
    })
    .await
    .map_err(|e| SmbError::OsError {
        code: 0,
        message: e.to_string(),
    })?
}

/// Best-effort enumeration of visible SMB shares on `host` (uses `net view \\HOST`).
pub async fn list_shares(host: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        let unc = format!(r"\\{}", host);
        let Ok(out) = tokio::process::Command::new("net")
            .args(["view", &unc])
            .output()
            .await
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        parse_net_view_shares(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(not(windows))]
    {
        let _ = host;
        Vec::new()
    }
}

/// Parse disk share names from Windows `net view \\HOST` output.
pub fn parse_net_view_shares(output: &str) -> Vec<String> {
    let mut shares = Vec::new();
    let mut in_table = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("---") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("The command completed") {
            break;
        }
        // Columns: <Share name>  <Type: Disk/Print/IPC>  <Used as>  <Comment>
        if let Some((name, rest)) = line.split_once("  ") {
            let clean_name = name.trim();
            let rest_trimmed = rest.trim();
            if !clean_name.is_empty() && rest_trimmed.starts_with("Disk") {
                shares.push(clean_name.to_string());
            }
        }
    }

    shares
}

/// Query negotiated SMB dialect and encryption status from the OS client.
pub async fn inspect_security(host: &str, share: &str) -> SmbSecurityInfo {
    #[cfg(windows)]
    {
        let safe_host = host.replace('\'', "''");
        let script = format!(
            "Get-SmbConnection -ServerName '{}' -ErrorAction SilentlyContinue | \
             Select-Object ServerName,ShareName,Dialect,Encrypted,Signed | \
             ConvertTo-Json -Compress",
            safe_host
        );
        if let Ok(out) = tokio::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .await
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(info) = parse_smb_connection_json(&text, host, share) {
                    return info;
                }
            }
        }
        SmbSecurityInfo {
            host: host.to_string(),
            share: share.to_string(),
            dialect: None,
            encrypted: None,
            signed: None,
        }
    }
    #[cfg(unix)]
    {
        if let Ok(mounts) = tokio::fs::read_to_string("/proc/mounts").await {
            if let Some(info) = parse_linux_cifs_mount(&mounts, host, share) {
                return info;
            }
        }
        SmbSecurityInfo {
            host: host.to_string(),
            share: share.to_string(),
            dialect: None,
            encrypted: None,
            signed: None,
        }
    }
}

/// Parse JSON output from PowerShell `Get-SmbConnection | ConvertTo-Json`.
pub fn parse_smb_connection_json(raw: &str, host: &str, share: &str) -> Option<SmbSecurityInfo> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let entries: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => return None,
    };
    if entries.is_empty() {
        return None;
    }

    let matched = entries
        .iter()
        .find(|v| {
            v.get("ShareName")
                .and_then(|s| s.as_str())
                .is_some_and(|sn| sn.eq_ignore_ascii_case(share))
        })
        .copied()
        .unwrap_or(entries[0]);

    let dialect = matched
        .get("Dialect")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let encrypted = matched.get("Encrypted").and_then(|v| v.as_bool());
    let signed = matched.get("Signed").and_then(|v| v.as_bool());

    Some(SmbSecurityInfo {
        host: host.to_string(),
        share: share.to_string(),
        dialect,
        encrypted,
        signed,
    })
}

#[cfg(unix)]
fn parse_linux_cifs_mount(mounts: &str, host: &str, share: &str) -> Option<SmbSecurityInfo> {
    let target = format!("//{}/{}", host.to_ascii_lowercase(), share.to_ascii_lowercase());
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || parts[2] != "cifs" {
            continue;
        }
        if parts[0].to_ascii_lowercase() != target {
            continue;
        }
        let opts: Vec<&str> = parts[3].split(',').collect();
        let dialect = opts
            .iter()
            .find_map(|o| o.strip_prefix("vers="))
            .map(|s| s.to_string());
        let encrypted = Some(opts.iter().any(|o| *o == "seal"));
        let signed = Some(opts.iter().any(|o| o.starts_with("sec=") && o.contains("sign")));
        return Some(SmbSecurityInfo {
            host: host.to_string(),
            share: share.to_string(),
            dialect,
            encrypted,
            signed,
        });
    }
    None
}

// ---------------------------------------------------------------------------
// Platform-specific native SMB connect / disconnect implementations
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_smb {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use zeroize::Zeroizing;

    use super::{Credentials, SmbError};

    const RESOURCETYPE_DISK: u32 = 0x0000_0001;
    const NO_ERROR: u32 = 0;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_BAD_NETPATH: u32 = 53;
    const ERROR_BAD_NET_NAME: u32 = 67;
    const ERROR_INVALID_PASSWORD: u32 = 86;
    const ERROR_SESSION_CREDENTIAL_CONFLICT: u32 = 1219;
    const ERROR_NETWORK_UNREACHABLE: u32 = 1231;
    const ERROR_LOGON_FAILURE: u32 = 1326;
    const ERROR_ACCOUNT_RESTRICTION: u32 = 1327;
    const ERROR_PASSWORD_EXPIRED: u32 = 1330;
    const ERROR_ACCOUNT_DISABLED: u32 = 1331;

    #[repr(C)]
    struct NetResourceW {
        dw_scope: u32,
        dw_type: u32,
        dw_display_type: u32,
        dw_usage: u32,
        lp_local_name: *const u16,
        lp_remote_name: *const u16,
        lp_comment: *const u16,
        lp_provider: *const u16,
    }

    #[link(name = "mpr")]
    extern "system" {
        fn WNetAddConnection2W(
            lp_net_resource: *const NetResourceW,
            lp_password: *const u16,
            lp_user_name: *const u16,
            dw_flags: u32,
        ) -> u32;

        fn WNetCancelConnection2W(lp_name: *const u16, dw_flags: u32, f_force: i32) -> u32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn to_wide_null_zeroized(s: &str) -> Zeroizing<Vec<u16>> {
        let wide: Vec<u16> = OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect();
        Zeroizing::new(wide)
    }

    pub fn connect(share_root: &str, creds: Option<&Credentials>) -> Result<bool, SmbError> {
        let remote_wide = to_wide_null(share_root);
        let user_wide = creds.map(|c| to_wide_null(&c.username));
        let pass_wide = creds.map(|c| to_wide_null_zeroized(&c.password));

        let nr = NetResourceW {
            dw_scope: 0,
            dw_type: RESOURCETYPE_DISK,
            dw_display_type: 0,
            dw_usage: 0,
            lp_local_name: ptr::null(),
            lp_remote_name: remote_wide.as_ptr(),
            lp_comment: ptr::null(),
            lp_provider: ptr::null(),
        };

        let code = unsafe {
            WNetAddConnection2W(
                &nr,
                pass_wide.as_ref().map_or(ptr::null(), |p| p.as_ptr()),
                user_wide.as_ref().map_or(ptr::null(), |u| u.as_ptr()),
                0,
            )
        };

        match code {
            NO_ERROR => Ok(true),
            ERROR_LOGON_FAILURE | ERROR_INVALID_PASSWORD | ERROR_PASSWORD_EXPIRED
            | ERROR_ACCOUNT_DISABLED | ERROR_ACCOUNT_RESTRICTION => {
                Err(SmbError::AuthFailed(format!(
                    "Windows logon failed for '{}' (error {})",
                    share_root, code
                )))
            }
            ERROR_ACCESS_DENIED => Err(SmbError::AccessDenied(format!(
                "access denied to '{}'",
                share_root
            ))),
            ERROR_BAD_NETPATH | ERROR_BAD_NET_NAME | ERROR_NETWORK_UNREACHABLE => {
                Err(SmbError::ShareNotFound(format!(
                    "cannot reach share '{}' (error {})",
                    share_root, code
                )))
            }
            ERROR_SESSION_CREDENTIAL_CONFLICT => {
                Err(SmbError::CredentialConflict(share_root.to_string()))
            }
            other => Err(SmbError::OsError {
                code: other,
                message: format!("WNetAddConnection2W failed for '{}'", share_root),
            }),
        }
    }

    pub fn disconnect(share_root: &str) -> Result<(), SmbError> {
        let remote_wide = to_wide_null(share_root);
        let code = unsafe { WNetCancelConnection2W(remote_wide.as_ptr(), 0, 0) };
        if code == NO_ERROR {
            Ok(())
        } else {
            Err(SmbError::OsError {
                code,
                message: format!("WNetCancelConnection2W failed for '{}'", share_root),
            })
        }
    }
}

#[cfg(windows)]
fn os_connect_share(share_root: &str, creds: Option<&Credentials>) -> Result<bool, SmbError> {
    win_smb::connect(share_root, creds)
}

#[cfg(windows)]
fn os_disconnect_share(share_root: &str) -> Result<(), SmbError> {
    win_smb::disconnect(share_root)
}

#[cfg(not(windows))]
fn os_connect_share(share_root: &str, _creds: Option<&Credentials>) -> Result<bool, SmbError> {
    if Path::new(share_root).exists() {
        return Ok(false);
    }
    Err(SmbError::ShareNotFound(format!(
        "on Linux, mount '{}' with the native CIFS client (e.g. `sudo mount -t cifs -o vers=3.0,seal,username=<user> {} /mnt/gvault`)",
        share_root, share_root
    )))
}

#[cfg(not(windows))]
fn os_disconnect_share(_share_root: &str) -> Result<(), SmbError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_net_view_disk_shares() {
        let output = "\
Shared resources at \\\\DELL-INSPIRON

Share name  Type  Used as  Comment

-------------------------------------------------------------------------------
Games       Disk           Game storage
Storage     Disk           Main vault disk
Printer1    Print          Office printer
The command completed successfully.
";
        assert_eq!(parse_net_view_shares(output), vec!["Games", "Storage"]);
    }

    #[test]
    fn parses_get_smb_connection_json() {
        let single = r#"{"ServerName":"DELL-INSPIRON","ShareName":"Storage","Dialect":"3.1.1","Encrypted":true,"Signed":true}"#;
        let info = parse_smb_connection_json(single, "DELL-INSPIRON", "Storage").unwrap();
        assert_eq!(info.dialect.as_deref(), Some("3.1.1"));
        assert_eq!(info.encrypted, Some(true));
        assert_eq!(info.is_smb3(), Some(true));
        assert_eq!(info.summary(), "SMB 3.1.1 (encrypted)");

        let array = r#"[
            {"ServerName":"NAS","ShareName":"IPC$","Dialect":"3.0.2","Encrypted":false,"Signed":true},
            {"ServerName":"NAS","ShareName":"Games","Dialect":"3.1.1","Encrypted":true,"Signed":true}
        ]"#;
        let info2 = parse_smb_connection_json(array, "NAS", "Games").unwrap();
        assert_eq!(info2.encrypted, Some(true));
        assert_eq!(info2.dialect.as_deref(), Some("3.1.1"));
    }
}
