//! Native OS SMB session management and secure credential storage.

pub mod credentials;
pub mod smb;

pub use credentials::{
    credential_target_for_host, delete_credentials, load_credentials, store_credentials, Credentials,
};
pub use smb::{
    connect_share, create_or_verify_vault_dir, disconnect_share, inspect_security, list_shares,
    probe_host_reachable, SmbError, SmbSecurityInfo, SmbSession,
};
