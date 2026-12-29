//! Persistent client-side configuration stored in the OS application config directory.
//!
//! Passwords and authentication secrets are NEVER stored in this configuration;
//! they belong strictly in the OS credential manager (`crate::connection::credentials`).

pub mod settings;

pub use settings::{
    CompressionConfig, Config, DiscoveryConfig, SavedVault, SecurityConfig, TransferConfig,
    UiConfig, VerifyMode,
};
