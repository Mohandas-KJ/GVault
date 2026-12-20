//! Vault storage identification (`.valv` marker) and library browsing (Phase 4).

pub mod library;
pub mod marker;

pub use marker::{MarkerCheckResult, VaultMarker};
