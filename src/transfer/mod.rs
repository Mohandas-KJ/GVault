//! Bounded-memory streaming transfer engine (Phase 3).
//!
//! Pipeline stages:
//! 1. `sender`   — strictly read-only streaming file reader + single-pass per-file BLAKE3
//! 2. `pipeline` — bounded parallel compression pool + orchestrator + cancellation
//! 3. `receiver` — atomic temp-then-rename SMB chunk writer + read-back BLAKE3 verification
//! 4. `checkpoint` — persistent resume checkpoints with duplicate & corruption detection

pub mod checkpoint;
pub mod pipeline;
pub mod receiver;
pub mod sender;

pub use checkpoint::{SourceFingerprint, TransferCheckpoint};
pub use pipeline::{
    execute_transfer, ExistingPackageState, TransferCancel, TransferEvent, TransferResult,
};
