//! VAULT package format (`.valv/` directory, `manifest.json`, `data/chunk_*`, `metadata/`).

pub mod chunk;
pub mod manifest;
pub mod restore;

pub use chunk::{
    chunk_filename, is_pack_filename, is_safe_chunk_filename, pack_filename, ChunkRecord,
    FileChunkSlice,
};
pub use manifest::{
    Manifest, ManifestFileEntry, PackagePaths, PACKAGE_FORMAT_VERSION, PACKAGE_IDENTIFIER,
};
pub use restore::{
    restore_package, verify_package_deep, RestoreCancel, RestoreEvent, RestoreResult, VerifyReport,
};
