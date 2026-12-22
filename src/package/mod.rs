//! VAULT package format (`.valv/` directory, `manifest.json`, `data/chunk_*`, `metadata/`).

pub mod chunk;
pub mod manifest;

pub use chunk::{chunk_filename, is_safe_chunk_filename, ChunkRecord, FileChunkSlice};
pub use manifest::{
    Manifest, ManifestFileEntry, PackagePaths, PACKAGE_FORMAT_VERSION, PACKAGE_IDENTIFIER,
};
