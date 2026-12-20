//! Read-only directory enumeration and intelligent compression analysis (Phase 2).

pub mod analyzer;
pub mod enumerator;

pub use analyzer::{
    analyze_directory, CompressionRecommendation, TransferPlan, TransferStrategy,
};
pub use enumerator::{
    enumerate_directory, sanitize_package_name, DirectorySnapshot, FileCategory, FileEntry,
    FileMetadataSnapshot, SkippedEntry, SymlinkEntry,
};
