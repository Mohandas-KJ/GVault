//! Safe, strictly read-only directory tree enumeration for game installations.
//!
//! Integrity guarantees:
//! - Never modifies, moves, truncates, or deletes any source file.
//! - Uses `symlink_metadata` so symlinks and Windows NTFS junctions are detected
//!   and recorded safely without recursing into loops or external directories.
//! - Preserves empty directories and restoration metadata (timestamps, readonly, Unix mode).
//! - Explicitly records inaccessible/permission-denied entries instead of silently ignoring them.

use std::collections::BTreeMap;
use std::fs::{self, Metadata};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Coarse classification used to guide representative compression sampling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCategory {
    /// Text, JSON, XML, INI, shader source, Lua, CSV, logs — usually very compressible.
    TextConfig,
    /// Executables and dynamic libraries (`.exe`, `.dll`, `.so`, `.pdb`).
    Executable,
    /// Game asset containers (`.pak`, `.wad`, `.vpk`, `.rpf`, `.bsa`, `.asset`, `.bundle`, `.bin`, `.dat`).
    /// Note: these may be compressed OR uncompressed, so we ALWAYS sample them.
    GameAsset,
    /// Known pre-compressed archives/installers (`.zip`, `.7z`, `.rar`, `.gz`, `.zst`, `.lz4`, etc.).
    Archive,
    /// Known pre-compressed media (`.mp4`, `.mkv`, `.bik`, `.bk2`, `.ogg`, `.mp3`, `.jpg`, `.png`, etc.).
    PreCompressedMedia,
    /// Unclassified binary/data files — always eligible for sampling.
    Data,
}

impl FileCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::TextConfig => "Text / Config",
            Self::Executable => "Executables / Libs",
            Self::GameAsset => "Game Assets",
            Self::Archive => "Archives",
            Self::PreCompressedMedia => "Media (Compressed)",
            Self::Data => "Data / Other",
        }
    }

    /// True when the format is almost always already compressed by extension.
    /// We still verify with light sampling if the directory is dominated by them.
    pub fn is_likely_precompressed(self) -> bool {
        matches!(self, Self::Archive | Self::PreCompressedMedia)
    }
}

/// Platform-portable file metadata required for lossless game restoration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadataSnapshot {
    pub modified_unix_secs: Option<i64>,
    pub modified_nanos: Option<u32>,
    pub readonly: bool,
    /// Unix permission mode bits (`None` on Windows).
    pub unix_mode: Option<u32>,
}

impl FileMetadataSnapshot {
    pub fn from_metadata(meta: &Metadata) -> Self {
        let (modified_unix_secs, modified_nanos) = match meta.modified() {
            Ok(t) => system_time_to_unix(t),
            Err(_) => (None, None),
        };

        #[cfg(unix)]
        let unix_mode = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode())
        };
        #[cfg(not(unix))]
        let unix_mode = None;

        Self {
            modified_unix_secs,
            modified_nanos,
            readonly: meta.permissions().readonly(),
            unix_mode,
        }
    }
}

/// Single regular file discovered under the source directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Portable forward-slash relative path inside the source root (no `..`, no leading `/`).
    pub relative_path: String,
    /// Exact byte length of the file.
    pub size: u64,
    pub category: FileCategory,
    pub metadata: FileMetadataSnapshot,
}

impl FileEntry {
    /// Resolve the absolute OS path for read-only access against `root`.
    pub fn resolve_path(&self, root: &Path) -> PathBuf {
        let mut p = root.to_path_buf();
        for part in self.relative_path.split('/') {
            if !part.is_empty() {
                p.push(part);
            }
        }
        p
    }
}

/// Symlink or NTFS junction detected during scanning (never blindly followed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymlinkEntry {
    pub relative_path: String,
    pub target: Option<String>,
    pub is_junction_or_dir: bool,
}

/// File or directory that could not be enumerated due to permissions or I/O errors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub relative_path: String,
    pub reason: String,
}

/// Complete read-only inventory of a game or project directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    pub root_path: PathBuf,
    pub files: Vec<FileEntry>,
    /// Empty directories that must be recreated during restore so games don't fail on missing folders.
    pub empty_dirs: Vec<String>,
    pub total_dirs: usize,
    pub symlinks: Vec<SymlinkEntry>,
    pub skipped: Vec<SkippedEntry>,
    pub total_bytes: u64,
    pub category_bytes: BTreeMap<FileCategory, u64>,
    pub category_counts: BTreeMap<FileCategory, usize>,
}

impl DirectorySnapshot {
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn has_warnings(&self) -> bool {
        !self.skipped.is_empty() || !self.symlinks.is_empty()
    }

    pub fn precompressed_ratio(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        let pre: u64 = self
            .category_bytes
            .iter()
            .filter(|(cat, _)| cat.is_likely_precompressed())
            .map(|(_, bytes)| *bytes)
            .sum();
        pre as f64 / self.total_bytes as f64
    }
}

/// Enumerate `root` completely in read-only mode, invoking `on_progress` periodically.
pub fn enumerate_directory<F>(root: &Path, mut on_progress: F) -> Result<DirectorySnapshot>
where
    F: FnMut(usize, u64),
{
    if !root.exists() {
        bail!("source directory does not exist: {}", root.display());
    }
    let root_meta = fs::symlink_metadata(root)
        .with_context(|| format!("cannot access source directory: {}", root.display()))?;
    if !root_meta.is_dir() {
        bail!("source path is not a directory: {}", root.display());
    }

    let mut files = Vec::new();
    let mut empty_dirs = Vec::new();
    let mut symlinks = Vec::new();
    let mut skipped = Vec::new();
    let mut category_bytes: BTreeMap<FileCategory, u64> = BTreeMap::new();
    let mut category_counts: BTreeMap<FileCategory, usize> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    let mut total_dirs: usize = 0;

    // Iterative DFS stack avoids blowing the stack on deeply nested game directories.
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    let mut last_reported = 0usize;

    while let Some((current_dir, rel_dir)) = stack.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(rd) => rd,
            Err(err) => {
                skipped.push(SkippedEntry {
                    relative_path: if rel_dir.is_empty() {
                        ".".to_string()
                    } else {
                        rel_dir
                    },
                    reason: format!("cannot read directory: {}", err),
                });
                continue;
            }
        };

        let mut had_child = false;

        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    skipped.push(SkippedEntry {
                        relative_path: if rel_dir.is_empty() {
                            "<unknown>".to_string()
                        } else {
                            format!("{}/<unknown>", rel_dir)
                        },
                        reason: format!("directory entry error: {}", err),
                    });
                    continue;
                }
            };

            let child_path = entry.path();
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let rel_path = if rel_dir.is_empty() {
                file_name.clone()
            } else {
                format!("{}/{}", rel_dir, file_name)
            };

            if let Err(reason) = validate_relative_path(&rel_path) {
                skipped.push(SkippedEntry {
                    relative_path: rel_path,
                    reason,
                });
                continue;
            }

            had_child = true;

            let meta = match fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(err) => {
                    skipped.push(SkippedEntry {
                        relative_path: rel_path,
                        reason: format!("cannot read metadata: {}", err),
                    });
                    continue;
                }
            };

            if is_symlink_or_junction(&meta) {
                let target = fs::read_link(&child_path)
                    .ok()
                    .map(|t| t.to_string_lossy().into_owned());
                symlinks.push(SymlinkEntry {
                    relative_path: rel_path,
                    target,
                    is_junction_or_dir: meta.is_dir(),
                });
                continue;
            }

            if meta.is_dir() {
                total_dirs += 1;
                stack.push((child_path, rel_path));
            } else if meta.is_file() {
                let size = meta.len();
                let category = classify_file(&child_path);
                let metadata = FileMetadataSnapshot::from_metadata(&meta);
                total_bytes = total_bytes.saturating_add(size);
                *category_bytes.entry(category).or_insert(0) += size;
                *category_counts.entry(category).or_insert(0) += 1;

                files.push(FileEntry {
                    relative_path: rel_path,
                    size,
                    category,
                    metadata,
                });

                if files.len() - last_reported >= 250 {
                    last_reported = files.len();
                    on_progress(files.len(), total_bytes);
                }
            }
        }

        if !had_child && !rel_dir.is_empty() {
            empty_dirs.push(rel_dir);
        }
    }

    // Deterministic ordering helps reproducibility and consistent manifest generation in Phase 3.
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    empty_dirs.sort();
    symlinks.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    skipped.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    on_progress(files.len(), total_bytes);

    Ok(DirectorySnapshot {
        root_path: root.to_path_buf(),
        files,
        empty_dirs,
        total_dirs,
        symlinks,
        skipped,
        total_bytes,
        category_bytes,
        category_counts,
    })
}

/// Detect symbolic links on all platforms AND NTFS junctions/reparse points on Windows.
fn is_symlink_or_junction(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Reject any relative path containing parent traversal, root prefix, or null bytes.
pub fn validate_relative_path(rel: &str) -> std::result::Result<(), String> {
    if rel.is_empty() {
        return Err("empty relative path".into());
    }
    if rel.contains('\0') {
        return Err("path contains null byte".into());
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::ParentDir => return Err("path traversal ('..') detected".into()),
            Component::RootDir | Component::Prefix(_) => {
                return Err("absolute path component detected".into());
            }
            _ => {}
        }
    }
    Ok(())
}

/// Classify a file by extension into a coarse compressibility bucket.
pub fn classify_file(path: &Path) -> FileCategory {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        // Text, config, scripts, shaders, localization, debug symbols
        "txt" | "md" | "json" | "xml" | "ini" | "cfg" | "conf" | "yaml" | "yml" | "toml"
        | "csv" | "tsv" | "log" | "lua" | "py" | "js" | "hlsl" | "glsl" | "shader" | "fx"
        | "vert" | "frag" | "html" | "css" | "svg" | "bat" | "cmd" | "sh" | "ps1" | "reg"
        | "locres" | "strings" | "po" | "manifest" | "vdf" | "acf" => FileCategory::TextConfig,

        // Executables & native binaries
        "exe" | "dll" | "so" | "dylib" | "sys" | "pdb" | "lib" | "a" | "wasm" | "class"
        | "jar" => FileCategory::Executable,

        // Known pre-compressed archives & packages
        "zip" | "7z" | "rar" | "gz" | "gzip" | "bz2" | "xz" | "zst" | "zstd" | "lz4" | "lzma"
        | "cab" | "tgz" | "tbz2" | "txz" | "apk" | "ipa" => FileCategory::Archive,

        // Known pre-compressed video, audio, and raster images
        "mp4" | "mkv" | "webm" | "avi" | "mov" | "wmv" | "m4v" | "bik" | "bk2" | "usm"
        | "mp3" | "ogg" | "oga" | "opus" | "aac" | "m4a" | "flac" | "wma" | "fsb" | "wem"
        | "jpg" | "jpeg" | "png" | "webp" | "avif" | "gif" | "ktx2" => {
            FileCategory::PreCompressedMedia
        }

        // Common game asset/data containers (always sampled — some are raw, some compressed!)
        "pak" | "pck" | "wad" | "vpk" | "rpf" | "bsa" | "ba2" | "utoc" | "ucas" | "asset"
        | "assets" | "bundle" | "forge" | "big" | "mpq" | "cpk" | "res" | "ress" | "bin"
        | "dat" | "dds" | "tga" | "wav" | "bmp" | "uasset" | "umap" | "bank" | "erp"
        | "nefs" => FileCategory::GameAsset,

        _ => FileCategory::Data,
    }
}

/// Convert a human game name (e.g. `"F1 25"`) into a filesystem-safe package stem (`"F1_25"`).
pub fn sanitize_package_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_underscore = false;

    for ch in name.trim().chars() {
        let allowed = ch.is_ascii_alphanumeric() || ch == '-' || ch == '.';
        if allowed {
            out.push(ch);
            last_underscore = false;
        } else if !last_underscore && !out.is_empty() {
            out.push('_');
            last_underscore = true;
        }
    }

    let trimmed = out.trim_matches(['_', '.', '-']).to_string();
    if trimmed.is_empty() {
        return "VAULT_PACKAGE".to_string();
    }

    // Avoid reserved Windows device names
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "LPT1" | "LPT2"
    ) {
        return format!("{}_PKG", trimmed);
    }

    trimmed
}

fn system_time_to_unix(t: SystemTime) -> (Option<i64>, Option<u32>) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (Some(d.as_secs() as i64), Some(d.subsec_nanos())),
        Err(e) => {
            let d = e.duration();
            (Some(-(d.as_secs() as i64)), Some(d.subsec_nanos()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sanitizes_game_names_safely() {
        assert_eq!(sanitize_package_name("F1 25"), "F1_25");
        assert_eq!(sanitize_package_name("Cyberpunk: 2077 / PL"), "Cyberpunk_2077_PL");
        assert_eq!(sanitize_package_name("..\\..\\evil"), "evil");
        assert_eq!(sanitize_package_name("CON"), "CON_PKG");
        assert_eq!(sanitize_package_name("   "), "VAULT_PACKAGE");
    }

    #[test]
    fn classifies_game_files_accurately() {
        assert_eq!(classify_file(Path::new("config.json")), FileCategory::TextConfig);
        assert_eq!(classify_file(Path::new("F1_25.exe")), FileCategory::Executable);
        assert_eq!(classify_file(Path::new("intro.bk2")), FileCategory::PreCompressedMedia);
        assert_eq!(classify_file(Path::new("mod.zip")), FileCategory::Archive);
        assert_eq!(classify_file(Path::new("tracks.erp")), FileCategory::GameAsset);
        assert_eq!(classify_file(Path::new("chunk.pak")), FileCategory::GameAsset);
    }

    #[test]
    fn enumerates_files_and_empty_dirs_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("logs/empty")).unwrap();
        fs::create_dir_all(root.join("media")).unwrap();

        let mut f1 = fs::File::create(root.join("bin/game.exe")).unwrap();
        f1.write_all(&vec![0x90u8; 4096]).unwrap();

        let mut f2 = fs::File::create(root.join("settings.ini")).unwrap();
        f2.write_all(b"[video]\nfullscreen=true\n").unwrap();

        let mut f3 = fs::File::create(root.join("media/cutscene.mp4")).unwrap();
        f3.write_all(&vec![1u8; 2048]).unwrap();

        let snap = enumerate_directory(root, |_, _| {}).unwrap();
        assert_eq!(snap.file_count(), 3);
        assert_eq!(snap.total_bytes, 4096 + 24 + 2048);
        assert_eq!(snap.empty_dirs, vec!["logs/empty"]);
        assert!(snap.skipped.is_empty());
        assert!(snap.symlinks.is_empty());

        // Portable forward slashes
        assert!(snap.files.iter().any(|f| f.relative_path == "bin/game.exe"));
        // Verify source untouched
        assert!(root.join("bin/game.exe").exists());
    }

    #[test]
    fn rejects_traversal_in_relative_paths() {
        assert!(validate_relative_path("bin/game.exe").is_ok());
        assert!(validate_relative_path("../secret.txt").is_err());
        assert!(validate_relative_path("bin/../escape.dll").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
    }
}
