//! Safe path normalization, atomic writes, and SMB write-permission verification.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PathValidationError {
    #[error("storage location cannot be empty")]
    Empty,
    #[error("share name cannot be empty (example: \\Games\\VAULT)")]
    MissingShare,
    #[error("path traversal ('..') is not allowed in vault paths")]
    PathTraversal,
    #[error("invalid character '{0}' in share or folder name")]
    InvalidCharacter(char),
    #[error("entered host '{entered}' does not match selected server '{selected}'")]
    HostMismatch { entered: String, selected: String },
}

/// Normalized destination components derived from user input plus selected host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedVaultPath {
    pub host: String,
    pub share: String,
    /// Relative subpath inside the share using backslashes on Windows / forward slashes on Unix (empty if share root).
    pub subpath: String,
    /// Full UNC path on Windows (`\\HOST\Share\sub\path`) or `//HOST/Share/sub/path` on Unix.
    pub full_path: String,
    /// Share root path (`\\HOST\Share` or `//HOST/Share`).
    pub share_root: String,
}

/// Automatically merge the selected host with a user-supplied share/subpath.
///
/// Accepts inputs such as:
/// - `\Games\VAULT`
/// - `Games\VAULT`
/// - `/Games/VAULT`
/// - `\Games`
/// - `\\DELL-INSPIRON\Games\VAULT` (validated to match `host`)
pub fn normalize_vault_path(host: &str, raw_input: &str) -> Result<NormalizedVaultPath, PathValidationError> {
    let clean_host = host.trim().trim_start_matches(['\\', '/']).trim_end_matches(['\\', '/']);
    let trimmed = raw_input.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(PathValidationError::Empty);
    }

    // Detect if the user pasted a full UNC path (\\HOST\Share\... or //HOST/Share/...)
    let remainder = if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        let after_prefix = &trimmed[2..];
        let mut parts = after_prefix.splitn(2, ['\\', '/']);
        let entered_host = parts.next().unwrap_or_default().trim();
        let rest = parts.next().unwrap_or_default();
        if entered_host.is_empty() {
            return Err(PathValidationError::MissingShare);
        }
        if !entered_host.eq_ignore_ascii_case(clean_host) {
            return Err(PathValidationError::HostMismatch {
                entered: entered_host.to_string(),
                selected: clean_host.to_string(),
            });
        }
        rest
    } else {
        trimmed.trim_start_matches(['\\', '/'])
    };

    let segments: Vec<&str> = remainder
        .split(['\\', '/'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if segments.is_empty() {
        return Err(PathValidationError::MissingShare);
    }

    for seg in &segments {
        if *seg == ".." {
            return Err(PathValidationError::PathTraversal);
        }
        if *seg == "." {
            return Err(PathValidationError::InvalidCharacter('.'));
        }
        for ch in seg.chars() {
            if matches!(ch, '<' | '>' | '"' | '|' | '?' | '*' | ':' | '\0') {
                return Err(PathValidationError::InvalidCharacter(ch));
            }
        }
    }

    let share = segments[0].to_string();
    let rest_segments = &segments[1..];

    #[cfg(windows)]
    let (sep, prefix) = ("\\", r"\\");
    #[cfg(not(windows))]
    let (sep, prefix) = ("/", "//");

    let subpath = rest_segments.join(sep);
    let share_root = format!("{}{}{}{}", prefix, clean_host, sep, share);
    let full_path = if subpath.is_empty() {
        share_root.clone()
    } else {
        format!("{}{}{}", share_root, sep, subpath)
    };

    Ok(NormalizedVaultPath {
        host: clean_host.to_string(),
        share,
        subpath,
        full_path,
        share_root,
    })
}

/// Open a file strictly read-only with a sequential-access OS hint.
///
/// On Windows, sets `FILE_FLAG_SEQUENTIAL_SCAN` (`0x0800_0000`) so the SMB2/3
/// redirector (`mrxsmb20.sys`) aggressively prefetches sequential reads across the
/// network — matching `CopyFile2` / `robocopy` behavior with zero `unsafe` code.
pub fn open_sequential_read(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

/// Write `contents` to a sibling temp file, fsync, and rename into place.
pub fn atomic_write_file(target: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let temp_name = format!(".{}.{}.tmp", file_name, Uuid::new_v4().simple());
    let temp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(temp_name),
        _ => Path::new(&temp_name).to_path_buf(),
    };

    let write_res = (|| -> io::Result<()> {
        let mut f = File::create(&temp_path)?;
        f.write_all(contents)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    // On Windows, `rename` fails if the target already exists in some cases on older filesystems
    // or SMB shares; handle cleanly by attempting rename and falling back to remove+rename.
    match fs::rename(&temp_path, target) {
        Ok(()) => Ok(()),
        Err(err) => {
            #[cfg(windows)]
            if target.exists() {
                let backup = target.with_extension(format!("bak.{}", Uuid::new_v4().simple()));
                if fs::rename(target, &backup).is_ok() {
                    if let Err(e2) = fs::rename(&temp_path, target) {
                        let _ = fs::rename(&backup, target);
                        let _ = fs::remove_file(&temp_path);
                        return Err(e2);
                    }
                    let _ = fs::remove_file(&backup);
                    return Ok(());
                }
            }
            let _ = fs::remove_file(&temp_path);
            Err(err)
        }
    }
}

/// Verify read/write/delete permissions inside `dir` using a unique probe file.
pub fn verify_directory_writable(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("directory does not exist: {}", dir.display()),
        ));
    }

    let token = Uuid::new_v4().to_string();
    let payload = format!("gvault-write-probe:{}", token);
    let probe_path = dir.join(format!(".gvault_probe_{}.tmp", token));

    let result = (|| -> io::Result<()> {
        {
            let mut file = File::create(&probe_path)?;
            file.write_all(payload.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
        }

        let mut read_back = String::new();
        {
            let mut file = File::open(&probe_path)?;
            file.read_to_string(&mut read_back)?;
        }

        if read_back != payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "write probe verification failed: read-back mismatch",
            ));
        }

        Ok(())
    })();

    let remove_res = fs::remove_file(&probe_path);
    result?;
    remove_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_host_with_relative_share_paths() {
        let p1 = normalize_vault_path("DELL-INSPIRON", r"\Games\VAULT").unwrap();
        assert_eq!(p1.host, "DELL-INSPIRON");
        assert_eq!(p1.share, "Games");
        assert_eq!(p1.subpath, "VAULT");
        #[cfg(windows)]
        assert_eq!(p1.full_path, r"\\DELL-INSPIRON\Games\VAULT");

        let p2 = normalize_vault_path("192.168.1.42", "Storage/Backups/VAULT").unwrap();
        assert_eq!(p2.share, "Storage");
        #[cfg(windows)]
        assert_eq!(p2.full_path, r"\\192.168.1.42\Storage\Backups\VAULT");

        let p3 = normalize_vault_path("NAS", r"\Games").unwrap();
        assert_eq!(p3.share, "Games");
        assert!(p3.subpath.is_empty());
        #[cfg(windows)]
        assert_eq!(p3.full_path, r"\\NAS\Games");
    }

    #[test]
    fn accepts_matching_full_unc_and_rejects_mismatch() {
        let ok = normalize_vault_path("DELL-INSPIRON", r"\\dell-inspiron\Games\VAULT").unwrap();
        assert_eq!(ok.share, "Games");

        let err = normalize_vault_path("DELL-INSPIRON", r"\\OTHER-PC\Games\VAULT").unwrap_err();
        assert!(matches!(err, PathValidationError::HostMismatch { .. }));
    }

    #[test]
    fn rejects_traversal_and_invalid_chars() {
        assert!(matches!(
            normalize_vault_path("NAS", r"\Games\..\Secret"),
            Err(PathValidationError::PathTraversal)
        ));
        assert!(matches!(
            normalize_vault_path("NAS", r"\Games\Bad*Name"),
            Err(PathValidationError::InvalidCharacter('*'))
        ));
        assert!(matches!(
            normalize_vault_path("NAS", r"\\"),
            Err(PathValidationError::MissingShare)
        ));
    }

    #[test]
    fn atomic_write_and_write_probe_work() {
        let dir = tempfile::tempdir().unwrap();
        verify_directory_writable(dir.path()).unwrap();

        let target = dir.path().join("nested").join("test.txt");
        atomic_write_file(&target, b"first").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");

        atomic_write_file(&target, b"second").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");
    }
}
