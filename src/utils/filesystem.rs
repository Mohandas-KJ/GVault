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

/// Number of concurrent read-only handles kept open per large pack shard so
/// Windows SMB2/3 keeps multiple read requests in flight simultaneously (matching
/// `CopyFile2` / `robocopy` without `unsafe` overlapped FFI).
pub const PACK_READ_STREAMS: usize = 4;
const PARALLEL_READ_THRESHOLD: usize = 8 * 1024 * 1024; // 8 MiB
const SUB_READ_MAX: usize = 4 * 1024 * 1024; // 4 MiB per OS read call

/// Multi-flight sequential read-only reader for a single `.gvp` pack shard (or chunk file).
pub struct PackShardReader {
    handles: Vec<File>,
    file_len: u64,
}

impl PackShardReader {
    /// Open `path` read-only with `FILE_FLAG_SEQUENTIAL_SCAN`.
    /// Files >= `PARALLEL_READ_THRESHOLD` open `PACK_READ_STREAMS` independent handles
    /// so Windows never serializes concurrent positioned reads inside the kernel.
    pub fn open(path: &Path) -> io::Result<Self> {
        let first = open_sequential_read(path)?;
        let file_len = first.metadata()?.len();
        let mut handles = Vec::with_capacity(PACK_READ_STREAMS);
        handles.push(first);

        if file_len >= PARALLEL_READ_THRESHOLD as u64 {
            for _ in 1..PACK_READ_STREAMS {
                match open_sequential_read(path) {
                    Ok(h) => handles.push(h),
                    Err(_) => break,
                }
            }
        }

        Ok(Self { handles, file_len })
    }

    pub fn len(&self) -> u64 {
        self.file_len
    }

    pub fn is_empty(&self) -> bool {
        self.file_len == 0
    }

    /// Read exactly `dst.len()` bytes starting at `offset` directly into `dst`.
    /// For reads >= `PARALLEL_READ_THRESHOLD`, splits `dst` into disjoint stripes read
    /// concurrently across all open handles — zero copies, zero `unsafe`, zero locks.
    pub fn read_exact_at(&self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(dst.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow")
        })?;
        if end > self.file_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("read past EOF ({} > {})", end, self.file_len),
            ));
        }
        if dst.is_empty() {
            return Ok(());
        }

        let stream_count = self.handles.len();
        if stream_count <= 1 || dst.len() < PARALLEL_READ_THRESHOLD {
            return read_slice_exact_at(&self.handles[0], offset, dst);
        }

        let stripe_len = dst.len().div_ceil(stream_count);
        let handles = &self.handles;

        std::thread::scope(|scope| {
            let mut joins = Vec::with_capacity(stream_count);
            for (i, stripe) in dst.chunks_mut(stripe_len).enumerate() {
                let handle = &handles[i];
                let stripe_offset = offset + (i as u64) * (stripe_len as u64);
                joins.push(scope.spawn(move || read_slice_exact_at(handle, stripe_offset, stripe)));
            }
            let mut first_err: Option<io::Error> = None;
            for j in joins {
                match j.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) if first_err.is_none() => first_err = Some(e),
                    Err(_) if first_err.is_none() => {
                        first_err = Some(io::Error::other("parallel reader worker panicked"));
                    }
                    _ => {}
                }
            }
            match first_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }
}

fn read_slice_exact_at(file: &File, mut offset: u64, mut dst: &mut [u8]) -> io::Result<()> {
    while !dst.is_empty() {
        let to_read = dst.len().min(SUB_READ_MAX);
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut dst[..to_read], offset)?
        };
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut dst[..to_read], offset)?
        };
        #[cfg(not(any(windows, unix)))]
        let n = {
            let mut f = file;
            use std::io::{Read, Seek, SeekFrom};
            let _ = (&mut f, offset);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "positioned read unsupported on this platform",
            ));
        };

        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading pack shard",
            ));
        }
        offset = offset.saturating_add(n as u64);
        dst = &mut dst[n..];
    }
    Ok(())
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

    #[test]
    fn parallel_pack_shard_reader_matches_exact_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pack_000001.gvp");

        // 11 MiB non-repeating pattern forces multi-handle striped reads (>= 8 MiB threshold)
        // AND uneven stripe lengths (not divisible by 4).
        let total_len = 11 * 1024 * 1024 + 137;
        let mut expected = Vec::with_capacity(total_len);
        let mut x: u64 = 0x517C_C1B7_2722_0A95;
        for _ in 0..(total_len / 8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            expected.extend_from_slice(&x.to_le_bytes());
        }
        expected.resize(total_len, 0xA5);
        fs::write(&path, &expected).unwrap();

        let reader = PackShardReader::open(&path).unwrap();
        assert_eq!(reader.len(), total_len as u64);

        // Full multi-stripe parallel read
        let mut full = vec![0u8; total_len];
        reader.read_exact_at(0, &mut full).unwrap();
        assert_eq!(full, expected);

        // Sub-slice crossing stripe boundaries
        let offset = 1_234_567u64;
        let slice_len = 9 * 1024 * 1024 + 55;
        let mut sub = vec![0u8; slice_len];
        reader.read_exact_at(offset, &mut sub).unwrap();
        assert_eq!(sub, expected[offset as usize..offset as usize + slice_len]);

        // Past-EOF must fail loudly
        let mut oob = vec![0u8; 64];
        assert!(reader.read_exact_at(total_len as u64 - 16, &mut oob).is_err());
    }
}
