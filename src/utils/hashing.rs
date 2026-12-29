//! Fast cryptographic BLAKE3 hashing for chunks and whole-file integrity verification.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const STREAM_BUF_SIZE: usize = 1024 * 1024; // 1 MB constant memory buffer

/// Compute lowercase hex BLAKE3 digest for an in-memory slice.
pub fn hash_bytes(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Constant-time comparison against an expected hex BLAKE3 digest.
pub fn verify_bytes(data: &[u8], expected_hex: &str) -> bool {
    let actual = blake3::hash(data);
    match blake3::Hash::from_hex(expected_hex) {
        Ok(expected) => actual == expected,
        Err(_) => false,
    }
}

/// Stream a file through BLAKE3 using a bounded 1 MB buffer (never loads whole file).
pub fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hasher.finalize().to_hex().to_string())
}

/// Stream a file and verify its BLAKE3 digest matches `expected_hex`.
pub fn verify_file_hash(path: &Path, expected_hex: &str) -> io::Result<bool> {
    let expected = match blake3::Hash::from_hex(expected_hex) {
        Ok(h) => h,
        Err(_) => return Ok(false),
    };
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hasher.finalize() == expected)
}

/// Stream a specific byte range `[offset, offset + len)` from `path` and verify its BLAKE3 digest.
pub fn verify_file_slice_hash(
    path: &Path,
    offset: u64,
    len: u64,
    expected_hex: &str,
) -> io::Result<bool> {
    use std::io::{Seek, SeekFrom};
    let expected = match blake3::Hash::from_hex(expected_hex) {
        Ok(h) => h,
        Err(_) => return Ok(false),
    };
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE.min(len.max(1) as usize)];
    let mut remaining = len;

    while remaining > 0 {
        let to_read = (buf.len() as u64).min(remaining) as usize;
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            return Ok(false);
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }

    Ok(hasher.finalize() == expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn hashes_and_verifies_bytes_and_files() {
        let payload = b"GVault BLAKE3 integrity payload";
        let digest = hash_bytes(payload);
        assert_eq!(digest.len(), 64);
        assert!(verify_bytes(payload, &digest));
        assert!(!verify_bytes(b"tampered", &digest));
        assert!(!verify_bytes(payload, "not-a-valid-hex-digest"));

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("chunk.bin");
        File::create(&file_path).unwrap().write_all(payload).unwrap();
        assert_eq!(hash_file(&file_path).unwrap(), digest);
        assert!(verify_file_hash(&file_path, &digest).unwrap());
        assert!(!verify_file_hash(&file_path, &hash_bytes(b"other")).unwrap());
    }
}
