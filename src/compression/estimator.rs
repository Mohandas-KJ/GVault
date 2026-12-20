//! Representative multi-file sampling estimator for Zstandard and LZ4.
//!
//! Strictly read-only: opens sampled files with `File::open` and reads bounded
//! windows (start, middle, near-end) proportional to each category's byte share.
//! All returned sizes are explicitly ESTIMATES, never guaranteed final sizes.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::compression::{lz4, zstd};
use crate::config::CompressionConfig;
use crate::scanner::enumerator::{DirectorySnapshot, FileCategory, FileEntry};

/// Per-algorithm estimation results.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgorithmEstimate {
    /// Weighted compressed/original ratio (0.0..=1.0, capped at 1.0 since raw fallback prevents bloat).
    pub ratio: f64,
    pub estimated_final_bytes: u64,
    pub estimated_savings_bytes: u64,
    pub savings_percent: f64,
    /// Measured single-thread compression throughput on samples (MB/s).
    pub measured_speed_mbps: f64,
}

/// Complete compression analysis summary across all sampled categories.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionEstimate {
    pub original_bytes: u64,
    pub bytes_sampled: u64,
    pub files_sampled: usize,
    pub elapsed_ms: u64,
    pub zstd_level: i32,
    pub zstd: AlgorithmEstimate,
    pub lz4: AlgorithmEstimate,
    pub precompressed_share_percent: f64,
    pub magic_detected_compressed: usize,
    /// Files that could not be opened/read during sampling (e.g. locked by a running game).
    pub unreadable_samples: Vec<(String, String)>,
}

#[derive(Default)]
struct CategorySampleStats {
    raw_bytes: u64,
    zstd_bytes: u64,
    lz4_bytes: u64,
    zstd_time: Duration,
    lz4_time: Duration,
}

/// Inspect file header magic bytes to detect disguised pre-compressed formats.
pub fn has_compressed_magic(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    // ZIP / DOCX / JAR / APK
    if buf.starts_with(&[0x50, 0x4B, 0x03, 0x04]) || buf.starts_with(&[0x50, 0x4B, 0x05, 0x06]) {
        return true;
    }
    // GZIP
    if buf.starts_with(&[0x1F, 0x8B]) {
        return true;
    }
    // BZIP2
    if buf.starts_with(b"BZh") {
        return true;
    }
    // 7-Zip
    if buf.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return true;
    }
    // XZ
    if buf.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return true;
    }
    // RAR
    if buf.starts_with(b"Rar!") {
        return true;
    }
    // Zstandard frame
    if buf.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return true;
    }
    // LZ4 frame
    if buf.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        return true;
    }
    // PNG
    if buf.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        return true;
    }
    // JPEG
    if buf.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return true;
    }
    // GIF
    if buf.starts_with(b"GIF8") {
        return true;
    }
    // OGG / FLAC
    if buf.starts_with(b"OggS") || buf.starts_with(b"fLaC") {
        return true;
    }
    // Matroska / WebM
    if buf.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return true;
    }
    // MP4 / ISO BMFF (`ftyp` at offset 4)
    if buf.len() >= 8 && &buf[4..8] == b"ftyp" {
        return true;
    }
    // Bink video (BIK / KB2)
    if buf.starts_with(b"BIK") || buf.starts_with(b"KB2") {
        return true;
    }
    false
}

/// Run representative stratified sampling over `snapshot` using read-only file handles.
pub fn estimate_compression<F>(
    snapshot: &DirectorySnapshot,
    cfg: &CompressionConfig,
    mut on_progress: F,
) -> CompressionEstimate
where
    F: FnMut(usize, usize, u64),
{
    let started = Instant::now();
    let zstd_level = zstd::clamp_level(cfg.zstd_level);
    let total_budget = cfg.sample_budget_mb.max(1).saturating_mul(1024 * 1024);
    let window_size = cfg.sample_chunk_kb.max(16).saturating_mul(1024) as usize;
    let max_files = cfg.max_sampled_files.max(1);

    let selected = select_representative_files(snapshot, max_files);
    let total_selected = selected.len();

    let mut per_category: BTreeMap<FileCategory, CategorySampleStats> = BTreeMap::new();
    let mut bytes_sampled: u64 = 0;
    let mut files_sampled: usize = 0;
    let mut magic_detected_compressed: usize = 0;
    let mut unreadable_samples: Vec<(String, String)> = Vec::new();
    let mut buf = vec![0u8; window_size];

    // Per-file budget ensures a single huge file cannot monopolize the entire sample.
    let per_file_cap = (total_budget / (total_selected.max(1) as u64)).max(window_size as u64);

    for (idx, file) in selected.iter().enumerate() {
        if bytes_sampled >= total_budget {
            break;
        }
        let abs_path = file.resolve_path(&snapshot.root_path);
        let mut fh = match File::open(&abs_path) {
            Ok(f) => f,
            Err(err) => {
                unreadable_samples.push((file.relative_path.clone(), err.to_string()));
                continue;
            }
        };

        let offsets = choose_sample_offsets(file.size, window_size as u64, per_file_cap);
        let mut file_had_bytes = false;
        let stats = per_category.entry(file.category).or_default();

        for (win_idx, offset) in offsets.into_iter().enumerate() {
            if bytes_sampled >= total_budget {
                break;
            }
            if fh.seek(SeekFrom::Start(offset)).is_err() {
                continue;
            }
            let remaining = (total_budget - bytes_sampled).min(window_size as u64) as usize;
            let read_len = match fh.read(&mut buf[..remaining]) {
                Ok(0) => continue,
                Ok(n) => n,
                Err(err) => {
                    unreadable_samples.push((file.relative_path.clone(), err.to_string()));
                    break;
                }
            };
            let slice = &buf[..read_len];
            if win_idx == 0 && offset == 0 && has_compressed_magic(slice) {
                magic_detected_compressed += 1;
            }

            let t0 = Instant::now();
            let z_len = zstd::compressed_size(slice, zstd_level).unwrap_or(read_len);
            let z_dt = t0.elapsed();

            let t1 = Instant::now();
            let l_len = lz4::compressed_size(slice);
            let l_dt = t1.elapsed();

            // Clamp per-window compressed size to raw length (matches raw-chunk fallback).
            stats.raw_bytes += read_len as u64;
            stats.zstd_bytes += (z_len.min(read_len)) as u64;
            stats.lz4_bytes += (l_len.min(read_len)) as u64;
            stats.zstd_time += z_dt;
            stats.lz4_time += l_dt;

            bytes_sampled += read_len as u64;
            file_had_bytes = true;
        }

        if file_had_bytes {
            files_sampled += 1;
        }
        on_progress(idx + 1, total_selected, bytes_sampled);
    }

    // Extrapolate category-weighted final sizes.
    let (mut total_zstd_est, mut total_lz4_est) = (0.0f64, 0.0f64);
    let mut sum_raw_sampled = 0u64;
    let mut sum_zstd_sampled = 0u64;
    let mut sum_lz4_sampled = 0u64;
    let mut sum_zstd_time = Duration::ZERO;
    let mut sum_lz4_time = Duration::ZERO;

    for st in per_category.values() {
        sum_raw_sampled += st.raw_bytes;
        sum_zstd_sampled += st.zstd_bytes;
        sum_lz4_sampled += st.lz4_bytes;
        sum_zstd_time += st.zstd_time;
        sum_lz4_time += st.lz4_time;
    }

    let global_zstd_ratio = if sum_raw_sampled > 0 {
        (sum_zstd_sampled as f64 / sum_raw_sampled as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let global_lz4_ratio = if sum_raw_sampled > 0 {
        (sum_lz4_sampled as f64 / sum_raw_sampled as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };

    for (cat, &cat_bytes) in &snapshot.category_bytes {
        if cat_bytes == 0 {
            continue;
        }
        let (zr, lr) = if let Some(st) = per_category.get(cat) {
            if st.raw_bytes > 0 {
                (
                    (st.zstd_bytes as f64 / st.raw_bytes as f64).clamp(0.0, 1.0),
                    (st.lz4_bytes as f64 / st.raw_bytes as f64).clamp(0.0, 1.0),
                )
            } else {
                (global_zstd_ratio, global_lz4_ratio)
            }
        } else if cat.is_likely_precompressed() {
            // Unsampled pre-compressed media/archives conservatively estimate near 1.0
            (0.99, 1.0)
        } else {
            (global_zstd_ratio, global_lz4_ratio)
        };
        total_zstd_est += (cat_bytes as f64) * zr;
        total_lz4_est += (cat_bytes as f64) * lr;
    }

    let zstd_final = (total_zstd_est.round() as u64).min(snapshot.total_bytes);
    let lz4_final = (total_lz4_est.round() as u64).min(snapshot.total_bytes);

    let zstd_est = build_algorithm_estimate(
        snapshot.total_bytes,
        zstd_final,
        sum_raw_sampled,
        sum_zstd_time,
    );
    let lz4_est = build_algorithm_estimate(
        snapshot.total_bytes,
        lz4_final,
        sum_raw_sampled,
        sum_lz4_time,
    );

    CompressionEstimate {
        original_bytes: snapshot.total_bytes,
        bytes_sampled,
        files_sampled,
        elapsed_ms: started.elapsed().as_millis() as u64,
        zstd_level,
        zstd: zstd_est,
        lz4: lz4_est,
        precompressed_share_percent: snapshot.precompressed_ratio() * 100.0,
        magic_detected_compressed,
        unreadable_samples,
    }
}

fn build_algorithm_estimate(
    original_bytes: u64,
    final_bytes: u64,
    sampled_bytes: u64,
    elapsed: Duration,
) -> AlgorithmEstimate {
    let savings = original_bytes.saturating_sub(final_bytes);
    let ratio = if original_bytes > 0 {
        final_bytes as f64 / original_bytes as f64
    } else {
        1.0
    };
    let savings_percent = if original_bytes > 0 {
        (savings as f64 / original_bytes as f64) * 100.0
    } else {
        0.0
    };
    let speed_mbps = if elapsed.as_secs_f64() > 0.000_001 && sampled_bytes > 0 {
        (sampled_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
    } else {
        0.0
    };

    AlgorithmEstimate {
        ratio,
        estimated_final_bytes: final_bytes,
        estimated_savings_bytes: savings,
        savings_percent,
        measured_speed_mbps: speed_mbps,
    }
}

/// Select a stratified, size-diverse subset of non-empty files across every category.
fn select_representative_files<'a>(
    snapshot: &'a DirectorySnapshot,
    max_files: usize,
) -> Vec<&'a FileEntry> {
    let mut buckets: BTreeMap<FileCategory, Vec<&'a FileEntry>> = BTreeMap::new();
    for file in &snapshot.files {
        if file.size > 0 {
            buckets.entry(file.category).or_default().push(file);
        }
    }

    if buckets.is_empty() {
        return Vec::new();
    }

    // Sort each bucket by descending size so we pick large representative files first
    // plus spaced samples throughout the bucket.
    for list in buckets.values_mut() {
        list.sort_by(|a, b| b.size.cmp(&a.size));
    }

    let total_non_empty_bytes: u64 = snapshot.total_bytes.max(1);
    let mut chosen: Vec<&'a FileEntry> = Vec::new();
    let mut remaining_slots = max_files;

    // Pass 1: give every category at least 1 representative file (if budget allows)
    let mut allocations: BTreeMap<FileCategory, usize> = BTreeMap::new();
    for (&cat, list) in &buckets {
        if remaining_slots == 0 {
            break;
        }
        let cat_bytes = snapshot.category_bytes.get(&cat).copied().unwrap_or(0);
        let proportional = ((cat_bytes as f64 / total_non_empty_bytes as f64) * max_files as f64)
            .round() as usize;
        let quota = proportional.clamp(1, list.len()).min(remaining_slots);
        allocations.insert(cat, quota);
        remaining_slots -= quota;
    }

    // Pass 2: distribute any leftover slots to categories with unsampled files
    if remaining_slots > 0 {
        let cats: Vec<FileCategory> = buckets.keys().copied().collect();
        let mut progress = true;
        while remaining_slots > 0 && progress {
            progress = false;
            for &cat in &cats {
                if remaining_slots == 0 {
                    break;
                }
                let avail = buckets[&cat].len();
                let cur = allocations.entry(cat).or_insert(0);
                if *cur < avail {
                    *cur += 1;
                    remaining_slots -= 1;
                    progress = true;
                }
            }
        }
    }

    for (cat, quota) in allocations {
        let list = &buckets[&cat];
        if quota == 0 || list.is_empty() {
            continue;
        }
        if quota >= list.len() {
            chosen.extend(list.iter().copied());
        } else {
            // Evenly spaced indices across the size-sorted list (largest, middle, smaller)
            let step = (list.len() - 1) as f64 / (quota - 1).max(1) as f64;
            for i in 0..quota {
                let idx = (i as f64 * step).round() as usize;
                chosen.push(list[idx.min(list.len() - 1)]);
            }
        }
    }

    chosen
}

/// Choose up to 3 offsets across a file (start, middle, ~80%) so headers never skew estimates.
fn choose_sample_offsets(file_size: u64, window: u64, per_file_cap: u64) -> Vec<u64> {
    if file_size <= window {
        return vec![0];
    }
    let max_windows = (per_file_cap / window).clamp(1, 3) as usize;
    if max_windows == 1 {
        return vec![0];
    }
    if max_windows == 2 || file_size < window * 3 {
        let end_off = file_size.saturating_sub(window);
        return vec![0, end_off];
    }
    let mid_off = (file_size / 2).saturating_sub(window / 2);
    let late_off = ((file_size as f64 * 0.8) as u64).min(file_size.saturating_sub(window));
    vec![0, mid_off, late_off]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::enumerator::enumerate_directory;
    use std::fs;
    use std::io::Write;

    #[test]
    fn detects_compressed_magic_bytes() {
        assert!(has_compressed_magic(&[0x50, 0x4B, 0x03, 0x04, 0x14, 0x00]));
        assert!(has_compressed_magic(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00]));
        assert!(has_compressed_magic(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A]));
        assert!(has_compressed_magic(&[0x00, 0x00, 0x00, 0x20, b'f', b't', b'y', b'p']));
        assert!(!has_compressed_magic(b"plain text shader config data"));
    }

    #[test]
    fn estimates_high_savings_on_compressible_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("shaders")).unwrap();
        let payload = "technique MainPass { pixelShader = compile ps_5_0 PS(); }\n".repeat(4000);
        for i in 0..4 {
            let mut f = fs::File::create(root.join(format!("shaders/s{}.hlsl", i))).unwrap();
            f.write_all(payload.as_bytes()).unwrap();
        }

        let snap = enumerate_directory(root, |_, _| {}).unwrap();
        let est = estimate_compression(&snap, &CompressionConfig::default(), |_, _, _| {});
        assert_eq!(est.files_sampled, 4);
        assert!(est.zstd.savings_percent > 70.0);
        assert!(est.lz4.savings_percent > 50.0);
        assert!(est.zstd.estimated_final_bytes < est.original_bytes);
        assert!(est.unreadable_samples.is_empty());
    }

    #[test]
    fn estimates_near_zero_savings_on_incompressible_data() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut pseudo_random = Vec::with_capacity(256 * 1024);
        for _ in 0..(256 * 1024 / 8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            pseudo_random.extend_from_slice(&x.to_le_bytes());
        }
        let mut f = fs::File::create(root.join("encrypted.bin")).unwrap();
        f.write_all(&pseudo_random).unwrap();

        let snap = enumerate_directory(root, |_, _| {}).unwrap();
        let est = estimate_compression(&snap, &CompressionConfig::default(), |_, _, _| {});
        assert!(est.zstd.savings_percent < 2.0);
        assert!(est.lz4.savings_percent < 2.0);
    }

    #[test]
    fn chooses_multiple_offsets_for_large_files() {
        let offsets = choose_sample_offsets(10 * 1024 * 1024, 128 * 1024, 512 * 1024);
        assert_eq!(offsets.len(), 3);
        assert_eq!(offsets[0], 0);
        assert!(offsets[1] > offsets[0]);
        assert!(offsets[2] > offsets[1]);
    }
}
