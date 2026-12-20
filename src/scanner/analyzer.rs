//! Intelligent compression recommendation engine and Phase 2 transfer plan.

use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::compression::estimator::{estimate_compression, CompressionEstimate};
use crate::compression::CompressionAlgorithm;
use crate::config::CompressionConfig;
use crate::scanner::enumerator::{enumerate_directory, sanitize_package_name, DirectorySnapshot};

const ONE_GIB: u64 = 1024 * 1024 * 1024;
const ONE_MIB: u64 = 1024 * 1024;

/// Actionable recommendation produced after evaluating savings, CPU speed, and network cost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionRecommendation {
    pub algorithm: CompressionAlgorithm,
    /// When `true`, neither compression algorithm offers worthwhile benefit; skip the
    /// compression selection menu and proceed directly with `Direct Transfer`.
    pub skip_menu: bool,
    pub reason: String,
    pub estimated_direct_secs: f64,
    pub estimated_zstd_secs: f64,
    pub estimated_lz4_secs: f64,
    pub effective_cores: usize,
}

/// Complete output of Phase 2 ready to hand off to Phase 3's streaming transfer engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStrategy {
    pub algorithm: CompressionAlgorithm,
    pub zstd_level: i32,
    pub recommended: CompressionAlgorithm,
    pub user_overrode: bool,
}

/// Full Phase 2 analysis report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase2Analysis {
    pub snapshot: DirectorySnapshot,
    pub estimate: CompressionEstimate,
    pub recommendation: CompressionRecommendation,
}

/// Validated Phase 2 plan linking the user's game name, source snapshot, and transfer strategy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferPlan {
    pub game_name: String,
    pub package_name: String,
    pub snapshot: DirectorySnapshot,
    pub estimate: CompressionEstimate,
    pub strategy: TransferStrategy,
}

impl TransferPlan {
    pub fn from_analysis(
        game_name: String,
        analysis: Phase2Analysis,
        chosen_algorithm: CompressionAlgorithm,
        zstd_level: i32,
    ) -> Self {
        let package_name = sanitize_package_name(&game_name);
        let recommended = analysis.recommendation.algorithm;
        Self {
            game_name,
            package_name,
            snapshot: analysis.snapshot,
            estimate: analysis.estimate,
            strategy: TransferStrategy {
                algorithm: chosen_algorithm,
                zstd_level,
                recommended,
                user_overrode: chosen_algorithm != recommended,
            },
        }
    }
}

/// Run full Phase 2 read-only enumeration + representative sampling + recommendation.
pub fn analyze_directory<FE, FS>(
    source_dir: &Path,
    cfg: &CompressionConfig,
    on_enum_progress: FE,
    on_sample_progress: FS,
) -> Result<Phase2Analysis>
where
    FE: FnMut(usize, u64),
    FS: FnMut(usize, usize, u64),
{
    let snapshot = enumerate_directory(source_dir, on_enum_progress)?;
    let estimate = estimate_compression(&snapshot, cfg, on_sample_progress);
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let recommendation = recommend_algorithm(&estimate, cfg, cores);

    Ok(Phase2Analysis {
        snapshot,
        estimate,
        recommendation,
    })
}

/// Evaluate storage savings against CPU compression cost and estimated LAN throughput.
pub fn recommend_algorithm(
    est: &CompressionEstimate,
    cfg: &CompressionConfig,
    available_cores: usize,
) -> CompressionRecommendation {
    let cores = available_cores.max(1);
    // Reserve headroom so compression doesn't starve I/O or OS responsiveness.
    let effective_cores = if cores >= 4 { cores - 1 } else { cores };
    let net_bytes_per_sec = ((cfg.estimated_network_mbps.max(1.0)) * 1_000_000.0) / 8.0;

    let orig_f = est.original_bytes as f64;
    let direct_secs = orig_f / net_bytes_per_sec;

    let zstd_secs = estimate_pipelined_secs(
        orig_f,
        est.zstd.estimated_final_bytes as f64,
        est.zstd.measured_speed_mbps,
        effective_cores,
        net_bytes_per_sec,
    );
    let lz4_secs = estimate_pipelined_secs(
        orig_f,
        est.lz4.estimated_final_bytes as f64,
        est.lz4.measured_speed_mbps,
        effective_cores,
        net_bytes_per_sec,
    );

    if est.original_bytes == 0 || est.bytes_sampled == 0 {
        return CompressionRecommendation {
            algorithm: CompressionAlgorithm::None,
            skip_menu: true,
            reason: "No compressible file data to sample; proceeding with direct transfer.".into(),
            estimated_direct_secs: direct_secs,
            estimated_zstd_secs: zstd_secs,
            estimated_lz4_secs: lz4_secs,
            effective_cores,
        };
    }

    let min_pct = cfg.min_savings_percent.max(0.5);
    let min_abs_bytes = if est.original_bytes >= ONE_GIB {
        cfg.min_savings_mb.saturating_mul(ONE_MIB)
    } else {
        0
    };

    let zstd_worthwhile = est.zstd.savings_percent >= min_pct
        && est.zstd.estimated_savings_bytes >= min_abs_bytes
        && !(est.zstd.savings_percent < 12.0 && zstd_secs > direct_secs * 1.5);
    let lz4_worthwhile = est.lz4.savings_percent >= min_pct
        && est.lz4.estimated_savings_bytes >= min_abs_bytes
        && !(est.lz4.savings_percent < 12.0 && lz4_secs > direct_secs * 1.5);

    if !zstd_worthwhile && !lz4_worthwhile {
        let best_pct = est.zstd.savings_percent.max(est.lz4.savings_percent);
        return CompressionRecommendation {
            algorithm: CompressionAlgorithm::None,
            skip_menu: true,
            reason: format!(
                "Estimated savings ({:.1}%) is below threshold ({:.1}%) or adds transfer overhead; direct transfer is recommended.",
                best_pct, min_pct
            ),
            estimated_direct_secs: direct_secs,
            estimated_zstd_secs: zstd_secs,
            estimated_lz4_secs: lz4_secs,
            effective_cores,
        };
    }

    let margin = cfg.prefer_lz4_ratio_margin_percent.max(0.0);
    let (algo, reason) = if zstd_worthwhile && !lz4_worthwhile {
        (
            CompressionAlgorithm::Zstd,
            format!(
                "Zstandard offers the best storage savings (~{:.1}%, saving est. {}).",
                est.zstd.savings_percent,
                format_bytes(est.zstd.estimated_savings_bytes)
            ),
        )
    } else if lz4_worthwhile && !zstd_worthwhile {
        (
            CompressionAlgorithm::Lz4,
            format!(
                "LZ4 saves est. {} ({:.1}%) with minimal CPU overhead.",
                format_bytes(est.lz4.estimated_savings_bytes),
                est.lz4.savings_percent
            ),
        )
    } else if est.zstd.savings_percent >= est.lz4.savings_percent + margin {
        (
            CompressionAlgorithm::Zstd,
            format!(
                "Zstandard saves est. {} ({:.1}%), outperforming LZ4 ({:.1}%) for storage efficiency.",
                format_bytes(est.zstd.estimated_savings_bytes),
                est.zstd.savings_percent,
                est.lz4.savings_percent
            ),
        )
    } else {
        (
            CompressionAlgorithm::Lz4,
            format!(
                "LZ4 achieves nearly comparable savings ({:.1}% vs Zstd {:.1}%) at much higher speed.",
                est.lz4.savings_percent, est.zstd.savings_percent
            ),
        )
    };

    CompressionRecommendation {
        algorithm: algo,
        skip_menu: false,
        reason,
        estimated_direct_secs: direct_secs,
        estimated_zstd_secs: zstd_secs,
        estimated_lz4_secs: lz4_secs,
        effective_cores,
    }
}

fn estimate_pipelined_secs(
    original_bytes: f64,
    compressed_bytes: f64,
    single_core_mbps: f64,
    effective_cores: usize,
    net_bytes_per_sec: f64,
) -> f64 {
    let net_secs = compressed_bytes / net_bytes_per_sec;
    let cpu_bytes_per_sec = (single_core_mbps.max(1.0)) * 1024.0 * 1024.0 * (effective_cores as f64);
    let cpu_secs = original_bytes / cpu_bytes_per_sec;
    net_secs.max(cpu_secs)
}

/// Human-friendly binary/decimal size formatting (e.g. `85.2 GB`, `412.4 MB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compression::estimator::AlgorithmEstimate;

    fn make_est(orig: u64, zstd_pct: f64, zstd_mbps: f64, lz4_pct: f64, lz4_mbps: f64) -> CompressionEstimate {
        let z_sav = ((orig as f64) * (zstd_pct / 100.0)) as u64;
        let l_sav = ((orig as f64) * (lz4_pct / 100.0)) as u64;
        CompressionEstimate {
            original_bytes: orig,
            bytes_sampled: 1024 * 1024,
            files_sampled: 10,
            elapsed_ms: 50,
            zstd_level: 3,
            zstd: AlgorithmEstimate {
                ratio: 1.0 - (zstd_pct / 100.0),
                estimated_final_bytes: orig - z_sav,
                estimated_savings_bytes: z_sav,
                savings_percent: zstd_pct,
                measured_speed_mbps: zstd_mbps,
            },
            lz4: AlgorithmEstimate {
                ratio: 1.0 - (lz4_pct / 100.0),
                estimated_final_bytes: orig - l_sav,
                estimated_savings_bytes: l_sav,
                savings_percent: lz4_pct,
                measured_speed_mbps: lz4_mbps,
            },
            precompressed_share_percent: 0.0,
            magic_detected_compressed: 0,
            unreadable_samples: Vec::new(),
        }
    }

    #[test]
    fn skips_menu_and_recommends_direct_when_savings_negligible() {
        let cfg = CompressionConfig::default();
        let est = make_est(50 * ONE_GIB, 1.8, 120.0, 0.9, 600.0);
        let rec = recommend_algorithm(&est, &cfg, 8);
        assert_eq!(rec.algorithm, CompressionAlgorithm::None);
        assert!(rec.skip_menu);
    }

    #[test]
    fn recommends_zstd_when_significantly_smaller() {
        let cfg = CompressionConfig::default();
        let est = make_est(85 * ONE_GIB, 24.0, 180.0, 14.0, 750.0);
        let rec = recommend_algorithm(&est, &cfg, 8);
        assert_eq!(rec.algorithm, CompressionAlgorithm::Zstd);
        assert!(!rec.skip_menu);
    }

    #[test]
    fn recommends_lz4_when_savings_are_close() {
        let cfg = CompressionConfig::default();
        let est = make_est(40 * ONE_GIB, 16.0, 150.0, 14.5, 800.0);
        let rec = recommend_algorithm(&est, &cfg, 8);
        assert_eq!(rec.algorithm, CompressionAlgorithm::Lz4);
        assert!(!rec.skip_menu);
    }

    #[test]
    fn skips_compression_if_cpu_overhead_destroys_speed_for_tiny_gain() {
        let cfg = CompressionConfig {
            estimated_network_mbps: 1000.0,
            ..CompressionConfig::default()
        };
        // Only 6% saved, very slow Zstd/LZ4 on 1 core -> > 1.5x slower than direct
        let est = make_est(10 * ONE_GIB, 6.0, 20.0, 5.5, 30.0);
        let rec = recommend_algorithm(&est, &cfg, 1);
        assert_eq!(rec.algorithm, CompressionAlgorithm::None);
        assert!(rec.skip_menu);
    }
}
