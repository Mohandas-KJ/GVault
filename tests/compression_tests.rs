//! Integration tests for Phase 2 lossless compression and intelligent analysis.

use std::fs::{self, File};
use std::io::Write;

use gvault::compression::{compress_if_smaller, decompress_bytes, CompressionAlgorithm};
use gvault::config::CompressionConfig;
use gvault::scanner::analyzer::{analyze_directory, TransferPlan};

#[test]
fn compress_if_smaller_preserves_bytes_and_prevents_bloat() {
    // Highly compressible game config / shader text
    let compressible = "shader_entry=MainPS;flags=0x001F;quality=ultra\n"
        .repeat(2000)
        .into_bytes();

    for algo in [CompressionAlgorithm::Zstd, CompressionAlgorithm::Lz4] {
        let encoded = compress_if_smaller(&compressible, algo, 3).unwrap();
        assert_eq!(encoded.algorithm, algo, "compressible payload should use {}", algo.short_label());
        assert!(encoded.data.len() < compressible.len());
        let restored = decompress_bytes(&encoded.data, encoded.algorithm).unwrap();
        assert_eq!(restored, compressible, "restored bytes must match source exactly");
    }

    // Incompressible pseudo-random payload (like encrypted/Bink game data)
    let mut x: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut random_like = Vec::with_capacity(64 * 1024);
    for _ in 0..(64 * 1024 / 8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        random_like.extend_from_slice(&x.to_le_bytes());
    }

    for algo in [CompressionAlgorithm::Zstd, CompressionAlgorithm::Lz4] {
        let encoded = compress_if_smaller(&random_like, algo, 3).unwrap();
        assert_eq!(
            encoded.algorithm,
            CompressionAlgorithm::None,
            "incompressible payload must fall back to raw storage"
        );
        assert_eq!(encoded.data, random_like);
    }
}

#[test]
fn phase2_pipeline_preserves_source_and_detects_empty_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::create_dir_all(root.join("Data/Configs")).unwrap();
    fs::create_dir_all(root.join("Cache/EmptyDir")).unwrap();

    let cfg_data = "track=monza;laps=53;weather=clear\n".repeat(4000);
    let cfg_path = root.join("Data/Configs/race.ini");
    File::create(&cfg_path)
        .unwrap()
        .write_all(cfg_data.as_bytes())
        .unwrap();

    let asset_data = "TRACK_VERTEX_BUFFER_BLOCK_0001".repeat(5000);
    let asset_path = root.join("Data/monza.erp");
    File::create(&asset_path)
        .unwrap()
        .write_all(asset_data.as_bytes())
        .unwrap();

    let analysis = analyze_directory(
        root,
        &CompressionConfig::default(),
        |_, _| {},
        |_, _, _| {},
    )
    .unwrap();

    assert_eq!(analysis.snapshot.file_count(), 2);
    assert_eq!(analysis.snapshot.empty_dirs, vec!["Cache/EmptyDir"]);
    assert!(analysis.snapshot.skipped.is_empty());
    assert!(!analysis.recommendation.skip_menu);
    assert_ne!(analysis.recommendation.algorithm, CompressionAlgorithm::None);

    let chosen = analysis.recommendation.algorithm;
    let plan = TransferPlan::from_analysis("F1 25".into(), analysis, chosen, 3);
    assert_eq!(plan.package_name, "F1_25");
    assert_eq!(plan.strategy.algorithm, chosen);
    assert!(!plan.strategy.user_overrode);

    // Strictly read-only guarantee: original files are completely intact
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), cfg_data);
    assert_eq!(fs::read_to_string(&asset_path).unwrap(), asset_data);
}

#[test]
fn phase2_auto_skips_menu_for_incompressible_game_media() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("Movies")).unwrap();

    let mut x: u64 = 0x1234_5678_9ABC_DEF0u64;
    let mut video_bytes = Vec::with_capacity(256 * 1024);
    for _ in 0..(256 * 1024 / 8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        video_bytes.extend_from_slice(&x.to_le_bytes());
    }
    File::create(root.join("Movies/intro.bk2"))
        .unwrap()
        .write_all(&video_bytes)
        .unwrap();

    let analysis = analyze_directory(
        root,
        &CompressionConfig::default(),
        |_, _| {},
        |_, _, _| {},
    )
    .unwrap();

    assert_eq!(analysis.recommendation.algorithm, CompressionAlgorithm::None);
    assert!(analysis.recommendation.skip_menu);
}
