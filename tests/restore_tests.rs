//! End-to-end Phase 4 integration tests:
//! library browsing, deep integrity verification, full game restore across all codecs,
//! single-bit corruption rejection, missing-chunk detection, and traversal protection.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use gvault::compression::CompressionAlgorithm;
use gvault::config::{CompressionConfig, TransferConfig, VerifyMode};
use gvault::package::manifest::Manifest;
use gvault::package::restore::{restore_package, verify_package_deep, RestoreCancel};
use gvault::scanner::analyzer::{analyze_directory, TransferPlan};
use gvault::transfer::pipeline::{execute_transfer, TransferCancel, TransferResult};
use gvault::vault::library::{scan_vault_library, LibraryStatus};

fn create_sample_game(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut expected = BTreeMap::new();
    fs::create_dir_all(root.join("Bin")).unwrap();
    fs::create_dir_all(root.join("Movies")).unwrap();
    fs::create_dir_all(root.join("Logs/Empty")).unwrap();

    // 0-byte marker file
    File::create(root.join("Bin/.keep")).unwrap();
    expected.insert("Bin/.keep".into(), Vec::new());

    // Config text
    let cfg = "[graphics]\nresolution=2560x1440\nraytracing=true\n"
        .repeat(300)
        .into_bytes();
    File::create(root.join("config.ini"))
        .unwrap()
        .write_all(&cfg)
        .unwrap();
    expected.insert("config.ini".into(), cfg);

    // Multi-chunk compressible asset (~2.5 MB spanning multiple 1 MB chunks)
    let erp = "TRACK_MONZA_LOD0_GEOMETRY_BUFFER_BLOCK_ABCDE\n"
        .repeat(55_000)
        .into_bytes();
    File::create(root.join("Bin/monza.erp"))
        .unwrap()
        .write_all(&erp)
        .unwrap();
    expected.insert("Bin/monza.erp".into(), erp);

    // Incompressible media (exercises raw-chunk fallback)
    let mut x: u64 = 0xFEED_FACE_DEAD_BEEFu64;
    let mut bk2 = Vec::with_capacity(1_200_000);
    for _ in 0..(1_200_000 / 8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        bk2.extend_from_slice(&x.to_le_bytes());
    }
    File::create(root.join("Movies/intro.bk2"))
        .unwrap()
        .write_all(&bk2)
        .unwrap();
    expected.insert("Movies/intro.bk2".into(), bk2);

    expected
}

async fn transfer_game(src: &Path, vault: &Path, algo: CompressionAlgorithm) -> std::path::PathBuf {
    let analysis = analyze_directory(src, &CompressionConfig::default(), |_, _| {}, |_, _, _| {})
        .unwrap();
    let plan = TransferPlan::from_analysis("F1 25".into(), analysis, algo, 3);
    let tcfg = TransferConfig {
        chunk_size_mb: 1,
        compression_workers: 2,
        transfer_concurrency: 2,
        max_buffer_chunks: 4,
        verify_mode: VerifyMode::FinalPass,
        sync_per_chunk: false,
        max_chunk_retries: 2,
    };

    let res = execute_transfer(
        vault,
        None,
        &plan,
        &tcfg,
        None,
        false,
        TransferCancel::new(),
        |_| {},
    )
    .await
    .unwrap();

    match res {
        TransferResult::Completed { package_dir, .. } => package_dir,
        _ => panic!("expected completed transfer"),
    }
}

#[tokio::test]
async fn full_lifecycle_library_verify_and_restore_all_codecs() {
    let src_dir = tempfile::tempdir().unwrap();
    let expected = create_sample_game(src_dir.path());

    for algo in [
        CompressionAlgorithm::Zstd,
        CompressionAlgorithm::Lz4,
        CompressionAlgorithm::None,
    ] {
        let vault_dir = tempfile::tempdir().unwrap();
        let pkg_dir = transfer_game(src_dir.path(), vault_dir.path(), algo).await;

        // 4.1 Library browser sees it as Verified & restorable
        let lib = scan_vault_library(vault_dir.path());
        assert_eq!(lib.len(), 1);
        assert_eq!(lib[0].display_name, "F1 25");
        assert!(matches!(lib[0].status, LibraryStatus::Verified));
        assert!(lib[0].status.is_restorable());

        // Deep read-only audit passes
        let audit = verify_package_deep(&pkg_dir, |_, _| {}).unwrap();
        assert_eq!(audit.files_declared, expected.len());
        assert!(audit.chunks_verified >= 2);

        // 4.2 Full restore recreates every file & empty directory byte-for-byte
        let restore_dir = tempfile::tempdir().unwrap();
        let result = restore_package(&pkg_dir, restore_dir.path(), &RestoreCancel::new(), |_| {})
            .unwrap();
        assert!(!result.cancelled);
        assert_eq!(result.files_restored, expected.len());
        assert_eq!(result.empty_dirs_restored, 1);
        assert!(restore_dir.path().join("Logs/Empty").is_dir());

        for (rel, bytes) in &expected {
            let restored = fs::read(restore_dir.path().join(rel)).unwrap();
            assert_eq!(
                &restored, bytes,
                "restored '{}' mismatch for codec {}",
                rel,
                algo.short_label()
            );
        }
    }
}

#[tokio::test]
async fn detects_bitflip_corruption_and_missing_chunk() {
    let src_dir = tempfile::tempdir().unwrap();
    create_sample_game(src_dir.path());
    let vault_dir = tempfile::tempdir().unwrap();
    let pkg_dir = transfer_game(src_dir.path(), vault_dir.path(), CompressionAlgorithm::Zstd).await;

    // Flip 1 single bit inside the sequential pack file
    let manifest = Manifest::load_and_validate(&pkg_dir.join("manifest.json")).unwrap();
    let pack_path = pkg_dir.join("data").join(&manifest.chunks[0].filename);
    let mut bytes = fs::read(&pack_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&pack_path, &bytes).unwrap();

    // Both deep verify and restore MUST fail loudly
    assert!(verify_package_deep(&pkg_dir, |_, _| {}).is_err());
    let restore_dir = tempfile::tempdir().unwrap();
    assert!(restore_package(&pkg_dir, restore_dir.path(), &RestoreCancel::new(), |_| {}).is_err());

    // Delete pack shard -> library MUST flag MissingChunks & block restore
    fs::remove_file(&pack_path).unwrap();
    let lib = scan_vault_library(vault_dir.path());
    assert_eq!(lib.len(), 1);
    assert!(matches!(lib[0].status, LibraryStatus::MissingChunks { .. }));
    assert!(!lib[0].status.is_restorable());
}

#[tokio::test]
async fn restore_rejects_path_traversal_manifest() {
    let src_dir = tempfile::tempdir().unwrap();
    create_sample_game(src_dir.path());
    let vault_dir = tempfile::tempdir().unwrap();
    let pkg_dir = transfer_game(src_dir.path(), vault_dir.path(), CompressionAlgorithm::None).await;

    // Tamper manifest.json with a parent-directory escape
    let manifest_path = pkg_dir.join("manifest.json");
    let mut manifest = Manifest::load_and_validate(&manifest_path).unwrap();
    manifest.files[0].relative_path = "../evil_escape.exe".into();
    let tampered = serde_json::to_string_pretty(&manifest).unwrap();
    fs::write(&manifest_path, tampered).unwrap();

    let restore_dir = tempfile::tempdir().unwrap();
    let err = restore_package(&pkg_dir, restore_dir.path(), &RestoreCancel::new(), |_| {});
    assert!(err.is_err(), "traversal manifest must be rejected before writing");
}

#[tokio::test]
async fn restores_scrambled_out_of_order_pack_byte_for_byte() {
    let src_dir = tempfile::tempdir().unwrap();
    let expected = create_sample_game(src_dir.path());
    let donor_vault = tempfile::tempdir().unwrap();
    let donor_pkg = transfer_game(src_dir.path(), donor_vault.path(), CompressionAlgorithm::Zstd).await;

    // Rebuild a package where chunks are physically stored in REVERSED order inside pack_000001.gvp
    // (simulating parallel compression finishing out of order, like F1_25.valv).
    let mut manifest = Manifest::load_and_validate(&donor_pkg.join("manifest.json")).unwrap();
    assert!(manifest.chunks.len() >= 3);

    let scrambled_vault = tempfile::tempdir().unwrap();
    let scrambled_pkg = scrambled_vault.path().join("F1_25_Scrambled.valv");
    fs::create_dir_all(scrambled_pkg.join("data")).unwrap();

    let donor_data = donor_pkg.join("data");
    let mut new_pack = Vec::new();
    let mut order: Vec<usize> = (0..manifest.chunks.len()).collect();
    order.reverse();

    for idx in order {
        let ch = &mut manifest.chunks[idx];
        let old_path = donor_data.join(&ch.filename);
        let old_bytes = fs::read(&old_path).unwrap();
        let s = ch.offset as usize;
        let e = s + ch.stored_size as usize;
        let new_offset = new_pack.len() as u64;
        new_pack.extend_from_slice(&old_bytes[s..e]);
        ch.filename = "pack_000001.gvp".into();
        ch.offset = new_offset;
    }

    fs::write(scrambled_pkg.join("data/pack_000001.gvp"), &new_pack).unwrap();
    manifest.write_atomic(&scrambled_pkg.join("manifest.json")).unwrap();

    // Deep verify & restore must succeed and match every single source file byte-for-byte
    verify_package_deep(&scrambled_pkg, |_, _| {}).unwrap();
    let restore_dir = tempfile::tempdir().unwrap();
    let res = restore_package(&scrambled_pkg, restore_dir.path(), &RestoreCancel::new(), |_| {})
        .unwrap();
    assert!(!res.cancelled);
    assert_eq!(res.files_restored, expected.len());
    assert_eq!(res.empty_dirs_restored, 1);

    for (rel, bytes) in &expected {
        let restored = fs::read(restore_dir.path().join(rel)).unwrap();
        assert_eq!(&restored, bytes, "scrambled-pack restore mismatch on '{}'", rel);
    }
}
