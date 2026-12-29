//! End-to-end integration tests for Phase 3 streaming transfer, integrity verification,
//! atomic finalization, corruption detection, and verified checkpoint resume.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use gvault::compression::{decompress_bytes, CompressionAlgorithm};
use gvault::config::{CompressionConfig, TransferConfig, VerifyMode};
use gvault::package::manifest::{Manifest, PackagePaths};
use gvault::scanner::analyzer::{analyze_directory, TransferPlan};
use gvault::transfer::checkpoint::TransferCheckpoint;
use gvault::transfer::pipeline::{
    execute_transfer, inspect_existing_package, ExistingPackageState, TransferCancel,
    TransferResult,
};
use gvault::utils::hashing::{hash_bytes, verify_bytes};

fn build_mock_game(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut expected = BTreeMap::new();
    fs::create_dir_all(root.join("Bin")).unwrap();
    fs::create_dir_all(root.join("Movies")).unwrap();
    fs::create_dir_all(root.join("Logs/Empty")).unwrap();

    // 1. Empty 0-byte marker file
    File::create(root.join("Bin/.keep")).unwrap();
    expected.insert("Bin/.keep".into(), Vec::new());

    // 2. Small compressible config
    let cfg = "[audio]\nvolume=80\nquality=high\n".repeat(400).into_bytes();
    File::create(root.join("config.ini"))
        .unwrap()
        .write_all(&cfg)
        .unwrap();
    expected.insert("config.ini".into(), cfg);

    // 3. Multi-megabyte compressible asset spanning multiple 1 MB chunks
    let erp = "F1_25_TRACK_ASSET_MESH_DATA_BLOCK_0123456789\n"
        .repeat(60_000)
        .into_bytes(); // ~2.7 MB
    File::create(root.join("Bin/monza.erp"))
        .unwrap()
        .write_all(&erp)
        .unwrap();
    expected.insert("Bin/monza.erp".into(), erp);

    // 4. Incompressible media file (tests per-chunk raw fallback inside Zstd/LZ4 transfer!)
    let mut x: u64 = 0xCAFE_BABE_1234_5678u64;
    let mut bk2 = Vec::with_capacity(1_400_000);
    for _ in 0..(1_400_000 / 8) {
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

/// Reconstruct every file from a finalized `.valv/` package and verify chunk + file BLAKE3.
fn verify_package_reconstructs_exact_bytes(
    package_dir: &Path,
    expected: &BTreeMap<String, Vec<u8>>,
) {
    let manifest = Manifest::load_and_validate(&package_dir.join("manifest.json")).unwrap();
    assert!(manifest.verified);
    assert_eq!(manifest.empty_dirs, vec!["Logs/Empty"]);

    let data_dir = package_dir.join("data");
    let mut raw_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for rec in &manifest.chunks {
        use std::io::{Read, Seek, SeekFrom};
        let mut fh = File::open(data_dir.join(&rec.filename)).unwrap();
        fh.seek(SeekFrom::Start(rec.offset)).unwrap();
        let mut stored = vec![0u8; rec.stored_size as usize];
        fh.read_exact(&mut stored).unwrap();
        assert!(verify_bytes(&stored, &rec.stored_blake3));
        let raw = decompress_bytes(&stored, rec.algorithm).unwrap();
        assert_eq!(raw.len() as u64, rec.raw_size);
        assert!(verify_bytes(&raw, &rec.raw_blake3));
        raw_chunks.insert(rec.id, raw);
    }

    assert_eq!(manifest.files.len(), expected.len());
    for file in &manifest.files {
        let mut rebuilt = Vec::with_capacity(file.size as usize);
        for slice in &file.slices {
            let chunk_raw = &raw_chunks[&slice.chunk_id];
            let s = slice.offset_in_chunk as usize;
            let e = s + slice.length as usize;
            rebuilt.extend_from_slice(&chunk_raw[s..e]);
        }
        assert_eq!(rebuilt.len() as u64, file.size);
        assert!(verify_bytes(&rebuilt, &file.blake3));
        assert_eq!(
            &rebuilt,
            expected.get(&file.relative_path).unwrap(),
            "reconstructed file '{}' did not match source byte-for-byte",
            file.relative_path
        );
    }
}

#[tokio::test]
async fn streaming_transfer_roundtrips_all_algorithms() {
    let src_dir = tempfile::tempdir().unwrap();
    let expected = build_mock_game(src_dir.path());

    for algo in [
        CompressionAlgorithm::Zstd,
        CompressionAlgorithm::Lz4,
        CompressionAlgorithm::None,
    ] {
        let vault_dir = tempfile::tempdir().unwrap();
        let analysis = analyze_directory(
            src_dir.path(),
            &CompressionConfig::default(),
            |_, _| {},
            |_, _, _| {},
        )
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

        let result = execute_transfer(
            vault_dir.path(),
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

        let TransferResult::Completed { package_dir, .. } = result else {
            panic!("expected completed transfer");
        };

        // Partial directory must be gone after atomic rename
        let paths = PackagePaths::new(vault_dir.path(), "F1_25");
        assert!(package_dir.exists());
        assert!(!paths.partial_dir.exists());

        verify_package_reconstructs_exact_bytes(&package_dir, &expected);

        // Refuse overwriting an existing completed package
        assert!(matches!(
            inspect_existing_package(vault_dir.path(), &plan, &tcfg),
            ExistingPackageState::CompletedExists(_)
        ));
    }

    // Source files remain untouched
    for (rel, bytes) in &expected {
        assert_eq!(&fs::read(src_dir.path().join(rel)).unwrap(), bytes);
    }
}

#[tokio::test]
async fn resumes_verified_chunks_and_heals_corrupted_partial_chunk() {
    let src_dir = tempfile::tempdir().unwrap();
    let expected = build_mock_game(src_dir.path());
    let vault_dir = tempfile::tempdir().unwrap();

    let analysis = analyze_directory(
        src_dir.path(),
        &CompressionConfig::default(),
        |_, _| {},
        |_, _, _| {},
    )
    .unwrap();
    let plan = TransferPlan::from_analysis(
        "F1 25".into(),
        analysis,
        CompressionAlgorithm::None,
        3,
    );
    let tcfg = TransferConfig {
        chunk_size_mb: 1,
        compression_workers: 2,
        transfer_concurrency: 1,
        max_buffer_chunks: 4,
        verify_mode: VerifyMode::PerChunk,
        sync_per_chunk: false,
        max_chunk_retries: 2,
    };

    // First run completes cleanly into a staging snapshot we copy to simulate an interruption
    let staging_vault = tempfile::tempdir().unwrap();
    let first = execute_transfer(
        staging_vault.path(),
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
    let TransferResult::Completed { package_dir: donor_pkg, .. } = first else {
        panic!("expected completed donor transfer");
    };
    let donor_manifest = Manifest::load_and_validate(&donor_pkg.join("manifest.json")).unwrap();
    assert!(donor_manifest.chunks.len() >= 3);

    // Seed `.partial/` with the sequential pack file containing chunk #1 (valid)
    // and chunk #2 (intentionally corrupted inside the pack!)
    let paths = PackagePaths::new(vault_dir.path(), "F1_25");
    fs::create_dir_all(paths.partial_data_dir()).unwrap();
    fs::create_dir_all(paths.partial_metadata_dir()).unwrap();

    let c1 = &donor_manifest.chunks[0];
    let c2 = &donor_manifest.chunks[1];
    assert_eq!(c1.filename, c2.filename, "sequential pack stores chunks in same shard");

    let donor_pack = fs::read(donor_pkg.join("data").join(&c1.filename)).unwrap();
    let end_both = (c1.offset + c1.stored_size).max(c2.offset + c2.stored_size) as usize;
    let mut partial_pack = donor_pack[..end_both].to_vec();
    partial_pack[c2.offset as usize + 10] ^= 0xFF; // flip 1 byte inside chunk #2's range!
    fs::write(paths.partial_data_dir().join(&c1.filename), &partial_pack).unwrap();

    let mut cp = TransferCheckpoint::new(&plan, tcfg.chunk_size_bytes());
    cp.record_verified_chunk(c1.clone());
    cp.record_verified_chunk(c2.clone());
    cp.save_atomic(&paths.partial_checkpoint_path()).unwrap();

    // Detect compatible partial transfer
    let ExistingPackageState::PartialCompatible(loaded_cp) =
        inspect_existing_package(vault_dir.path(), &plan, &tcfg)
    else {
        panic!("expected PartialCompatible");
    };

    // Incompatible chunk size must be flagged
    let bad_cfg = TransferConfig {
        chunk_size_mb: 4,
        ..tcfg.clone()
    };
    assert!(matches!(
        inspect_existing_package(vault_dir.path(), &plan, &bad_cfg),
        ExistingPackageState::PartialIncompatible(_)
    ));

    // Resume: chunk #1 should be reused; corrupted chunk #2 MUST be re-uploaded & repaired!
    let resumed = execute_transfer(
        vault_dir.path(),
        None,
        &plan,
        &tcfg,
        Some(loaded_cp),
        false,
        TransferCancel::new(),
        |_| {},
    )
    .await
    .unwrap();

    let TransferResult::Completed {
        package_dir,
        resumed_chunks,
        ..
    } = resumed
    else {
        panic!("expected completed resumed transfer");
    };

    assert_eq!(resumed_chunks, 1, "only valid chunk #1 should be reused; corrupted #2 must be healed");
    verify_package_reconstructs_exact_bytes(&package_dir, &expected);

    // Extra sanity check: confirm empty file hash is standard BLAKE3("")
    let manifest = Manifest::load_and_validate(&package_dir.join("manifest.json")).unwrap();
    let empty = manifest.files.iter().find(|f| f.relative_path == "Bin/.keep").unwrap();
    assert_eq!(empty.blake3, hash_bytes(&[]));
}
