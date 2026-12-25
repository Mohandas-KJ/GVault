# GVault Architecture (Phases 1–4 Complete)

GVault is a **client-only** Rust utility that connects to existing Windows SMB or Samba shares with zero server-side software required.

## Module Overview

| Phase | Module | Responsibility |
|---|---|---|
| 1 | `src/cli/mod.rs` | Exact `Banner.txt` wordmark with truecolor phosphor-green gradient, bevel shading, and `v1.0` pinned bottom-right |
| 1–4 | `src/cli/progress.rs` | Live terminal displays for discovery, streaming transfer, restoration, and deep audit |
| 1–4 | `src/cli/menu.rs` | Interactive CLI flows: discovery, vault setup, action menu, Phase 2–4 workflows |
| 1 | `src/discovery/scanner.rs` | Concurrent SMB discovery: WS-Discovery, mDNS (`_smb._tcp.local.`), ARP/neighbor cache, bounded TCP:445 subnet probe (safe on `169.254.0.0/16`), NetBIOS (`UDP 137`) |
| 1 | `src/connection/credentials.rs` | OS credential manager (`keyring`: Windows Credential Manager / Linux Secret Service) with `Zeroizing<String>` |
| 1 | `src/connection/smb.rs` | Native OS SMB sessions (`WNetAddConnection2W` in-memory on Windows), share listing, SMB 3.x encryption check (no silent downgrade) |
| 1–3 | `src/config/settings.rs` | Atomic TOML config persisted in OS app config dir (zero plaintext passwords) |
| 1 | `src/vault/marker.rs` | `.valv` JSON marker creation & strict verification |
| 2 | `src/scanner/enumerator.rs` | Strictly read-only directory walker preserving empty dirs & metadata; symlink/junction protection |
| 2 | `src/compression/{zstd,lz4}.rs` | Lossless Zstandard (`1..=19`) and size-prepended LZ4 codecs with raw fallback |
| 2 | `src/compression/estimator.rs` | Stratified multi-file, multi-offset sampling estimator with magic-byte detection |
| 2 | `src/scanner/analyzer.rs` | CPU-vs-network recommendation engine producing `TransferPlan` |
| 3 | `src/utils/hashing.rs` | Streaming BLAKE3 hashing & constant-time verification |
| 3 | `src/package/{chunk,manifest}.rs` | `.valv/` package layout and strictly validated `manifest.json` |
| 3 | `src/transfer/{checkpoint,receiver,sender,pipeline}.rs` | Bounded-memory 3-stage streaming pipeline, atomic `.partial/` → `.valv/` finalization, verified resume & corruption healing |
| 4 | `src/vault/library.rs` | Read-only vault library browser detecting `Verified`, `MissingChunks`, `IncompletePartial`, and `InvalidManifest` |
| 4 | `src/package/restore.rs` | Reuses Phase 3's exact codecs, manifest, and BLAKE3 logic in reverse: single-pass chunk read → verify → decompress → reconstruct → whole-file BLAKE3 → restore metadata; plus read-only `verify_package_deep` |

## Security & Game Integrity Guarantees

- No passwords stored in `config.toml`, logs, or command-line arguments.
- `security.require_encryption = true` refuses to silently downgrade unencrypted SMB sessions.
- Original source directories are opened strictly read-only and never deleted or modified.
- Incomplete transfers remain isolated in `.valv.partial/` and are never exposed as completed packages.
- Every chunk and restored file is verified with BLAKE3; manifests reject path traversal and corruption.
- Existing completed packages and non-empty restore destinations are never silently overwritten.
