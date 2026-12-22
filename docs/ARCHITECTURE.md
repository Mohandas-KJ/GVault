# GVault Architecture (Phases 1–3 Implemented)

GVault is a **client-only** Rust utility that connects to existing Windows SMB or Samba shares with zero server-side software required.

## Phase 1 Modules

| Module | Responsibility |
|---|---|
| `src/cli/mod.rs` | Exact `Banner.txt` wordmark with truecolor phosphor-green gradient, bevel shading, and `v1.0` pinned to the bottom-right corner |
| `src/cli/progress.rs` | Live discovery progress bar, spinner, remaining timeout countdown, and streaming `[+]` server discoveries |
| `src/cli/menu.rs` | Interactive Phase 1 & Phase 2 workflows |
| `src/discovery/scanner.rs` | Concurrent multi-mechanism SMB discovery: WS-Discovery (`239.255.255.250:3702`), mDNS/DNS-SD (`_smb._tcp.local.` on `224.0.0.251:5353`), ARP/neighbor cache, bounded TCP:445 subnet probe (safe on `169.254.0.0/16` link-local), NetBIOS (`UDP 137`) hostname resolution |
| `src/connection/credentials.rs` | OS credential manager integration (`keyring`: Windows Credential Manager / Linux Secret Service) with `Zeroizing<String>` and redacted `Debug` |
| `src/connection/smb.rs` | Native OS SMB session management (in-memory Win32 `WNetAddConnection2W` on Windows, zero argv password exposure), share listing (`net view`), SMB 3.x dialect & encryption inspection (`Get-SmbConnection` / `/proc/mounts`) |
| `src/config/settings.rs` | TOML configuration persisted atomically to the OS application configuration directory (`config.toml`); stores zero plaintext passwords |
| `src/vault/marker.rs` | `.valv` JSON marker creation, strict validation, UUID matching, missing/conflicting/malformed detection |
| `src/utils/filesystem.rs` | Host-merged UNC path normalization, traversal rejection, atomic writes, write/read/delete permission probe |

## Phase 2 Modules

| Module | Responsibility |
|---|---|
| `src/scanner/enumerator.rs` | Strictly read-only directory walker preserving empty directories and restoration metadata; detects symlinks/NTFS junctions without recursing; flags unreadable/locked files; validates relative paths against traversal |
| `src/compression/zstd.rs` | Lossless Zstandard codec wrapper (clamped levels `1..=19`, default `3`) |
| `src/compression/lz4.rs` | Lossless size-prepended LZ4 block codec wrapper |
| `src/compression/estimator.rs` | Stratified multi-file, multi-offset sampling estimator with magic-byte detection and CPU throughput measurement |
| `src/scanner/analyzer.rs` | CPU-vs-network recommendation engine producing `TransferPlan`; auto-skips compression menu when Direct Transfer is optimal |

## Phase 3 Modules

| Module | Responsibility |
|---|---|
| `src/utils/hashing.rs` | Streaming BLAKE3 hashing and constant-time verification for chunks and whole files |
| `src/package/chunk.rs` | Canonical `chunk_NNNNNN` naming, traversal-safe validation, and `ChunkRecord` / `FileChunkSlice` schemas |
| `src/package/manifest.rs` | `.valv/` package layout and strictly validated `manifest.json` (rejects traversal, duplicate IDs, slice overflows, and unverified manifests) |
| `src/transfer/checkpoint.rs` | Atomic `checkpoint.json` persistence with `SourceFingerprint` compatibility check and on-disk BLAKE3 resume validation |
| `src/transfer/receiver.rs` | Atomic sibling-temp → `fsync` → rename chunk writer with optional read-back BLAKE3 verification, retries, full-package verify, and same-directory `.partial/` → `.valv/` rename |
| `src/transfer/sender.rs` | Read-only streaming file reader packing files into bounded raw chunks while computing single-pass per-file BLAKE3 and catching mid-transfer file size changes |
| `src/transfer/pipeline.rs` | 3-stage bounded-memory concurrent pipeline (`reader -> compressor pool -> SMB writer`) with clean `Ctrl+C` pause/resume |

## Game Integrity Guarantees (Phases 2 & 3)

- Source directories are opened strictly read-only — never modified, moved, truncated, or deleted.
- Symlinks and Windows NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`) are recorded without recursing into loops or external directories.
- Empty directories and file metadata (timestamps, read-only attribute, Unix permissions) are preserved in `DirectorySnapshot`.
- Unreadable/locked files (e.g., running game or launcher) trigger an explicit abort-by-default integrity warning.
- Both Zstandard and LZ4 are 100% lossless; `compress_if_smaller` automatically falls back to raw bytes whenever compression does not shrink a chunk.

## Discovery Flow

```text
          GVault Phase 1
                |
    +-----------+-----------+
    |           |           |
WS-Discovery  mDNS     Neighbor Cache
 (UDP 3702) (UDP 5353)  (arp / proc)
    |           |           |
    +-----------+-----------+
                |
        Bounded TCP:445 Probe
   (skips blind 169.254.0.0/16 scan)
                |
        NetBIOS NBSTAT (UDP 137)
                |
     Numbered Server Selection
                |
    Win32 WNetAddConnection2W / CIFS
      (OS Credential Manager)
                |
     SMB 3.x & Encryption Check
    (no silent policy downgrade)
                |
   Host Auto-Merge Destination Setup
  (\Storage\VAULT -> \\HOST\Storage\VAULT)
                |
     Write Probe + .valv Marker
                |
     Atomic config.toml Persistence
```

## Important Locations:
Client Location: C:\Users\USERNAME\AppData\Roaming\gvault\GVault\config\config.toml

## Security Guarantees Enforced in Phase 1

- No passwords stored in `config.toml`, logs, or command-line arguments.
- In-memory passwords are zeroized on drop and redacted from `Debug`.
- `security.require_encryption = true` refuses to silently downgrade unencrypted SMB connections.
- Existing, conflicting, or malformed `.valv` markers are never overwritten without explicit user confirmation.
- Vault paths reject `..` traversal and invalid Windows share characters.
