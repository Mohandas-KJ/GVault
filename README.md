# GVault

An intelligent, **client-only** network storage and transfer utility written in Rust for compressing, transferring, verifying, and restoring large game installations and directories over existing SMB shares — with **zero server-side software** required.

## Features

- **Automatic LAN SMB Discovery** — WS-Discovery, mDNS/DNS-SD (`_smb._tcp.local.`), ARP/neighbor cache, bounded TCP:445 probing (never blindly scans `169.254.0.0/16`), and NetBIOS hostname resolution (`120s` default timeout).
- **Secure Native SMB Sessions** — Uses native OS SMB clients (in-memory Win32 `WNetAddConnection2W` on Windows; CIFS on Linux), OS credential stores (`keyring`), and enforces SMB 3.x encryption policies without silently downgrading.
- **Intelligent Compression Analysis** — Strictly read-only directory enumeration + stratified multi-file sampling compares **Zstandard** and **LZ4** against network bandwidth and CPU speed; automatically recommends **Direct Transfer** and skips the menu when compression offers negligible benefit.
- **Bounded-Memory Streaming Transfer** — 3-stage concurrent pipeline with independent chunks (`4 / 8 / 16 MB`), per-chunk raw fallback, atomic sibling-temp → `fsync` → rename writes, dual BLAKE3 verification, `.valv.partial/` staging, and verified checkpoint resume (`Ctrl+C` safe).
- **Vault Library, Deep Audit & Verified Restore** — Browse all `.valv/` packages, run read-only deep BLAKE3 + decompression audits, and restore games with exact empty directories, file timestamps, read-only flags, Unix permissions, and whole-file BLAKE3 verification.

## Building

Requires Rust and a C/C++ build toolchain (Visual Studio Build Tools / Community on Windows for `zstd-sys`).

```powershell
cargo build --release
```

Run the full test suite:

```powershell
cargo test
```

## Usage

```powershell
# Full interactive flow (Discovery -> Connect -> Action Menu: Transfer / Library & Restore)
cargo run --release

# Force fresh LAN discovery (override default 120s timeout if desired)
cargo run --release -- --discover --timeout 60

# Connect directly to a known host
cargo run --release -- --server DELL-INSPIRON

# Analyze a local game directory standalone (Phase 2)
cargo run --release -- --analyze "D:\Games\F1 25" --game "F1 25"

# Test Phase 2 + Phase 3 directly into a local folder or mounted SMB share
cargo run --release -- --analyze "D:\Games\F1 25" --dest "E:\Vault" --game "F1 25"

# Browse a vault library directly (Phase 4)
cargo run --release -- --library "\\DELL-INSPIRON\Storage\VAULT"

# Restore a package directly (Phase 4)
cargo run --release -- --restore "\\DELL-INSPIRON\Storage\VAULT\F1_25.valv" --dest "D:\Restored\F1 25"

# Run a read-only deep BLAKE3 + decompression audit
cargo run --release -- --verify "\\DELL-INSPIRON\Storage\VAULT\F1_25.valv"
```

## Configuration

See [config/default.toml](config/default.toml) for all tunable parameters (`discovery`, `security`, `compression`, `transfer`, `ui`).  
Client configuration is persisted atomically in your OS application config directory (`config.toml`). **Passwords are never stored in `config.toml`.**

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Module layout and security guarantees
- [docs/PACKAGE_FORMAT.md](docs/PACKAGE_FORMAT.md) — `.valv` marker, chunk format, and manifest specification

## License

Licensed under the [MIT License](LICENSE).
