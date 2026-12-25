# GVault Package Format (v1)

GVault stores games and large directories inside ordinary SMB shares using self-contained, independently restorable `.valv/` packages with zero server-side software.

## Vault Root Layout

```text
VAULT/
├── .valv                         # JSON vault marker identifying this storage root
├── F1_25.valv/                   # Finalized, verified package (atomic rename target)
│   ├── manifest.json             # Validated manifest written LAST before rename
│   ├── data/
│   │   ├── chunk_000001
│   │   ├── chunk_000002
│   │   └── ...
│   └── metadata/
│       └── package_info.json     # Human-readable summary snapshot
└── Some_Game.valv.partial/       # In-progress transfer (never exposed as complete)
    ├── data/
    └── metadata/
        └── checkpoint.json       # Atomic resume checkpoint
```

## `.valv` Marker File

```json
{
  "identifier": "GVAULT_STORAGE",
  "vault_uuid": "uuid-v4",
  "format_version": 1,
  "created_at": "2026-12-20T11:25:00Z",
  "app_version": "1.0"
}
```

GVault refuses to silently overwrite missing, conflicting, or malformed `.valv` markers without explicit user confirmation.

## `manifest.json` Schema (format_version = 1)

| Field | Description |
|---|---|
| `identifier` | Constant `"GVAULT_PACKAGE"` |
| `format_version` | Schema version (`1`) |
| `package_uuid` | Unique UUIDv4 for this package |
| `vault_uuid` | UUID of the owning `.valv` storage root |
| `game_name` | Original human display name (e.g. `"F1 25"`) |
| `package_name` | Filesystem-safe stem (e.g. `"F1_25"`) |
| `requested_algorithm` | `"zstd"`, `"lz4"`, or `"none"` |
| `zstd_level` | Configured Zstandard level (`1..=19`) |
| `chunk_size` | Raw chunk ceiling in bytes (default 8 MiB) |
| `total_files` | Exact count of `files[]` entries |
| `total_raw_bytes` | Sum of original file sizes |
| `total_stored_bytes` | Sum of stored chunk sizes in `data/` |
| `empty_dirs` | Relative paths of empty directories to recreate |
| `symlinks` | Recorded symlinks / NTFS junctions (not blindly followed) |
| `files[]` | `relative_path`, `size`, whole-file `blake3`, `metadata`, `slices[]` |
| `chunks[]` | `id`, `filename`, per-chunk `algorithm`, `raw_size`, `stored_size`, `raw_blake3`, `stored_blake3` |
| `verified` | Must be `true` before a package may be restored |

## Integrity & Security Rules

1. **Per-chunk compression fallback:** If compression would expand a chunk, it is stored raw (`algorithm: "none"`).
2. **Dual BLAKE3 checksums:** Every chunk records both `stored_blake3` (verified on write, resume, audit, and restore) and `raw_blake3` (verified after decompression).
3. **Whole-file BLAKE3 checksum:** Every reconstructed file is hashed and verified against `files[].blake3` after restoration.
4. **Atomic staging:** Incomplete transfers live inside `<package>.valv.partial/` and are renamed to `<package>.valv/` only after every chunk passes verification.
5. **Path traversal defense:** Manifest validation rejects `..`, absolute paths, null bytes, duplicate chunk IDs/filenames, and out-of-bounds slices before reading or writing any restored file.
