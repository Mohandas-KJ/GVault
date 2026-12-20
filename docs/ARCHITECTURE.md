# GVault Architecture (Phase 1 Implemented)

GVault is a **client-only** Rust utility that connects to existing Windows SMB or Samba shares with zero server-side software required.

## Phase 1 Modules

| Module | Responsibility |
|---|---|
| `src/cli/mod.rs` | Exact `Banner.txt` wordmark with truecolor phosphor-green gradient, bevel shading, and `v1.0` pinned to the bottom-right corner |
| `src/cli/progress.rs` | Live discovery progress bar, spinner, remaining timeout countdown, and streaming `[+]` server discoveries |
| `src/cli/menu.rs` | Interactive Phase 1 workflow: saved vault prompt, LAN discovery, server selection, auth retry, host auto-merge destination setup, `.valv` verification |
| `src/discovery/scanner.rs` | Concurrent multi-mechanism SMB discovery: WS-Discovery (`239.255.255.250:3702`), mDNS/DNS-SD (`_smb._tcp.local.` on `224.0.0.251:5353`), ARP/neighbor cache, bounded TCP:445 subnet probe (safe on `169.254.0.0/16` link-local), NetBIOS (`UDP 137`) hostname resolution |
| `src/connection/credentials.rs` | OS credential manager integration (`keyring`: Windows Credential Manager / Linux Secret Service) with `Zeroizing<String>` and redacted `Debug` |
| `src/connection/smb.rs` | Native OS SMB session management (in-memory Win32 `WNetAddConnection2W` on Windows, zero argv password exposure), share listing (`net view`), SMB 3.x dialect & encryption inspection (`Get-SmbConnection` / `/proc/mounts`) |
| `src/config/settings.rs` | TOML configuration persisted atomically to the OS application configuration directory (`config.toml`); stores zero plaintext passwords |
| `src/vault/marker.rs` | `.valv` JSON marker creation, strict validation, UUID matching, missing/conflicting/malformed detection |
| `src/utils/filesystem.rs` | Host-merged UNC path normalization, traversal rejection, atomic writes, write/read/delete permission probe |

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

## Security Guarantees Enforced in Phase 1

- No passwords stored in `config.toml`, logs, or command-line arguments.
- In-memory passwords are zeroized on drop and redacted from `Debug`.
- `security.require_encryption = true` refuses to silently downgrade unencrypted SMB connections.
- Existing, conflicting, or malformed `.valv` markers are never overwritten without explicit user confirmation.
- Vault paths reject `..` traversal and invalid Windows share characters.
