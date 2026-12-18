# ADR 0004 — Encrypted storage and key custody

Status: accepted, December 2026.

[ADR 0008](0008-profile-boundary.md) proposes to supersede the layout and root key scope below: each profile has its own store and `root/<profileID>` entry. A migrated fixture store keeps its existing entry.

## Decision

- **Layout:** two SQLite databases in a per-user application-data directory outside a Git worktree (path checked at startup):
  - `runtime.db`: view revisions, observation snapshots and the audit log
  - `policy.db`: grants, actions and other trusted policy state
- **Permissions:** new Windows store roots block parent inheritance and grant the current user, SYSTEM and Administrators access inherited by child files. Existing roots must provide private file inheritance; verify owners and DACLs on the root, metadata, lock, databases and SQLite sidecars without rewriting existing ACLs. Unix uses 0700 directories and 0600 files, tightening owned paths by descriptor and refusing linked state files.
- **Encryption:** sensitive records are sealed with AES-256-GCM. The format is `0x01 | keyID(8) | nonce(12) | ciphertext+tag`. Associated data binds installation, partition, table, record slot and schema version. This detects swaps between slots, not rollback of the same slot. Workspaces are not separate cryptographic identities.
- **Keys:** each partition (`views`, `observations`, `audit`, `policy`) has its own random data key, wrapped by a per-installation root key. The root key lives only in the vault (`root/<installID>` under service `ctrlaltdek`). Lookup keys are HMAC "blind" indexes, so identifiers are not stored in plaintext.
- **SQLite settings:** WAL with `secure_delete=ON`, `temp_store=MEMORY`, `synchronous=FULL`, and a checkpoint/truncate on close. A process lock (`flock`/`LockFileEx`) prevents two brokers sharing a store.
- **Fail closed:**
  - If ciphertext exists but the root key is missing, the store refuses to open (`ErrRootKeyMissing`).
  - A newer schema refuses to open.
  - Decryption errors carry no detail.
  - Disk storage requires the OS vault; the simulated vault is memory-only.
- **Fixture connector credentials** always live in a separate simulated vault, never in the storage vault.

## Alternatives considered

SQLCipher (whole-file encryption) needs CGO and a crypto toolchain per platform, which complicates static builds and signing. Application-level record encryption over pure-Go SQLite gives authenticated, per-record binding with no CGO. The trade-off is that table shapes and row counts are visible; contents and identifiers are not.

## Verification

- Unit tests check that no plaintext sentinel appears in the database, WAL or journal files, that tampering and record swaps are detected, and that a missing key fails closed.
- `scripts/keyring-check.sh` runs in Debian 12 and Ubuntu 24.04 containers with a real GNOME Keyring Secret Service. It:
  - runs the OS-vault tests
  - starts `serve --store disk --vault os`
  - writes a view with a random sentinel title
  - confirms the sentinel is absent from every runtime file
  - confirms the view decrypts after restart
  - deletes the root key and confirms the broker refuses to start
- Hosted macOS and Windows disk tests use simulated vaults. Native keychain integration still needs separate verification.

## Residual risks

A compromised user session or OS can read the keychain and process memory. Backups of the data directory without the keychain entry are unreadable by design; key backup and export are M2.
