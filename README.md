# Rust File Server

A simple encrypted file server written in Rust.

This project is being developed as a learning exercise to explore:

- Rust programming language
- File storage
- Encryption
- Embedded databases
- HTTP APIs
- System design

## Current Features

- Create storage directories automatically
- Save files to disk
- Configuration management
- Modular project structure

## Project Structure

```text
data/
├── db/
└── files/
src/
├── auth/          # password verification and roles
├── blob_store/    # encrypted blob files and temporary uploads
├── crypto/        # file encryption format
├── domain/        # file metadata and identifiers
├── metadata/      # Redb persistence
├── web/           # Axum routes
├── tools/
└── main.rs
```

## Phase 3 design

- [Phase 3 roadmap](docs/PHASE-3-ROADMAP.md)
- [RFS2 architecture and current-code audit](docs/RFS2-ARCHITECTURE.md)
- [Cryptographic benchmark results](docs/CRYPTO-BENCHMARK.md)
- [RFS2 threat model](docs/RFS2-THREAT-MODEL.md)

## Roadmap

### Storage

- [x] Create storage directories
- [x] Save files to disk
- [x] Generate unique file IDs (UUID)
- [x] File metadata management

### Database

- [x] Integrate Redb
- [x] Store file metadata
- [x] Store user information

### Security

- [x] Password hashing with Argon2
- [x] File encryption using AES-GCM
- [x] User authentication

### API

- [x] HTTP server with Axum
- [x] File upload endpoint
- [x] File download endpoint
- [x] File listing endpoint

### Future Ideas

- [x] Web interface
- [ ] File sharing links
- [x] Multi-user support
- [ ] Docker deployment

## Running

```bash
cargo run
```

By default, the server listens on `0.0.0.0:3000` and stores all state in a `data/`
directory next to the executable. Use `--local` to listen only on `127.0.0.1`.
Use `--data-dir /path/to/data` to choose a state directory (or set `RFS_DATA_DIR`).

For systemd or Alpine/OpenRC installations, set `--data-dir` to a persistent writable
directory such as `/var/lib/rust-file-server`; no paths relative to the service working
directory are required.

## Building

```bash
cargo build --release   

```

## Strip binary

```bash
strip target/release/rust-file-server

```

## Utilities

### Key Generation (keygen)

Generate a cryptographically secure encryption key for the build environment.

Usage:
```bash
cargo run keygen
```
Output:

The utility generates a random 256-bit (32-byte) key in both Base64 and Hex formats:
```
=== Encryption Key Generator ===
Generated Key (Base64): a3f9x2k8mL9pQwErT5yUiOp2sD4fGhJkLmNoPqRs==
Generated Key (Hex):    6b7f371a7cec8ac8c53d4144b4a79c8b5c9e2f0a3d6c7e8f9a0b1c2d3e4f5a6b
```

The binary has a built-in default key. To use a different key, set it while building:
```bash
RFS_ENCRYPTION_KEY='your-base64-key' cargo build --release
```

The key is embedded into the resulting binary and is not needed in the runtime
`.env` file. Anyone who can extract strings or inspect the binary may be able to
recover this key, so protect the binary like a secret.

### First start and administrator account

There is no default password and no password is read from `.env`. On a new data
directory, create the first administrator explicitly before starting the server:

```bash
cargo run -- init --data-dir ./data
```

The command asks for an administrator name (default: `admin`) and a password twice.
Passwords are stored as Argon2id hashes in `metadata.redb` and must contain at least
8 characters. A normal server start refuses to run until this step is complete.

### Offline account recovery

Stop the server before using the recovery commands. They open the existing
database exclusively and do not start the HTTP server.

```bash
filesrv list-users --data-dir /path/to/data
filesrv reset-password USERNAME --data-dir /path/to/data
```

`--data-dir` is optional and follows the usual `RFS_DATA_DIR` and executable
directory defaults. Reset requires an interactive terminal and asks for the new
password twice with echo disabled. It clears the password-change requirement and
invalidates existing sessions. Inactive accounts stay inactive. Accounts pending
deletion cannot be reset. Account identifiers, encryption keys and files remain
available after recovery.

### Offline RFS2 storage verification

Stop the experimental RFS2 server and run:

```bash
./rust-file-server verify --full --data-dir /path/to/data
```

Enter the master password at the hidden terminal prompt. The command
authenticates complete RFS2 revisions and reports defects and an aggregate
result. Exit status 0 means the snapshot passed, 1 means defects were found,
and 2 means verification could not complete. Restore damaged data from a
valid backup. See the [RFS2 recovery and backup policy](docs/RFS2-ARCHITECTURE.md#проверка-целостности-восстановление-и-резервирование).

### Accounts and file access

Sign in as an administrator and open **Users**. Enter a unique username, a
temporary password and a role. Names are case-sensitive and accept 3–64 ASCII
letters, digits, dots, underscores and hyphens. New accounts are active. Both
roles must replace their temporary password before using protected features.

- **User** opens the file browser. Its header stays visible while scrolling
  and switches to `RSFS::username` with the logout button. Returning to the top
  restores the full header. The transition respects reduced-motion settings.
- **Administrator** opens the control panel. The list shows role, activity,
  file count and the sum of original file sizes across all folders. The totals
  exclude incomplete uploads and encryption overhead.

Choose **Manage** to rename an account, switch roles, set a new temporary
password, require a password change or toggle access. Renaming keeps the current
sessions. Role and password changes, a password-change requirement and
deactivation revoke sessions and stop transfers. The user ID and wrapped
encryption key survive these changes. A user promoted to administrator can
access their files again after returning to the User role.

**Deactivate** blocks login and protected requests. Files, folders and
credentials are kept. **Activate** allows a fresh login with the existing
credentials. Earlier sessions stay invalid. Administrators cannot deactivate
or delete themselves. At least one active administrator must remain.

### Permanent deletion and recovery

Choose **Delete**, review the username, file count and total bytes, then type
the exact username. This permanently removes the account, its wrapped key,
folders, file metadata, encrypted blobs and partial uploads. Use deactivation
when access may need to be restored.

The server stops admitting new operations for the account, cancels running
transfers and waits for handlers to exit. It durably marks the account inactive
and pending deletion before removing blobs by owner ID. After the filesystem
changes are synced, one Redb transaction removes the metadata and account.
A failed cleanup leaves the account blocked and its name reserved. Some files
may already be gone. Resolve the reported storage problem, refresh **Users**
and choose **Retry deletion**. Startup also retries pending deletions. Already
removed files count as complete.

Existing Redb accounts default to active. The server creates the
`pending_blobs` table on opening the database to track incomplete uploads by
blob ID and owner ID. Existing installations use their original data directory
and embedded key without reinitialization. Legacy files without an owner stay
unassigned and outside user deletion.

### Administration API

All routes below require an active administrator session with the password
change completed. Send JSON for requests with a body.

| Method and route | Request or result |
| --- | --- |
| `GET /admin/users` | Public account fields, `current`, `file_count` and `total_bytes` |
| `POST /admin/users` | `username`, `password` and optional `role` (defaults to `user`) |
| `PUT /admin/users/{id}/name` | `username` |
| `PATCH /admin/users/{id}` | One field per request, `role` (`admin` or `user`), `active` (boolean) or `password` (temporary) |
| `POST /admin/users/{id}/request-password-change` | Revoke sessions and require a new password |
| `DELETE /admin/users/{id}` | Current `username` as confirmation. HTTP 204 after cleanup. Retry with the same ID and name if `deletion_pending` is true. |

`hashgen` remains available only as a standalone utility:

```bash
cargo run -- hashgen
```


## Portable Static Build (Linux)

To create a fully self-contained binary that runs on any 64-bit Linux distribution (including Alpine Linux) without external `glibc` dependencies, compile it statically using `musl`:

1. Add the musl target
```bash
rustup target add x86_64-unknown-linux-musl
```

2. Build the static release binary
- for x86-64

```bash
cargo build --release --target x86_64-unknown-linux-musl
```

(Optional) Strip debug symbols to reduce binary size

```bash
strip target/x86_64-unknown-linux-musl/release/rust-file-server
```

- for aarch64 

```bash
cargo zigbuild --release --target aarch64-unknown-linux-musl
```


## License

GNU General Public License v3.0

***
