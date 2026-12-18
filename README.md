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

- Save files to disk
- Configuration management
- Modular project structure

## Project Structure

```text
data/
├── metadata.redb
├── rfs.key
├── rfs2-blobs/
└── rfs2-partial/
src/
├── auth/          # password verification and roles
├── key_store/     # keys, encrypted blob publication and recovery
├── rfs2_file.rs    # authenticated streaming file format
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
- [x] File encryption using XChaCha20-Poly1305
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

## Running RFS2

```bash
cargo run -- --local --data-dir /path/to/existing-rfs2
```

Normal startup opens an existing, prepared RFS2 store in Locked state. The
default HTTP bind is `0.0.0.0:3000`. Use `--local` for loopback. The
server reads `PORT` from the OS environment first and falls back to `PORT`
in `.env` at runtime. Use `--socket PATH` to override
`/run/filesrv/control.sock`. The control socket's parent must already exist
with private permissions. Use `status`, `unlock` and `lock` to manage the server.
The experimental fixture server remains available and binds to loopback.
GUI integration is a follow-up.

### Initialize a production installation

```bash
cargo run -- init --data-dir /path/to/new-data
```

Use a trusted existing parent directory and a data directory path that does
not yet exist. The terminal asks for a master password of at least 16 UTF-8
bytes, an administrator username and a separate administrator password of at
least 8 bytes. Both passwords are entered twice with echo disabled. The master
password opens the installation via `unlock`. The administrator password is
used for `POST /login` after unlock.

Initialization publishes the prepared directory atomically. If it stops before
publication and the data directory is still absent, run
`init --data-dir /path/to/new-data --resume` to verify and publish a complete
staging directory. An incomplete stage is preserved as a sibling named
`.rfs2-init-<sha256-of-directory-name>.stage`. Move it aside before explicitly
retrying a fresh initialization. If the destination already exists after an
interruption, use `verify --full --data-dir PATH` to verify the published
installation. Keep the sibling `.rfs2-init-<sha256-of-directory-name>.lock`
alongside the registered installation.


## Building

```bash
cargo build --release   

```

## Strip binary

```bash
strip target/release/rust-file-server

```

## Utilities

The main application uses RFS2 keys from the installation. Building it requires
no encryption key or dotenv configuration. Startup rejects RFS1 storage.
Production initialization uses `init --data-dir PATH`.

### Offline account recovery

Stop the server before using the recovery commands. They open the existing
RFS2 database under the installation lock. The HTTP server stays stopped.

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

The RFS2 HTTP API supports `POST /login` and `GET|PUT|DELETE /files/{id}`.
The GUI assets and reusable account administration and presentation code are
retained for a later integration step.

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
