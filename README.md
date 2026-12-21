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

### RFS2 deployment to a separate test installation

From `develop`, run `./deploy-filesrv.sh --dry-run` to build, strip and
validate the static AArch64 MUSL binary locally. Dry-run does not open an
SSH connection. For an authorized installation, run
`./deploy-filesrv.sh user@host` and confirm the displayed destination.
The script installs only `~/Apps/filesrv-rfs2/filesrv` and keeps any
previous executable as `.filesrv.backup.*` in that directory. It verifies
the payload SHA-256 before and after replacement. The installation stays
separate from RFS1 and leaves configuration, data and services untouched.

For the first manual start, log in as the test installation owner and
run the following from its working directory. The `data` destination
must be absent before initialization. Keep the existing `.env` intact
and set `PORT=8082` in the RFS2 installation’s own `.env`. Run from that
directory without an exported `PORT`, since the OS environment takes
precedence. If another process already uses 8082, postpone the test until
the port is available.

```bash
cd ~/Apps/filesrv-rfs2
./filesrv init --data-dir "$PWD/data"
mkdir -m 700 -- "$PWD/run"
./filesrv --data-dir "$PWD/data" --socket "$PWD/run/control.sock"
```

The server binds to `0.0.0.0:8082` with this configuration. From another
LAN device, open `http://<server-LAN-IP>:8082/` if the host firewall allows
connections to that port.

Initialization prompts for the master and administrator passwords on the
terminal. Run the server command only after initialization succeeds. It
starts Locked. To unlock it explicitly from a second terminal, run
`~/Apps/filesrv-rfs2/filesrv unlock --socket ~/Apps/filesrv-rfs2/run/control.sock`.
The deployment installs no systemd unit. If managing the test with
systemd, use a distinct unit, for example `filesrv-rfs2-test.service`,
and start or enable it only after successful manual initialization.
