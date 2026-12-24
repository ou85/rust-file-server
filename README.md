# Rust File Server

A simple encrypted file server written in Rust.

Current package version: **0.2.0**. See the [0.2.0 release notes](docs/RELEASE-NOTES-0.2.0.md) for security, recovery, and deployment changes.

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

Place the executable as `filesrv` and put `.env` beside it. Set
`PORT=8082` for the test installation, then run:

```bash
./filesrv init
./filesrv
```

`init` creates the executable's sibling `data/` directory and refuses to
overwrite an existing destination. It prompts for a master password of at
least 16 UTF-8 bytes and a separate administrator password of at least 8
bytes. Passwords are entered with echo disabled.

On a terminal, `./filesrv` asks for the master password before opening
the HTTP listener. The OS environment takes precedence over `.env`;
the default address is `0.0.0.0:3000`. Use `--local` for loopback.
When `PUBLIC_ORIGIN` is unset, the server logs a warning that HTTP transport
is unencrypted.
On a non-interactive launch, such as systemd, the server starts Locked.
Run `./filesrv unlock` with a terminal to unlock it. The commands
`status`, `unlock` and `lock` use `data/control.sock` by default.
Override the path with `--socket PATH` when needed.

### HTTPS through a local reverse proxy

Set `PUBLIC_ORIGIN` in the `.env` beside the executable to the browser-facing
HTTPS scheme, hostname and optional port. Omit the trailing slash and path.
The OS environment overrides both `PUBLIC_ORIGIN` and `PORT` independently.
This mode binds the HTTP backend to `127.0.0.1:PORT`, adds `Secure` to
session cookies and checks browser mutation origins against `PUBLIC_ORIGIN`.
The reverse proxy terminates TLS and passes through the browser's `Origin`
and `X-CSRF-Token` headers. Local health and readiness probes can still use
`http://127.0.0.1:PORT/health` and `http://127.0.0.1:PORT/ready`.

**Caddy.** With `PORT=8082` and
`PUBLIC_ORIGIN=https://files.example.com`, add the site to your Caddyfile.
Use the DNS name and certificate setup for your deployment.
[Caddy reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy),
[Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https)

```caddyfile
files.example.com {
    reverse_proxy 127.0.0.1:8082
}
```

**Tailscale Serve.** With `PORT=8082` and tailnet HTTPS enabled, set
`PUBLIC_ORIGIN` to the node's Serve HTTPS URL, for example
`https://fileserver.example-tailnet.ts.net`. Serve the backend at the URL
root and use `tailscale serve status` to confirm the exact public hostname
and port. [Tailscale Serve reference](https://tailscale.com/docs/reference/tailscale-cli/serve)

```bash
tailscale serve --bg http://127.0.0.1:8082
```

Login quotas use the backend TCP source IP. Users connecting through the
same loopback proxy share the 20-attempts-per-minute IP quota, and attempts
for the same username share its five-attempts-per-minute quota. RFS ignores
`Forwarded` and `X-Forwarded-*` headers.

Run the Linux startup integration test with `cargo test --locked --test startup`.
It uses temporary storage, a system PTY, and local HTTP and Unix sockets.

Initialization publishes the prepared directory atomically. If it stops before
publication and the data directory is still absent, run
`./filesrv init --resume` to verify and publish a complete
staging directory. An incomplete stage is preserved as a sibling named
`.rfs2-init-<sha256-of-directory-name>.stage`. Move it aside before explicitly
retrying a fresh initialization. If the destination already exists after an
interruption, use `verify --full --data-dir PATH` to verify the published
installation. Runtime locks and the Unix socket are stored under `data/`.


## Building

Install the `x86_64-unknown-linux-musl` Rust target and the usual Linux
build tools, including `strip`, `readelf` and `file`. Then run:

```bash
./build.sh
```

The script builds a generic x86-64 release with the locked dependencies,
strips and checks its static ELF linkage, and atomically installs `filesrv`
in the project root. It prints the executable size and SHA-256 digest.

## Utilities

The main application uses RFS2 keys from the installation. Building it requires
no encryption key or dotenv configuration. Startup rejects RFS1 storage.
Production initialization uses `./filesrv init`.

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
./filesrv init
./filesrv
```

The server binds to `0.0.0.0:8082` with this configuration. From another
LAN device, open `http://<server-LAN-IP>:8082/` if the host firewall allows
connections to that port.

After initialization, the foreground server prompts for the master
password and begins serving when the storage is unlocked.
The deployment installs no systemd unit. If managing the test with
systemd, use a distinct unit, for example `filesrv-rfs2-test.service`,
and start or enable it only after successful manual initialization.
