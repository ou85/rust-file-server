# RFS-031 cryptographic benchmark

Standalone Linux benchmark for preparing an RFS2 design decision. It uses
synthetic input and a fresh benchmark-only key from the OS per run. The
file server, its configuration and its storage are outside the benchmark.

| Algorithm | RustCrypto crate | Resolved crate features |
| --- | --- | --- |
| AES-256-GCM | `aes-gcm 0.11.0` | `default`, `aes`, `alloc`, `getrandom` (same as Rust File Server) |
| ChaCha20-Poly1305 / XChaCha20-Poly1305 | `chacha20poly1305 0.10.1` | `default`, `alloc`, `getrandom`, `rand_core` |

The lockfile records exact transitive versions. No target CPU or AES
instructions are forced by the build. RustCrypto chooses the available backend.

## Build and transfer

From the repository root:

```bash
cd tools/crypto-bench
cargo build --locked --release --target x86_64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
  cargo build --locked --release --target aarch64-unknown-linux-musl
./transfer-pi.sh
```

The script builds the ARM64 binary, creates the destination directory, and
copies the executable to `mint@172.21.0.212:/home/mint/zxc/rfs-crypto-bench/`.
It uses one SSH master connection for remote directory creation and SCP.
It requires regular SSH access for `mint` and leaves the server service and data alone.

## Run manually on Raspberry Pi

```bash
ssh mint@172.21.0.212
cd /home/mint/zxc/rfs-crypto-bench
./rfs-crypto-bench quick --output pi-quick
./rfs-crypto-bench standard --seconds 2 --warmup 0.5 --repeats 5 --output pi-standard
./rfs-crypto-bench custom --algorithms aes-256-gcm,xchacha20-poly1305 \
  --sizes-kib 64,1024,8192 --threads 1,4 --seconds 2 --output pi-custom
```

Use `--help` for all options. No arguments selects `quick`. It runs all three
algorithms with 4 KiB and 1 MiB on one worker. `standard` runs 252 scenarios
across all three algorithms, all seven block sizes, 1/2/4 workers, both
operations and both buffer modes. `custom` defaults to the same matrix
and permits selection of subsets. All modes default to three measured
repeats and include a warmup excluded from the results. Default sample/warmup budgets
are 0.05/0.025 seconds for quick and 1/0.25 seconds for standard/custom.
Large blocks can exceed a budget by one batch. Record concurrent load,
governor and cooling conditions when comparing runs.

## Measurement and output

All algorithms must pass round-trip and rejection tests (wrong key, nonce,
ciphertext, detached tag and AAD) before any timing. Operations use the same
32 bytes of AAD, 16-byte authentication tags and 32-byte keys. Benchmark
nonces combine a unique worker ID and monotonic counter within the run,
including warmups and ciphertext preparation. Each decrypt verifies a tag
on a precomputed valid ciphertext.

Worker startup is synchronized by a barrier per sample. Workers preallocate
two buffers per block and keep at most 64 blocks per worker, with the working
set capped at two 16 MiB buffers per worker (128 MiB of payload buffers across
four workers). Input generation, allocation, key setup, nonce generation and
fixture encryption are outside timed batches. In-place encryption reuses its
buffer contents. In-place decrypt refreshes its work buffer outside timing.
Copy mode copies the source into the work buffer inside timing. Both modes
include AEAD and consume results through `black_box`. Copy mode represents
memory-to-memory block processing and does not include file or network I/O.

Each sample sums payload bytes across workers and uses the maximum worker
active time as its throughput denominator. Active time sums timed batches,
excluding gaps between them. `wall_seconds` additionally measures the entire
sample from the start barrier to worker completion, including those gaps.
The two time columns help distinguish operation throughput from effective
sample throughput. CPU time sums thread CPU clocks across active batches.
CPU utilization uses one logical core as 100%, so four workers may approach
400%. Peak RSS is Linux's cumulative process high-water mark at sample end.
Runs use a fixed scenario order. Temperature, throttling and load can affect
later scenarios.

The terminal prints min/median/max MiB/s. The output prefix produces
`PREFIX.csv` (one row per repeat, with scenario summary columns) and
`PREFIX.json` (grouped repeats, options, host, and snapshots before and after).
Both formats include bytes, seconds, MB/s (10^6), MiB/s (2^20), CPU time,
CPU utilization and peak RSS in KiB. JSON records the temperature from
`thermal_zone0` and the raw `vcgencmd get_throttled` value when available.
Missing sensors or firmware commands are represented as JSON `null`.
The throttle value includes historical flags as well as current state.
