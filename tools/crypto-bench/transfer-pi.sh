#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
target=aarch64-unknown-linux-musl
destination=mint@172.21.0.212
remote_dir=/home/mint/zxc/rfs-crypto-bench

export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc
cargo build --locked --release --target "$target" --target-dir target

socket_dir=$(mktemp -d /tmp/rfs-bench-ssh.XXXXXXXX)
socket=$socket_dir/master

close_ssh() {
    if [[ -S $socket ]]; then
        ssh -o ControlPath="$socket" -O exit "$destination" >/dev/null 2>&1 || true
    fi
    rmdir -- "$socket_dir"
}
trap close_ssh EXIT

ssh -fN -o ControlMaster=yes -o ControlPath="$socket" -o ConnectTimeout=10 "$destination"
ssh -o ControlPath="$socket" "$destination" mkdir -p -- "$remote_dir"
scp -o ControlPath="$socket" "target/$target/release/rfs-crypto-bench" "$destination:$remote_dir/rfs-crypto-bench"
