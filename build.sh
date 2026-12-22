#!/usr/bin/env bash
set -Eeuo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
target=x86_64-unknown-linux-musl
artifact="$root/target/$target/release/rust-file-server"

# Override inherited CPU-specific flags, including CARGO_ENCODED_RUSTFLAGS.
export CARGO_ENCODED_RUSTFLAGS="-Ctarget-cpu=x86-64"
cargo build --manifest-path "$root/Cargo.toml" --target-dir "$root/target" \
    --locked --release --target "$target"

staged=$(mktemp "$root/.filesrv-build.XXXXXXXX")
cleanup() { rm -f -- "$staged"; }
trap cleanup EXIT
install -m 755 -- "$artifact" "$staged"
strip -- "$staged"

header=$(LC_ALL=C readelf -h "$staged")
program=$(LC_ALL=C readelf -l "$staged")
dynamic=$(LC_ALL=C readelf -d "$staged")
[[ $header == *ELF64* && $header == *X86-64* && $program != *INTERP* && $dynamic != *NEEDED* ]] || {
    echo 'Expected a static x86-64 ELF binary.' >&2
    exit 1
}
file -- "$staged"
size=$(wc -c < "$staged")
digest=$(sha256sum "$staged")
digest=${digest%% *}
mv -fT -- "$staged" "$root/filesrv"
printf 'Installed: %s\nSize: %s bytes\nSHA-256: %s\n' "$root/filesrv" "$size" "$digest"
