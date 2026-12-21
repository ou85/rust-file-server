#!/usr/bin/env bash
# Build and install the RFS2 test binary without managing storage or services.
set -Eeuo pipefail
umask 077

usage() { echo 'Usage: ./deploy-filesrv.sh [--dry-run] [user@host]'; }
dry_run=false
host=
for arg in "$@"; do
    case "$arg" in
        --dry-run) dry_run=true ;;
        --help|-h) usage; exit 0 ;;
        -*) usage >&2; exit 2 ;;
        *) [[ -z $host ]] || { usage >&2; exit 2; }; host=$arg ;;
    esac
done
host=${host:-mint@172.21.0.212}
[[ $host =~ ^([a-zA-Z0-9_.-]+@)?[a-zA-Z0-9][a-zA-Z0-9.:-]*$ ]] || { usage >&2; exit 2; }

target=aarch64-unknown-linux-musl
cd "$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
[[ $(git branch --show-current) == develop ]] || { echo 'Switch to develop first.' >&2; exit 1; }

commit=$(git rev-parse --verify HEAD)
printf 'Git commit: %s\n' "$commit"
require_clean_tree() {
    local status
    status=$(git status --porcelain --untracked-files=all)
    [[ -z $status && $(git rev-parse --verify HEAD) == "$commit" ]] || {
        echo 'Actual deployment requires a clean working tree at the displayed commit.' >&2
        exit 1
    }
}
if ! "$dry_run"; then require_clean_tree; fi

work=$(mktemp -d)
socket=$work/ssh
master=false
cleanup() {
    if "$master"; then ssh -S "$socket" -O exit "$host" >/dev/null 2>&1 || true; fi
    rm -f -- "$work/filesrv" "$work/install.sh" "$socket"
    rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The binary is the only payload. The remote process receives it on stdin.
cat > "$work/install.sh" <<'REMOTE'
set -Eeuo pipefail
umask 077
expected=$1
[[ $expected =~ ^[0-9a-f]{64}$ ]]
[[ $(uname -m) == aarch64 ]] || { echo 'Expected an AArch64 remote host.' >&2; exit 1; }
apps=$HOME/Apps
app=$apps/filesrv-rfs2
for dir in "$apps" "$app"; do
    [[ ! -L $dir ]]
    mkdir -p -- "$dir"
    [[ -d $dir && -O $dir && ! -L $dir ]]
done
cd -P -- "$app"
exec 8<.
flock -x 8
[[ ! -L filesrv ]]
[[ ! -e filesrv || -f filesrv ]]

stage=$(mktemp .filesrv.new.XXXXXXXX)
backup=
cleanup() {
    rm -f -- "$stage"
    if [[ -n $backup ]]; then rm -f -- "$backup"; fi
}
trap cleanup EXIT
cat > "$stage"
printf '%s  %s\n' "$expected" "$stage" | sha256sum --check --strict
chmod 700 "$stage"
sync -f -- "$stage"

if [[ -f filesrv ]]; then
    backup=$(mktemp ".filesrv.backup.$(date -u +%Y%m%dT%H%M%SZ).XXXXXXXX")
    install -m 700 -- filesrv "$backup"
    sync -f -- "$backup"
    echo "Previous binary: $PWD/$backup"
    backup=
fi
mv -fT -- "$stage" filesrv
sync -f -- .
printf '%s  filesrv\n' "$expected" | sha256sum --check --strict
echo "Installed $PWD/filesrv. Start the RFS2 service manually after initialization."
REMOTE
bash -n "$work/install.sh"

# The application build uses no encryption keys or .env configuration.
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
    cargo build --locked --release --target "$target" --target-dir target
install -m 700 -- "target/$target/release/rust-file-server" "$work/filesrv"
aarch64-linux-gnu-strip "$work/filesrv"
elf_header=$(LC_ALL=C readelf -h "$work/filesrv")
elf_program=$(LC_ALL=C readelf -l "$work/filesrv")
elf_dynamic=$(LC_ALL=C readelf -d "$work/filesrv")
[[ $elf_header == *AArch64* && $elf_header == *ELF64* && $elf_program != *INTERP* && $elf_dynamic != *NEEDED* ]] || {
    echo 'Expected a static AArch64 ELF binary.' >&2; exit 1;
}
digest=$(sha256sum "$work/filesrv")
digest=${digest%% *}
printf '%s  %s\n' "$digest" "$work/filesrv" | sha256sum --check --strict
printf 'SHA-256: %s\nTarget: %s:~/Apps/filesrv-rfs2/filesrv\n' "$digest" "$host"

if "$dry_run"; then
    echo 'Dry-run complete. No SSH connection opened.'
    exit 0
fi
read -r -p 'Type DEPLOY to install the verified RFS2 test binary: ' answer
[[ $answer == DEPLOY ]] || exit 1

require_clean_tree
ssh -o ControlMaster=yes -o "ControlPath=$socket" -o ControlPersist=no -fN -- "$host"
master=true
remote_script=$(cat "$work/install.sh")
remote_script=${remote_script//\'/\'\\\'\'}
ssh -T -o ControlMaster=no -o "ControlPath=$socket" -o BatchMode=yes -- "$host" \
    "bash -c '$remote_script' -- $digest" < "$work/filesrv"
