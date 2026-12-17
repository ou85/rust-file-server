#!/usr/bin/env bash
# Build and deploy Rust File Server from develop to mintpie (ARM64).
set -Eeuo pipefail
umask 077

host=${1:-mint@172.21.0.212}
[[ $# -le 1 && "$host" != -* ]] || { echo 'Usage: ./deploy-filesrv.sh [user@host]' >&2; exit 2; }
target=aarch64-unknown-linux-musl
root=$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
cd "$root"
[[ $(git branch --show-current) == develop ]] || { echo 'Switch to develop first.' >&2; exit 1; }
[[ -z $(git status --porcelain --untracked-files=no) ]] || { echo 'Commit tracked changes before deploying.' >&2; exit 1; }
for cmd in cargo rustup ssh scp aarch64-linux-gnu-gcc aarch64-linux-gnu-strip readelf sha256sum; do
    command -v "$cmd" >/dev/null || { echo "Missing tool: $cmd" >&2; exit 1; }
done
rustup target list --installed | grep -Fx "$target" >/dev/null || { echo "Run: rustup target add $target" >&2; exit 1; }
# This is a presence check only, not validation of the production key.
if [[ -z ${RFS_ENCRYPTION_KEY:-} ]]; then
    [[ -f .env ]] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?RFS_ENCRYPTION_KEY[[:space:]]*=[[:space:]]*[^[:space:]#]' .env || {
        echo 'No RFS_ENCRYPTION_KEY found in the environment or .env; refusing build.' >&2; exit 1;
    }
fi
printf 'Target: %s\nCommit: %s\n' "$host" "$(git rev-parse --short HEAD)"
read -r -p 'Confirm the original encryption key is in use and the service uses /home/mint/Apps/filesrv/data. Type DEPLOY: ' answer
[[ $answer == DEPLOY ]] || { echo 'Cancelled.'; exit 1; }

# Fresh build avoids reusing a stale embedded key from the Cargo cache.
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
    cargo build --locked --release --target "$target" --target-dir "$work/build"
install -m 700 "$work/build/$target/release/rust-file-server" "$work/filesrv"
aarch64-linux-gnu-strip "$work/filesrv"
elf_header=$(LC_ALL=C readelf -h "$work/filesrv")
elf_program=$(LC_ALL=C readelf -l "$work/filesrv")
elf_dynamic=$(LC_ALL=C readelf -d "$work/filesrv")
[[ $elf_header == *AArch64* && $elf_program != *INTERP* && $elf_dynamic != *NEEDED* ]] || {
    echo 'Expected a static ARM64 ELF binary.' >&2; exit 1;
}
(cd "$work" && sha256sum filesrv > filesrv.sha256)
ls -lh "$work/filesrv"

cat > "$work/remote-deploy.sh" <<'REMOTE'
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
stage=$1
app=/home/mint/Apps/filesrv
backups=/home/mint/Apps/filesrv-backups
service=filesrv.service
[[ $(id -un) == mint && $(uname -m) == aarch64 ]] || { echo 'Unexpected remote user or architecture.' >&2; exit 1; }
[[ $stage =~ ^/home/mint/zxc/filesrv-deploy\.[a-zA-Z0-9]+$ && -d $stage ]] || exit 1
[[ -f $app/filesrv && -d $app/data && ! -L $app/filesrv && ! -L $app/data ]] || { echo 'Existing installation or data directory not found (or is a symlink).' >&2; exit 1; }
[[ -f $app/data/metadata.redb ]] || { echo 'Existing Redb database not found; refusing deployment.' >&2; exit 1; }
(cd "$stage" && sha256sum --check filesrv.sha256)
chmod 700 "$stage/filesrv"
mkdir -p -m 700 "$backups"
chmod 700 "$backups"
exec 9>"$app/.deploy.lock"
flock -n 9 || { echo 'Another deployment is running.' >&2; exit 1; }
sudo -v
systemctl is-active --quiet "$service" || { echo 'Service is not active; inspect it before deploying.' >&2; exit 1; }
unit_user=$(systemctl show -p User --value "$service")
[[ -z $unit_user || $unit_user == mint || $unit_user == root ]] || { echo 'Unexpected service user.' >&2; exit 1; }
unit_exec=$(systemctl show -p ExecStart --value "$service")
[[ $unit_exec == *"path=$app/filesrv ;"* ]] || { echo 'Unexpected service ExecStart; verify the unit.' >&2; exit 1; }
backup=$(mktemp -d "$backups/$(date +%Y%m%d-%H%M%S).XXXXXXXX")
new_file=''
restore_file=''
stopped=0
replaced=0
start_attempted=0
success=0
finish() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    [[ -z $new_file ]] || rm -f -- "$new_file"
    if (( ! success && stopped )); then
        if (( ! start_attempted )); then
            # No new executable has been launched, so restoring the old binary is safe.
            if (( replaced )); then
                restore_file=$(mktemp "$app/.filesrv.restore.XXXXXXXX")
                if ! install -m 700 "$backup/filesrv" "$restore_file" || ! mv -fT -- "$restore_file" "$app/filesrv"; then
                    echo 'Could not restore old binary. Service left stopped.' >&2
                    rm -f -- "$restore_file"
                    echo "Backup: $backup" >&2
                    exit 1
                fi
            fi
            sudo systemctl start "$service" || echo 'Could not restart old service.' >&2
        else
            # New code may already have changed Redb or blobs. Never roll back only the binary.
            sudo systemctl stop "$service" || echo 'WARNING: could not stop the new service.' >&2
            echo 'New service failed verification. No automatic rollback after startup.' >&2
        fi
    fi
    if (( success )); then
        rm -rf -- "$stage"
    else
        echo "Staging retained: $stage" >&2
        echo "Backup (may be incomplete): $backup" >&2
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Mark stop attempted before invoking systemctl, so failures can recover the old service.
stopped=1
sudo systemctl stop "$service"
[[ $(systemctl show -p ActiveState --value "$service") == inactive ]] || { echo 'Service did not stop cleanly.' >&2; exit 1; }

# Take an offline backup, including encrypted blobs and metadata. No key is printed.
echo "Backing up existing binary and data to $backup"
cp -a -- "$app/filesrv" "$backup/filesrv"
chmod 700 "$backup/filesrv"
cp -a --reflink=auto -- "$app/data" "$backup/data"
sync -f "$backup"
touch "$backup/BACKUP_COMPLETE"
sync -f "$backup"

# Atomic replacement on the same filesystem as the installed executable.
new_file=$(mktemp "$app/.filesrv.new.XXXXXXXX")
install -m 700 "$stage/filesrv" "$new_file"
expected=$(cut -d ' ' -f1 "$stage/filesrv.sha256")
actual=$(sha256sum "$new_file" | cut -d ' ' -f1)
[[ $expected == "$actual" ]] || { echo 'Installed candidate checksum mismatch.' >&2; exit 1; }
sync -f "$new_file"
replaced=1
mv -fT -- "$new_file" "$app/filesrv"
new_file=''
sync -f "$app"

start_attempted=1
sudo systemctl start "$service"
pid=$(systemctl show -p MainPID --value "$service")
[[ $pid =~ ^[1-9][0-9]*$ ]] || { echo 'Service has no main process.' >&2; exit 1; }
for ((i=0; i<10; i++)); do
    sleep 1
    systemctl is-active --quiet "$service"
    [[ $(systemctl show -p MainPID --value "$service") == "$pid" ]] || { echo 'Service restarted during verification.' >&2; exit 1; }
done
success=1
printf '\nDeployment complete. PID: %s\nSHA-256: %s\nBackup: %s\n' "$pid" "$expected" "$backup"
echo 'Process check passed. Verify login and an existing file download in the browser.'
REMOTE

# Upload a private staging directory, not the live executable.
remote_stage=$(ssh "$host" 'umask 077; test -d /home/mint/zxc && mktemp -d /home/mint/zxc/filesrv-deploy.XXXXXXXX')
[[ $remote_stage =~ ^/home/mint/zxc/filesrv-deploy\.[a-zA-Z0-9]+$ ]] || { echo 'Unexpected staging path.' >&2; exit 1; }
scp -- "$work/filesrv" "$work/filesrv.sha256" "$work/remote-deploy.sh" "$host:$remote_stage/"
ssh -t "$host" "bash '$remote_stage/remote-deploy.sh' '$remote_stage'"
