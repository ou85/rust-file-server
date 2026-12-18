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
ssh_socket="$work/ssh.sock"
cleanup_local() {
    local rc=$?
    trap - EXIT
    if [[ -S $ssh_socket ]]; then
        ssh -S "$ssh_socket" -O exit "$host" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup_local EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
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
[[ $stage =~ ^/home/mint/zxc/filesrv-deploy\.[a-zA-Z0-9]+$ && -d $stage && ! -L $stage ]] || exit 1
[[ $(uname -m) == aarch64 ]] || { echo 'Unexpected remote architecture.' >&2; exit 1; }

if [[ ${2:-} != --privileged ]]; then
    [[ $(id -un) == mint ]] || { echo 'Unexpected remote user.' >&2; exit 1; }
    # Retain the original per-installation lock for the entire sudo invocation.
    exec 9>"$app/.deploy.lock"
    flock -n 9 || { echo 'Another deployment is running.' >&2; exit 1; }
    (cd "$stage" && sha256sum --check filesrv.sha256)
    chmod 700 "$stage/filesrv"
    # One privileged invocation for the entire stop/install/start sequence.
    # No password is read or stored by the deployment script.
    sudo -- bash "$stage/remote-deploy.sh" "$stage" --privileged
    exit 0
fi

[[ $EUID == 0 && ${SUDO_USER:-} == mint ]] || { echo 'Expected sudo from mint.' >&2; exit 1; }
command -v runuser >/dev/null || { echo 'Missing runuser.' >&2; exit 1; }
# Independent root-owned lock remains held even if the outer SSH wrapper exits.
exec 8>/run/lock/filesrv-deploy.lock
flock -n 8 || { echo 'Another privileged deployment is running.' >&2; exit 1; }

# Perform application filesystem operations with the original service identity.
as_mint() { runuser -u mint -- "$@"; }
[[ -f $app/filesrv && -d $app/data && ! -L $app/filesrv && ! -L $app/data ]] || { echo 'Existing installation or data directory not found (or is a symlink).' >&2; exit 1; }
[[ -f $app/data/metadata.redb && ! -L $app/data/metadata.redb ]] || { echo 'Existing Redb database not found (or is a symlink); refusing deployment.' >&2; exit 1; }
(cd "$stage" && as_mint sha256sum --check filesrv.sha256)
as_mint mkdir -p -m 700 "$backups"
as_mint chmod 700 "$backups"
systemctl is-active --quiet "$service" || { echo 'Service is not active; inspect it before deploying.' >&2; exit 1; }
unit_user=$(systemctl show -p User --value "$service")
[[ $unit_user == mint ]] || { echo 'Unexpected service user.' >&2; exit 1; }
unit_exec=$(systemctl show -p ExecStart --value "$service")
[[ $unit_exec == *"path=$app/filesrv ;"* ]] || { echo 'Unexpected service ExecStart; verify the unit.' >&2; exit 1; }
unit_workdir=$(systemctl show -p WorkingDirectory --value "$service")
[[ $unit_workdir == "$app" ]] || { echo 'Unexpected WorkingDirectory; verify the unit.' >&2; exit 1; }
backup=$(as_mint mktemp -d "$backups/$(date +%Y%m%d-%H%M%S).XXXXXXXX")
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
    [[ -z $new_file ]] || as_mint rm -f -- "$new_file"
    if (( ! success && stopped )); then
        if (( ! start_attempted )); then
            # No new executable has been launched, so restoring the old binary is safe.
            if (( replaced )); then
                restore_file=$(as_mint mktemp "$app/.filesrv.restore.XXXXXXXX")
                if [[ -z $restore_file ]] || ! as_mint install -m 700 "$backup/filesrv" "$restore_file" || ! as_mint mv -fT -- "$restore_file" "$app/filesrv"; then
                    echo 'Could not restore old binary. Service left stopped.' >&2
                    as_mint rm -f -- "$restore_file"
                    echo "Backup: $backup" >&2
                    exit 1
                fi
            fi
            systemctl start "$service" || echo 'Could not restart old service.' >&2
        else
            # New code may already have changed Redb or blobs. Never roll back only the binary.
            systemctl stop "$service" || echo 'WARNING: could not stop the new service.' >&2
            echo 'New service failed verification. No automatic rollback after startup.' >&2
        fi
    fi
    if (( success )); then
        as_mint rm -rf -- "$stage" || echo "WARNING: Could not remove staging: $stage" >&2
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
systemctl stop "$service"
[[ $(systemctl show -p ActiveState --value "$service") == inactive ]] || { echo 'Service did not stop cleanly.' >&2; exit 1; }

# Back up only the old executable and offline Redb metadata.
# NEVER copy, move, or remove the data directory, blobs, or partial uploads.
echo "Backing up existing binary and metadata.redb only to $backup"
as_mint install -m 700 "$app/filesrv" "$backup/filesrv"
as_mint install -m 600 "$app/data/metadata.redb" "$backup/metadata.redb"
as_mint sync -f "$backup"
as_mint touch "$backup/BINARY_AND_METADATA_BACKUP_COMPLETE"
as_mint sync -f "$backup"

# Atomic replacement on the same filesystem as the installed executable.
new_file=$(as_mint mktemp "$app/.filesrv.new.XXXXXXXX")
as_mint install -m 700 "$stage/filesrv" "$new_file"
expected=$(cut -d ' ' -f1 "$stage/filesrv.sha256")
actual=$(as_mint sha256sum "$new_file" | cut -d ' ' -f1)
[[ $expected == "$actual" ]] || { echo 'Installed candidate checksum mismatch.' >&2; exit 1; }
as_mint sync -f "$new_file"
replaced=1
as_mint mv -fT -- "$new_file" "$app/filesrv"
new_file=''
as_mint sync -f "$app"

start_attempted=1
systemctl start "$service"
pid=$(systemctl show -p MainPID --value "$service")
[[ $pid =~ ^[1-9][0-9]*$ ]] || { echo 'Service has no main process.' >&2; exit 1; }
for ((i=0; i<10; i++)); do
    sleep 1
    systemctl is-active --quiet "$service"
    [[ $(systemctl show -p MainPID --value "$service") == "$pid" ]] || { echo 'Service restarted during verification.' >&2; exit 1; }
done
success=1
printf '\nDeployment complete. PID: %s\nSHA-256: %s\nBackup: %s\n' "$pid" "$expected" "$backup"
echo 'Backup contains only the previous executable and metadata.redb; not a full data backup.'
echo 'Process check passed. Verify login and an existing file download in the browser.'
REMOTE

# Authenticate once. All subsequent ssh/scp sessions multiplex this connection.
echo "Opening SSH connection to $host..."
ssh -o ControlMaster=yes -o "ControlPath=$ssh_socket" -o ControlPersist=no -fN "$host"
ssh_options=(-o ControlMaster=no -o "ControlPath=$ssh_socket" -o BatchMode=yes)
ssh -S "$ssh_socket" -O check "$host" >/dev/null 2>&1 || {
    echo 'SSH master connection not available.' >&2; exit 1;
}
# Upload a private staging directory, not the live executable.
remote_stage=$(ssh "${ssh_options[@]}" "$host" 'umask 077; test -d /home/mint/zxc && mktemp -d /home/mint/zxc/filesrv-deploy.XXXXXXXX')
[[ $remote_stage =~ ^/home/mint/zxc/filesrv-deploy\.[a-zA-Z0-9]+$ ]] || { echo 'Unexpected staging path.' >&2; exit 1; }
scp "${ssh_options[@]}" -- "$work/filesrv" "$work/filesrv.sha256" "$work/remote-deploy.sh" "$host:$remote_stage/"
ssh "${ssh_options[@]}" -tt "$host" "bash '$remote_stage/remote-deploy.sh' '$remote_stage'"
