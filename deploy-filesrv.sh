#!/usr/bin/env bash
# Build and deploy the production RFS2 binary to mintpie (ARM64).
set -Eeuo pipefail
umask 077

host=mint@172.21.0.212
dry_run=false
for arg in "$@"; do
    case "$arg" in
        --dry-run) dry_run=true ;;
        --help|-h) echo 'Usage: ./deploy-filesrv.sh [--dry-run] [mint@host]'; exit 0 ;;
        mint@*) host=$arg ;;
        *) echo "Unknown argument: $arg" >&2; exit 2 ;;
    esac
done
[[ $host =~ ^mint@[a-zA-Z0-9][a-zA-Z0-9.:-]*$ ]] || exit 2
root=$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
cd "$root"
case "$(git branch --show-current)" in
    main|develop) ;;
    *) echo 'Switch to main or develop first.' >&2; exit 1 ;;
esac
if ! "$dry_run"; then
    [[ -z $(git status --porcelain) ]] || { echo 'Commit changes before deployment.' >&2; exit 1; }
fi
target=aarch64-unknown-linux-musl
for tool in cargo rustup aarch64-linux-gnu-gcc aarch64-linux-gnu-strip readelf sha256sum; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done
rustup target list --installed | grep -Fx "$target" >/dev/null || {
    echo "Run: rustup target add $target" >&2; exit 1;
}

work=$(mktemp -d)
socket=$work/ssh.sock
master=false
cleanup_local() {
    local rc=$?
    trap - EXIT
    if "$master"; then ssh -S "$socket" -O exit "$host" >/dev/null 2>&1 || true; fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup_local EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
    cargo build --locked --release --target "$target" --target-dir target
install -m 700 -- "target/$target/release/rust-file-server" "$work/filesrv"
aarch64-linux-gnu-strip "$work/filesrv"
elf_header=$(LC_ALL=C readelf -h "$work/filesrv")
elf_program=$(LC_ALL=C readelf -l "$work/filesrv")
elf_dynamic=$(LC_ALL=C readelf -d "$work/filesrv")
[[ $elf_header == *AArch64* && $elf_header == *ELF64* && $elf_program != *INTERP* && $elf_dynamic != *NEEDED* ]] || {
    echo 'Expected a static ARM64 ELF binary.' >&2; exit 1;
}
digest=$(sha256sum "$work/filesrv"); digest=${digest%% *}
printf 'Commit: %s\nTarget: %s:/home/mint/Apps/filesrv/filesrv\nSHA-256: %s\n' "$(git rev-parse HEAD)" "$host" "$digest"
ls -lh "$work/filesrv"

cat > "$work/install.sh" <<'REMOTE'
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
stage=$1
expected=$2
apps=/home/mint/Apps
app=$apps/filesrv
service=filesrv.service
[[ $(id -un) == mint && $(uname -m) == aarch64 ]] || { echo 'Unexpected remote user or architecture.' >&2; exit 1; }
[[ $stage =~ ^/home/mint/zxc/filesrv-deploy\.[a-zA-Z0-9]+$ && -d $stage && ! -L $stage && -O $stage && $expected =~ ^[a-f0-9]{64}$ ]] || exit 1
for tool in systemctl sudo curl flock sha256sum sync; do
    command -v "$tool" >/dev/null || { echo "Missing remote tool: $tool" >&2; exit 1; }
done
printf '%s  %s\n' "$expected" "$stage/filesrv" | sha256sum --check --strict
[[ -d $apps && -O $apps && ! -L $apps ]] || exit 1
exec 9<"$apps"
flock -n -x 9 || { echo 'Another deployment is running.' >&2; exit 1; }

# Validate the existing service; never create or edit its unit.
[[ $(systemctl show -p User --value "$service") == mint &&
   $(systemctl show -p Group --value "$service") == mint &&
   $(systemctl show -p WorkingDirectory --value "$service") == "$app" &&
   $(systemctl show -p ExecStart --value "$service") == *"path=$app/filesrv ;"* ]] || {
    echo 'Unexpected filesrv.service configuration; refusing deployment.' >&2; exit 1;
}
[[ ! -L $app && ( ! -e $app || ( -d $app && -O $app ) ) ]] || exit 1
if [[ -e $app/data || -L $app/data ]]; then
    [[ -d $app/data && ! -L $app/data && -O $app/data &&
       -f $app/data/rfs.key && ! -L $app/data/rfs.key &&
       -f $app/data/metadata.redb && ! -L $app/data/metadata.redb &&
       $(head -c 8 "$app/data/rfs.key") == 'RFS2KEY!' ]] || {
        echo 'Existing storage is not an initialized RFS2 installation. Refusing to replace or delete it.' >&2; exit 1;
    }
    fresh=false
else
    fresh=true
fi
[[ ! -L $app/filesrv && ( ! -e $app/filesrv || -f $app/filesrv ) ]] || exit 1
[[ ! -L $app/.env && ( ! -e $app/.env || -f $app/.env ) ]] || exit 1
if ! "$fresh" && [[ ! -f $app/.env || ! -f $app/filesrv ]]; then
    echo 'Existing RFS2 installation is incomplete; inspect it before deployment.' >&2; exit 1
fi

# Authenticate sudo once on this SSH terminal. Subsequent sudo calls are non-interactive.
printf '\n========== [2/4] SUDO AUTHENTICATION ==========\n'
printf 'If requested, enter the Linux account password for mint.\nThis is NOT the file server master or administrator password.\n'
if ! sudo -v; then
    echo 'SUDO authentication failed. Initialization has not started.' >&2
    exit 1
fi
printf '[ OK ] Sudo authentication complete.\n\n'
was_active=false
if systemctl is-active --quiet "$service"; then was_active=true; fi
candidate=
backup=
replaced=false
stopped=false
start_attempted=false
success=false
finish() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    [[ -z $candidate ]] || rm -f -- "$candidate"
    if ! "$success" && "$stopped" && ! "$start_attempted" && "$was_active"; then
        if "$replaced" && [[ -n $backup && -f $backup ]]; then
            restore=$(mktemp "$app/.filesrv.restore.XXXXXXXX") &&
                install -m 700 -- "$backup" "$restore" &&
                sync -f "$restore" &&
                mv -fT -- "$restore" "$app/filesrv" &&
                sync -f "$app" || { echo 'Rollback failed; service left stopped.' >&2; exit 1; }
        elif "$replaced"; then
            echo 'No previous binary; service left stopped.' >&2; exit 1
        fi
        sudo -n systemctl start "$service" || echo 'Could not restart previous service.' >&2
    fi
    if "$success"; then
        rm -rf -- "$stage"
    else
        echo "Deployment not completed. Staging retained: $stage" >&2
        [[ -z $backup ]] || echo "Previous binary: $backup" >&2
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

stopped=true
sudo -n systemctl stop "$service"
[[ $(systemctl show -p ActiveState --value "$service") == inactive ]] || { echo 'Service did not stop cleanly.' >&2; exit 1; }
if [[ ! -d $app ]]; then mkdir -m 700 -- "$app"; fi
if [[ ! -e $app/.env ]]; then
    (set -o noclobber; printf 'PORT=8080\n' > "$app/.env")
fi
if [[ -f $app/filesrv ]]; then
    backup_dir=/home/mint/zxc/filesrv-backups
    [[ ! -L $backup_dir ]] || exit 1
    mkdir -p -m 700 -- "$backup_dir"
    [[ -d $backup_dir && -O $backup_dir && ! -L $backup_dir ]] || exit 1
    chmod 700 -- "$backup_dir"
    backup=$(mktemp "$backup_dir/filesrv.$(date -u +%Y%m%dT%H%M%SZ).XXXXXXXX")
    install -m 700 -- "$app/filesrv" "$backup"
    sync -f "$backup"
    echo "Previous binary: $backup"
fi

candidate=$(mktemp "$app/.filesrv.new.XXXXXXXX")
install -m 700 -- "$stage/filesrv" "$candidate"
printf '%s  %s\n' "$expected" "$candidate" | sha256sum --check --strict
sync -f "$candidate"
mv -fT -- "$candidate" "$app/filesrv"
replaced=true
candidate=
sync -f "$app"
printf '%s  %s\n' "$expected" "$app/filesrv" | sha256sum --check --strict

cd "$app"
if "$fresh"; then
    printf '\n========== [3/4] FIRST INSTALLATION ==========\n'
    printf 'SSH and sudo authentication have already succeeded.\n\n'
    printf 'Create TWO separate passwords:\n'
    printf '  Master password: at least 16 UTF-8 bytes. Protects the encryption key.\n'
    printf '  Administrator password: at least 8 UTF-8 bytes. Used in the web interface.\n'
    printf 'Each new password must be entered twice. Input is hidden.\n'
    printf 'Save the master password securely; it cannot be reset if lost.\n\n'
    if ! ./filesrv init; then
        printf '\n[FAIL] File server initialization failed (not SSH or sudo).\n' >&2
        printf 'Correct the error above before retrying deployment.\n' >&2
        exit 1
    fi
    printf '[ OK ] Storage initialized.\n'
else
    printf '\n========== [3/4] EXISTING INSTALLATION ==========\n'
    printf '[ OK ] Initialization skipped. Existing data preserved.\n'
fi
# Never roll back only the binary after the new process has been launched.
start_attempted=true
sudo -n systemctl start "$service"
pid=$(systemctl show -p MainPID --value "$service")
[[ $pid =~ ^[1-9][0-9]*$ ]] || { echo 'Service has no main process.' >&2; exit 1; }
listening_port() {
    # Inspect the socket after systemd applies the service environment,
    # including PORT=0 and any override of the application's .env.
    local descriptors listeners hex
    descriptors=$(sudo -n ls -l --quoting-style=escape -- "/proc/$pid/fd") || return
    listeners=$(sudo -n cat -- "/proc/$pid/net/tcp") || return
    hex=$(awk '
        NR == FNR {
            if (match($0, / -> socket:\[[0-9]+\]$/)) {
                inode = substr($0, RSTART, RLENGTH)
                gsub(/[^0-9]/, "", inode)
                owned[inode] = 1
            }
            next
        }
        $4 == "0A" && ($10 in owned) && $2 ~ /^(0100007F|00000000):[[:xdigit:]]+$/ {
            split($2, endpoint, ":")
            if (!(endpoint[2] in ports)) {
                ports[endpoint[2]] = 1
                count++
            }
        }
        END {
            if (count != 1) exit 1
            for (port in ports) print port
        }
    ' <(printf '%s\n' "$descriptors") - <<< "$listeners") || return
    [[ $hex =~ ^[[:xdigit:]]{4}$ ]] || return 1
    printf '%d\n' "$((16#$hex))"
}
healthy=false
for ((i=0; i<15; i++)); do
    sleep 1
    systemctl is-active --quiet "$service"
    [[ $(systemctl show -p MainPID --value "$service") == "$pid" ]] || { echo 'Service restarted unexpectedly.' >&2; exit 1; }
    if port=$(listening_port) &&
        curl -fsS --noproxy '*' --max-time 2 "http://127.0.0.1:$port/health" >/dev/null; then
        healthy=true
        break
    fi
done
"$healthy" || { echo 'Could not verify the service listening port and health. Inspect filesrv.service and sudo access to its /proc entries.' >&2; exit 1; }
printf '\n========== [4/4] UNLOCK FILE SERVER ==========\n'
printf '[ OK ] Server started in Locked mode.\n'
printf 'Enter the existing MASTER password created during init.\n'
printf 'Do NOT enter your SSH, sudo or web administrator password.\n\n'
if ! ./filesrv unlock; then
    echo 'Server remains Locked. Retry with ./filesrv unlock on the Raspberry Pi.' >&2
    exit 1
fi
printf '[ OK ] Master password accepted. Storage unlocked.\n'
[[ $(systemctl show -p MainPID --value "$service") == "$pid" ]] || { echo 'Service restarted unexpectedly.' >&2; exit 1; }
[[ $(listening_port) == "$port" ]] || { echo 'Service listening port changed unexpectedly.' >&2; exit 1; }
curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$port/ready" >/dev/null
for ((i=0; i<5; i++)); do
    sleep 1
    systemctl is-active --quiet "$service"
    [[ $(systemctl show -p MainPID --value "$service") == "$pid" ]] || { echo 'Service restarted unexpectedly.' >&2; exit 1; }
done
sudo -n systemctl enable "$service" >/dev/null
success=true
printf '\n============================================================\n'
printf '  RSFS | DEPLOYMENT COMPLETE\n'
printf '============================================================\n\n'
printf '  [ OK ] Binary checksum verified\n'
printf '  [ OK ] filesrv.service running\n'
printf '  [ OK ] Storage unlocked\n'
printf '  [ OK ] HTTP health and readiness checks passed\n'
printf '  [ OK ] Autostart enabled\n\n'
printf '  %-9s %s\n' 'PID:' "$pid" 'Port:' "$port" 'Binary:' "$app/filesrv" 'SHA-256:' "$expected" 'Backup:' "${backup:-No previous binary}"
printf '\n============================================================\n'
printf '  Server is ready to use.\n'
printf '============================================================\n\n'
REMOTE
bash -n "$work/install.sh"

if "$dry_run"; then
    echo 'Dry-run complete. No SSH connection opened.'
    exit 0
fi
read -r -p 'Type DEPLOY to install the production RFS2 binary: ' answer
[[ $answer == DEPLOY ]] || exit 1
for tool in ssh scp; do command -v "$tool" >/dev/null || exit 1; done
printf '\n========== [1/4] SSH AUTHENTICATION ==========\n'
printf 'Connecting to %s. If asked, enter your Linux SSH password.\n' "$host"
printf 'The file server installation has not started yet.\n\n'
if ! ssh -o ControlMaster=yes -o "ControlPath=$socket" -o ControlPersist=no -fN -- "$host"; then
    echo 'SSH authentication or connection failed. No installation was started.' >&2
    exit 1
fi
master=true
printf '[ OK ] SSH connected. Transferring files.\n\n'
options=(-o ControlMaster=no -o "ControlPath=$socket" -o BatchMode=yes)
remote_stage=$(ssh "${options[@]}" -- "$host" 'umask 077; test -d /home/mint/zxc && mktemp -d /home/mint/zxc/filesrv-deploy.XXXXXXXX')
[[ $remote_stage =~ ^/home/mint/zxc/filesrv-deploy\.[a-zA-Z0-9]+$ ]] || exit 1
scp "${options[@]}" -- "$work/filesrv" "$work/install.sh" "$host:$remote_stage/"
ssh "${options[@]}" -tt -- "$host" "bash '$remote_stage/install.sh' '$remote_stage' '$digest'"
