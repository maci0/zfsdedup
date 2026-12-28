#!/usr/bin/env bash
set -euo pipefail

# Automated QEMU/KVM ZFS VM test harness for zfsdedup.
# Boots a disposable Ubuntu 24.04 Noble VM with dedicated virtual disks,
# installs OpenZFS, uploads zfsdedup, and runs tests/vm/guest_test.sh.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORKDIR="$SCRIPT_DIR/.work"
BASE_IMG="${BASE_IMG:-/var/lib/libvirt/images/noble-base.img}"
SSH_PORT="${SSH_PORT:-22422}"
BIN_PATH="$REPO_ROOT/target/release/zfsdedup"

if [[ ! -f "$BASE_IMG" ]]; then
    echo "ERROR: base image not found: $BASE_IMG" >&2
    exit 1
fi
if [[ ! -x "$BIN_PATH" ]]; then
    echo "ERROR: release binary not found: $BIN_PATH (run cargo build --release)" >&2
    exit 1
fi

mkdir -p "$WORKDIR"

OVERLAY="$WORKDIR/noble-overlay.qcow2"
SEED_ISO="$WORKDIR/seed.iso"
USER_DATA="$WORKDIR/user-data"
META_DATA="$WORKDIR/meta-data"
SSH_KEY="$WORKDIR/id_ed25519"
CONSOLE_LOG="$WORKDIR/console.log"
PID_FILE="$WORKDIR/qemu.pid"

cleanup() {
    if [[ -f "$PID_FILE" ]]; then
        local pid
        pid="$(cat "$PID_FILE" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            echo "[host] Stopping VM (pid $pid)..."
            kill "$pid" 2>/dev/null || true
            for _ in $(seq 1 20); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.25
            done
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$PID_FILE"
    fi
}
trap cleanup EXIT

echo "[host] Preparing disposable VM overlay and virtual ZFS disks..."
rm -f "$OVERLAY" "$SEED_ISO" "$CONSOLE_LOG" "$WORKDIR"/disk*.img
qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMG" "$OVERLAY" 20G >/dev/null
qemu-img create -f raw "$WORKDIR/disk1.img" 2G >/dev/null
qemu-img create -f raw "$WORKDIR/disk2.img" 2G >/dev/null
qemu-img create -f raw "$WORKDIR/disk3.img" 2G >/dev/null

if [[ ! -f "$SSH_KEY" ]]; then
    ssh-keygen -t ed25519 -N "" -f "$SSH_KEY" -q
fi
PUB_KEY="$(cat "${SSH_KEY}.pub")"

cat > "$META_DATA" <<EOF
instance-id: zfsdedup-test-vm
local-hostname: zfsdedup-test
EOF

cat > "$USER_DATA" <<EOF
#cloud-config
users:
  - name: ubuntu
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: sudo
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - ${PUB_KEY}
ssh_pwauth: false
package_update: false
EOF

cloud-localds "$SEED_ISO" "$USER_DATA" "$META_DATA"

echo "[host] Booting QEMU/KVM VM on SSH port $SSH_PORT..."
qemu-system-x86_64 \
    -enable-kvm \
    -cpu host \
    -smp 4 \
    -m 4096 \
    -drive file="$OVERLAY",id=os,if=none,format=qcow2 \
    -device virtio-blk-pci,drive=os,bootindex=1 \
    -drive file="$SEED_ISO",id=seed,if=none,format=raw,readonly=on \
    -device virtio-blk-pci,drive=seed,serial=seediso \
    -drive file="$WORKDIR/disk1.img",id=zd1,if=none,format=raw,cache=writeback \
    -device virtio-blk-pci,drive=zd1,serial=zfsdisk1 \
    -drive file="$WORKDIR/disk2.img",id=zd2,if=none,format=raw,cache=writeback \
    -device virtio-blk-pci,drive=zd2,serial=zfsdisk2 \
    -drive file="$WORKDIR/disk3.img",id=zd3,if=none,format=raw,cache=writeback \
    -device virtio-blk-pci,drive=zd3,serial=zfsdisk3 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22 \
    -device virtio-net-pci,netdev=net0 \
    -display none \
    -serial file:"$CONSOLE_LOG" \
    -pidfile "$PID_FILE" \
    -daemonize

SSH_OPTS=(
    -i "$SSH_KEY"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR
    -o ConnectTimeout=5
    -p "$SSH_PORT"
)

echo "[host] Waiting for VM SSH..."
ready=0
for i in $(seq 1 90); do
    if ssh "${SSH_OPTS[@]}" ubuntu@127.0.0.1 "true" 2>/dev/null; then
        ready=1
        echo "[host] VM SSH ready after ~${i}s."
        break
    fi
    sleep 1
done

if [[ "$ready" -ne 1 ]]; then
    echo "ERROR: VM SSH did not become ready. Last 40 lines of console log:" >&2
    tail -n 40 "$CONSOLE_LOG" >&2 || true
    exit 1
fi

echo "[host] Installing OpenZFS inside VM (if not already present)..."
ssh "${SSH_OPTS[@]}" ubuntu@127.0.0.1 bash -s <<'REMOTE_SETUP'
set -euo pipefail
if ! command -v zpool >/dev/null 2>&1; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq zfsutils-linux attr >/dev/null
fi
sudo modprobe zfs
echo "OpenZFS version: $(zfs --version | tr '\n' ' ')"
REMOTE_SETUP

echo "[host] Uploading zfsdedup binary and guest test script..."
# Check if host binary runs directly inside Ubuntu 24.04; if glibc mismatch, build inside VM.
scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$SSH_PORT" \
    "$BIN_PATH" ubuntu@127.0.0.1:/tmp/zfsdedup
scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$SSH_PORT" \
    "$SCRIPT_DIR/guest_test.sh" ubuntu@127.0.0.1:/tmp/guest_test.sh

if ! ssh "${SSH_OPTS[@]}" ubuntu@127.0.0.1 "chmod +x /tmp/zfsdedup && /tmp/zfsdedup --help >/dev/null"; then
    echo "[host] Host binary incompatible with guest glibc; uploading source and building inside VM..."
    tar -C "$REPO_ROOT" -czf "$WORKDIR/src.tar.gz" Cargo.toml src
    scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$SSH_PORT" \
        "$WORKDIR/src.tar.gz" ubuntu@127.0.0.1:/tmp/src.tar.gz
    ssh "${SSH_OPTS[@]}" ubuntu@127.0.0.1 bash -s <<'REMOTE_BUILD'
set -euo pipefail
if ! command -v cargo >/dev/null 2>&1; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cargo rustc >/dev/null
fi
rm -rf /tmp/zfsdedup-build
mkdir -p /tmp/zfsdedup-build
tar -C /tmp/zfsdedup-build -xzf /tmp/src.tar.gz
cd /tmp/zfsdedup-build
cargo build --release
cp target/release/zfsdedup /tmp/zfsdedup
chmod +x /tmp/zfsdedup
REMOTE_BUILD
fi

echo "[host] Running comprehensive ZFS test suite inside VM..."
ssh "${SSH_OPTS[@]}" ubuntu@127.0.0.1 "chmod +x /tmp/guest_test.sh && sudo /tmp/guest_test.sh /tmp/zfsdedup"
echo "[host] All VM tests PASSED!"
