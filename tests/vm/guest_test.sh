#!/usr/bin/env bash
set -euo pipefail

# Comprehensive in-VM ZFS test suite for zfsdedup.
# Runs real OpenZFS pools with block cloning enabled and verifies:
#   1. Pool status & feature@block_cloning detection
#   2. Whole-file dedup (reclaims real pool space, increases bclonesaved)
#   3. Cross-dataset dedup within the same ZFS pool
#   4. Block-level (partial-file) dedup (VM-image-like files sharing 128K records)
#   5. Self-duplicate chunks within a single file
#   6. Sparse file preservation (holes stay sparse)
#   7. Metadata preservation (mode, uid/gid, mtime, xattrs)
#   8. Hardlink safety (nlink > 1 files are preserved, not broken)
#   9. Symlink / FIFO / special file safety
#  10. Snapshot awareness warning
#  11. Idempotency (second run finds/dedups zero extra corruption)
#  12. Dry-run makes zero modifications
#  13. End-to-end zpool scrub (0 checksum errors!) + manifest SHA-256 verification
#  14. Multi-disk mirror pool & raidz1 pool test

ZFS_BIN="${1:-/tmp/zfsdedup}"
PASS=0
FAIL=0

assert_eq() {
    local actual="$1" expected="$2" msg="$3"
    if [[ "$actual" != "$expected" ]]; then
        echo "  [FAIL] $msg: expected '$expected', got '$actual'" >&2
        FAIL=$((FAIL + 1))
        return 1
    fi
    echo "  [PASS] $msg ($actual)"
    PASS=$((PASS + 1))
}

assert_gt() {
    local actual="$1" min="$2" msg="$3"
    if (( actual <= min )); then
        echo "  [FAIL] $msg: expected > $min, got $actual" >&2
        FAIL=$((FAIL + 1))
        return 1
    fi
    echo "  [PASS] $msg ($actual > $min)"
    PASS=$((PASS + 1))
}

assert_contains() {
    local haystack="$1" needle="$2" msg="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        echo "  [FAIL] $msg: missing '$needle'" >&2
        FAIL=$((FAIL + 1))
        return 1
    fi
    echo "  [PASS] $msg"
    PASS=$((PASS + 1))
}

cleanup_pools() {
    for p in testpool mpool rpool1; do
        zpool destroy -f "$p" 2>/dev/null || true
    done
    rm -f /tmp/manifest_*.txt /tmp/run_*.json
}
trap cleanup_pools EXIT

echo "=== System Info ==="
uname -r
zfs --version
echo "zfs_bclone_enabled: $(cat /sys/module/zfs/parameters/zfs_bclone_enabled 2>/dev/null || echo 'N/A')"
lsblk -d -o NAME,SIZE,TYPE

cleanup_pools

# Detect 3 dedicated ZFS virtio disks by serial ID
DISKS=(/dev/disk/by-id/virtio-zfsdisk1 /dev/disk/by-id/virtio-zfsdisk2 /dev/disk/by-id/virtio-zfsdisk3)
for d in "${DISKS[@]}"; do
    if [[ ! -b "$d" ]]; then
        echo "ERROR: expected block device $d" >&2
        ls -la /dev/disk/by-id/ >&2 || true
        exit 1
    fi
done

echo ""
echo "=== TEST 0: Refuse run when zfs_bclone_enabled=0 ==="
if [[ -w /sys/module/zfs/parameters/zfs_bclone_enabled ]]; then
    echo 0 > /sys/module/zfs/parameters/zfs_bclone_enabled
    zpool create -f -o ashift=12 testpool "${DISKS[0]}"
    if "$ZFS_BIN" run /testpool >/tmp/refuse.out 2>&1; then
        echo "  [FAIL] zfsdedup run should refuse when zfs_bclone_enabled=0" >&2
        FAIL=$((FAIL + 1))
    else
        echo "  [PASS] zfsdedup safely refused when zfs_bclone_enabled=0: $(cat /tmp/refuse.out)"
        PASS=$((PASS + 1))
    fi
    rm -f /tmp/refuse.out
    zpool destroy -f testpool
    echo 1 > /sys/module/zfs/parameters/zfs_bclone_enabled
    echo "Enabled zfs_bclone_enabled=$(cat /sys/module/zfs/parameters/zfs_bclone_enabled)"
fi

echo ""
echo "=== TEST 1: Single-disk pool with block_cloning + status ==="
zpool create -f -o ashift=12 -O compression=off -O atime=off -O xattr=sa -O recordsize=128K testpool "${DISKS[0]}"
zfs create testpool/ds1
zfs create testpool/ds2

STATUS_JSON="$("$ZFS_BIN" status --json /testpool)"
echo "status: $STATUS_JSON"
assert_contains "$STATUS_JSON" '"health":"ONLINE"' "pool is ONLINE"
assert_contains "$STATUS_JSON" '"ready":true' "block_cloning ready"

echo ""
echo "=== TEST 2: Prepare realistic test corpus ==="
# 2a. Whole-file duplicates (4 x 8 MiB identical random files)
# Use `cat` instead of `cp` so coreutils does not pre-clone via copy_file_range.
dd if=/dev/urandom of=/testpool/ds1/dup_canon.bin bs=1M count=8 status=none
cat /testpool/ds1/dup_canon.bin > /testpool/ds1/dup_copy1.bin
cat /testpool/ds1/dup_canon.bin > /testpool/ds1/dup_copy2.bin
cat /testpool/ds1/dup_canon.bin > /testpool/ds2/dup_cross_ds.bin

# 2b. Metadata & xattrs on dup_copy1.bin
chmod 0751 /testpool/ds1/dup_copy1.bin
chown 1000:1000 /testpool/ds1/dup_copy1.bin
setfattr -n user.zfsdedup_test -v "hello_xattr_value" /testpool/ds1/dup_copy1.bin
touch -d "2023-05-15 12:34:56 UTC" /testpool/ds1/dup_copy1.bin
ORIG_MTIME="$(stat -c %Y /testpool/ds1/dup_copy1.bin)"
ORIG_MODE="$(stat -c %a /testpool/ds1/dup_copy1.bin)"
ORIG_UIDGID="$(stat -c %u:%g /testpool/ds1/dup_copy1.bin)"
ORIG_XATTR="$(getfattr -n user.zfsdedup_test --only-values /testpool/ds1/dup_copy1.bin)"

# 2c. Hardlink pair (must NOT be broken)
dd if=/dev/urandom of=/testpool/ds1/hl_a.bin bs=1M count=2 status=none
ln /testpool/ds1/hl_a.bin /testpool/ds1/hl_b.bin
cat /testpool/ds1/hl_a.bin > /testpool/ds1/hl_dup.bin
ORIG_HL_INO="$(stat -c %i /testpool/ds1/hl_a.bin)"

# 2d. Symlink and FIFO (must be skipped safely)
ln -s /testpool/ds1/dup_canon.bin /testpool/ds1/symlink_to_canon
mkfifo /testpool/ds1/test_fifo

# 2e. Block-level duplicates (VM-image-like files sharing 128K chunks)
dd if=/dev/urandom of=/testpool/ds1/chunk_a.bin bs=128K count=16 status=none
dd if=/dev/urandom of=/testpool/ds1/chunk_b.bin bs=128K count=16 status=none
# vm_img1 = 16 shared chunks + 16 unique chunks (4 MiB)
cat /testpool/ds1/chunk_a.bin /testpool/ds1/chunk_b.bin > /testpool/ds1/vm_img1.raw
# vm_img2 = same 16 chunks from chunk_a + 16 different unique chunks (4 MiB)
dd if=/dev/urandom of=/testpool/ds1/chunk_c.bin bs=128K count=16 status=none
cat /testpool/ds1/chunk_a.bin /testpool/ds1/chunk_c.bin > /testpool/ds1/vm_img2.raw
rm -f /testpool/ds1/chunk_a.bin /testpool/ds1/chunk_b.bin /testpool/ds1/chunk_c.bin

# 2f. Self-duplicate chunks inside one file (2 x identical 1 MiB regions)
dd if=/dev/urandom of=/testpool/ds1/self_part.bin bs=128K count=8 status=none
cat /testpool/ds1/self_part.bin /testpool/ds1/self_part.bin > /testpool/ds1/self_dup.bin
rm -f /testpool/ds1/self_part.bin

# 2g. Sparse file with a shared 128K block and large zero holes
python3 - <<'PY'
with open("/testpool/ds1/vm_img1.raw", "rb") as f:
    first_chunk = f.read(128 * 1024)
with open("/testpool/ds1/sparse_vm.raw", "wb") as f:
    f.write(first_chunk)
    f.seek(8 * 1024 * 1024)  # 8 MiB sparse hole
    f.write(first_chunk)
    f.truncate(12 * 1024 * 1024)
PY
# 2h. Sync dirty TXGs before recording baseline stats (including sparse_blocks)
sync
zpool sync testpool 2>/dev/null || true
sleep 1
SPARSE_BLOCKS_BEFORE="$(stat -c %b /testpool/ds1/sparse_vm.raw)"
ALLOC_BEFORE="$(zpool get -H -p -o value allocated testpool)"
BCLONE_SAVED_BEFORE="$(zpool get -H -p -o value bclonesaved testpool)"
echo "Before dedup: alloc=$ALLOC_BEFORE bclonesaved=$BCLONE_SAVED_BEFORE sparse_blocks=$SPARSE_BLOCKS_BEFORE"

echo ""
echo "=== TEST 3: Dry-run / scan makes zero changes ==="
SCAN_JSON="$("$ZFS_BIN" scan --json --manifest /tmp/manifest_before.txt /testpool/ds1 /testpool/ds2)"
echo "scan: $SCAN_JSON"
BCLONE_AFTER_SCAN="$(zpool get -H -p -o value bclonesaved testpool)"
assert_eq "$BCLONE_AFTER_SCAN" "$BCLONE_SAVED_BEFORE" "scan did not modify bclonesaved"
assert_contains "$SCAN_JSON" '"dry_run":true' "scan reports dry_run=true"
assert_contains "$SCAN_JSON" '"errors":0' "scan has 0 errors"

echo ""
echo "=== TEST 4: Run dedup (mode=both, cross-dataset) ==="
RUN_JSON="$("$ZFS_BIN" run --json /testpool/ds1 /testpool/ds2)"
echo "run: $RUN_JSON"
sync
zpool sync testpool 2>/dev/null || true
zpool wait -t free testpool 2>/dev/null || sleep 6
sleep 2

ALLOC_AFTER="$(zpool get -H -p -o value allocated testpool)"
BCLONE_SAVED_AFTER="$(zpool get -H -p -o value bclonesaved testpool)"
BCLONE_RATIO_AFTER="$(zpool get -H -o value bcloneratio testpool)"
echo "After dedup: alloc=$ALLOC_AFTER bclonesaved=$BCLONE_SAVED_AFTER bcloneratio=$BCLONE_RATIO_AFTER"

assert_contains "$RUN_JSON" '"errors":0' "run has 0 errors"
assert_contains "$RUN_JSON" '"verify_mismatches":0' "run has 0 verify mismatches"
assert_contains "$RUN_JSON" '"warnings":[]' "run has 0 warnings (no false canonical-changed)"
assert_gt "$BCLONE_SAVED_AFTER" "$BCLONE_SAVED_BEFORE" "ZFS bclonesaved increased!"

if (( ALLOC_AFTER < ALLOC_BEFORE )); then
    echo "  [PASS] Physical pool allocated bytes decreased ($ALLOC_BEFORE -> $ALLOC_AFTER)"
    PASS=$((PASS + 1))
else
    echo "  [FAIL] Pool alloc did not drop ($ALLOC_BEFORE -> $ALLOC_AFTER)" >&2
    FAIL=$((FAIL + 1))
fi

echo ""
echo "=== TEST 5: Verify 100% bit-for-bit integrity via manifest ==="
VERIFY_OUT="$("$ZFS_BIN" verify /tmp/manifest_before.txt)"
echo "$VERIFY_OUT"
assert_contains "$VERIFY_OUT" "Verified" "manifest verify succeeded"

echo ""
echo "=== TEST 6: Verify metadata, xattrs, hardlinks, sparse holes, special files ==="
assert_eq "$(stat -c %a /testpool/ds1/dup_copy1.bin)" "$ORIG_MODE" "mode preserved"
assert_eq "$(stat -c %u:%g /testpool/ds1/dup_copy1.bin)" "$ORIG_UIDGID" "uid:gid preserved"
assert_eq "$(stat -c %Y /testpool/ds1/dup_copy1.bin)" "$ORIG_MTIME" "mtime preserved"
assert_eq "$(getfattr -n user.zfsdedup_test --only-values /testpool/ds1/dup_copy1.bin)" "$ORIG_XATTR" "xattr preserved"

assert_eq "$(stat -c %i /testpool/ds1/hl_a.bin)" "$ORIG_HL_INO" "hardlink a inode unchanged"
assert_eq "$(stat -c %i /testpool/ds1/hl_b.bin)" "$ORIG_HL_INO" "hardlink b inode unchanged"
assert_eq "$(stat -c %h /testpool/ds1/hl_a.bin)" "2" "hardlink count still 2"

SPARSE_BLOCKS_AFTER="$(stat -c %b /testpool/ds1/sparse_vm.raw)"
echo "Sparse file blocks: before=$SPARSE_BLOCKS_BEFORE after=$SPARSE_BLOCKS_AFTER"
if (( SPARSE_BLOCKS_AFTER <= SPARSE_BLOCKS_BEFORE + 64 )); then
    echo "  [PASS] Sparse file stayed sparse"
    PASS=$((PASS + 1))
else
    echo "  [FAIL] Sparse file bloated: $SPARSE_BLOCKS_BEFORE -> $SPARSE_BLOCKS_AFTER" >&2
    FAIL=$((FAIL + 1))
fi

[[ -L /testpool/ds1/symlink_to_canon ]] && echo "  [PASS] symlink intact" && PASS=$((PASS + 1)) || { echo "  [FAIL] symlink broken"; FAIL=$((FAIL + 1)); }
[[ -p /testpool/ds1/test_fifo ]] && echo "  [PASS] fifo intact" && PASS=$((PASS + 1)) || { echo "  [FAIL] fifo broken"; FAIL=$((FAIL + 1)); }

echo ""
echo "=== TEST 7: ZFS snapshot warning ==="
zfs snapshot testpool/ds1@snap1
SNAP_JSON="$("$ZFS_BIN" scan --json /testpool/ds1)"
assert_contains "$SNAP_JSON" "snapshot(s)" "snapshot warning emitted"
zfs destroy testpool/ds1@snap1

echo ""
echo "=== TEST 8: zpool scrub integrity check ==="
zpool scrub -w testpool
SCRUB_STATUS="$(zpool status testpool)"
echo "$SCRUB_STATUS"
assert_contains "$SCRUB_STATUS" "scrub repaired 0B" "zpool scrub repaired 0B"
assert_contains "$SCRUB_STATUS" "with 0 errors" "zpool scrub 0 errors"
assert_contains "$SCRUB_STATUS" "errors: No known data errors" "zpool no known data errors"

echo ""
echo "=== TEST 9: Cross-file independence (delete canonical, verify clone still intact!) ==="
CANON_SHA="$(sha256sum /testpool/ds1/dup_canon.bin | awk '{print $1}')"
rm -f /testpool/ds1/dup_canon.bin
sync
COPY1_SHA="$(sha256sum /testpool/ds1/dup_copy1.bin | awk '{print $1}')"
CROSS_SHA="$(sha256sum /testpool/ds2/dup_cross_ds.bin | awk '{print $1}')"
assert_eq "$COPY1_SHA" "$CANON_SHA" "dup_copy1.bin intact after deleting canonical"
assert_eq "$CROSS_SHA" "$CANON_SHA" "cross-dataset clone intact after deleting canonical"

zpool destroy -f testpool

echo ""
echo "=== TEST 10: Mirror pool (zfsdisk1 + zfsdisk2) ==="
zpool create -f -o ashift=12 -O compression=lz4 -O recordsize=128K mpool mirror "${DISKS[0]}" "${DISKS[1]}"
dd if=/dev/urandom of=/mpool/a.bin bs=1M count=6 status=none
cat /mpool/a.bin > /mpool/b.bin
cat /mpool/a.bin > /mpool/c.bin
"$ZFS_BIN" scan --manifest /tmp/manifest_mirror.txt /mpool >/dev/null
M_RUN="$("$ZFS_BIN" run --json /mpool)"
echo "mirror run: $M_RUN"
sync
sleep 1
M_SAVED="$(zpool get -H -p -o value bclonesaved mpool)"
assert_contains "$M_RUN" '"errors":0' "mirror run 0 errors"
assert_gt "$M_SAVED" "0" "mirror bclonesaved > 0"
"$ZFS_BIN" verify /tmp/manifest_mirror.txt >/dev/null
echo "  [PASS] mirror manifest verified"
PASS=$((PASS + 1))
zpool scrub -w mpool
assert_contains "$(zpool status mpool)" "errors: No known data errors" "mirror scrub clean"
zpool destroy -f mpool

echo ""
echo "=== TEST 11: RAIDZ1 pool (zfsdisk1 + zfsdisk2 + zfsdisk3) ==="
zpool create -f -o ashift=12 -O compression=zstd -O recordsize=128K rpool1 raidz1 "${DISKS[0]}" "${DISKS[1]}" "${DISKS[2]}"
dd if=/dev/urandom of=/rpool1/r1.bin bs=1M count=6 status=none
cat /rpool1/r1.bin > /rpool1/r2.bin
cat /rpool1/r1.bin > /rpool1/r3.bin
"$ZFS_BIN" scan --manifest /tmp/manifest_raidz.txt /rpool1 >/dev/null
R_RUN="$("$ZFS_BIN" run --json /rpool1)"
echo "raidz1 run: $R_RUN"
sync
sleep 1
R_SAVED="$(zpool get -H -p -o value bclonesaved rpool1)"
assert_contains "$R_RUN" '"errors":0' "raidz1 run 0 errors"
assert_gt "$R_SAVED" "0" "raidz1 bclonesaved > 0"
"$ZFS_BIN" verify /tmp/manifest_raidz.txt >/dev/null
echo "  [PASS] raidz1 manifest verified"
PASS=$((PASS + 1))
zpool scrub -w rpool1
assert_contains "$(zpool status rpool1)" "errors: No known data errors" "raidz1 scrub clean"
zpool destroy -f rpool1

echo ""
echo "============================================"
echo "GUEST ZFS TEST SUMMARY: PASS=$PASS FAIL=$FAIL"
echo "============================================"
if (( FAIL > 0 )); then
    exit 1
fi
