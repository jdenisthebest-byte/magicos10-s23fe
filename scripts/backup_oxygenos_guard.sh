#!/usr/bin/env bash
set -euo pipefail

# OxygenOS Preservation & Pre-Flash Safety Guard for SM-S711W (r11q)
# Default mode is --probe-only (read-only inspection, modifies NOTHING on device).

MODE="${1:---probe-only}"
BACKUP_DIR="${2:-./backups/oxygenos_$(date +%Y%m%d_%H%M%S)}"

if ! command -v adb >/dev/null 2>&1; then
  echo "ERROR: 'adb' is not installed in PATH. Install Android platform-tools first." >&2
  exit 1
fi

case "$MODE" in
  --probe-only)
    echo "[1/4] Checking connected ADB device..."
    adb get-state
    echo "[2/4] Capturing read-only device & bootloader properties..."
    adb shell getprop ro.product.model
    adb shell getprop ro.product.device
    adb shell getprop ro.build.display.id
    adb shell getprop ro.build.version.release
    adb shell getprop ro.build.ab_update
    adb shell getprop ro.boot.slot_suffix
    adb shell getprop ro.boot.flash.locked
    adb shell getprop ro.boot.vbmeta.device_state
    adb shell getprop ro.boot.dynamic_partitions
    echo "[3/4] Checking partition layout (/dev/block/by-name)..."
    adb shell "ls -la /dev/block/by-name 2>/dev/null || ls -la /dev/block/bootdevice/by-name"
    echo "[4/4] Checking super layout (requires root/recovery for lpdump)..."
    adb shell "su -c 'lpdump' 2>/dev/null || lpdump 2>/dev/null || echo 'lpdump unavailable without root/recovery'"
    echo "READ-ONLY PROBE COMPLETE. No partitions were modified."
    ;;

  --backup)
    mkdir -p "$BACKUP_DIR"
    echo "Backing up critical SM-S711W / OxygenOS partitions to: $BACKUP_DIR"
    echo "Requires root or custom recovery (TWRP/OrangeFox) with block read access."
    PART_PARTS=(boot init_boot vendor_boot dtbo vbmeta vbmeta_system super efs sec_efs modem fsg fsc modemst1 modemst2 persist)
    for p in "${PART_PARTS[@]}"; do
      echo "  -> Checking /dev/block/by-name/$p ..."
      if adb shell "su -c 'test -e /dev/block/by-name/$p'" 2>/dev/null; then
        if [ "$p" = "super" ]; then
          echo "     Skipping raw 20GB super dd by default; dumping super metadata header (first 1MB)..."
          adb shell "su -c 'dd if=/dev/block/by-name/super bs=1M count=1 2>/dev/null'" > "$BACKUP_DIR/super_metadata_1mb.bin"
        else
          adb shell "su -c 'dd if=/dev/block/by-name/$p bs=4096 2>/dev/null'" > "$BACKUP_DIR/${p}.img"
          sha256sum "$BACKUP_DIR/${p}.img" >> "$BACKUP_DIR/SHA256SUMS"
        fi
      else
        echo "     Partition $p not found or root unavailable."
      fi
    done
    echo "Backup finished. Verify SHA256SUMS before proceeding."
    ;;

  --authorize-flash)
    echo "SAFETY GATE: Samsung SM-S711W uses a single active dynamic 'super' partition"
    echo "unless custom multiboot repartitioning is explicitly verified."
    echo "Flashing MagicOS into 'super' WILL OVERWRITE OxygenOS unless a verified backup exists."
    SERIAL_ACTUAL="$(adb get-serialno 2>/dev/null || true)"
    if [ -z "$SERIAL_ACTUAL" ]; then
      echo "ERROR: No ADB device connected. Refusing to arm flash." >&2
      exit 1
    fi
    echo "Connected device serial: $SERIAL_ACTUAL"
    read -r -p "Type the exact device serial above to confirm you backed up OxygenOS and authorize flashing: " SERIAL_INPUT
    if [ "$SERIAL_INPUT" != "$SERIAL_ACTUAL" ]; then
      echo "ABORTED: Serial mismatch. Device untouched." >&2
      exit 1
    fi
    echo "Authorization recorded locally only; actual flashing requires verified image checksums."
    ;;

  *)
    echo "Usage: $0 [--probe-only | --backup [dir] | --authorize-flash]" >&2
    exit 1
    ;;
esac
