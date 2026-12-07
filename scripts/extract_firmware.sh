#!/usr/bin/env bash
set -euo pipefail

# Firmware extraction pipeline for SM-S711W (Samsung Odin 5-tar) and HONOR MagicOS 10

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
WORK_DIR="${WORK_DIR:-$ROOT_DIR/work}"

SAMSUNG_DIR="${1:-$ROOT_DIR/firmware/samsung}"
HONOR_DIR="${2:-$ROOT_DIR/firmware/honor}"

LZ4_BIN="${LZ4_BIN:-$(command -v lz4 || echo "$ROOT_DIR/tools/bin/lz4")}"
EROFS_EXTRACT="${EROFS_EXTRACT:-$ROOT_DIR/refs/mysticgsi/tools/bin/Linux/x86_64/extract.erofs}"

unpack_fs_image() {
  local img="$1"
  local out_dir="$2"
  local magic_hex
  magic_hex="$(python3 -c "import sys; f=open(sys.argv[1],'rb'); f.seek(1024); print(f.read(4).hex())" "$img" 2>/dev/null || true)"
  rm -rf "$out_dir"
  mkdir -p "$out_dir"
  if [ "$magic_hex" = "e2e1f5e0" ] && [ -x "$EROFS_EXTRACT" ]; then
    echo "  -> Unpacking EROFS $img -> $out_dir"
    "$EROFS_EXTRACT" -i "$img" -o "$out_dir" -x >/dev/null
  else
    echo "  -> Unpacking EXT4/archive $img -> $out_dir via 7z"
    7z x -y -o"$out_dir" "$img" >/dev/null
  fi
}

echo "[1/2] Extracting Samsung SM-S711W firmware from $SAMSUNG_DIR ..."
mkdir -p "$WORK_DIR/samsung/raw" "$WORK_DIR/samsung/partitions" "$WORK_DIR/samsung/rootfs"
SAM_ZIP="$(find "$SAMSUNG_DIR" -maxdepth 2 -name '*.zip' 2>/dev/null | head -n1 || true)"
if [ -n "$SAM_ZIP" ]; then
  echo "  -> Extracting AP_*.tar.md5 from $(basename "$SAM_ZIP") ..."
  AP_ENTRY="$(unzip -Z1 "$SAM_ZIP" | grep -E '^AP_.*\.tar(\.md5)?$' | head -n1 || true)"
  [ -n "$AP_ENTRY" ] || { echo "ERROR: AP tar not found in $SAM_ZIP" >&2; exit 1; }
  unzip -o -j "$SAM_ZIP" "$AP_ENTRY" -d "$WORK_DIR/samsung/raw" >/dev/null
fi

AP_TAR="$(find "$WORK_DIR/samsung/raw" "$SAMSUNG_DIR" -maxdepth 2 -name 'AP_*.tar*' 2>/dev/null | head -n1 || true)"
if [ -z "$AP_TAR" ]; then
  echo "MISSING: Samsung AP_*.tar.md5 not found." >&2
  exit 2
fi

echo "  -> Extracting super, boot, init_boot, vendor_boot, dtbo from $(basename "$AP_TAR") ..."
tar -tf "$AP_TAR" | grep -E '^(super|boot|init_boot|vendor_boot|dtbo)\.img(\.lz4)?$' | xargs -r tar -xf "$AP_TAR" -C "$WORK_DIR/samsung/raw"
rm -f "$WORK_DIR/samsung/raw"/AP_*.tar*

for lz4file in "$WORK_DIR"/samsung/raw/*.lz4; do
  [ -e "$lz4file" ] || continue
  out="${lz4file%.lz4}"
  echo "  -> Decompressing $(basename "$lz4file") ..."
  "$LZ4_BIN" -d -f "$lz4file" "$out"
  rm -f "$lz4file"
done

if [ -f "$WORK_DIR/samsung/raw/super.img" ]; then
  if python3 -c "import sys; sys.path.insert(0, '$SCRIPT_DIR'); import common_binary as cb; sys.exit(0 if cb.is_sparse_image(__import__('pathlib').Path('$WORK_DIR/samsung/raw/super.img')) else 1)"; then
    echo "  -> Converting sparse super.img -> super.raw.img ..."
    python3 "$SCRIPT_DIR/common_binary.py" simg2img "$WORK_DIR/samsung/raw/super.img" "$WORK_DIR/samsung/raw/super.raw.img"
    rm -f "$WORK_DIR/samsung/raw/super.img"
  else
    mv "$WORK_DIR/samsung/raw/super.img" "$WORK_DIR/samsung/raw/super.raw.img"
  fi
  echo "  -> Unpacking vendor, odm, vendor_dlkm from super.raw.img ..."
  python3 "$SCRIPT_DIR/common_binary.py" lpunpack "$WORK_DIR/samsung/raw/super.raw.img" "$WORK_DIR/samsung/partitions" --only vendor odm vendor_dlkm
  rm -f "$WORK_DIR/samsung/raw/super.raw.img"
fi

for p in vendor odm vendor_dlkm; do
  if [ -f "$WORK_DIR/samsung/partitions/${p}.img" ]; then
    unpack_fs_image "$WORK_DIR/samsung/partitions/${p}.img" "$WORK_DIR/samsung/rootfs/$p"
  fi
done

echo "[2/2] Extracting HONOR MagicOS 10 firmware from $HONOR_DIR ..."
mkdir -p "$WORK_DIR/honor/raw" "$WORK_DIR/honor/partitions" "$WORK_DIR/honor/rootfs"
HONOR_ZIP="$(find "$HONOR_DIR" -maxdepth 2 -name '*.zip' 2>/dev/null | head -n1 || true)"
if [ -z "$HONOR_ZIP" ]; then
  echo "MISSING: HONOR MagicOS 10 zip not found in $HONOR_DIR" >&2
  exit 2
fi

unzip -o "$HONOR_ZIP" -d "$WORK_DIR/honor/raw" >/dev/null
if [ -f "$WORK_DIR/honor/raw/payload.bin" ]; then
  python3 "$SCRIPT_DIR/common_binary.py" payload "$WORK_DIR/honor/raw/payload.bin" --extract "$WORK_DIR/honor/partitions" --only system system_ext product
  rm -f "$WORK_DIR/honor/raw/payload.bin"
elif [ -f "$WORK_DIR/honor/raw/UPDATE.APP" ]; then
  python3 "$SCRIPT_DIR/common_binary.py" updateapp "$WORK_DIR/honor/raw/UPDATE.APP" --extract "$WORK_DIR/honor/partitions" --only SYSTEM SYSTEM_EXT PRODUCT SUPER
  rm -f "$WORK_DIR/honor/raw/UPDATE.APP"
else
  # Handle compressed/direct system images (e.g. .img, .img.xz, .img.gz)
  for xz_img in "$WORK_DIR"/honor/raw/*.img.xz; do
    [ -e "$xz_img" ] || continue
    xz -d -f "$xz_img"
  done
  for img in "$WORK_DIR"/honor/raw/*.img; do
    [ -e "$img" ] || continue
    mv "$img" "$WORK_DIR/honor/partitions/"
  done
fi

for p in system system_ext product; do
  p_img="$WORK_DIR/honor/partitions/${p}.img"
  [ -f "$p_img" ] || continue
  if python3 -c "import sys; sys.path.insert(0, '$SCRIPT_DIR'); import common_binary as cb; sys.exit(0 if cb.is_sparse_image(__import__('pathlib').Path('$p_img')) else 1)"; then
    python3 "$SCRIPT_DIR/common_binary.py" simg2img "$p_img" "${p_img}.raw"
    mv "${p_img}.raw" "$p_img"
  fi
  unpack_fs_image "$p_img" "$WORK_DIR/honor/rootfs/$p"
done

echo "Extraction complete into $WORK_DIR"
