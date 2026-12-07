#!/usr/bin/env bash
set -euo pipefail

# MagicOS 10 SM-S711W (r11q) ROM Build, Patch & Packaging Orchestrator
# Never touches target modem/bootloader/EFS or live device partitions.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
WORK_DIR="${WORK_DIR:-$ROOT_DIR/work}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/out}"

export PATH="$ROOT_DIR/tools/bin:$ROOT_DIR/refs/mysticgsi/tools/bin/Linux/x86_64:$PATH"

source "$ROOT_DIR/config/device_r11q.env"

mkdir -p "$OUT_DIR"
LOG_FILE="$OUT_DIR/build_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1

VENDOR_ROOT="$WORK_DIR/samsung/rootfs/vendor"
[ -d "$VENDOR_ROOT/vendor/etc/vintf" ] && VENDOR_ROOT="$VENDOR_ROOT/vendor"
ODM_ROOT="$WORK_DIR/samsung/rootfs/odm"
[ -d "$ODM_ROOT/odm" ] && ODM_ROOT="$ODM_ROOT/odm"

echo "=== MagicOS 10 SM-S711W ($DEVICE_CODENAME) Build Preflight ==="
for req in "$WORK_DIR/honor/rootfs/system" "$VENDOR_ROOT"; do
  if [ ! -d "$req" ]; then
    echo "PREFLIGHT BLOCKED: Missing extracted rootfs directory: $req" >&2
    echo "Run scripts/extract_firmware.sh first." >&2
    exit 2
  fi
done

STAGE_SYS="$WORK_DIR/build_system"
echo "[1/6] Staging MagicOS 10 system tree -> $STAGE_SYS ..."
rm -rf "$STAGE_SYS"
mkdir -p "$STAGE_SYS"
cp -a "$WORK_DIR/honor/rootfs/system/." "$STAGE_SYS/"

if [ -d "$STAGE_SYS/system/etc/init" ] && [ -f "$STAGE_SYS/system/build.prop" ]; then
  SYS_PREFIX="$STAGE_SYS/system"
else
  SYS_PREFIX="$STAGE_SYS"
fi

echo "[2/6] Applying 13-module Samsung SM-S711W compatibility overlays..."
mkdir -p "$SYS_PREFIX/etc/init"
cp "$ROOT_DIR/compat_layer/01_boot_compat/init.magicos_r11q.rc" "$SYS_PREFIX/etc/init/"
cp "$ROOT_DIR/compat_layer/03_camera_adapter/camera_compat.rc" "$SYS_PREFIX/etc/init/"

echo "[3/6] Patching build.prop for SM-S711W (r11q / SM8450)..."
python3 "$SCRIPT_DIR/patch_build_prop.py" \
  --input "$SYS_PREFIX/build.prop" \
  --overlay "$ROOT_DIR/compat_layer/01_boot_compat/system_ext_props.prop" \
  --overlay "$ROOT_DIR/compat_layer/03_camera_adapter/camera_props.prop" \
  --overlay "$ROOT_DIR/compat_layer/04_cellular_adapter/ril_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/05_ims_adapter/ims_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/06_wifi_adapter/wifi_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/07_bluetooth_adapter/bt_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/08_display_adapter/display_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/09_audio_adapter/audio_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/11_gpu_adapter/gpu_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/12_sensors_adapter/sensors_compat.prop" \
  --overlay "$ROOT_DIR/compat_layer/13_power_adapter/power_thermal_compat.prop" \
  --output "$SYS_PREFIX/build.prop"

echo "[4/6] Patching services.jar, framework.jar, and Samsung libsec-ril.so..."
if [ -f "$SYS_PREFIX/framework/services.jar" ]; then
  python3 "$SCRIPT_DIR/patch_magicos_services.py" \
    --jar "$SYS_PREFIX/framework/services.jar" \
    --work-dir "$WORK_DIR/smali_build" \
    --out-jar "$SYS_PREFIX/framework/services.jar"
fi
if [ -f "$SYS_PREFIX/framework/framework.jar" ]; then
  python3 "$SCRIPT_DIR/patch_magicos_services.py" \
    --jar "$SYS_PREFIX/framework/framework.jar" \
    --work-dir "$WORK_DIR/smali_build" \
    --out-jar "$SYS_PREFIX/framework/framework.jar"
fi
if [ -f "$VENDOR_ROOT/lib64/libsec-ril.so" ]; then
  python3 "$SCRIPT_DIR/patch_sec_ril.py" \
    "$VENDOR_ROOT/lib64/libsec-ril.so" \
    --out "$OUT_DIR/libsec-ril.patched.so"
fi

echo "[5/6] Patching VINTF matrices & running VINTF/SELinux validations..."
V_MANIFESTS=()
for vm in "$VENDOR_ROOT/etc/vintf/manifest_taro.xml" "$VENDOR_ROOT/etc/vintf/manifest.xml" "$VENDOR_ROOT"/etc/vintf/manifest/*.xml; do
  [ -f "$vm" ] && V_MANIFESTS+=(--vendor-manifest "$vm")
done

if [ "${#V_MANIFESTS[@]}" -gt 0 ]; then
  for cm in "$SYS_PREFIX"/etc/vintf/compatibility_matrix*.xml; do
    [ -f "$cm" ] || continue
    python3 "$SCRIPT_DIR/patch_vintf_matrix.py" --matrix "$cm" --out "$cm" "${V_MANIFESTS[@]}" >/dev/null
  done
  for cm_name in compatibility_matrix.device.xml compatibility_matrix.honor.xml compatibility_matrix.6.xml; do
    if [ -f "$SYS_PREFIX/etc/vintf/$cm_name" ]; then
      echo "  Validating $cm_name ..."
      python3 "$SCRIPT_DIR/validate_vintf.py" "${V_MANIFESTS[@]}" --framework-matrix "$SYS_PREFIX/etc/vintf/$cm_name"
    fi
  done
fi

python3 "$SCRIPT_DIR/validate_selinux.py" --kind file_contexts \
  --system "$SYS_PREFIX/etc/selinux/plat_file_contexts" \
  --vendor "$VENDOR_ROOT/etc/selinux/vendor_file_contexts"
python3 "$SCRIPT_DIR/validate_selinux.py" --kind property_contexts \
  --system "$SYS_PREFIX/etc/selinux/plat_property_contexts" \
  --vendor "$VENDOR_ROOT/etc/selinux/vendor_property_contexts"
python3 "$SCRIPT_DIR/validate_selinux.py" --kind service_contexts \
  --system "$SYS_PREFIX/etc/selinux/plat_service_contexts" \
  --vendor "$VENDOR_ROOT/etc/selinux/vendor_service_contexts"

echo "[6/6] Building Android-labeled EROFS system test image (unverified on physical device)..."
OUT_IMG="$OUT_DIR/magicos10_s23fe_system_test.img"
python3 "$SCRIPT_DIR/pack_system_erofs.py" "$STAGE_SYS" "$OUT_IMG" --work-dir "$WORK_DIR/erofs_meta"
sha256sum "$OUT_IMG" "$OUT_DIR/libsec-ril.patched.so" > "$OUT_DIR/SHA256SUMS"

IMG_BYTES="$(stat -c '%s' "$OUT_IMG")"
MAX_SUPER_SYS_BYTES=9992474624
echo "Built $OUT_IMG: $IMG_BYTES bytes (SM-S711W super budget after vendor/odm/vendor_dlkm: $MAX_SUPER_SYS_BYTES bytes)"
if [ "$IMG_BYTES" -gt "$MAX_SUPER_SYS_BYTES" ]; then
  echo "WARNING: Image exceeds stock SM-S711W super budget; debloat/trimming required before flashing super." >&2
else
  echo "SIZE CHECK PASSED: Fits inside SM-S711W qti_dynamic_partitions super budget."
fi

echo "Build pipeline finished. Output: $OUT_DIR (NOT tested on real SM-S711W yet)"
