# MagicOS 10 Boot Bring-Up & Troubleshooting Guide (`SM-S711W` / `r11q`)

## Boot Sequence Target
1. **Bootloader / Kernel (`boot`, `init_boot`, `vendor_boot`, `dtbo`):** Stock Samsung Android 16 / working OxygenOS base (`5.10` GKI kernel).
2. **First-Stage Init & Dynamic Partitions:** `init` mounts `super` logical partitions (`system`, `system_ext`, `product`, `vendor`, `odm`). Verify `/vendor` stays 100% Samsung `r11q`.
3. **SELinux Initialization:** Permissive during initial debug bring-up ONLY via kernel cmdline if supported, or resolve every `avc: denied` in `dmesg` before enforcing.
4. **VINTF & `hwservicemanager` / `servicemanager`:** Verify `SurfaceFlinger`, `vendor.qti.hardware.display.composer`, `health`, `power`, `gatekeeper`, `keymint`.
5. **Zygote & `SystemServer`:** Capture `adb logcat -b all` early via `persist.sys.usb.config=adb` / `ro.adb.secure=0` ONLY in local debug test builds (never production).
6. **SurfaceFlinger -> Boot Animation -> SystemUI -> MagicOS Launcher -> Setup Wizard.**

## Common Cross-OEM Boot Failure Signatures
- **`init` cannot mount `system`/`vendor`:** Check `super` partition size limits and `erofs`/`ext4` filesystem support in `vendor_boot` fstab.
- **`vintf` check failed / `SystemServer` reboot:** Run `scripts/validate_vintf.py` before flashing; verify missing AIDL/HIDL HALs or version mismatches.
- **Bootloop at Zygote / `SystemServer` (`NoSuchMethodError` / `UnsatisfiedLinkError`):** Check `scripts/analyze_elf_deps.py` for missing `system_ext` libraries and inspect `logcat` stack trace for HONOR framework hooks calling missing vendor services.
- **Black screen after bootanim (`SurfaceFlinger` / `HWC` crash):** Verify Adreno 730 `vendor/lib64/hw/vulkan.taro.so` and Samsung composer HAL remain untouched, and confirm `horae` / HONOR display extensions are disabled.
