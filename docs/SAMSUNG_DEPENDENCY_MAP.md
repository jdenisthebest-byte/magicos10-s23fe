# Samsung SM-S711W (`r11q`) Stock Dependency Map

## Verified Stock Package (`S711WVLS8FZJ5` — Canada `XAC`)
- **Retrieved from Samsung Smart FUS:** `SM-S711W_5_20261012204240_ftchhpg0lo_fac.zip.enc4` (`10,809,662,592` bytes, decrypted cleanly to 5-tar Odin archive)
- **AP Package:** `AP_S711WVLS8FZJ5_S711WVLS8FZJ5_MQB115817359_REV00_user_low_ship_MULTI_CERT_meta_OS16.tar.md5` (`11,850,547,323` bytes)
- **Boot / Kernel Layout (`common_binary.py bootinfo`):**
  - `boot.img`: header v4, `os_version=12.0.0` (GKI `5.10`), `patch_level=2026-10`, `kernel_size=41,878,016` B, `ramdisk_size=2,093,204` B
  - `vendor_boot.img`: header v4, `ramdisk_size=21,450,118` B (`firmware_class.path=/vendor/firmware_mnt/image`, `bootconfig`)
  - **No `init_boot.img` partition** (unlike Android 13-launch devices, `r11q` uses `boot` + `vendor_boot` + `dtbo` + `recovery`)
- **Dynamic Partition Layout (`lpdump.json`):**
  - **Non-A/B single-slot `super`** (`super_device_size = 11,800,674,304` bytes / `10.99 GiB`; `qti_dynamic_partitions` max = `11,796,480,000` bytes)
  - `system`: `6,889,824,256` B | `product`: `1,405,186,048` B | `system_ext`: `153,427,968` B
  - `vendor`: `1,771,302,912` B | `vendor_dlkm`: `31,887,360` B | `odm`: `815,104` B (all EROFS with `LZ4_0PADDING`)
  - **Budget remaining in `super` when keeping Samsung `vendor` + `odm` + `vendor_dlkm`:** `9,992,474,624` bytes (`9.306 GiB`)
- **Vendor Properties (`vendor/build.prop`):**
  - `ro.product.vendor.model=SM-S711W`, `ro.product.vendor.device=r11q`, `ro.product.vendor.brand=samsung`, `ro.product.vendor.name=r11qcs`
  - `ro.board.platform=taro`, `ro.soc.manufacturer=QTI`, `ro.vndk.version=31`, `ro.hardware.vulkan=adreno`, `ro.hardware.egl=adreno`
  - SELinux mapping: `plat_sepolicy_vers.txt = 31.0`, VINTF target-level = `6` (`manifest_taro.xml`)

## Verified Hardware HALs Retained on Samsung `/vendor`

| Subsystem | Observed `/vendor/bin/hw` & VINTF Interfaces | Porting Finding |
|---|---|---|
| **Camera (High Priority)** | `vendor.samsung.hardware.camera.provider@4.0-service_64` (`ISehCameraProvider` + `ICameraProvider@2.4/2.5/2.6 legacy/0`), `camera.qcom.so`, `camera.unihal.default.so` | Keep `/vendor` camera stack intact; patch MagicOS `SurfaceUtils` (2->4 highspeed outputs). Device runtime testing still required. |
| **Cellular / RIL** | `rild`, `vendor.samsung.hardware.radio` + `sehradio` + `android.hardware.radio@1.6::IRadio/slot{1,2}`, `libsec-ril.so` (`sha256: dd326af6...`) | `patch_sec_ril.py` matched `hits_x20` at offset `2845452` (`0x2b6b0c`) for inbound SMS queue bypass. Keep `CP` modem & `efs` untouched. |
| **Display & GPU** | `vendor.qti.hardware.display.composer-service`, `allocator-service`, `vendor.display.color@1.0-service`, `vulkan.adreno.so` | Keep `/vendor` EGL/Vulkan/QTI composer untouched. |
| **Audio** | `android.hardware.audio.service`, `secaudiohalaidl`, `audio.primary.taro.so`, `audio.sec_primary.default.so`, `AGMIPC@1.0-service` | `vendor/etc/audio_policy_configuration.xml` already defines `<item>Earpiece</item>`. |
| **Fingerprint & Face** | `vendor.samsung.hardware.biometrics.fingerprint@3.0-service` (`IBiometricsFingerprint@2.1` + `ISehBiometricsFingerprint@3.0`), `face-service` | HIDL 2.1 fingerprint (not AIDL); handled via `fingerprint_aidl_probe` in `services.jar`. |
| **WiFi / BT / NFC / GNSS** | `android.hardware.wifi@1.0-service`, `vendor.samsung.hardware.wifi@2.0-service`, `bluetooth@1.0-service-qti`, `nxp.android.hardware.nfc@1.2-service`, `gnss-aidl-service-qti` | All declared in VINTF and retained on `/vendor`. |
| **Power / Thermal / Sensors / Health** | `android.hardware.power.samsung-service` (AIDL v1), `thermal@1.0-service`, `sensors@2.1-service.multihal`, `health@2.1-service-samsung` | Keep Samsung `/vendor` daemons; disable HONOR `horae`. |
