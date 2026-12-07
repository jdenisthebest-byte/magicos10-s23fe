# HONOR MagicOS 10 (Android 16) Donor Analysis

## Extracted & Verified Donor Build
- **Model / Source Package:** `BKQ-AN00` (HONOR Magic8, Qualcomm Snapdragon, `Magicos-BKQ-AN00-16-eng.root-AB-20260125-MysticGSI.zip`, `6,608,074,261` bytes)
- **Android Base:** Android 16 (`ro.build.version.sdk=36`, `BP2A.250605.031.A2`, `Baklava`)
- **MagicOS Version:** `MagicOS_10.0.0` (`ro.comp.system_version=System 10.0.0(0SC1)`, `ro.build.magic_api_level=42`)
- **Raw Unpacked `system.img`:** `11,870,740,480` bytes EXT4 (merged `system` + `system/system_ext` + `system/product`)
- **Preserved Genuine HONOR Experience:**
  - `system/priv-app/SystemUI/SystemUI.apk` (MagicOS 10 SystemUI / Control Center)
  - `system/app/HnLauncher6/HnLauncher6.apk` (MagicOS 10 Launcher)
  - `system/priv-app/Settings/Settings.apk` (MagicOS 10 Settings)
  - `system/priv-app/HnCameraExtension/HnCameraExtension.apk` + `HnSystemServer/CameraMedium.apk`
  - `system/framework/framework-res-hnext.apk`, `hnTelephony-common.jar`, `hnIms-common.jar`, `hnWifiEnhance.jar`, `hncustframework.jar`, `hncustservices.jar`
  - `system/apex/com.android.vndk.v31.apex` (`41,873,408` bytes — matches `SM-S711W` `ro.vndk.version=31`)

## Key Compatibility Deltas Observed in Extracted Files
1. **VINTF Matrices:** `compatibility_matrix.honor.xml` lists **93 `vendor.honor.hardware.*` HALs** with zero marked `optional="true"`, and `compatibility_matrix.device.xml` lists **216** HALs absent from `SM-S711W` vendor. Reconciled via `scripts/patch_vintf_matrix.py`.
2. **SELinux Policy Mapping:** `system/etc/selinux/mapping/31.0.cil` and `31.0.compat.cil` exist and match `SM-S711W`'s `plat_sepolicy_vers.txt = 31.0`.
3. **Framework & Services Smali:**
   - `services.jar` (`FingerprintService.smali`) matches `fingerprint_aidl_probe` (necessary because `SM-S711W` uses HIDL 2.1 `IBiometricsFingerprint`, not AIDL).
   - `framework.jar` (`SurfaceUtils.smali`) matches `camera_highspeed_surfaces` (2 -> 4 outputs for Samsung camera high-speed sessions).
   - `LocalDisplayAdapter` has no QTI private-display bug, and `libsurfaceflinger.so` has no `IQtiComposer3Client` crash site.
4. **Init RC:** `init.honor.os.common.rc` already contains `ro.boot.product.vendor.sku=taro` rules; HONOR-specific `/vendor/bin/{storage_info,hwemerffu}` calls are gracefully ignored/non-fatal if absent, and `horae` thermal daemon is disabled in `init.magicos_r11q.rc`.

## Alternative Donor Candidates Reference
See `config/donor_candidates.json` for `PGT-N19` (Magic5 Pro), `FRI-NX9` (Magic Vs), and `ELP-NX9` (HONOR 200 Pro).
