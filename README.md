# MagicOS 10 (Android 16) Porting Project — Samsung Galaxy S23 FE (`SM-S711W` / `r11q`)

**Target Device:** Samsung Galaxy S23 FE (Canada — `SM-S711W`, codename `r11q`, Qualcomm Snapdragon 8 Gen 1 `SM8450` / `taro`, Adreno 730)  
**Target OS:** Genuine HONOR MagicOS 10 (Android 16)  
**Runtime:** The switcher starts MagicOS as a guest on the phone's Samsung host. It uses the existing root manager and stages MagicOS under `/data/local/tmp/magicos10`. OxygenOS has a separate stage at `/data/local/tmp/oneos`.

## Current build and device status

The local workspace contains the Samsung and HONOR firmware, the signed switcher APK, and the raw and compressed EXT4 guest image in `out/`. Check them with `(cd out && sha256sum -c SHA256SUMS)`. The phone build is independent of the laptop USB installer.

On 2026-11-25, switcher 1.0.9 displayed the HONOR first-run setup activity on the connected SM-S711W. It passed APEX startup, Package Manager, Window Manager, Activity Manager, SurfaceFlinger and the battery service. SystemServer was killed around 27 seconds after the setup activity was displayed. A sustained launcher session and hardware functionality are still pending. The switcher checks the specific One UI framework digest because its read-only APEX and camera metadata adapters use the Samsung Binder interface.

## First device test

1. Install `out/MagicOS10-S23FE-Switcher.apk` and copy `MagicOS10_S23FE_r11q.img.gz` to `/data/local/tmp/` or the phone's Download folder. Allow space for the 6.3 GiB archive, the roughly 12 GiB unpacked image and guest data.
2. Grant the MagicOS switcher root through the installed root manager. Open it and check for `ROOT=0`.
3. Use **Stage Container Runtime + System Image**. The app detects the named archive automatically and verifies the unpacked image before publishing it. An existing verified image can be reused for APK updates. Then use **Verify Stage** to check the runtime and APEX payloads.
4. Run the first boot from the Samsung host. Save the switch log and verify the guest reaches the launcher before testing hardware. The switcher configures a return to the host by reboot.

## Directory Layout

- `config/` — Target device (`r11q`) baseline config and HONOR MagicOS 10 donor candidate database
- `scripts/` — Firmware query/fetch clients, binary extractors, ELF/VINTF/SELinux validators, backup guard, and ROM build pipeline
- `compat_layer/` — Modular 13-subsystem Samsung hardware compatibility layer for MagicOS 10
- `tests/` — Automated verification suite for parsers, validators, and compatibility rules
- `docs/` — Donor analysis, Samsung dependency map, OxygenOS preservation plan, boot bring-up guide, camera porting plan, compatibility matrix
- `reports/` — Machine-readable compatibility status ledger (`compatibility_status.json`)
