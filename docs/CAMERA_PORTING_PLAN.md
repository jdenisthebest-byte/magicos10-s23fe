# SM-S711W (`r11q`) Camera Porting Plan (Post-Boot Priority #1)

## S23 FE Rear & Front Camera Hardware (`r11q`)
- Rear Main: 50 MP wide (OIS)
- Rear Ultrawide: 12 MP
- Rear Telephoto: 8 MP (3x optical)
- Front: 10 MP

## Why Camera Breaks on Cross-OEM Android Ports
1. **Vendor Provider Naming & HIDL/AIDL Version:** Samsung devices expose `vendor.samsung.hardware.camera.provider` alongside or wrapping QTI `camx`/CHI pipelines, with Samsung-specific camera metadata tags and multi-camera logical IDs.
2. **Framework & App Expectations:** HONOR's Camera (`com.hihonor.camera`) queries HONOR-specific camera extension properties (`persist.vendor.camera.honor.*`) and vendor tags that do not exist on Samsung `r11q` vendor.
3. **SELinux & Permissions:** `cameraserver` and third-party apps require matching `cameraserver` / `vendor_camera_prop` / `hal_camera` SELinux policies and `/system/etc/permissions` declarations.

## Implementation Roadmap
1. **Keep Samsung `/vendor` Camera Stack Intact:** Retain `vendor/lib64/libcamx*`, CHI sensor modules, tuning bins, and `vendor.samsung.hardware.camera.provider*` from `SM-S711W` Android 16 firmware.
2. **Validate Camera2 Baseline First:** Once MagicOS 10 boots, test Camera2 API enumeration (`dumpsys media.camera`) with a standard Camera2 test app (Open Camera / AOSP Camera2) before adapting `com.hihonor.camera`.
3. **Patch `framework.jar` / `services.jar` Camera Bridges:** Strip or guard HONOR-only vendor tag lookups that throw `IllegalArgumentException` or crash `CameraService` on Samsung `r11q`.
4. **Honest Status:** **Not yet tested on device.** Cannot be marked working until real `SM-S711W` hardware testing confirms rear main, ultrawide, telephoto, front, autofocus, flash, photo, and video recording.

## SM-S711W host baseline, 2026-11-25

On the connected Android 16 Samsung host, both `cameraserver` and `sec-camera-provider-4-0` reported running. The legacy/0-0 provider reported version 2.6 and 12 provider entries. The camera service reported four camera devices and three public API1 devices mapped to IDs 0, 1 and 3. Provider entries include internal IDs and do not identify a lens by themselves.

The container keeps Samsung's camera service running. From the guest, verify Camera2 enumeration, facing and focal length, then preview and capture on each accessible lens. The donor image contains HONOR's HnCamera2 split APKs under `/product_h/region_comm/china/app/HnCamera2`. Their presence in the image does not establish that PackageManager registered the app or that it can open Samsung's cameras.
