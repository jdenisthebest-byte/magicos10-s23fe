# SM-S711W (r11q) Physical Input & Keylayout Notes

- Retain Samsung `/vendor/usr/keylayout/` (`gpio-keys.kl`, `Generic.kl`) and `/vendor/usr/idc/` (`sec_touchscreen.idc`).
- Standard key mappings:
  - `KEY_POWER` (116) -> `POWER`
  - `KEY_VOLUMEUP` (115) -> `VOLUME_UP`
  - `KEY_VOLUMEDOWN` (114) -> `VOLUME_DOWN`
- Verify MagicOS SystemUI power menu long-press & `POWER + VOLUME_DOWN` screenshot chord once MagicOS `framework-res.apk` / `HwSystemUI` is inspected.
- Status: **Implemented but untested** (awaiting extracted `vendor/usr/keylayout` & MagicOS SystemUI check).
