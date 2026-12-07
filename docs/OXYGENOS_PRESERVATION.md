# OxygenOS Preservation & Pre-Flash Safety Protocol

## Verified SM-S711W Partition Constraint (`lpdump.json`)
Inspection of the official `SM-S711W` `S711WVLS8FZJ5` firmware proves:
- `SM-S711W` uses a **single-slot non-A/B dynamic `super` partition** (`11,800,674,304` bytes / `10.99 GiB`) containing `system`, `system_ext`, `product`, `vendor`, `odm`, and `vendor_dlkm` (no `_a`/`_b` slot suffixes).
- **Safe hardware multiboot in `super` does NOT exist by default.** Flashing a MagicOS 10 `system` image into `super` **will overwrite One UI** (and affect your host OS unless you stay inside a userspace container like OneOS or take a complete backup first).
- Conversely, your existing OxygenOS 16 installation via `OneOS` lives in `/data` as a container image on top of rooted One UI 8.x (`KernelSU`). **Do not wipe `/data` or flash `super` until you have completed a verified backup and explicitly authorized it.**

## Step 1: Read-Only Device Probe (Required Before Any Flash)
Run on a host connected to your Galaxy S23 FE over ADB:
```bash
./scripts/backup_oxygenos_guard.sh --probe-only
```
Confirm:
- `ro.boot.flash.locked` and `ro.boot.vbmeta.device_state`
- `ls -la /dev/block/by-name`
- Whether custom recovery (`TWRP`/`OrangeFox`) or `fastbootd` is present and working

## Step 2: Mandatory Full Backup
```bash
./scripts/backup_oxygenos_guard.sh --backup ./backups/oxygenos_pre_magicos
```
Back up `boot`, `vendor_boot`, `dtbo`, `vbmeta`, `vbmeta_system`, `efs`, `sec_efs`, `modem`, `fsg`, `modemst1`, `modemst2`, `persist`, and `super` (or full TWRP NANDroid + `/data` OxygenOS container files) before any partition write.

## Step 3: Explicit Serial Gate
```bash
./scripts/backup_oxygenos_guard.sh --authorize-flash
```
