#!/usr/bin/env python3
"""Package staged MagicOS 10 rootfs into an Android-labeled EROFS system image.

Generates merged SELinux file_contexts (plat + system_ext + product + rootfs
mountpoints) and lays out fs_config_{files,dirs} for mkfs.erofs --product-out,
so the resulting EROFS image carries proper Android SELinux xattrs and owners.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from pathlib import Path

ROOTFS_MOUNT_CONTEXTS = [
    r"/                       u:object_r:rootfs:s0",
    r"/lost\+found             u:object_r:rootfs:s0",
    r"/firmware(/.*)?         u:object_r:firmware_file:s0",
    r"/firmware-modem(/.*)?   u:object_r:firmware_file:s0",
    r"/bt_firmware(/.*)?      u:object_r:bt_firmware_file:s0",
    r"/persist(/.*)?          u:object_r:mnt_vendor_file:s0",
    r"/dsp                    u:object_r:rootfs:s0",
    r"/oem                    u:object_r:rootfs:s0",
    r"/cust                   u:object_r:rootfs:s0",
    r"/carrier                u:object_r:rootfs:s0",
    r"/3rdmodem               u:object_r:rootfs:s0",
    r"/3rdmodemnvm            u:object_r:rootfs:s0",
    r"/3rdmodemnvmbkp         u:object_r:rootfs:s0",
    r"/modem_log              u:object_r:rootfs:s0",
    r"/patch_hn               u:object_r:rootfs:s0",
    r"/preas(/.*)?            u:object_r:system_file:s0",
    r"/preavs                 u:object_r:rootfs:s0",
    r"/preload                u:object_r:rootfs:s0",
    r"/splash2                u:object_r:rootfs:s0",
    r"/eng                    u:object_r:rootfs:s0",
    r"/log                    u:object_r:rootfs:s0",
    r"/version                u:object_r:rootfs:s0",
    r"/sec_storage            u:object_r:rootfs:s0",
    r"/product_h(/.*)?        u:object_r:system_file:s0",
    r"/ai_model(/.*)?         u:object_r:system_file:s0",
    r"/ai_model_vendor(/.*)?  u:object_r:system_file:s0",
    r"/resetFactory.cfg       u:object_r:rootfs:s0",
    r"/odm_dlkm(/.*)?         u:object_r:vendor_file:s0",
    r"/vendor_dlkm(/.*)?      u:object_r:vendor_file:s0",
    r"/system_dlkm(/.*)?      u:object_r:system_dlkm_file:s0",
    r"/system/mystic(/.*)?    u:object_r:system_file:s0",
    r"/system/ph(/.*)?        u:object_r:system_file:s0",
    r"/system/phh(/.*)?       u:object_r:system_file:s0",
    r"/system/magic(/.*)?     u:object_r:system_file:s0",
    r"/system/delapp(/.*)?    u:object_r:system_file:s0",
    r"/system/storytemplate(/.*)? u:object_r:system_file:s0",
]


def prepare_merged_file_contexts(stage_sys: Path, out_fc: Path) -> Path:
    sys_dir = stage_sys / "system" if (stage_sys / "system" / "etc").is_dir() else stage_sys
    lines = []
    sources = [
        sys_dir / "etc" / "selinux" / "plat_file_contexts",
        sys_dir / "system_ext" / "etc" / "selinux" / "system_ext_file_contexts",
        sys_dir / "product" / "etc" / "selinux" / "product_file_contexts",
    ]
    seen_patterns = set()
    for src in sources:
        if not src.exists():
            continue
        for raw in src.read_text(encoding="utf-8", errors="replace").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            pat = s.split()[0]
            if pat not in seen_patterns:
                seen_patterns.add(pat)
                lines.append(s)

    for extra in ROOTFS_MOUNT_CONTEXTS:
        pat = extra.split()[0]
        if pat not in seen_patterns:
            seen_patterns.add(pat)
            lines.append(extra)

    out_fc.parent.mkdir(parents=True, exist_ok=True)
    out_fc.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_fc


def prepare_fs_config_root(stage_sys: Path, fs_cfg_work: Path) -> Path:
    sys_dir = stage_sys / "system" if (stage_sys / "system" / "etc").is_dir() else stage_sys
    shutil.rmtree(fs_cfg_work, ignore_errors=True)
    mapping = {
        "system": sys_dir / "etc",
        "system_ext": sys_dir / "system_ext" / "etc",
        "product": sys_dir / "product" / "etc",
    }
    for part, etc_dir in mapping.items():
        for fname in ("fs_config_files", "fs_config_dirs"):
            src = etc_dir / fname
            if src.is_file():
                dst = fs_cfg_work / part / "etc" / fname
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
    return fs_cfg_work / "system"


def strip_non_selinux_xattrs(root: Path) -> None:
    if not hasattr(os, "listxattr"):
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            try:
                for attr in os.listxattr(p, follow_symlinks=False):
                    if attr != "security.selinux":
                        os.removexattr(p, attr, follow_symlinks=False)
            except OSError:
                pass


def pack_erofs(stage_sys: Path, out_img: Path, work_dir: Path, mkfs_bin: str = "mkfs.erofs") -> None:
    strip_non_selinux_xattrs(stage_sys)
    fc_file = prepare_merged_file_contexts(stage_sys, work_dir / "merged_file_contexts")
    product_out = prepare_fs_config_root(stage_sys, work_dir / "fs_config_root")
    out_img.parent.mkdir(parents=True, exist_ok=True)
    if out_img.exists():
        out_img.unlink()
    cmd = [
        mkfs_bin,
        "-zlz4hc,9",
        "-b", "4096",
        "-T", "1230768000",
        "--mount-point=/",
        f"--product-out={product_out}",
        f"--file-contexts={fc_file}",
        str(out_img),
        str(stage_sys),
    ]
    subprocess.run(cmd, check=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Android-labeled EROFS system image.")
    ap.add_argument("stage_sys", type=Path)
    ap.add_argument("out_img", type=Path)
    ap.add_argument("--work-dir", type=Path, default=Path("magicos10-s23fe/work/erofs_meta"))
    ap.add_argument("--mkfs-bin", default="mkfs.erofs")
    args = ap.parse_args()
    pack_erofs(args.stage_sys, args.out_img, args.work_dir, args.mkfs_bin)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
