#!/usr/bin/env python3
"""Restore exact Android symlink targets after 7z extraction of an EXT4 image.

7z rewrites absolute symlinks inside EXT4 to `<extract_root>/...` and skips
relative `..` symlinks ("Dangerous link path was ignored"). This script:
  1. Strips the host extract prefix from all symlinks under <rootfs>.
  2. Uses debugfs -R "stat <path>" in a single batch script to restore any
     symlinks skipped by 7z or verify targets directly from <ext4_img>.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

FAST_LINK_RE = re.compile(r'Fast link dest:\s+"([^"]+)"')


def fix_symlinks(ext4_img: Path, rootfs: Path, extra_paths: list[str] | None = None) -> dict:
    prefix = str(rootfs.resolve()).rstrip("/")
    stripped = 0
    for dirpath, dirnames, filenames in os.walk(rootfs, followlinks=False):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            if p.is_symlink():
                tgt = os.readlink(p)
                if tgt.startswith(prefix):
                    new_tgt = tgt[len(prefix) :] or "/"
                    p.unlink()
                    p.symlink_to(new_tgt)
                    stripped += 1

    restored = 0
    if extra_paths and ext4_img.exists():
        cmds = "\n".join(f'stat "/{rel.lstrip("/")}"' for rel in extra_paths) + "\n"
        proc = subprocess.run(
            ["debugfs", str(ext4_img)],
            input=cmds,
            capture_output=True,
            text=True,
            check=False,
        )
        # Split outputs per "Inode:" block
        blocks = proc.stdout.split("Inode:")
        for rel, blk in zip(extra_paths, blocks[1:]):
            m = FAST_LINK_RE.search(blk)
            if not m:
                continue
            target = m.group(1)
            dst = rootfs / rel.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_symlink() or dst.exists():
                dst.unlink()
            dst.symlink_to(target)
            restored += 1

    return {"stripped_host_prefix": stripped, "restored_skipped_symlinks": restored}


DEFAULT_SKIPPED_BY_7Z = [
    "system/app/HAware/oat/arm64/HAware.vdex",
    "system/app/HnAVFoundation/oat/arm64/HnAVFoundation.vdex",
    "system/app/HnMapLib/oat/arm64/HnMapLib.vdex",
    "system/app/HnStylusFeature/oat/arm64/HnStylusFeature.vdex",
    "system/priv-app/ContactsCamcard/oat/arm64/ContactsCamcard.vdex",
    "system/priv-app/HnContacts/oat/arm64/HnContacts.vdex",
    "system/priv-app/HnDetectRepair/oat/arm64/HnDetectRepair.vdex",
    "system/priv-app/HnMotionRecognition/oat/arm64/HnMotionRecognition.vdex",
    "system/priv-app/NumberIdentity/oat/arm64/NumberIdentity.vdex",
    "system/system_ext/priv-app/ims/lib/arm64/libimscamera_jni.so",
    "system/system_ext/priv-app/ims/lib/arm64/libimsmedia_jni.so",
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Restore Android symlink targets from EXT4 image.")
    ap.add_argument("ext4_img", type=Path)
    ap.add_argument("rootfs", type=Path)
    args = ap.parse_args()
    rep = fix_symlinks(args.ext4_img, args.rootfs, DEFAULT_SKIPPED_BY_7Z)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
