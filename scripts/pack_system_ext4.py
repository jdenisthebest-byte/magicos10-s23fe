#!/usr/bin/env python3
"""Package staged MagicOS 10 rootfs into an Android-labeled EXT4 system image (.img + .img.gz).

Uses MysticGSI's Android mke2fs + e2fsdroid toolchain and pack_system_erofs.py's
merged SELinux file_contexts and fs_config_* metadata so the resulting EXT4 image
is directly mountable by OneOS's guest_prepare.sh (`losetup -r` + `mount -t ext4 -o ro`).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pack_system_erofs import (  # noqa: E402
    prepare_fs_config_root,
    prepare_merged_file_contexts,
    strip_non_selinux_xattrs,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXT4_TOOLS = PROJECT_ROOT / "refs" / "mysticgsi" / "tools" / "bin" / "Linux" / "x86_64"
MKE2FS_CONF = PROJECT_ROOT / "refs" / "mysticgsi" / "tools" / "image" / "mke2fs.conf"


def measure_tree(root: Path) -> tuple[int, int]:
    total_bytes = 0
    inodes = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        inodes += 1 + len(dirnames) + len(filenames)
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = p.lstat()
                # Round each regular file up to 4K block size
                total_bytes += ((st.st_size + 4095) // 4096) * 4096
            except OSError:
                pass
    return total_bytes, inodes


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def pack_ext4(
    stage_sys: Path,
    out_img: Path,
    work_dir: Path,
    out_gz: Path | None = None,
) -> dict[str, object]:
    mke2fs = EXT4_TOOLS / "mke2fs"
    e2fsdroid = EXT4_TOOLS / "e2fsdroid"
    if not mke2fs.is_file() or not e2fsdroid.is_file():
        raise SystemExit(f"Missing mke2fs/e2fsdroid under {EXT4_TOOLS}")

    # Strip 7z EXT4 journal artifact [SYS] and empty lost+found so e2fsdroid doesn't choke
    sys_art = stage_sys / "[SYS]"
    if sys_art.exists():
        shutil.rmtree(sys_art)
    lost_found = stage_sys / "lost+found"
    if lost_found.is_dir() and not lost_found.is_symlink() and not any(lost_found.iterdir()):
        lost_found.rmdir()

    strip_non_selinux_xattrs(stage_sys)
    fc_file = prepare_merged_file_contexts(stage_sys, work_dir / "merged_file_contexts")
    product_out = prepare_fs_config_root(stage_sys, work_dir / "fs_config_root")

    used_bytes, inodes = measure_tree(stage_sys)
    # Add 8% EXT4 metadata/xattr/directory block headroom (minimum 256 MiB), 4 MiB aligned
    headroom = max(256 * 1024 * 1024, int(used_bytes * 0.08))
    align = 4 * 1024 * 1024
    raw_size = ((used_bytes + headroom + align - 1) // align) * align
    block_size = 4096
    blocks = raw_size // block_size
    inode_count = max(65536, inodes + 8192)

    out_img.parent.mkdir(parents=True, exist_ok=True)
    if out_img.exists():
        out_img.unlink()

    print(f"[pack_ext4] used={used_bytes} B, inodes={inodes}, raw_size={raw_size} B ({blocks} blocks)")
    with out_img.open("wb") as f:
        f.truncate(raw_size)

    env = os.environ.copy()
    if MKE2FS_CONF.is_file():
        env["MKE2FS_CONFIG"] = str(MKE2FS_CONF)

    subprocess.run(
        [
            str(mke2fs),
            "-O", "^has_journal",
            "-L", "/",
            "-N", str(inode_count),
            "-I", "256",
            "-M", "/",
            "-m", "0",
            "-t", "ext4",
            "-b", str(block_size),
            str(out_img),
            str(blocks),
        ],
        env=env,
        check=True,
    )

    subprocess.run(
        [
            str(e2fsdroid),
            "-e",
            "-T", "1230768000",
            "-p", str(product_out),
            "-S", str(fc_file),
            "-f", str(stage_sys),
            "-a", "/",
            str(out_img),
        ],
        check=True,
    )

    # Compact to minimum size if resize2fs is available
    resize2fs = shutil.which("resize2fs")
    e2fsck = shutil.which("e2fsck")
    if resize2fs:
        if e2fsck:
            subprocess.run([e2fsck, "-fy", str(out_img)], check=False)
        res = subprocess.run([resize2fs, "-M", str(out_img)], capture_output=True, text=True)
        if res.returncode == 0:
            print(f"[pack_ext4] compacted with resize2fs -M: {out_img.stat().st_size} B")

    if e2fsck:
        chk = subprocess.run([e2fsck, "-fn", str(out_img)], capture_output=True, text=True)
        if chk.returncode != 0:
            raise SystemExit(f"e2fsck -fn failed:\n{chk.stdout}\n{chk.stderr}")
        print("[pack_ext4] e2fsck -fn passed clean")

    final_bytes = out_img.stat().st_size
    raw_sha = sha256_file(out_img)
    info: dict[str, object] = {
        "rawPath": str(out_img),
        "rawBytes": final_bytes,
        "rawSha256": raw_sha,
    }

    if out_gz is not None:
        if out_gz.exists():
            out_gz.unlink()
        pigz = shutil.which("pigz")
        if pigz:
            with out_gz.open("wb") as fout:
                subprocess.run([pigz, "-6", "-c", str(out_img)], stdout=fout, check=True)
        else:
            with out_img.open("rb") as fin, gzip.open(out_gz, "wb", compresslevel=6) as fout:
                shutil.copyfileobj(fin, fout, length=4 * 1024 * 1024)
        gz_bytes = out_gz.stat().st_size
        gz_sha = sha256_file(out_gz)
        info.update({
            "gzPath": str(out_gz),
            "gzBytes": gz_bytes,
            "gzSha256": gz_sha,
        })
        print(f"[pack_ext4] compressed: {out_gz} ({gz_bytes} B, sha256={gz_sha})")

    return info


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Android-labeled EXT4 system image (.img + .img.gz).")
    ap.add_argument("stage_sys", type=Path)
    ap.add_argument("out_img", type=Path)
    ap.add_argument("--out-gz", type=Path, default=None)
    ap.add_argument("--work-dir", type=Path, default=PROJECT_ROOT / "work" / "ext4_meta")
    args = ap.parse_args()
    pack_ext4(args.stage_sys, args.out_img, args.work_dir, args.out_gz)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
