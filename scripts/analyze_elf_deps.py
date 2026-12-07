#!/usr/bin/env python3
"""ELF64 DT_NEEDED & Android Treble VNDK / LL-NDK dependency analyzer.

Walks extracted system/system_ext/product/vendor directories, inspects ELF
shared libraries and binaries via `readelf -d` (or pure-Python ELF header check),
and flags:
  - Missing DT_NEEDED libraries across linker namespaces
  - System/SystemUI/Framework binaries illegally linking vendor-private libs
  - Vendor HALs (camera, ril, audio, gralloc, sensors) missing dependencies
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Set

ELF_MAGIC = b"\x7fELF"
DT_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")

# Standard Android LL-NDK libraries visible across system <-> vendor boundary
LLNDK_LIBS = {
    "libc.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libz.so",
    "libstdc++.so",
    "libandroid_net.so",
    "libbinder_ndk.so",
    "libcutils.so",
    "libEGL.so",
    "libGLESv1_CM.so",
    "libGLESv2.so",
    "libGLESv3.so",
    "libvulkan.so",
    "libnativewindow.so",
    "libsync.so",
    "libvndksupport.so",
    "libneuralnetworks_packageinfo.so",
}


@dataclass
class ElfDepResult:
    path: str
    partition: str
    arch_bits: int
    needed: List[str]
    missing: List[str]
    treble_violations: List[str]


def is_elf_file(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == ELF_MAGIC
    except OSError:
        return False


def get_elf_bits(path: Path) -> int:
    with open(path, "rb") as f:
        ident = f.read(5)
    if len(ident) < 5 or ident[:4] != ELF_MAGIC:
        return 0
    return 64 if ident[4] == 2 else 32


def read_dt_needed(path: Path) -> List[str]:
    proc = subprocess.run(
        ["readelf", "-d", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return DT_NEEDED_RE.findall(proc.stdout)


def analyze_trees(partition_roots: Dict[str, Path]) -> dict:
    """Analyze ELF dependencies across mapped partition root directories."""
    libs_by_part: Dict[str, Set[str]] = {p: set() for p in partition_roots}
    elf_files: List[tuple[str, Path]] = []

    for part, root in partition_roots.items():
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if p.name.endswith(".so") and (p.is_file() or p.is_symlink()):
                libs_by_part[part].add(p.name)
            if p.is_file() and not p.is_symlink() and is_elf_file(p):
                elf_files.append((part, p))

    system_pool = (
        libs_by_part.get("system", set())
        | libs_by_part.get("system_ext", set())
        | libs_by_part.get("product", set())
        | LLNDK_LIBS
    )
    vendor_pool = libs_by_part.get("vendor", set()) | libs_by_part.get("odm", set()) | LLNDK_LIBS

    results: List[ElfDepResult] = []
    missing_total = 0
    violation_total = 0

    def _inspect(item: tuple[str, Path]) -> tuple[str, Path, int, List[str]]:
        p_part, p_path = item
        return p_part, p_path, get_elf_bits(p_path), read_dt_needed(p_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        inspected = list(pool.map(_inspect, elf_files))

    for part, path, bits, needed in inspected:
        if part in ("vendor", "odm"):
            allowed = vendor_pool
            cross_forbidden = system_pool - allowed
        else:
            allowed = system_pool
            cross_forbidden = vendor_pool - allowed

        missing = [lib for lib in needed if lib not in allowed and lib not in cross_forbidden]
        violations = [lib for lib in needed if lib in cross_forbidden]
        missing_total += len(missing)
        violation_total += len(violations)

        results.append(
            ElfDepResult(
                path=str(path),
                partition=part,
                arch_bits=bits,
                needed=needed,
                missing=missing,
                treble_violations=violations,
            )
        )

    return {
        "elf_count": len(results),
        "missing_dependency_count": missing_total,
        "treble_violation_count": violation_total,
        "files_with_issues": [asdict(r) for r in results if r.missing or r.treble_violations],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze ELF64 DT_NEEDED & Treble VNDK boundaries.")
    ap.add_argument("--system", type=Path, default=Path("work/honor/system"))
    ap.add_argument("--system-ext", type=Path, default=Path("work/honor/system_ext"))
    ap.add_argument("--product", type=Path, default=Path("work/honor/product"))
    ap.add_argument("--vendor", type=Path, default=Path("work/samsung/vendor"))
    ap.add_argument("--odm", type=Path, default=Path("work/samsung/odm"))
    args = ap.parse_args()

    roots = {
        "system": args.system,
        "system_ext": args.system_ext,
        "product": args.product,
        "vendor": args.vendor,
        "odm": args.odm,
    }
    report = analyze_trees(roots)
    print(json.dumps(report, indent=2))
    return 0 if report["missing_dependency_count"] == 0 and report["treble_violation_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
