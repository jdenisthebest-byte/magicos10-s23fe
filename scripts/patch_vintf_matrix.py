#!/usr/bin/env python3
"""Patch MagicOS 10 VINTF compatibility matrices for Samsung SM-S711W vendor.

Marks donor-specific HAL requirements (vendor.honor.*, vendor.huawei.*, or any
(format, name, version) entry not satisfied by Samsung vendor manifests) as
optional="true" so Android init / libvintf does not abort boot on Samsung hardware.
"""

from __future__ import annotations

import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, Set, Tuple

from validate_vintf import _version_satisfies, parse_manifest


DONOR_ONLY_PREFIXES = (
    "vendor.honor.",
    "vendor.huawei.",
    "vendor.hihonor.",
)


def collect_vendor_hals(vendor_manifests: Iterable[Path]) -> Dict[Tuple[str, str], Set[str]]:
    hals: Dict[Tuple[str, str], Set[str]] = {}
    for mpath in vendor_manifests:
        if not mpath.exists():
            continue
        for entry in parse_manifest(mpath):
            hals.setdefault((entry.format, entry.name), set()).update(entry.versions)
    return hals


def patch_compatibility_matrix(
    matrix_path: Path,
    out_path: Path,
    vendor_hals: Dict[Tuple[str, str], Set[str]] | None = None,
    dry_run: bool = False,
) -> dict:
    tree = ET.parse(matrix_path)
    root = tree.getroot()
    total_hals = 0
    already_optional = 0
    marked_optional = []
    kept_required = []

    for hal in root.findall("./hal"):
        total_hals += 1
        fmt = hal.attrib.get("format", "hidl")
        name = (hal.findtext("name") or "").strip()
        is_opt = hal.attrib.get("optional", "false").lower() == "true"
        if is_opt:
            already_optional += 1
            continue

        should_optional = any(name.startswith(pfx) for pfx in DONOR_ONLY_PREFIXES)
        if not should_optional and vendor_hals is not None and name:
            p_vers = vendor_hals.get((fmt, name))
            if not p_vers:
                should_optional = True
            else:
                req_vers = [v.text.strip() for v in hal.findall("version") if v.text]
                if fmt == "aidl" and not req_vers:
                    req_vers = ["1"]
                if req_vers and not any(_version_satisfies(pver, rver) for rver in req_vers for pver in p_vers):
                    should_optional = True

        if should_optional:
            hal.set("optional", "true")
            marked_optional.append(f"{fmt}:{name}")
        else:
            kept_required.append(f"{fmt}:{name}")

    if not dry_run:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        ET.indent(tree, space="    ")
        tree.write(out_path, encoding="utf-8", xml_declaration=True)

    return {
        "matrix": str(matrix_path),
        "output": str(out_path),
        "total_hals": total_hals,
        "already_optional": already_optional,
        "marked_optional_count": len(marked_optional),
        "kept_required_count": len(kept_required),
        "marked_optional_sample": marked_optional[:15],
        "kept_required": kept_required,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Mark donor-only HALs optional in MagicOS VINTF matrix.")
    ap.add_argument("--matrix", type=Path, required=True)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--vendor-manifest", type=Path, action="append", default=[])
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    vhals = collect_vendor_hals(args.vendor_manifest) if args.vendor_manifest else None
    out = args.out or args.matrix
    rep = patch_compatibility_matrix(args.matrix, out, vendor_hals=vhals, dry_run=args.dry_run)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
