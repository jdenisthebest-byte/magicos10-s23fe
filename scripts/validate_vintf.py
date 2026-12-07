#!/usr/bin/env python3
"""VINTF Manifest & Framework Compatibility Matrix Cross-Validator.

Checks whether Samsung SM-S711W vendor HAL declarations satisfy MagicOS 10
Android 16 framework compatibility matrix requirements, and verifies critical
subsystems (SurfaceFlinger/composer, Camera, Radio/IMS, WiFi, BT, Audio, Sensors,
Fingerprint, Power, Health).
"""

from __future__ import annotations

import argparse
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Set, Tuple


CRITICAL_HAL_PREFIXES = {
    "display": ["android.hardware.graphics.composer", "android.hardware.graphics.allocator", "vendor.qti.hardware.display"],
    "camera": ["android.hardware.camera.provider", "vendor.samsung.hardware.camera"],
    "cellular": ["android.hardware.radio", "vendor.samsung.hardware.radio"],
    "wifi": ["android.hardware.wifi"],
    "bluetooth": ["android.hardware.bluetooth"],
    "audio": ["android.hardware.audio"],
    "sensors": ["android.hardware.sensors"],
    "fingerprint": ["android.hardware.biometrics.fingerprint"],
    "power": ["android.hardware.power"],
    "health": ["android.hardware.health"],
}


@dataclass
class HalEntry:
    format: str  # hidl | aidl | native
    name: str
    versions: List[str]
    optional: bool = False


def parse_manifest(xml_path: Path) -> List[HalEntry]:
    root = ET.parse(xml_path).getroot()
    entries: List[HalEntry] = []
    for hal in root.findall("./hal"):
        fmt = hal.attrib.get("format", "hidl")
        name = (hal.findtext("name") or "").strip()
        versions: List[str] = []
        for v in hal.findall("version"):
            if v.text:
                versions.append(v.text.strip())
        for fq in hal.findall("fqname"):
            if fq.text and "@" in fq.text:
                versions.append(fq.text.strip().lstrip("@").split("::", 1)[0])
        if fmt == "aidl" and not versions:
            versions.append("1")
        if name:
            entries.append(HalEntry(format=fmt, name=name, versions=sorted(set(versions))))
    return entries


def parse_matrix(xml_path: Path) -> List[HalEntry]:
    root = ET.parse(xml_path).getroot()
    entries: List[HalEntry] = []
    for hal in root.findall("./hal"):
        fmt = hal.attrib.get("format", "hidl")
        optional = hal.attrib.get("optional", "false").lower() == "true"
        name = (hal.findtext("name") or "").strip()
        versions = [v.text.strip() for v in hal.findall("version") if v.text]
        if fmt == "aidl" and not versions:
            versions.append("1")
        if name:
            entries.append(HalEntry(format=fmt, name=name, versions=sorted(set(versions)), optional=optional))
    return entries


def _version_satisfies(provided: str, required: str) -> bool:
    if provided == required:
        return True
    # Range form e.g. "1-3" or "2.0-1"
    if "-" in required:
        lo, hi = required.split("-", 1)
        try:
            if "." in lo and "." not in hi and "." in provided:
                pmaj, pmin = (int(x) for x in provided.split(".")[:2])
                lmaj, lmin = (int(x) for x in lo.split(".")[:2])
                hmin = int(hi)
                return pmaj == lmaj and lmin <= pmin <= hmin
            p_maj = int(provided.split(".")[0])
            lo_maj = int(lo.split(".")[0])
            hi_maj = int(hi.split(".")[0])
            return lo_maj <= p_maj <= hi_maj
        except ValueError:
            return False
    # HIDL minor version backwards compatibility: 2.4 satisfies 2.0
    if "." in provided and "." in required:
        try:
            pmaj, pmin = (int(x) for x in provided.split(".")[:2])
            rmaj, rmin = (int(x) for x in required.split(".")[:2])
            return pmaj == rmaj and pmin >= rmin
        except ValueError:
            return False
    # AIDL integer version compatibility: provided >= required
    try:
        return int(provided) >= int(required)
    except ValueError:
        return False


def validate_vintf(vendor_manifests: List[Path], framework_matrices: List[Path]) -> dict:
    provided: Dict[Tuple[str, str], Set[str]] = {}
    for mpath in vendor_manifests:
        for h in parse_manifest(mpath):
            provided.setdefault((h.format, h.name), set()).update(h.versions)

    missing_required: List[dict] = []
    version_mismatches: List[dict] = []
    optional_gaps: List[dict] = []
    matched_count = 0

    for xpath in framework_matrices:
        for req in parse_matrix(xpath):
            key = (req.format, req.name)
            p_vers = provided.get(key)
            if not p_vers:
                item = {"format": req.format, "name": req.name, "required_versions": req.versions}
                if req.optional:
                    optional_gaps.append(item)
                else:
                    missing_required.append(item)
                continue
            ok = False
            for rver in req.versions:
                if any(_version_satisfies(pver, rver) for pver in p_vers):
                    ok = True
                    break
            if ok:
                matched_count += 1
            else:
                item = {
                    "format": req.format,
                    "name": req.name,
                    "required_versions": req.versions,
                    "provided_versions": sorted(p_vers),
                }
                if req.optional:
                    optional_gaps.append(item)
                else:
                    version_mismatches.append(item)

    provided_names = {name for (_fmt, name) in provided}
    subsystem_coverage = {}
    for sub, prefixes in CRITICAL_HAL_PREFIXES.items():
        hits = sorted(n for n in provided_names if any(n.startswith(pfx) for pfx in prefixes))
        subsystem_coverage[sub] = hits

    return {
        "passed": len(missing_required) == 0 and len(version_mismatches) == 0,
        "matched_hals": matched_count,
        "missing_required": missing_required,
        "version_mismatches": version_mismatches,
        "optional_gaps": optional_gaps,
        "subsystem_coverage": subsystem_coverage,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate Samsung vendor VINTF against MagicOS framework matrix.")
    ap.add_argument("--vendor-manifest", type=Path, action="append", required=True)
    ap.add_argument("--framework-matrix", type=Path, action="append", required=True)
    args = ap.parse_args()

    res = validate_vintf(args.vendor_manifest, args.framework_matrix)
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
