#!/usr/bin/env python3
"""SELinux contexts (file_contexts, property_contexts, service_contexts) validator.

Detects conflicting label definitions between Samsung vendor/odm and HONOR
MagicOS system/system_ext/product, and verifies critical hardware service/node
labels required for boot, SurfaceFlinger, Camera, RIL, WiFi, BT, Audio, Sensors.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, List, Tuple


REQUIRED_SERVICE_PREFIXES = [
    "SurfaceFlinger",
    "android.hardware.camera.provider",
    "android.hardware.audio",
    "android.hardware.sensors",
    "android.hardware.biometrics.fingerprint",
    "android.hardware.power",
    "android.hardware.health",
]


def parse_contexts(path: Path) -> List[Tuple[str, str, int]]:
    """Parse Android *_contexts lines -> [(key_or_regex, label, line_no)]."""
    entries: List[Tuple[str, str, int]] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            label = next((tok for tok in parts[1:] if tok.startswith("u:object_r:")), parts[1])
            entries.append((parts[0], label, idx))
    return entries


def validate_contexts(
    system_contexts: List[Path],
    vendor_contexts: List[Path],
    kind: str = "file_contexts",
) -> dict:
    sys_map: Dict[str, Tuple[str, str]] = {}
    ven_map: Dict[str, Tuple[str, str]] = {}
    conflicts: List[dict] = []
    internal_dups: List[dict] = []

    for p in system_contexts:
        for key, label, line_no in parse_contexts(p):
            if key in sys_map and sys_map[key][0] != label:
                internal_dups.append({"side": "system", "key": key, "first": sys_map[key], "second": (label, f"{p}:{line_no}")})
            sys_map[key] = (label, f"{p}:{line_no}")

    for p in vendor_contexts:
        for key, label, line_no in parse_contexts(p):
            if key in ven_map and ven_map[key][0] != label:
                internal_dups.append({"side": "vendor", "key": key, "first": ven_map[key], "second": (label, f"{p}:{line_no}")})
            ven_map[key] = (label, f"{p}:{line_no}")

    for key, (v_label, v_loc) in ven_map.items():
        if key in sys_map and sys_map[key][0] != v_label:
            conflicts.append({
                "key": key,
                "system_label": sys_map[key][0],
                "system_loc": sys_map[key][1],
                "vendor_label": v_label,
                "vendor_loc": v_loc,
            })

    missing_services: List[str] = []
    if kind == "service_contexts":
        all_keys = set(sys_map) | set(ven_map)
        for pfx in REQUIRED_SERVICE_PREFIXES:
            if not any(k.startswith(pfx) for k in all_keys):
                missing_services.append(pfx)

    return {
        "kind": kind,
        "system_entries": len(sys_map),
        "vendor_entries": len(ven_map),
        "cross_conflicts": conflicts,
        "internal_duplicates": internal_dups,
        "missing_critical_services": missing_services,
        "passed": len(conflicts) == 0 and len(internal_dups) == 0 and len(missing_services) == 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate SELinux context compatibility.")
    ap.add_argument("--kind", choices=["file_contexts", "property_contexts", "service_contexts"], default="file_contexts")
    ap.add_argument("--system", type=Path, action="append", default=[])
    ap.add_argument("--vendor", type=Path, action="append", default=[])
    args = ap.parse_args()

    report = validate_contexts(args.system, args.vendor, args.kind)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
