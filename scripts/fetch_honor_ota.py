#!/usr/bin/env python3
"""HONOR MagicOS 10 OTA metadata query & filelist.xml parser.

Supports offline parsing of HONOR filelist.xml / update JSON manifests and
safe --check-only OTA metadata queries without downloading multi-GB archives.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Dict

HONOR_QUERY_URLS = [
    "https://query.hicloud.com/sp_ard_common/v2/Check.action",
    "https://update.hihonorcdn.com/",
]


def parse_filelist_xml(xml_text: str) -> List[Dict[str, str]]:
    """Parse HONOR/Huawei OTA filelist.xml into package entries."""
    root = ET.fromstring(xml_text)
    files: List[Dict[str, str]] = []
    for f_el in root.findall(".//file"):
        entry = {
            "spath": (f_el.findtext("spath") or "").strip(),
            "dpath": (f_el.findtext("dpath") or "").strip(),
            "md5": (f_el.findtext("md5") or "").strip(),
            "sha256": (f_el.findtext("sha256") or "").strip(),
            "size": (f_el.findtext("size") or "0").strip(),
        }
        files.append(entry)
    return files


def build_honor_check_payload(
    model: str,
    version: str,
    region: str = "C432",
    emui_ver: str = "MagicOS 10.0.0",
) -> dict:
    """Build standard HONOR OTA Check.action request body."""
    return {
        "rules": {
            "DeviceName": model,
            "FirmWare": version,
            "C_Version": region,
            "OS": emui_ver,
            "PackageType": "full",
        }
    }


def probe_ota_endpoint(payload: dict, timeout: int = 15) -> dict:
    url = HONOR_QUERY_URLS[0]
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "HonorUpdateClient/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Query/parse HONOR MagicOS 10 OTA metadata.")
    ap.add_argument("--model", default="PGT-N19", help="Donor HONOR model (e.g., PGT-N19, FRI-NX9, ELP-NX9)")
    ap.add_argument("--version", default="PGT-N19 10.0.0.100(C432E1R1P1)")
    ap.add_argument("--region", default="C432")
    ap.add_argument("--parse-filelist", type=Path, help="Parse a local HONOR filelist.xml")
    ap.add_argument("--check-only", action="store_true", default=True)
    ap.add_argument("--download", action="store_true")
    args = ap.parse_args()

    if args.parse_filelist:
        entries = parse_filelist_xml(args.parse_filelist.read_text(encoding="utf-8"))
        total_bytes = sum(int(e["size"]) for e in entries if e["size"].isdigit())
        print(json.dumps({"file_count": len(entries), "total_bytes": total_bytes, "files": entries}, indent=2))
        return 0

    if args.download:
        print(
            "BLOCKED: HONOR MagicOS 10 donor firmware download (~5-8 GB) requires "
            "explicit user approval and network-enabled execution.",
            file=sys.stderr,
        )
        return 2

    payload = build_honor_check_payload(args.model, args.version, args.region)
    try:
        res = probe_ota_endpoint(payload)
        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "network_unavailable_or_blocked",
                    "model": args.model,
                    "region": args.region,
                    "endpoint": HONOR_QUERY_URLS[0],
                    "request_payload": payload,
                    "error": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
