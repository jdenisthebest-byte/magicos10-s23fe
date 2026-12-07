#!/usr/bin/env python3
"""ARM64 binary analyzer & patcher for Samsung libsec-ril.so inbound SMS queue bypass.

In Samsung's libsec-ril.so, SecRilProxy::OnUnsolicitedResponse checks an enable
flag byte ([reg + 0x101]) set only when One UI's VendorConfigurationTracker
sends FW_READY=1 over ISehRadioNetwork. Without it, inbound SMS (2201003) sits
in a pending queue instead of reaching RILJ.

This tool locates the exact ARM64 machine-code sequence (either x21 or x20 base
load followed by ldrb w8, [x8, #0x101]; cbz w8, <queue>; mov w8, #0xf4240; cmp w28, w8)
and patches `cbz w8` -> `nop` (1f 20 03 d5), or verifies `--check-only`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

# ARM64 instructions (little-endian):
# a8 06 40 f9   ldr x8, [x21, #8]   (or 88 06 40 f9 for [x20, #8])
# 08 05 44 39   ldrb w8, [x8, #0x101]
# a8 01 00 34   cbz w8, +0x34
# 08 48 88 52   mov w8, #0x4240
# e8 01 a0 72   movk w8, #0xf, lsl #16   (0xf4240 = 1,000,000)
# 9f 03 08 6b   cmp w28, w8
SEQ_X21 = bytes.fromhex("a80640f908054439a801003408488852e801a0729f03086b")
SEQ_X20 = bytes.fromhex("880640f908054439a801003408488852e801a0729f03086b")
SEQ_SHORT = bytes.fromhex("08054439a801003408488852e801a0729f03086b")
ARM64_NOP = bytes.fromhex("1f2003d5")


def find_sec_ril_sites(data: bytes) -> dict:
    hits_x21 = []
    hits_x20 = []
    hits_short = []

    start = 0
    while True:
        idx = data.find(SEQ_SHORT, start)
        if idx == -1:
            break
        cbz_offset = idx + 4
        if idx >= 4 and data[idx - 4 : idx + len(SEQ_SHORT)] == SEQ_X21:
            hits_x21.append(cbz_offset)
        elif idx >= 4 and data[idx - 4 : idx + len(SEQ_SHORT)] == SEQ_X20:
            hits_x20.append(cbz_offset)
        else:
            hits_short.append(cbz_offset)
        start = idx + 4

    patched_seq = bytes.fromhex("08054439") + ARM64_NOP + bytes.fromhex("08488852e801a0729f03086b")
    already_patched = []
    start = 0
    while True:
        idx = data.find(patched_seq, start)
        if idx == -1:
            break
        already_patched.append(idx + 4)
        start = idx + 4

    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "hits_x21": hits_x21,
        "hits_x20": hits_x20,
        "hits_short": hits_short,
        "already_patched": already_patched,
    }


def patch_sec_ril(src: Path, dst: Path, check_only: bool = False) -> dict:
    data = bytearray(src.read_bytes())
    report = find_sec_ril_sites(bytes(data))
    all_hits = report["hits_x21"] + report["hits_x20"] + report["hits_short"]
    report["patch_applied"] = False

    if len(all_hits) == 1 and not check_only:
        off = all_hits[0]
        data[off : off + 4] = ARM64_NOP
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(bytes(data))
        report["patch_applied"] = True
        report["patched_offset"] = off
        report["output_sha256"] = hashlib.sha256(data).hexdigest()
    elif report["already_patched"]:
        report["status"] = "already_patched"
    elif len(all_hits) == 0:
        report["status"] = "signature_not_found_inspection_required"
    elif len(all_hits) > 1:
        report["status"] = "ambiguous_multiple_hits"
    else:
        report["status"] = "ready_to_patch"
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze/patch Samsung libsec-ril.so inbound SMS queue branch.")
    ap.add_argument("src", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()

    out = args.out or args.src.with_suffix(".patched.so")
    rep = patch_sec_ril(args.src, out, check_only=args.check_only)
    print(json.dumps(rep, indent=2))
    return 0 if (rep["patch_applied"] or rep.get("status") in ("ready_to_patch", "already_patched")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
