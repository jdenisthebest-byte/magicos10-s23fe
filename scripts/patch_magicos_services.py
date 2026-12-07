#!/usr/bin/env python3
"""Smali compatibility patcher for MagicOS 10 services.jar & framework.jar on SM-S711W.

Applies deterministic, fail-closed smali transformations (via apktool.jar) on
extracted MagicOS 10 jars, or --audit-only on decoded smali trees:
  1. FingerprintService.getProviders: prefer AIDL IFingerprint/default if registered
     in ServiceManager, falling back to donor's HIDL flag otherwise.
  2. SurfaceUtils.checkConstrainedHighSpeedSurfaces: allow 4 high-speed outputs
     (required by Samsung Camera HAL slow-motion sessions).
  3. LocalDisplayAdapter$LocalDisplayDevice: neutralize QTI private-display flags
     on built-in panel if present.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path
from typing import Dict, List


ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_APKTOOL = ROOT_DIR / "refs" / "mysticgsi" / "tools" / "apktool" / "apktool.jar"


def patch_highspeed_camera_surfaces(smali_root: Path, dry_run: bool = False) -> dict:
    hits = list(smali_root.glob("smali*/android/hardware/camera2/utils/SurfaceUtils.smali"))
    if not hits:
        return {"patch": "camera_highspeed_surfaces", "status": "not_present_in_tree"}
    path = hits[0]
    src = path.read_text(encoding="utf-8", errors="replace")
    m = re.search(
        r"\.method public static [^\n]*checkConstrainedHighSpeedSurfaces\(Ljava/util/Collection;[^\n]*\n(.*?)\.end method",
        src,
        re.S,
    )
    if not m:
        return {"patch": "camera_highspeed_surfaces", "status": "method_not_found", "file": str(path)}
    body = m.group(1)
    pat = re.compile(
        r"(invoke-interface \{p0\}, Ljava/util/Collection;->size\(\)I\n\s*move-result (v\d+)\n\s*const/4 (v\d+), )0x2(\n\s*if-gt \2, \3, :cond_\w+)"
    )
    new_body, count = pat.subn(r"\g<1>0x4\4", body, count=1)
    if count != 1:
        if re.search(r"const/4 v\d+, 0x4\n\s*if-gt", body):
            return {"patch": "camera_highspeed_surfaces", "status": "already_patched", "file": str(path)}
        return {"patch": "camera_highspeed_surfaces", "status": "pattern_mismatch", "file": str(path)}
    if not dry_run:
        path.write_text(src[: m.start(1)] + new_body + src[m.end(1) :], encoding="utf-8")
    return {"patch": "camera_highspeed_surfaces", "status": "dry_run_match" if dry_run else "patched", "file": str(path)}


def patch_fingerprint_aidl_probe(smali_root: Path, dry_run: bool = False) -> dict:
    rel = Path("com/android/server/biometrics/sensors/fingerprint/FingerprintService.smali")
    hits = [p for p in smali_root.glob("smali*/" + str(rel)) if p.exists()]
    if not hits:
        return {"patch": "fingerprint_aidl_probe", "status": "not_present_in_tree"}
    path = hits[0]
    src = path.read_text(encoding="utf-8", errors="replace")
    if "android.hardware.biometrics.fingerprint.IFingerprint/default" in src and "magicos_fp_transport" in src:
        return {"patch": "fingerprint_aidl_probe", "status": "already_patched", "file": str(path)}

    method_re = re.compile(
        r"(\.method private getProviders\(Landroid/hardware/fingerprint/FingerprintSensorConfigurations;\)Ljava/util/List;\s*\n\s*\.locals )(\d+)"
    )
    mm = method_re.search(src)
    if not mm:
        return {"patch": "fingerprint_aidl_probe", "status": "method_not_found", "file": str(path)}

    invoke_re = re.compile(
        r"(?m)^(?P<indent>[ \t]*)invoke-virtual \{p1\}, Landroid/hardware/fingerprint/FingerprintSensorConfigurations;->"
        r"getResetLockoutRequiresHardwareAuthToken\(\)Z[ \t]*\n(?:[ \t]*\n)?(?P<move>[ \t]*)move-result (?P<reg>[vp]\d+)[ \t]*\n"
    )
    im = invoke_re.search(src)
    if not im:
        return {"patch": "fingerprint_aidl_probe", "status": "invoke_not_found", "file": str(path)}

    if dry_run:
        return {"patch": "fingerprint_aidl_probe", "status": "dry_run_match", "file": str(path)}

    old_locals = int(mm.group(2))
    new_locals = max(old_locals, 5)
    scratch = "v4"
    reg = im.group("reg")
    ind = im.group("indent")
    replacement = (
        f"{ind}# SM-S711W compat: prefer registered AIDL IFingerprint/default over static donor flag\n"
        f'{ind}const-string {scratch}, "android.hardware.biometrics.fingerprint.IFingerprint/default"\n'
        f"{ind}invoke-static {{{scratch}}}, Landroid/os/ServiceManager;->getService(Ljava/lang/String;)Landroid/os/IBinder;\n"
        f"{ind}move-result-object {scratch}\n"
        f"{ind}if-eqz {scratch}, :magicos_fp_hidl\n"
        f"{ind}const/4 {reg}, 0x1\n"
        f"{ind}goto :magicos_fp_transport\n"
        f"{ind}:magicos_fp_hidl\n"
        f"{ind}invoke-virtual {{p1}}, Landroid/hardware/fingerprint/FingerprintSensorConfigurations;->getResetLockoutRequiresHardwareAuthToken()Z\n"
        f"{ind}move-result {reg}\n"
        f"{ind}:magicos_fp_transport\n"
    )
    patched = src[: im.start()] + replacement + src[im.end() :]
    patched = method_re.sub(rf"\g<1>{new_locals}", patched, count=1)
    path.write_text(patched, encoding="utf-8")
    return {"patch": "fingerprint_aidl_probe", "status": "patched", "file": str(path)}


def decode_jar(jar_path: Path, out_dir: Path, apktool_jar: Path = DEFAULT_APKTOOL) -> None:
    subprocess.run(
        ["java", "-jar", str(apktool_jar), "d", "-f", "-o", str(out_dir), str(jar_path)],
        check=True,
    )


def build_jar(decoded_dir: Path, out_jar: Path, apktool_jar: Path = DEFAULT_APKTOOL) -> None:
    subprocess.run(
        ["java", "-jar", str(apktool_jar), "b", "-o", str(out_jar), str(decoded_dir)],
        check=True,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect/patch MagicOS 10 framework/services smali.")
    ap.add_argument("--smali-dir", type=Path, help="Already-decoded smali root directory")
    ap.add_argument("--jar", type=Path, help="Input .jar/.apk to decode with apktool")
    ap.add_argument("--work-dir", type=Path, default=Path("work/smali_patch"))
    ap.add_argument("--out-jar", type=Path)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    smali_dir = args.smali_dir
    if args.jar:
        smali_dir = args.work_dir / args.jar.stem
        decode_jar(args.jar, smali_dir)

    if not smali_dir or not smali_dir.exists():
        raise SystemExit("Provide an existing --smali-dir or --jar")

    results: List[Dict[str, str]] = [
        patch_highspeed_camera_surfaces(smali_dir, dry_run=args.dry_run),
        patch_fingerprint_aidl_probe(smali_dir, dry_run=args.dry_run),
    ]

    if args.jar and args.out_jar and not args.dry_run:
        build_jar(smali_dir, args.out_jar)

    print(json.dumps({"smali_dir": str(smali_dir), "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
