#!/usr/bin/env python3
"""Extract the OneOS guest APEX payloads from the exact staged EXT4 image."""

import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from common_binary import _iter_pb_fields

ROOT = Path(__file__).resolve().parent.parent


def debugfs(image, command):
    return subprocess.run(
        ["debugfs", "-R", command, image],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True,
    ).stdout


def extract_payload(apex, destination, scratch):
    with zipfile.ZipFile(apex) as outer:
        if "original_apex" in outer.namelist():
            with outer.open("original_apex") as source, scratch.open("wb") as target:
                shutil.copyfileobj(source, target)
            with zipfile.ZipFile(scratch) as inner:
                return copy_payload(inner, destination)
        return copy_payload(outer, destination)


def copy_payload(archive, destination):
    with archive.open("apex_payload.img") as source, destination.open("wb") as target:
        shutil.copyfileobj(source, target)
    with destination.open("rb") as payload:
        payload.seek(1024)
        superblock = payload.read(58)
    if superblock[:4] != bytes.fromhex("e2e1f5e0") and superblock[56:58] != bytes.fromhex("53ef"):
        raise ValueError(f"{destination.name} is neither EXT4 nor EROFS")
    return archive.read("apex_manifest.pb")


def pack_input_vrr_compat(image, output, scratch):
    donor = scratch / "libinputflinger.so"
    debugfs(image, f"dump /system/lib64/libinputflinger.so {donor}")
    library = donor.read_bytes()
    expected = "a87469650faeadbc8e8849c3a3dfc6f60597b377e45bd2341f7befda97266d42"
    # BKQ-AN00 arm64: dispatchMotionLocked calls the HONOR VRR hook here.
    # Bypass the optional callback and keep dispatch and argument cleanup intact.
    offset = 0x215168
    if (hashlib.sha256(library).hexdigest() != expected or
            library[offset:offset + 4] != bytes.fromhex("129e0394")):
        raise ValueError("Unexpected donor libinputflinger.so for the MagicOS VRR patch")
    nop = bytes.fromhex("1f2003d5")
    (output / "libinputflinger_patched.so").write_bytes(
        library[:offset] + nop + library[offset + len(nop):]
    )


def main(image, output):
    stage_script = (ROOT / "switcher_app/stage-image.sh").read_text()
    expected = re.search(r"^expected=([a-f0-9]{64})$", stage_script, re.M)[1]
    with image.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if digest != expected:
        raise ValueError("The EXT4 image does not match the switcher's expected digest")

    prepare = (ROOT / "container_runtime/guest_prepare.sh").read_text()
    modules = re.findall(r'^mount_payload "([a-z0-9]+)" "(com\.(?:android|hihonor)\.[a-z0-9]+)"$', prepare, re.M)
    optional = re.search(r'^for m in ([a-z0-9 ]+); do\n    .*mount_payload', prepare, re.M)[1].split()
    modules.extend((name, f"com.android.{name}") for name in optional)
    listing = debugfs(image, "ls -p /system/apex")
    files = set(re.findall(r"/([^/\n]+\.(?:apex|capex))/", listing))
    staged = []
    native_requirements = []
    jni_exports = []
    with tempfile.TemporaryDirectory() as tmp:
        pack_input_vrr_compat(image, output, Path(tmp))
        archive = Path(tmp) / "module.apex"
        nested = Path(tmp) / "original.apex"
        for module, package in modules:
            candidates = (
                f"{package}.apex", f"{package}.capex",
                f"com.google.android.{module}.apex", f"com.google.android.{module}_compressed.apex",
                f"com.google.android.{module}_tplus_compressed.apex",
            )
            name = next((candidate for candidate in candidates if candidate in files), None)
            if name is None or (module == "cellbroadcast" and name.startswith("com.android.")):
                continue
            archive.unlink(missing_ok=True)
            debugfs(image, f"dump /system/apex/{name} {archive}")
            payload = f"{module}_payload.img"
            manifest = extract_payload(archive, output / payload, nested)
            fields = list(_iter_pb_fields(manifest))
            requirements = [value.decode() for field, wire, value in fields if field == 8 and wire == 2]
            libraries = [value.decode() for field, wire, value in fields if field == 9 and wire == 2]
            namespace = package.replace(".", "_")
            if requirements:
                native_requirements.append(" ".join([package, namespace, *requirements]))
            if libraries:
                jni_exports.append(" ".join([package, namespace, ":".join(libraries)]))
            staged.append(payload)
    for module in ("art", "i18n", "runtime", "sdkext", "hnextservices", "qperformance", "uxperformance"):
        if f"{module}_payload.img" not in staged:
            raise ValueError(f"Missing required {module} APEX from the guest image")
    (output / "magicos-apex.list").write_text(digest + "\n" + "\n".join(sorted(staged)) + "\n")
    (output / "oneos-apex-requires.txt").write_text("\n".join(native_requirements) + "\n")
    (output / "oneos-apex-jni.txt").write_text("\n".join(jni_exports) + "\n")
    print(f"Packaged {len(staged)} MagicOS APEX payloads")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
