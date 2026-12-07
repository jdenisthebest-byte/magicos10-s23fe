#!/usr/bin/env python3
"""Automated offline validation & binary parser test suite for MagicOS 10 SM-S711W project."""

from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import common_binary as cb
import fetch_honor_ota
import fetch_samsung_fota
import analyze_elf_deps
import validate_vintf
import validate_selinux
import patch_build_prop
import patch_sec_ril
import patch_magicos_services
import patch_vintf_matrix
import pack_system_erofs


def _varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_varint(field: int, val: int) -> bytes:
    return _varint((field << 3) | 0) + _varint(val)


def _pb_bytes(field: int, data: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(data)) + data


class MagicOSToolingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="magicos10_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_sparse_simg2img(self) -> None:
        blk_sz = 4096
        raw_blk = b"MAGICOS10_R11Q!!" * (blk_sz // 16)
        fill_word = b"\xde\xad\xbe\xef"
        # Header: 3 blocks (1 RAW, 1 FILL, 1 DONT_CARE)
        hdr = struct.pack(
            cb.SPARSE_HEADER_FMT,
            cb.SPARSE_HEADER_MAGIC,
            1, 0, cb.SPARSE_HEADER_SIZE, cb.CHUNK_HEADER_SIZE,
            blk_sz, 3, 3, 0,
        )
        c1 = struct.pack(cb.CHUNK_HEADER_FMT, cb.CHUNK_TYPE_RAW, 0, 1, cb.CHUNK_HEADER_SIZE + blk_sz) + raw_blk
        c2 = struct.pack(cb.CHUNK_HEADER_FMT, cb.CHUNK_TYPE_FILL, 0, 1, cb.CHUNK_HEADER_SIZE + 4) + fill_word
        c3 = struct.pack(cb.CHUNK_HEADER_FMT, cb.CHUNK_TYPE_DONT_CARE, 0, 1, cb.CHUNK_HEADER_SIZE)

        simg = self.tmp / "test.simg"
        raw = self.tmp / "test.raw"
        simg.write_bytes(hdr + c1 + c2 + c3)
        self.assertTrue(cb.is_sparse_image(simg))
        info = cb.sparse_to_raw(simg, raw)
        self.assertEqual(info.raw_size_bytes, 3 * blk_sz)
        out = raw.read_bytes()
        self.assertEqual(len(out), 3 * blk_sz)
        self.assertEqual(out[:blk_sz], raw_blk)
        self.assertEqual(out[blk_sz : 2 * blk_sz], fill_word * (blk_sz // 4))
        self.assertEqual(out[2 * blk_sz :], b"\x00" * blk_sz)

    def test_02_liblp_super_lpdump_and_lpunpack(self) -> None:
        super_img = self.tmp / "super.raw.img"
        # Reserve 64 sectors (32 KB)
        buf = bytearray(64 * 512)
        payload = b"SYSTEM_MAGIC_EROFS_DATA" + b"\x11" * (512 * 4 - 23)
        data_sector = 40
        buf[data_sector * 512 : data_sector * 512 + len(payload)] = payload

        # Geometry at offset 4096
        geom = struct.pack("<II32sIII", cb.LP_METADATA_GEOMETRY_MAGIC, 52, b"\x00" * 32, 65536, 1, 4096)
        buf[4096 : 4096 + len(geom)] = geom

        # Tables: 1 partition (52B), 1 extent (24B), 1 group (48B), 1 bdev (64B)
        t_part = struct.pack("<36sIIII", b"system".ljust(36, b"\x00"), 1, 0, 1, 0)
        t_ext = struct.pack("<QIQI", 4, cb.LP_TARGET_TYPE_LINEAR, data_sector, 0)
        t_grp = struct.pack("<36sIQ", b"qti_dynamic_partitions".ljust(36, b"\x00"), 0, 1024 * 1024)
        t_bdev = struct.pack("<QIIQ36sI", 32, 4096, 0, 64 * 512, b"super".ljust(36, b"\x00"), 0)
        tables = t_part + t_ext + t_grp + t_bdev

        descs = (
            struct.pack("<III", 0, 1, 52)
            + struct.pack("<III", 52, 1, 24)
            + struct.pack("<III", 76, 1, 48)
            + struct.pack("<III", 124, 1, 64)
        )
        hdr = struct.pack("<IHHI32sI32s", cb.LP_METADATA_HEADER_MAGIC, 10, 0, 128, b"\x00" * 32, len(tables), b"\x00" * 32)
        hdr_full = hdr + descs  # 80 + 48 = 128 bytes
        meta_off = 4096 + 2 * 4096
        buf[meta_off : meta_off + 128] = hdr_full
        buf[meta_off + 128 : meta_off + 128 + len(tables)] = tables

        super_img.write_bytes(buf)
        meta = cb.parse_super_metadata(super_img)
        self.assertEqual(meta.partitions[0].name, "system")
        self.assertEqual(meta.partitions[0].size_bytes, 4 * 512)
        out_dir = self.tmp / "unpacked"
        files = cb.unpack_super_image(super_img, out_dir, only=["system"])
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].read_bytes(), payload)

    def test_03_boot_image_v4_inspector(self) -> None:
        # Android 16 (16 << 14 = 262144 -> << 11) + patch 2026-10 (((26 << 4) | 10) = 426)
        os_ver = (16 << 25) | (26 << 4) | 10
        hdr = struct.pack(
            "<8sIIIIIIIII",
            cb.BOOT_MAGIC, 123456, 65432, os_ver, 1584, 0, 0, 0, 0, 4
        ) + b"androidboot.hardware=qcom\x00".ljust(1536, b"\x00")
        bpath = self.tmp / "boot.img"
        bpath.write_bytes(hdr.ljust(4096, b"\x00"))
        info = cb.inspect_boot_image(bpath)
        self.assertEqual(info.header_version, 4)
        self.assertEqual(info.os_version_str, "16.0.0")
        self.assertEqual(info.patch_level_str, "2026-10")
        self.assertIn("hardware=qcom", info.cmdline)

    def test_04_honor_update_app_parser(self) -> None:
        uapp = self.tmp / "UPDATE.APP"
        payload = b"HONOR_SYSTEM_IMG_BYTES"
        hdr_len = 98
        rec_hdr = cb.UPDATE_APP_MAGIC + struct.pack(
            "<II8sII16s16s16s16sHHH",
            hdr_len, 1, b"PGT-N19\x00", 1, len(payload),
            b"2026.10.01\x00".ljust(16, b"\x00"),
            b"12.00.00\x00".ljust(16, b"\x00"),
            b"SYSTEM\x00".ljust(16, b"\x00"),
            b"\x00" * 16, 0, 4096, 0,
        )
        uapp.write_bytes(b"\x00" * 92 + rec_hdr + payload)
        entries = cb.parse_update_app(uapp)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].name, "SYSTEM")
        extracted = cb.extract_update_app(uapp, self.tmp / "uapp_out")
        self.assertEqual(extracted[0].read_bytes(), payload)

    def test_05_payload_bin_parser_and_extractor(self) -> None:
        raw_part = b"PAYLOAD_SYSTEM_BLOCK_0" + b"\x00" * (4096 - 22)
        xz_blob = lzma.compress(raw_part)
        ext = _pb_varint(1, 0) + _pb_varint(2, 1)
        op = _pb_varint(1, cb.OP_REPLACE_XZ) + _pb_varint(2, 0) + _pb_varint(3, len(xz_blob)) + _pb_bytes(6, ext)
        pinfo = _pb_varint(1, len(raw_part))
        part_upd = _pb_bytes(1, b"system") + _pb_bytes(7, pinfo) + _pb_bytes(8, op)
        manifest = _pb_varint(3, 4096) + _pb_bytes(13, part_upd)

        pbin = self.tmp / "payload.bin"
        pbin.write_bytes(
            cb.PAYLOAD_MAGIC
            + struct.pack(">QQI", 2, len(manifest), 0)
            + manifest
            + xz_blob
        )
        m = cb.parse_payload_bin(pbin)
        self.assertEqual(m.partitions[0].name, "system")
        out = cb.extract_payload_bin(pbin, self.tmp / "pay_out")
        self.assertEqual(out[0].read_bytes(), raw_part)

    def test_06_ota_metadata_parsers(self) -> None:
        sam_xml = """<firmware><model>SM-S711W</model><cc>XAC</cc><version><latest>S711WVLS8FZJ5/S711WOYV8FZJ5/S711WVLS8FZJ5</latest><upgrade><value>S711WVLS8FZI5</value></upgrade></version></firmware>"""
        sam = fetch_samsung_fota.parse_version_xml(sam_xml)
        self.assertEqual(sam["model"], "SM-S711W")
        self.assertIn("S711WVLS8FZJ5", sam["latest"])

        honor_xml = """<root><file><spath>update_full_base.zip</spath><dpath>update_full_base.zip</dpath><sha256>abc</sha256><size>5368709120</size></file></root>"""
        fl = fetch_honor_ota.parse_filelist_xml(honor_xml)
        self.assertEqual(fl[0]["size"], "5368709120")

    def test_07_elf_deps_vintf_selinux_and_build_prop(self) -> None:
        # Compile a minimal ELF shared object using gcc to test readelf DT_NEEDED analysis
        sys_dir = self.tmp / "system" / "lib64"
        ven_dir = self.tmp / "vendor" / "lib64"
        sys_dir.mkdir(parents=True)
        ven_dir.mkdir(parents=True)
        c_src = self.tmp / "dummy.c"
        c_src.write_text("int magicos_bridge_ok(void) { return 1; }\n", encoding="utf-8")
        so_path = sys_dir / "libmagicos_test.so"
        subprocess.run(["gcc", "-shared", "-fPIC", str(c_src), "-o", str(so_path)], check=True)
        elf_rep = analyze_elf_deps.analyze_trees({"system": self.tmp / "system", "vendor": self.tmp / "vendor"})
        self.assertEqual(elf_rep["elf_count"], 1)
        self.assertEqual(elf_rep["treble_violation_count"], 0)

        # VINTF manifest vs matrix
        v_man = self.tmp / "manifest.xml"
        v_man.write_text(
            '<manifest version="7.0" type="device">'
            '<hal format="aidl"><name>android.hardware.camera.provider</name><version>2</version></hal>'
            '<hal format="aidl"><name>android.hardware.graphics.composer3</name><version>2</version></hal>'
            '</manifest>',
            encoding="utf-8",
        )
        f_mat = self.tmp / "matrix.xml"
        f_mat.write_text(
            '<compatibility-matrix version="7.0" type="framework">'
            '<hal format="aidl"><name>android.hardware.camera.provider</name><version>1-2</version></hal>'
            '</compatibility-matrix>',
            encoding="utf-8",
        )
        vrep = validate_vintf.validate_vintf([v_man], [f_mat])
        self.assertTrue(vrep["passed"])

        # SELinux contexts
        s_ctx = self.tmp / "sys_service_contexts"
        v_ctx = self.tmp / "ven_service_contexts"
        s_ctx.write_text(
            "SurfaceFlinger u:object_r:surfaceflinger_service:s0\n"
            "android.hardware.audio.core u:object_r:hal_audio_service:s0\n"
            "android.hardware.sensors.ISensors u:object_r:hal_sensors_service:s0\n"
            "android.hardware.biometrics.fingerprint.IFingerprint u:object_r:hal_fingerprint_service:s0\n"
            "android.hardware.power.IPower u:object_r:hal_power_service:s0\n"
            "android.hardware.health.IHealth u:object_r:hal_health_service:s0\n",
            encoding="utf-8",
        )
        v_ctx.write_text("android.hardware.camera.provider.ICameraProvider u:object_r:hal_camera_service:s0\n", encoding="utf-8")
        srep = validate_selinux.validate_contexts([s_ctx], [v_ctx], kind="service_contexts")
        self.assertTrue(srep["passed"])

        # build.prop patcher + all compat_layer/*.prop overlays
        donor_props = patch_build_prop.parse_props(
            "ro.product.system.model=PGT-N19\n"
            "ro.config.hw_foldable=true\n"
            "ro.config.hw_screen_fold=true\n"
            "persist.sys.horae.enable=1\n"
            "ro.hihonor.magicos.version=10.0\n"
        )
        overlays = [patch_build_prop.parse_props(p.read_text()) for p in sorted((ROOT_DIR / "compat_layer").rglob("*.prop"))]
        merged, removed = patch_build_prop.apply_prop_patches(donor_props, overlays)
        prep = patch_build_prop.validate_props(merged)
        self.assertTrue(prep["passed"], prep["errors"])
        self.assertIn("ro.config.hw_screen_fold", removed)
        self.assertEqual(merged["ro.config.hw_foldable"], "false")
        self.assertEqual(merged["persist.sys.horae.enable"], "0")
        self.assertEqual(merged["ro.hihonor.magicos.version"], "10.0")
        self.assertEqual(merged["ro.product.system.device"], "r11q")

    def test_08_sec_ril_arm64_and_smali_patchers(self) -> None:
        ril_so = self.tmp / "libsec-ril.so"
        ril_so.write_bytes(b"\x00" * 128 + patch_sec_ril.SEQ_X21 + b"\x00" * 64)
        out_so = self.tmp / "libsec-ril.patched.so"
        rep = patch_sec_ril.patch_sec_ril(ril_so, out_so)
        self.assertTrue(rep["patch_applied"])
        self.assertEqual(out_so.read_bytes()[136:140], patch_sec_ril.ARM64_NOP)
        rep2 = patch_sec_ril.patch_sec_ril(out_so, out_so, check_only=True)
        self.assertEqual(rep2["status"], "already_patched")

        smali_root = self.tmp / "smali_root"
        su_dir = smali_root / "smali_classes2" / "android" / "hardware" / "camera2" / "utils"
        su_dir.mkdir(parents=True)
        (su_dir / "SurfaceUtils.smali").write_text(
            ".method public static checkConstrainedHighSpeedSurfaces(Ljava/util/Collection;Landroid/util/Size;)V\n"
            "    .locals 2\n"
            "    invoke-interface {p0}, Ljava/util/Collection;->size()I\n"
            "    move-result v0\n"
            "    const/4 v1, 0x2\n"
            "    if-gt v0, v1, :cond_0\n"
            "    :cond_0\n"
            "    return-void\n"
            ".end method\n",
            encoding="utf-8",
        )
        fp_dir = smali_root / "smali_classes2" / "com" / "android" / "server" / "biometrics" / "sensors" / "fingerprint"
        fp_dir.mkdir(parents=True)
        (fp_dir / "FingerprintService.smali").write_text(
            ".method private getProviders(Landroid/hardware/fingerprint/FingerprintSensorConfigurations;)Ljava/util/List;\n"
            "    .locals 4\n"
            "    invoke-virtual {p1}, Landroid/hardware/fingerprint/FingerprintSensorConfigurations;->getResetLockoutRequiresHardwareAuthToken()Z\n"
            "    move-result v3\n"
            "    return-object v0\n"
            ".end method\n",
            encoding="utf-8",
        )
        r_cam = patch_magicos_services.patch_highspeed_camera_surfaces(smali_root)
        r_fp = patch_magicos_services.patch_fingerprint_aidl_probe(smali_root)
        self.assertEqual(r_cam["status"], "patched")
        self.assertEqual(r_fp["status"], "patched")
        self.assertIn("const/4 v1, 0x4", (su_dir / "SurfaceUtils.smali").read_text())
        self.assertIn("IFingerprint/default", (fp_dir / "FingerprintService.smali").read_text())

    def test_09_vintf_matrix_honor_patcher(self) -> None:
        vman = self.tmp / "vendor_manifest.xml"
        vman.write_text(
            '<manifest version="7.0" type="device">'
            '<hal format="aidl"><name>android.hardware.power</name><version>3</version></hal>'
            '</manifest>',
            encoding="utf-8",
        )
        mat = self.tmp / "compat_honor.xml"
        mat.write_text(
            '<compatibility-matrix version="9.0" type="framework">'
            '<hal format="aidl"><name>vendor.honor.hardware.aiservice</name></hal>'
            '<hal format="aidl"><name>android.hardware.power</name><version>1-3</version></hal>'
            '<hal format="aidl"><name>vendor.qti.hardware.perf2</name></hal>'
            '</compatibility-matrix>',
            encoding="utf-8",
        )
        out_mat = self.tmp / "compat_honor_patched.xml"
        vhals = patch_vintf_matrix.collect_vendor_hals([vman])
        rep = patch_vintf_matrix.patch_compatibility_matrix(mat, out_mat, vendor_hals=vhals)
        self.assertEqual(rep["marked_optional_count"], 2)
        self.assertEqual(rep["kept_required"], ["aidl:android.hardware.power"])
        vcheck = validate_vintf.validate_vintf([vman], [out_mat])
        self.assertTrue(vcheck["passed"])

    def test_10_erofs_packing_metadata(self) -> None:
        stage = self.tmp / "stage"
        (stage / "system" / "etc" / "selinux").mkdir(parents=True)
        (stage / "system" / "etc" / "selinux" / "plat_file_contexts").write_text(
            "/system(/.*)? u:object_r:system_file:s0\n", encoding="utf-8"
        )
        (stage / "system" / "etc" / "fs_config_files").write_text("system/bin/sh 0 2000 0755\n", encoding="utf-8")
        fc = pack_system_erofs.prepare_merged_file_contexts(stage, self.tmp / "fc_out")
        cfg = pack_system_erofs.prepare_fs_config_root(stage, self.tmp / "cfg_out")
        self.assertIn("u:object_r:system_file:s0", fc.read_text())
        self.assertIn("u:object_r:firmware_file:s0", fc.read_text())
        self.assertTrue((cfg / "etc" / "fs_config_files").is_file())

    def test_11_container_runtime_isolation_and_apk(self) -> None:
        rt = ROOT_DIR / "container_runtime"
        self.assertTrue(rt.is_dir(), "container_runtime missing")
        for req in (
            "oneos_switch.sh", "guest_prepare.sh", "guest_start.sh", "guest_props.sh",
            "return_to_oneui.sh", "libsec-ril-patch.sh", "check_host_apex.sh",
            "bridges.sh", "fold8_coloros.sh", "guest_google.sh", "zygote_exec",
            "guards.txt", "services_patched.jar",
        ):
            self.assertTrue((rt / req).is_file(), f"Missing container asset {req}")
        for sh_file in sorted(rt.glob("*.sh")):
            text = sh_file.read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("/data/local/tmp/oneos", text, f"OxygenOS stage collision in {sh_file.name}")
            res = subprocess.run(["sh", "-n", str(sh_file)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"sh -n failed on {sh_file.name}: {res.stderr}")
        self.assertIn('STAGE="/data/local/tmp/magicos10"', (rt / "oneos_switch.sh").read_text())
        self.assertIn('STAGE="/data/local/tmp/magicos10"', (rt / "guest_prepare.sh").read_text())
        # Verify guards.txt secims marker and hashes match staged jars
        guards_txt = (rt / "guards.txt").read_text()
        self.assertIn("secims", guards_txt)
        jar_sha = hashlib.sha256((rt / "services_patched.jar").read_bytes()).hexdigest()
        self.assertIn(f"{jar_sha}  services_patched.jar", guards_txt)
        fw_jar = rt / "framework_patched.jar"
        self.assertTrue(fw_jar.is_file(), "framework_patched.jar missing from container_runtime")
        fw_sha = hashlib.sha256(fw_jar.read_bytes()).hexdigest()
        self.assertIn(f"{fw_sha}  framework_patched.jar", guards_txt)

        apk = ROOT_DIR / "out" / "MagicOS10-S23FE-Switcher.apk"
        apksigner = Path("/home/jaydenokougha/Android/Sdk/build-tools/36.0.0/apksigner")
        if apk.is_file() and apksigner.is_file():
            vr = subprocess.run([str(apksigner), "verify", str(apk)], capture_output=True, text=True)
            self.assertEqual(vr.returncode, 0, f"APK signature verification failed: {vr.stderr}")

        if apk.is_file():
            with zipfile.ZipFile(apk) as archive:
                prefix = "assets/container/"
                _, *payloads = archive.read(prefix + "magicos-apex.list").decode().splitlines()
                self.assertTrue({"art_payload.img", "hnextservices_payload.img", "qperformance_payload.img",
                                 "uxperformance_payload.img"} <= set(payloads))
                for name in payloads:
                    self.assertGreater(archive.getinfo(prefix + name).file_size, 1024)
                requirements = archive.read(prefix + "oneos-apex-requires.txt").decode().splitlines()
                art = next(row.split() for row in requirements if row.startswith("com.android.art "))
                self.assertIn("libvndksupport.so", art)
                jni = archive.read(prefix + "oneos-apex-jni.txt").decode().splitlines()
                self.assertIn("com.android.appsearch com_android_appsearch libicing.so", jni)
                input_library = archive.read(prefix + "libinputflinger_patched.so")
                offset = 0x215168
                self.assertEqual(input_library[offset:offset + 4], bytes.fromhex("1f2003d5"))
                donor_library = (
                    input_library[:offset] + bytes.fromhex("129e0394") + input_library[offset + 4:]
                )
                self.assertEqual(
                    hashlib.sha256(donor_library).hexdigest(),
                    "a87469650faeadbc8e8849c3a3dfc6f60597b377e45bd2341f7befda97266d42",
                )
                switch = archive.read(prefix + "oneos_switch.sh").decode()
                preflight_assets = next(
                    line.split(";", 1)[0].split()[3:]
                    for line in switch.splitlines()
                    if line.strip().startswith("for need in check-magicos-apex.sh ")
                )
                for asset in (
                    "magicos-apex.list",
                    "libinputflinger_patched.so",
                    "services-magic_patched.jar",
                    "framework-magic_patched.jar",
                ):
                    self.assertIn(asset, preflight_assets)
                prepare = archive.read(prefix + "guest_prepare.sh").decode()
                self.assertIn('mount --bind "$VRR_PATCH" "$VRR_LIB"', prepare)
                self.assertIn(prefix + "services-magic_patched.jar", archive.namelist())
                self.assertIn('no_symlink "log/bt"', prepare)
                self.assertIn("added Samsung modem voice ports to the guest policy", prepare)
                self.assertIn("registered the guest HONOR NFC library", prepare)
                google = archive.read(prefix + "guest_google.sh").decode()
                self.assertIn("ONEOS_GUEST_PLAY_STORE_ONLY", google)
                preflight = archive.read(prefix + "check-magicos-apex.sh").decode()
                host_digest = next(line.split("=", 1)[1] for line in preflight.splitlines()
                                   if line.startswith("host_framework="))
                self.assertRegex(host_digest, r"^[a-f0-9]{64}$")

    def test_12_magicos_container_services_guards(self) -> None:
        import patch_magicos_container_services as pmcs

        sm = self.tmp / "srv"
        s2 = sm / "smali_classes2"
        (s2 / "com" / "android" / "server" / "pm").mkdir(parents=True)
        (s2 / "com" / "android" / "server" / "usage").mkdir(parents=True)
        (s2 / "com" / "android" / "server" / "display").mkdir(parents=True)

        (s2 / "com" / "android" / "server" / "pm" / "UserDataPreparer.smali").write_text(
            ".method public destroyUserDataLI(Ljava/lang/String;II)V\n"
            "    .locals 1\n"
            "    return-void\n"
            ".end method\n"
            ".method prepare()V\n"
            "    .locals 1\n"
            "    invoke-interface {v0}, Landroid/os/IInstalld;->destroyUserData(Ljava/lang/String;II)V\n"
            "    invoke-interface {v0}, Landroid/os/IVold;->destroyUserStorage(Ljava/lang/String;II)V\n"
            "    invoke-interface {v0}, Landroid/os/IVold;->prepareUserStorage(Ljava/lang/String;II)V\n"
            "    invoke-static {v0}, Landroid/security/AndroidKeyStoreMaintenance;->clearNamespace(IJ)I\n"
            "    invoke-static {p0}, Lcom/android/server/pm/HwPackageManagerServiceUtils;->reportPmsPrepareUserDataFailed(Landroid/content/Context;)V\n"
            "    return-void\n"
            ".end method\n",
            encoding="utf-8",
        )
        (s2 / "com" / "android" / "server" / "StorageManagerService.smali").write_text(
            ".method public isCeStorageUnlocked(I)Z\n    .locals 1\n    const/4 v0, 0x0\n    return v0\n.end method\n",
            encoding="utf-8",
        )
        (s2 / "com" / "android" / "server" / "usage" / "StorageStatsService.smali").write_text(
            ".method public isQuotaSupported(Ljava/lang/String;Ljava/lang/String;)Z\n    .locals 1\n    const/4 v0, 0x1\n    return v0\n.end method\n",
            encoding="utf-8",
        )
        dirs = pmcs.apply_storage_guards(str(sm))
        self.assertIn("smali_classes2", dirs)
        prep_txt = (s2 / "com" / "android" / "server" / "pm" / "UserDataPreparer.smali").read_text()
        self.assertNotIn("HwPackageManagerServiceUtils;->reportPmsPrepareUserDataFailed", prep_txt)
        self.assertIn("# OneOS: never destroy user data", prep_txt)


    def test_13_app_id_pad_follows_ksu_guard(self) -> None:
        from patch_magicos_container_services import apply_app_id_offset

        path = self.tmp / "smali_classes2/com/android/server/pm/AppIdSettingMap.smali"
        path.parent.mkdir(parents=True)
        path.write_text(
            "    if-nez v1, :oneos_ksu_mgr_done\n"
            "    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n"
            "    :oneos_ksu_mgr_done\n"
            "    # ignore reserved HONOR UIDs below 15000\n"
            "    # retryNewUserIdLPw rescan starts at index 5000\n"
        )
        apply_app_id_offset(str(self.tmp))
        correct = path.read_text()
        label, _, pad = correct.partition("    :oneos_ksu_mgr_done\n")
        self.assertNotIn(":oneos_appid_first_ok", label)
        self.assertIn(":oneos_appid_first_ok", pad)

        # The earlier build inserted the same block at the first branch operand.
        guard_branch, ksu_check = label.split("    invoke-virtual", 1)
        block, rest = pad.split("    # ignore reserved HONOR UIDs below 15000\n", 1)
        path.write_text(guard_branch + block + "    invoke-virtual" + ksu_check
                        + "    :oneos_ksu_mgr_done\n"
                        + "    # ignore reserved HONOR UIDs below 15000\n" + rest)
        apply_app_id_offset(str(self.tmp))
        self.assertEqual(path.read_text(), correct)


    def test_14_optional_honor_factory_hal(self) -> None:
        from patch_magicos_container_services import apply_optional_honor_factory_hal

        name = "vendor/honor/hardware/hwfactoryinterface/V1_1/IHwFactoryInterface"
        path = self.tmp / "smali_classes3" / (name + ".smali")
        path.parent.mkdir(parents=True)
        path.write_text(
            f".method public static getService(Ljava/lang/String;)L{name};\n"
            "    .locals 1\n"
            "    invoke-static {v0, p0}, Landroid/os/HwBinder;->getService"
            "(Ljava/lang/String;Ljava/lang/String;)Landroid/os/IHwBinder;\n\n"
            "    move-result-object p0\n"
            "    return-object p0\n"
            ".end method\n"
        )
        self.assertEqual(apply_optional_honor_factory_hal(str(self.tmp)), {"smali_classes3"})
        patched = path.read_text()
        self.assertIn(".catch Ljava/util/NoSuchElementException;", patched)
        self.assertIn("return-object p0", patched)
        self.assertIn("return-object v0", patched)
        apply_optional_honor_factory_hal(str(self.tmp))
        self.assertEqual(path.read_text(), patched)


    def test_15_samsung_apex_proxy_is_read_only(self) -> None:
        from patch_magicos_container_services import apply_samsung_apex_proxy

        path = self.tmp / "smali/android/apex/IApexService$Stub$Proxy.smali"
        path.parent.mkdir(parents=True)
        donor_methods = (
            ("getActivePackages", "v3", "8"),
            ("getAllPackages", "v3", "9"),
            ("getSessions", "v3", "5"),
            ("getStagedSessionInfo", "v3", "6"),
            ("getStagedApexInfos", "v4", "7"),
            ("calculateSizeForCompressedApex", "v4", "18"),
            ("getInstalledHepInfo", "v3", "a"),
            ("revertActiveSessions", "v3", "d"),
        )
        path.write_text("".join(
            f".method public blacklist {name}()V\n"
            "    .locals 5\n"
            f"    const/16 {register}, 0x{code}\n"
            "    invoke-interface {v2, v3, v0, v1, v4}, Landroid/os/IBinder;->transact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z\n"
            ".end method\n"
            for name, register, code in donor_methods
        ))
        apply_samsung_apex_proxy(str(self.tmp))
        result = path.read_text()
        self.assertEqual(result.count("Landroid/os/IBinder;->transact("), 6)
        self.assertIn("new-array v0, v0, [Landroid/apex/HepInfo;", result)
        self.assertIn("Guest APEX service is read-only", result)
        self.assertIn("const/16 v4, 0x15", result)
        apply_samsung_apex_proxy(str(self.tmp))
        self.assertEqual(path.read_text(), result)


    def test_16_camera_metadata_uses_samsung_parcel(self) -> None:
        from patch_magicos_container_services import apply_samsung_camera_metadata_proxy

        path = self.tmp / "smali_classes2/android/hardware/ICameraService$Stub$Proxy.smali"
        path.parent.mkdir(parents=True)
        path.write_text(
            ".method public blacklist getCameraCharacteristics(Ljava/lang/String;II"
            "Landroid/content/AttributionSourceState;I)"
            "Landroid/hardware/camera2/impl/CameraMetadataNative;\n"
            "    invoke-virtual {v0, p3}, Landroid/os/Parcel;->writeInt(I)V\n"
            "    invoke-virtual {v0, p4, v2}, Landroid/os/Parcel;->writeTypedObject(Landroid/os/Parcelable;I)V\n"
            ".end method\n"
            ".method public blacklist connectDevice(Landroid/hardware/camera2/ICameraDeviceCallbacks;"
            "Ljava/lang/String;IIILandroid/content/AttributionSourceState;IZ)Landroid/hardware/camera2/ICameraDeviceUser;\n"
            "    invoke-virtual {v0, p5}, Landroid/os/Parcel;->writeInt(I)V\n"
            "    invoke-virtual {v0, p6, v2}, Landroid/os/Parcel;->writeTypedObject(Landroid/os/Parcelable;I)V\n"
            ".end method\n"
        )
        apply_samsung_camera_metadata_proxy(str(self.tmp))
        patched = path.read_text()
        self.assertEqual(patched.count("Landroid/os/Parcel;->writeInt(I)V"), 12)
        self.assertNotIn("{v0, p3}", patched)
        self.assertNotIn("{v0, p5}", patched)
        self.assertIn("{v0, p6, v2}", patched)
        self.assertIn("{v0, p4, v2}", patched)
        apply_samsung_camera_metadata_proxy(str(self.tmp))
        self.assertEqual(path.read_text(), patched)


    def test_17_battery_led_is_optional(self) -> None:
        from patch_magicos_container_services import apply_optional_battery_light

        path = self.tmp / "smali/com/android/server/BatteryService.smali"
        path.parent.mkdir(parents=True)
        path.write_text(
            ".method private processValuesLocked(Z)V\n"
            "    invoke-virtual {v0}, Lcom/android/server/BatteryService;->updateLight()V\n"
            "    return-void\n.end method\n"
        )
        apply_optional_battery_light(str(self.tmp))
        patched = path.read_text()
        self.assertIn("oneosUpdateBatteryLight(Lcom/android/server/BatteryService;)V", patched)
        before_update, _, _ = patched.partition("invoke-virtual {p0}, Lcom/android/server/BatteryService;->updateLight")
        self.assertIn("getLight(I)Lcom/android/server/lights/LogicalLight;", before_update)
        self.assertEqual(before_update.count("if-eqz v0, :oneos_no_battery_light"), 2)
        apply_optional_battery_light(str(self.tmp))
        self.assertEqual(path.read_text(), patched)


if __name__ == "__main__":
    unittest.main(verbosity=2)
