#!/usr/bin/env python3
"""Samsung FOTA / FUS metadata query, download & .enc4 decryptor.

Implements Samsung's Smart Switch / Bifrost modern whitebox-AES FUS auth
using auth_param.dat + Python stdlib + /usr/bin/openssl for .enc4 decryption.
"""

from __future__ import annotations

import argparse
import hashlib
import http.cookiejar
import json
import os
import struct
import subprocess
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

FOTA_VERSION_URL = "https://fota-cloud-dn.ospserver.net/firmware/{csc}/{model}/version.xml"
FUS_BASE = "https://neofussvr.sslcs.cdngc.net/"
FUS_SMART_CLOUD = "http://cloud-neofussvr.samsungmobile.com/NF_SmartDownloadBinaryForMass.do"
FUS_LEGACY_CLOUD = "http://cloud-neofussvr.samsungmobile.com/NF_DownloadBinaryForMass.do"

DEFAULT_AUTH_PARAM = Path(__file__).resolve().parent.parent / "refs" / "auth_param.dat"
SHIFT_INDICES = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)


def authenticate_block(in_block: bytes, auth_param_path: Path = DEFAULT_AUTH_PARAM) -> bytes:
    """Port of Bifrost CryptUtils.authenticateBlock using Samsung auth_param.dat."""
    if len(in_block) < 16:
        in_block = in_block.ljust(16, b"0")
    data = auth_param_path.read_bytes()
    vals = struct.unpack("<14I", data[:56])
    # vals: magic, alignment, b1_off, b1_sz, b2_off, b2_sz, b5_off, b5_sz, b6_off, b6_sz, b3_off, b3_sz, b4_off, b4_sz
    b1_sz = vals[3]
    b2_sz = vals[5]
    b3_sz = vals[11]
    stream = data[56:]

    temp_block = [0] * 320
    for i in range(16):
        temp_block[i] = in_block[i]

    v15 = [0] * 64
    base_final = b1_sz
    final_src_start = 288

    for j in range(9):
        src_start = j * 32
        next_src_start = (j + 1) * 32
        blk_id_base = j * 16
        src_mid = src_start + 16

        for idx in range(16):
            temp_block[src_start + 16 + idx] = temp_block[src_start + SHIFT_INDICES[idx]]

        for i in range(4):
            i4 = i << 2
            i16 = i << 4
            blk_id_row = blk_id_base + i4
            base262 = base_final + b2_sz + b3_sz + (6144 * (i + (j << 2)))

            for k in range(4):
                idx_val = temp_block[src_mid + i4 + k]
                blk_id = blk_id_row + k
                base257 = (blk_id << 12) + (idx_val << 4)
                sel_offset = base_final + b2_sz + (blk_id << 5)
                src16 = stream[base257 : base257 + 16]
                selector = stream[sel_offset : sel_offset + 32]
                out_start = i16 + (k << 2)

                for out_idx in range(4):
                    acc = 0
                    sel_base = out_idx << 3
                    for bit_idx in range(8):
                        sel_byte = selector[sel_base + bit_idx]
                        src_idx = (sel_byte >> 3) & 0x1F
                        bit_pos = 7 - (sel_byte & 0x7)
                        src_byte = src16[src_idx] if src_idx < 16 else 0
                        acc |= ((src_byte >> bit_pos) & 1) << (7 - bit_idx)
                    v15[out_start + out_idx] = acc & 0xFF

            for k2 in range(4):
                a1 = v15[i16 + k2]
                a2 = v15[i16 + k2 + 4]
                a3 = v15[i16 + k2 + 8]
                a4 = v15[i16 + k2 + 12]
                tbl_base = base262 + 1536 * k2
                tbl = stream[tbl_base : tbl_base + 1536]
                hi1 = ((a1 & 0xF0) | (a2 >> 4)) & 0xFF
                lo1 = (((a1 & 0x0F) << 4) | (a2 & 0x0F)) & 0xFF
                v6 = ((16 * tbl[hi1]) ^ tbl[256 + lo1]) & 0xFF
                hi2 = ((a3 & 0xF0) | (a4 >> 4)) & 0xFF
                lo2 = (((a3 & 0x0F) << 4) | (a4 & 0x0F)) & 0xFF
                v7 = ((16 * tbl[512 + hi2]) ^ tbl[768 + lo2]) & 0xFF
                hi3 = ((v6 & 0xF0) | (v7 >> 4)) & 0xFF
                lo3 = (((v6 & 0x0F) << 4) | (v7 & 0x0F)) & 0xFF
                temp_block[next_src_start + i4 + k2] = ((16 * tbl[1024 + hi3]) ^ tbl[1280 + lo3]) & 0xFF

    out_block = bytearray(16)
    for idx in range(16):
        pos = base_final + (idx << 8) + temp_block[SHIFT_INDICES[idx] + final_src_start]
        out_block[idx] = stream[pos]
    return bytes(out_block)


def get_logic_check(inp: str, nonce: str) -> str:
    if len(inp) < 16:
        raise ValueError(f"logic check input too short: {inp!r}")
    return "".join(inp[ord(c) & 0xF] for c in nonce)


def normalize_vercode(vercode: str) -> str:
    parts = vercode.strip().split("/")
    if len(parts) == 3:
        parts.append(parts[0])
    if len(parts) >= 3 and parts[2] == "":
        parts[2] = parts[0]
    return "/".join(parts)


def parse_version_xml(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    fw = root if root.tag == "firmware" else root.find("./firmware")
    if fw is None:
        raise ValueError("Missing <firmware> element in version.xml")
    ver_el = fw.find("./version")
    latest = ""
    upgrades = []
    if ver_el is not None:
        lat_el = ver_el.find("./latest")
        if lat_el is not None and lat_el.text:
            latest = lat_el.text.strip()
        for up in ver_el.findall("./upgrade/value"):
            if up.text:
                upgrades.append(up.text.strip())
    return {
        "model": (fw.findtext("./model") or "").strip(),
        "csc": (fw.findtext("./cc") or "").strip(),
        "latest": latest,
        "upgrade_count": len(upgrades),
        "recent_upgrades": upgrades[-5:],
    }


def fetch_version_xml(model: str, csc: str, timeout: int = 15) -> dict:
    url = FOTA_VERSION_URL.format(csc=csc, model=model)
    req = urllib.request.Request(url, headers={"User-Agent": "Kies2.0_FUS"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    data = parse_version_xml(raw)
    data["source_url"] = url
    return data


def _build_smart_inform_xml(fw_ver: str, model: str, region: str, nonce: str) -> bytes:
    fusmsg = ET.Element("FUSMsg")
    hdr = ET.SubElement(fusmsg, "FUSHdr")
    ET.SubElement(hdr, "ProtoVer").text = "1"
    ET.SubElement(hdr, "SessionID").text = "0"
    ET.SubElement(hdr, "MsgID").text = "1"
    body = ET.SubElement(fusmsg, "FUSBody")
    put = ET.SubElement(body, "Put")
    ET.SubElement(put, "CmdID").text = "1"
    fields = {
        "REQUEST_TYPE": "2",
        "BINARY_SW_VERSION": fw_ver,
        "DEVICE_SN_NUMBER": "",
        "BINARY_LOCAL_CODE": region,
        "BINARY_MODEL_NAME": model,
        "ACCESS_MODE": "1",
        "BINARY_NATURE": "1",
        "LOGIC_CHECK": get_logic_check(fw_ver, nonce),
    }
    for k, v in fields.items():
        el = ET.SubElement(put, k)
        ET.SubElement(el, "Data").text = v
    cl = ET.SubElement(put, "CLIENT_LANGUAGE")
    ET.SubElement(cl, "Type").text = "ISO 3166-1-alpha-3"
    ET.SubElement(cl, "Data").text = "1033"
    get_el = ET.SubElement(body, "Get")
    ET.SubElement(get_el, "CmdID").text = "2"
    ET.SubElement(get_el, "BINARY_SW_VERSION")
    return ET.tostring(fusmsg)


def _build_smart_init_xml(filename: str, fw_ver: str, region: str, model_type: str, nonce: str) -> bytes:
    special = filename[len(filename) - 25 : len(filename) - 9]
    fusmsg = ET.Element("FUSMsg")
    hdr = ET.SubElement(fusmsg, "FUSHdr")
    ET.SubElement(hdr, "ProtoVer").text = "1"
    ET.SubElement(hdr, "SessionID").text = "0"
    ET.SubElement(hdr, "MsgID").text = "1"
    body = ET.SubElement(fusmsg, "FUSBody")
    put = ET.SubElement(body, "Put")
    fields = {
        "BINARY_NAME": filename,
        "BINARY_SW_VERSION": fw_ver,
        "DEVICE_LOCAL_CODE": region,
        "DEVICE_MODEL_TYPE": model_type,
        "LOGIC_CHECK": get_logic_check(special, nonce),
    }
    for k, v in fields.items():
        if v:
            el = ET.SubElement(put, k)
            ET.SubElement(el, "Data").text = v
    return ET.tostring(fusmsg)


class FUSClient:
    def __init__(self, auth_param_path: Path = DEFAULT_AUTH_PARAM, timeout: int = 30):
        self.auth_param_path = auth_param_path
        self.timeout = timeout
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.nonce = ""
        self.auth = ""
        self.makereq("NF_SmartDownloadGenerateNonce.do")

    def makereq(self, path: str, data: bytes = b"") -> str:
        authv = f'FUS nonce="{self.nonce}", signature="{self.auth}", nc="", type="", realm=""'
        req = urllib.request.Request(
            FUS_BASE + path,
            data=data,
            headers={
                "Authorization": authv,
                "User-Agent": "SMART 2.0",
                "Content-Length": str(len(data)),
            },
            method="POST",
        )
        with self.opener.open(req, timeout=self.timeout) as resp:
            if "NONCE" in resp.headers:
                raw_nonce = resp.headers["NONCE"].strip()
                self.nonce = raw_nonce[:16]
                self.auth = authenticate_block(self.nonce.encode("utf-8"), self.auth_param_path).hex()
            return resp.read().decode("utf-8", "replace")

    def binary_inform(self, fw_ver: str, model: str, region: str) -> dict:
        fw_norm = normalize_vercode(fw_ver).upper()
        xml_req = _build_smart_inform_xml(fw_norm, model, region, self.nonce)
        resp = self.makereq("NF_SmartDownloadBinaryInform.do", xml_req)
        root = ET.fromstring(resp)
        status = (root.findtext("./FUSBody/Results/Status") or "").strip()
        if status not in ("200", "S00"):
            raise RuntimeError(f"BinaryInform failed with Status={status}: {resp[:400]}")
        filename = root.findtext("./FUSBody/Put/BINARY_NAME/Data") or ""
        size = int(root.findtext("./FUSBody/Put/BINARY_BYTE_SIZE/Data") or "0")
        model_path = root.findtext("./FUSBody/Put/MODEL_PATH/Data") or ""
        model_type = root.findtext("./FUSBody/Put/DEVICE_MODEL_TYPE/Data") or ""
        latest_fw = (
            root.findtext("./FUSBody/Results/BINARY_SW_VERSION/Data")
            or root.findtext("./FUSBody/Results/LATEST_FW_VERSION/Data")
            or fw_norm
        )
        logic_val = root.findtext("./FUSBody/Put/LOGIC_VALUE_FACTORY/Data") or ""
        dec_key = hashlib.md5(get_logic_check(latest_fw, logic_val).encode("utf-8")).digest()
        return {
            "filename": filename,
            "size_bytes": size,
            "model_path": model_path,
            "model_type": model_type,
            "latest_fw": latest_fw,
            "v4_key_hex": dec_key.hex(),
        }

    def download_and_decrypt(self, fw_ver: str, model: str, region: str, out_dir: Path) -> Path:
        info = self.binary_inform(fw_ver, model, region)
        filename = info["filename"]
        size = info["size_bytes"]
        out_dir.mkdir(parents=True, exist_ok=True)
        enc_path = out_dir / filename
        dec_path = out_dir / filename.replace(".enc4", "").replace(".enc2", "")

        if dec_path.exists() and dec_path.stat().st_size > 0:
            return dec_path

        init_xml = _build_smart_init_xml(filename, info["latest_fw"], region, info["model_type"], self.nonce)
        self.makereq("NF_SmartDownloadBinaryInitForMass.do", init_xml)

        existing = enc_path.stat().st_size if enc_path.exists() else 0
        url = FUS_SMART_CLOUD + "?file=" + urllib.parse.quote(info["model_path"] + filename)
        retries = 0
        while existing < size:
            authv = f'FUS nonce="{self.nonce}", signature="{self.auth}", nc="", type="", realm=""'
            headers = {"Authorization": authv, "User-Agent": "SMART 2.0", "Cache-Control": "no-cache"}
            if existing > 0:
                headers["Range"] = f"bytes={existing}-"
            req = urllib.request.Request(url, headers=headers)
            mode = "ab" if existing > 0 else "wb"
            downloaded = existing
            last_report = existing
            try:
                with self.opener.open(req, timeout=180) as resp, open(enc_path, mode) as outf:
                    while True:
                        chunk = resp.read(2 * 1024 * 1024)
                        if not chunk:
                            break
                        outf.write(chunk)
                        downloaded += len(chunk)
                        if downloaded - last_report >= 512 * 1024 * 1024:
                            last_report = downloaded
                            print(f"  downloaded {downloaded / (1024**3):.2f} / {size / (1024**3):.2f} GiB", flush=True)
                existing = enc_path.stat().st_size
            except Exception as exc:
                retries += 1
                existing = enc_path.stat().st_size if enc_path.exists() else 0
                if retries > 8:
                    raise RuntimeError(f"Download failed after {retries} retries at {existing}/{size}: {exc}") from exc
                print(f"  retrying ({retries}/8) from byte {existing}: {exc}", flush=True)

        subprocess.run(
            ["openssl", "enc", "-d", "-aes-128-ecb", "-K", info["v4_key_hex"], "-nosalt", "-in", str(enc_path), "-out", str(dec_path)],
            check=True,
        )
        enc_path.unlink(missing_ok=True)
        return dec_path


def main() -> int:
    ap = argparse.ArgumentParser(description="Query/download Samsung SM-S711W firmware via FOTA/FUS.")
    ap.add_argument("--model", default="SM-S711W")
    ap.add_argument("--csc", default="XAC")
    ap.add_argument("--fw-ver", help="Explicit 4-part firmware version (defaults to FOTA latest)")
    ap.add_argument("--check-only", action="store_true", help="Only query FOTA version.xml")
    ap.add_argument("--inform", action="store_true", help="Query FUS BinaryInform for exact filename & size")
    ap.add_argument("--parse-xml", type=Path, help="Parse a local version.xml fixture")
    ap.add_argument("--download", action="store_true", help="Download and decrypt firmware into --out-dir")
    ap.add_argument("--out-dir", type=Path, default=Path("magicos10-s23fe/firmware/samsung"))
    args = ap.parse_args()

    if args.parse_xml:
        info = parse_version_xml(args.parse_xml.read_text(encoding="utf-8"))
        print(json.dumps(info, indent=2))
        return 0

    if args.check_only and not args.inform and not args.download:
        info = fetch_version_xml(args.model, args.csc)
        print(json.dumps(info, indent=2))
        return 0

    fw_ver = args.fw_ver
    if not fw_ver:
        fota = fetch_version_xml(args.model, args.csc)
        fw_ver = normalize_vercode(fota["latest"])

    client = FUSClient()
    if args.inform and not args.download:
        info = client.binary_inform(fw_ver, args.model, args.csc)
        print(json.dumps({k: v for k, v in info.items() if k != "v4_key_hex"}, indent=2))
        return 0

    if args.download:
        dec = client.download_and_decrypt(fw_ver, args.model, args.csc, args.out_dir)
        print(json.dumps({"status": "downloaded_and_decrypted", "path": str(dec)}, indent=2))
        return 0

    info = fetch_version_xml(args.model, args.csc)
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
