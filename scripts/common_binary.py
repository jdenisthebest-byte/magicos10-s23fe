#!/usr/bin/env python3
"""Pure-Python binary parsers and extractors for Android & HONOR firmware images.

Supported formats:
  - Android Sparse Image (0xED26FF3A) -> simg2img conversion & header inspection
  - Android Dynamic Partitions (liblp) -> lpdump & lpunpack from super.img
  - Android Boot / VendorBoot Images (ANDROID! / VNDRBOOT) -> header v0..v4 inspection
  - HONOR/Huawei UPDATE.APP -> table listing & sub-image extraction
  - Android OTA payload.bin (CrAU) -> protobuf wire manifest parsing & full-OTA extraction
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import os
import struct
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 1. Android Sparse Image (simg2img)
# ---------------------------------------------------------------------------

SPARSE_HEADER_MAGIC = 0xED26FF3A
SPARSE_HEADER_FMT = "<IHHHHIIII"
SPARSE_HEADER_SIZE = struct.calcsize(SPARSE_HEADER_FMT)  # 28 bytes
CHUNK_HEADER_FMT = "<HHII"
CHUNK_HEADER_SIZE = struct.calcsize(CHUNK_HEADER_FMT)  # 12 bytes

CHUNK_TYPE_RAW = 0xCAC1
CHUNK_TYPE_FILL = 0xCAC2
CHUNK_TYPE_DONT_CARE = 0xCAC3
CHUNK_TYPE_CRC32 = 0xCAC4


@dataclass
class SparseImageInfo:
    major_version: int
    minor_version: int
    file_hdr_sz: int
    chunk_hdr_sz: int
    blk_sz: int
    total_blks: int
    total_chunks: int
    image_checksum: int
    raw_size_bytes: int


def is_sparse_image(path: Path) -> bool:
    with open(path, "rb") as f:
        magic_bytes = f.read(4)
        if len(magic_bytes) < 4:
            return False
        (magic,) = struct.unpack("<I", magic_bytes)
        return magic == SPARSE_HEADER_MAGIC


def inspect_sparse_image(path: Path) -> SparseImageInfo:
    with open(path, "rb") as f:
        hdr = f.read(SPARSE_HEADER_SIZE)
        if len(hdr) < SPARSE_HEADER_SIZE:
            raise ValueError(f"Truncated sparse header in {path}")
        (
            magic,
            major,
            minor,
            file_hdr_sz,
            chunk_hdr_sz,
            blk_sz,
            total_blks,
            total_chunks,
            checksum,
        ) = struct.unpack(SPARSE_HEADER_FMT, hdr)
        if magic != SPARSE_HEADER_MAGIC:
            raise ValueError(f"Invalid sparse magic 0x{magic:08x} in {path}")
        return SparseImageInfo(
            major_version=major,
            minor_version=minor,
            file_hdr_sz=file_hdr_sz,
            chunk_hdr_sz=chunk_hdr_sz,
            blk_sz=blk_sz,
            total_blks=total_blks,
            total_chunks=total_chunks,
            image_checksum=checksum,
            raw_size_bytes=blk_sz * total_blks,
        )


def sparse_to_raw(src_path: Path, dst_path: Path) -> SparseImageInfo:
    info = inspect_sparse_image(src_path)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
        src.seek(info.file_hdr_sz)
        for idx in range(info.total_chunks):
            chdr = src.read(CHUNK_HEADER_SIZE)
            if len(chdr) < CHUNK_HEADER_SIZE:
                raise ValueError(f"Truncated chunk header {idx} in {src_path}")
            chunk_type, _reserved, chunk_sz, total_sz = struct.unpack(CHUNK_HEADER_FMT, chdr)
            if info.chunk_hdr_sz > CHUNK_HEADER_SIZE:
                src.seek(info.chunk_hdr_sz - CHUNK_HEADER_SIZE, os.SEEK_CUR)
            data_sz = total_sz - info.chunk_hdr_sz
            out_bytes = chunk_sz * info.blk_sz

            if chunk_type == CHUNK_TYPE_RAW:
                if data_sz != out_bytes:
                    raise ValueError(
                        f"RAW chunk {idx} size mismatch: data_sz={data_sz}, expected={out_bytes}"
                    )
                remaining = data_sz
                while remaining > 0:
                    buf = src.read(min(4 * 1024 * 1024, remaining))
                    if not buf:
                        raise EOFError(f"Unexpected EOF in RAW chunk {idx}")
                    dst.write(buf)
                    remaining -= len(buf)
            elif chunk_type == CHUNK_TYPE_FILL:
                if data_sz != 4:
                    raise ValueError(f"FILL chunk {idx} invalid data_sz={data_sz}")
                pattern = src.read(4)
                block_pattern = pattern * (info.blk_sz // 4)
                for _ in range(chunk_sz):
                    dst.write(block_pattern)
            elif chunk_type == CHUNK_TYPE_DONT_CARE:
                if data_sz != 0:
                    src.seek(data_sz, os.SEEK_CUR)
                if out_bytes > 0:
                    dst.seek(out_bytes, os.SEEK_CUR)
            elif chunk_type == CHUNK_TYPE_CRC32:
                src.seek(data_sz, os.SEEK_CUR)
            else:
                raise ValueError(f"Unknown sparse chunk type 0x{chunk_type:04x} at chunk {idx}")

        # Ensure exact raw file size even if trailing chunk was DONT_CARE
        dst.truncate(info.raw_size_bytes)
    return info


# ---------------------------------------------------------------------------
# 2. Android Dynamic Partitions (liblp / super.img)
# ---------------------------------------------------------------------------

LP_SECTOR_SIZE = 512
LP_PARTITION_RESERVED_BYTES = 4096
LP_METADATA_GEOMETRY_SIZE = 4096
LP_METADATA_GEOMETRY_MAGIC = 0x616C4467
LP_METADATA_HEADER_MAGIC = 0x414C5030

LP_TARGET_TYPE_LINEAR = 0
LP_TARGET_TYPE_ZERO = 1


@dataclass
class LpPartitionInfo:
    name: str
    group: str
    attributes: int
    size_bytes: int
    extents: List[Tuple[int, int, int]]  # (target_type, num_sectors, physical_sector_or_0)


@dataclass
class LpSuperMetadata:
    major_version: int
    minor_version: int
    slot_count: int
    logical_block_size: int
    super_device_size: int
    groups: Dict[str, int]
    partitions: List[LpPartitionInfo]


def parse_super_metadata(super_raw_path: Path) -> LpSuperMetadata:
    with open(super_raw_path, "rb") as f:
        f.seek(LP_PARTITION_RESERVED_BYTES)
        geom = f.read(52)
        if len(geom) < 52:
            raise ValueError("File too small to contain liblp geometry")
        g_magic, g_struct_sz, _g_sha, _meta_max, slot_count, logical_blk_sz = struct.unpack(
            "<II32sIII", geom
        )
        if g_magic != LP_METADATA_GEOMETRY_MAGIC:
            raise ValueError(
                f"Invalid liblp geometry magic 0x{g_magic:08x} (expected 0x{LP_METADATA_GEOMETRY_MAGIC:08x})"
            )

        meta_offset = LP_PARTITION_RESERVED_BYTES + 2 * LP_METADATA_GEOMETRY_SIZE
        f.seek(meta_offset)
        hdr_prefix = f.read(128)
        if len(hdr_prefix) < 128:
            raise ValueError("Truncated LpMetadataHeader")

        (
            h_magic,
            major,
            minor,
            header_size,
            _hdr_sha,
            tables_size,
            _tables_sha,
        ) = struct.unpack("<IHHII32s" if False else "<IHHI32sI32s", hdr_prefix[:80])
        if h_magic != LP_METADATA_HEADER_MAGIC:
            raise ValueError(
                f"Invalid liblp header magic 0x{h_magic:08x} (expected 0x{LP_METADATA_HEADER_MAGIC:08x})"
            )

        # Four LpMetadataTableDescriptor entries at offset 80..128 (4 * 12 = 48 bytes)
        tables = []
        for i in range(4):
            off, num, esz = struct.unpack("<III", hdr_prefix[80 + i * 12 : 80 + (i + 1) * 12])
            tables.append((off, num, esz))

        tables_start = meta_offset + header_size
        f.seek(tables_start)
        tables_buf = f.read(tables_size)
        if len(tables_buf) < tables_size:
            raise ValueError("Truncated liblp metadata tables")

        part_desc, ext_desc, grp_desc, bdev_desc = tables

        groups_list: List[Tuple[str, int]] = []
        for i in range(grp_desc[1]):
            off = grp_desc[0] + i * grp_desc[2]
            raw_name, _flags, max_sz = struct.unpack("<36sIQ", tables_buf[off : off + 48])
            groups_list.append((raw_name.split(b"\x00", 1)[0].decode("utf-8", "replace"), max_sz))

        extents_list: List[Tuple[int, int, int]] = []
        for i in range(ext_desc[1]):
            off = ext_desc[0] + i * ext_desc[2]
            num_sec, tgt_type, tgt_data, _tgt_src = struct.unpack(
                "<QIQI", tables_buf[off : off + 24]
            )
            extents_list.append((tgt_type, num_sec, tgt_data))

        super_size = 0
        for i in range(bdev_desc[1]):
            off = bdev_desc[0] + i * bdev_desc[2]
            _first_sec, _align, _align_off, dev_sz, _pname, _flags = struct.unpack(
                "<QIIQ36sI", tables_buf[off : off + 64]
            )
            super_size += dev_sz

        partitions: List[LpPartitionInfo] = []
        for i in range(part_desc[1]):
            off = part_desc[0] + i * part_desc[2]
            raw_name, attrs, first_ext, num_ext, grp_idx = struct.unpack(
                "<36sIIII", tables_buf[off : off + 52]
            )
            pname = raw_name.split(b"\x00", 1)[0].decode("utf-8", "replace")
            p_exts = extents_list[first_ext : first_ext + num_ext]
            total_sectors = sum(e[1] for e in p_exts)
            grp_name = groups_list[grp_idx][0] if grp_idx < len(groups_list) else "default"
            partitions.append(
                LpPartitionInfo(
                    name=pname,
                    group=grp_name,
                    attributes=attrs,
                    size_bytes=total_sectors * LP_SECTOR_SIZE,
                    extents=p_exts,
                )
            )

        return LpSuperMetadata(
            major_version=major,
            minor_version=minor,
            slot_count=slot_count,
            logical_block_size=logical_blk_sz,
            super_device_size=super_size,
            groups=dict(groups_list),
            partitions=partitions,
        )


def unpack_super_image(super_raw_path: Path, out_dir: Path, only: Optional[List[str]] = None) -> List[Path]:
    meta = parse_super_metadata(super_raw_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[Path] = []
    with open(super_raw_path, "rb") as src:
        for part in meta.partitions:
            if only and part.name not in only:
                continue
            if part.size_bytes == 0:
                continue
            out_file = out_dir / f"{part.name}.img"
            with open(out_file, "wb") as dst:
                for tgt_type, num_sec, tgt_data in part.extents:
                    byte_len = num_sec * LP_SECTOR_SIZE
                    if tgt_type == LP_TARGET_TYPE_ZERO:
                        dst.write(b"\x00" * byte_len)
                    elif tgt_type == LP_TARGET_TYPE_LINEAR:
                        src.seek(tgt_data * LP_SECTOR_SIZE)
                        rem = byte_len
                        while rem > 0:
                            chunk = src.read(min(4 * 1024 * 1024, rem))
                            if not chunk:
                                raise EOFError(f"Unexpected EOF unpacking {part.name}")
                            dst.write(chunk)
                            rem -= len(chunk)
                    else:
                        raise ValueError(f"Unsupported extent target_type={tgt_type} in {part.name}")
            extracted.append(out_file)
    return extracted


# ---------------------------------------------------------------------------
# 3. Android Boot / VendorBoot Image Header Inspector
# ---------------------------------------------------------------------------

BOOT_MAGIC = b"ANDROID!"
VENDOR_BOOT_MAGIC = b"VNDRBOOT"


@dataclass
class BootImageInfo:
    image_type: str
    header_version: int
    kernel_size: int
    ramdisk_size: int
    os_version_raw: int
    os_version_str: str
    patch_level_str: str
    page_size: int
    cmdline: str


def _decode_os_version(os_ver: int) -> Tuple[str, str]:
    if os_ver == 0:
        return ("0.0.0", "0000-00")
    ver = os_ver >> 11
    patch = os_ver & 0x7FF
    a = (ver >> 14) & 0x7F
    b = (ver >> 7) & 0x7F
    c = ver & 0x7F
    year = 2000 + ((patch >> 4) & 0x7F)
    month = patch & 0xF
    return (f"{a}.{b}.{c}", f"{year:04d}-{month:02d}")


def inspect_boot_image(path: Path) -> BootImageInfo:
    with open(path, "rb") as f:
        hdr = f.read(4096)
    if hdr.startswith(BOOT_MAGIC):
        if len(hdr) < 64:
            raise ValueError(f"Truncated boot header in {path}")
        header_version = struct.unpack("<I", hdr[40:44])[0]
        if header_version in (3, 4):
            _magic, kernel_sz, ramdisk_sz, os_ver, _hdr_sz, _r0, _r1, _r2, _r3, h_ver = struct.unpack(
                "<8sIIIIIIIII", hdr[:44]
            )
            cmdline = hdr[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", "replace")
            page_size = 4096
        else:
            _magic, kernel_sz, _ka, ramdisk_sz, _ra, _ss, _sa, _ta, page_size, h_ver, os_ver = struct.unpack(
                "<8sIIIIIIIIII", hdr[:48]
            )
            cmdline = hdr[64 : 64 + 512].split(b"\x00", 1)[0].decode("utf-8", "replace")
        os_str, patch_str = _decode_os_version(os_ver)
        return BootImageInfo(
            image_type="boot",
            header_version=h_ver,
            kernel_size=kernel_sz,
            ramdisk_size=ramdisk_sz,
            os_version_raw=os_ver,
            os_version_str=os_str,
            patch_level_str=patch_str,
            page_size=page_size,
            cmdline=cmdline,
        )
    elif hdr.startswith(VENDOR_BOOT_MAGIC):
        _magic, h_ver, page_size, _ka, _ra, v_ramdisk_sz = struct.unpack("<8sIIIII", hdr[:28])
        cmdline = hdr[28 : 28 + 2048].split(b"\x00", 1)[0].decode("utf-8", "replace")
        return BootImageInfo(
            image_type="vendor_boot",
            header_version=h_ver,
            kernel_size=0,
            ramdisk_size=v_ramdisk_sz,
            os_version_raw=0,
            os_version_str="n/a",
            patch_level_str="n/a",
            page_size=page_size,
            cmdline=cmdline,
        )
    raise ValueError(f"Unrecognized boot image magic in {path}")


# ---------------------------------------------------------------------------
# 4. HONOR / Huawei UPDATE.APP Parser
# ---------------------------------------------------------------------------

UPDATE_APP_MAGIC = b"\x55\xaa\x5a\xa5"


@dataclass
class UpdateAppEntry:
    name: str
    hardware_id: str
    date: str
    time: str
    sequence: int
    data_offset: int
    size: int


def parse_update_app(path: Path) -> List[UpdateAppEntry]:
    entries: List[UpdateAppEntry] = []
    file_size = path.stat().st_size
    with open(path, "rb") as f:
        pos = 92
        while pos + 98 <= file_size:
            f.seek(pos)
            magic = f.read(4)
            if magic != UPDATE_APP_MAGIC:
                # Scan forward in 4-byte steps if alignment/padding differs
                chunk = f.read(4096)
                idx = chunk.find(UPDATE_APP_MAGIC)
                if idx == -1:
                    break
                pos += 4 + idx
                continue
            hdr_rest = f.read(94)
            if len(hdr_rest) < 94:
                break
            hdr_len, _unk1, hw_id, seq, data_len, date_b, time_b, ftype_b, _blank, _csum, _bsz, _unk2 = struct.unpack(
                "<II8sII16s16s16s16sHHH", hdr_rest
            )
            data_offset = pos + hdr_len
            name = ftype_b.split(b"\x00", 1)[0].decode("ascii", "replace").strip()
            entries.append(
                UpdateAppEntry(
                    name=name,
                    hardware_id=hw_id.split(b"\x00", 1)[0].decode("ascii", "replace"),
                    date=date_b.split(b"\x00", 1)[0].decode("ascii", "replace"),
                    time=time_b.split(b"\x00", 1)[0].decode("ascii", "replace"),
                    sequence=seq,
                    data_offset=data_offset,
                    size=data_len,
                )
            )
            next_pos = data_offset + data_len
            pad = (4 - (next_pos % 4)) % 4
            pos = next_pos + pad
    return entries


def extract_update_app(path: Path, out_dir: Path, only: Optional[List[str]] = None) -> List[Path]:
    entries = parse_update_app(path)
    out_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[Path] = []
    with open(path, "rb") as src:
        for e in entries:
            if only and e.name not in only:
                continue
            dst_path = out_dir / f"{e.name}.img"
            src.seek(e.data_offset)
            rem = e.size
            with open(dst_path, "wb") as dst:
                while rem > 0:
                    buf = src.read(min(4 * 1024 * 1024, rem))
                    if not buf:
                        raise EOFError(f"Unexpected EOF extracting {e.name} from {path}")
                    dst.write(buf)
                    rem -= len(buf)
            extracted.append(dst_path)
    return extracted


# ---------------------------------------------------------------------------
# 5. Android OTA payload.bin Parser (Pure-Python Protobuf Wire Decoder)
# ---------------------------------------------------------------------------

PAYLOAD_MAGIC = b"CrAU"
OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_ZERO = 6
OP_REPLACE_XZ = 8
OP_ZSTD = 11


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _iter_pb_fields(buf: bytes):
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos)
            val = buf[pos : pos + length]
            pos += length
            yield field_num, wire_type, val
        elif wire_type == 1:
            val = buf[pos : pos + 8]
            pos += 8
            yield field_num, wire_type, val
        elif wire_type == 5:
            val = buf[pos : pos + 4]
            pos += 4
            yield field_num, wire_type, val
        else:
            raise ValueError(f"Unsupported protobuf wire_type={wire_type}")


@dataclass
class PayloadInstallOp:
    op_type: int
    data_offset: int
    data_length: int
    dst_extents: List[Tuple[int, int]]  # (start_block, num_blocks)


@dataclass
class PayloadPartition:
    name: str
    size_bytes: int
    operations: List[PayloadInstallOp]


@dataclass
class PayloadManifest:
    version: int
    block_size: int
    data_offset: int
    partitions: List[PayloadPartition]


def _parse_extent(buf: bytes) -> Tuple[int, int]:
    start_block = 0
    num_blocks = 0
    for fnum, wtype, val in _iter_pb_fields(buf):
        if fnum == 1 and wtype == 0:
            start_block = val
        elif fnum == 2 and wtype == 0:
            num_blocks = val
    return start_block, num_blocks


def _parse_install_op(buf: bytes) -> PayloadInstallOp:
    op_type = 0
    data_offset = 0
    data_length = 0
    dst_extents: List[Tuple[int, int]] = []
    for fnum, wtype, val in _iter_pb_fields(buf):
        if fnum == 1 and wtype == 0:
            op_type = val
        elif fnum == 2 and wtype == 0:
            data_offset = val
        elif fnum == 3 and wtype == 0:
            data_length = val
        elif fnum == 6 and wtype == 2:
            dst_extents.append(_parse_extent(val))
    return PayloadInstallOp(op_type, data_offset, data_length, dst_extents)


def _parse_partition_update(buf: bytes) -> PayloadPartition:
    name = ""
    size_bytes = 0
    ops: List[PayloadInstallOp] = []
    for fnum, wtype, val in _iter_pb_fields(buf):
        if fnum == 1 and wtype == 2:
            name = val.decode("utf-8", "replace")
        elif fnum == 7 and wtype == 2:  # new_partition_info (PartitionInfo: field 1=size)
            for pf, pw, pv in _iter_pb_fields(val):
                if pf == 1 and pw == 0:
                    size_bytes = pv
        elif fnum == 8 and wtype == 2:
            ops.append(_parse_install_op(val))
    return PayloadPartition(name=name, size_bytes=size_bytes, operations=ops)


def parse_payload_bin(path: Path) -> PayloadManifest:
    with open(path, "rb") as f:
        hdr = f.read(20)
        if len(hdr) < 20 or hdr[:4] != PAYLOAD_MAGIC:
            raise ValueError(f"Invalid payload.bin magic in {path}")
        version, manifest_size = struct.unpack(">QQ", hdr[4:20])
        meta_sig_size = 0
        if version >= 2:
            meta_sig_size = struct.unpack(">I", f.read(4))[0]
        manifest_bytes = f.read(manifest_size)
        if len(manifest_bytes) < manifest_size:
            raise ValueError(f"Truncated payload manifest in {path}")
        data_offset = f.tell() + meta_sig_size

    block_size = 4096
    partitions: List[PayloadPartition] = []
    for fnum, wtype, val in _iter_pb_fields(manifest_bytes):
        if fnum == 3 and wtype == 0:
            block_size = val
        elif fnum == 13 and wtype == 2:
            partitions.append(_parse_partition_update(val))

    return PayloadManifest(
        version=version,
        block_size=block_size,
        data_offset=data_offset,
        partitions=partitions,
    )


def extract_payload_bin(path: Path, out_dir: Path, only: Optional[List[str]] = None) -> List[Path]:
    manifest = parse_payload_bin(path)
    out_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[Path] = []
    with open(path, "rb") as src:
        for part in manifest.partitions:
            if only and part.name not in only:
                continue
            out_file = out_dir / f"{part.name}.img"
            with open(out_file, "wb") as dst:
                if part.size_bytes:
                    dst.truncate(part.size_bytes)
                for op in part.operations:
                    if not op.dst_extents:
                        continue
                    dst.seek(op.dst_extents[0][0] * manifest.block_size)
                    if op.op_type == OP_ZERO:
                        total_zero = sum(nb * manifest.block_size for _sb, nb in op.dst_extents)
                        dst.write(b"\x00" * total_zero)
                        continue
                    src.seek(manifest.data_offset + op.data_offset)
                    raw_blob = src.read(op.data_length)
                    if op.op_type == OP_REPLACE:
                        data = raw_blob
                    elif op.op_type == OP_REPLACE_BZ:
                        data = bz2.decompress(raw_blob)
                    elif op.op_type == OP_REPLACE_XZ:
                        data = lzma.decompress(raw_blob)
                    elif op.op_type == OP_ZSTD:
                        proc = subprocess.run(
                            ["zstd", "-d", "-c"],
                            input=raw_blob,
                            capture_output=True,
                            check=True,
                        )
                        data = proc.stdout
                    else:
                        raise ValueError(
                            f"Unsupported incremental/unknown op_type={op.op_type} in partition {part.name}"
                        )
                    offset = 0
                    for start_blk, num_blks in op.dst_extents:
                        dst.seek(start_blk * manifest.block_size)
                        chunk_len = num_blks * manifest.block_size
                        dst.write(data[offset : offset + chunk_len])
                        offset += chunk_len
                if part.size_bytes:
                    dst.truncate(part.size_bytes)
            extracted.append(out_file)
    return extracted


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Inspect/extract Android & HONOR firmware images.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_simg = sub.add_parser("simg2img")
    p_simg.add_argument("src", type=Path)
    p_simg.add_argument("dst", type=Path)

    p_lpd = sub.add_parser("lpdump")
    p_lpd.add_argument("super_img", type=Path)

    p_lpu = sub.add_parser("lpunpack")
    p_lpu.add_argument("super_img", type=Path)
    p_lpu.add_argument("out_dir", type=Path)
    p_lpu.add_argument("--only", nargs="*")

    p_boot = sub.add_parser("bootinfo")
    p_boot.add_argument("boot_img", type=Path)

    p_uapp = sub.add_parser("updateapp")
    p_uapp.add_argument("update_app", type=Path)
    p_uapp.add_argument("--extract", type=Path)
    p_uapp.add_argument("--only", nargs="*")

    p_pay = sub.add_parser("payload")
    p_pay.add_argument("payload_bin", type=Path)
    p_pay.add_argument("--extract", type=Path)
    p_pay.add_argument("--only", nargs="*")

    args = parser.parse_args()
    if args.cmd == "simg2img":
        print(json.dumps(asdict(sparse_to_raw(args.src, args.dst)), indent=2))
    elif args.cmd == "lpdump":
        print(json.dumps(asdict(parse_super_metadata(args.super_img)), indent=2))
    elif args.cmd == "lpunpack":
        files = unpack_super_image(args.super_img, args.out_dir, args.only)
        print("\n".join(str(p) for p in files))
    elif args.cmd == "bootinfo":
        print(json.dumps(asdict(inspect_boot_image(args.boot_img)), indent=2))
    elif args.cmd == "updateapp":
        if args.extract:
            files = extract_update_app(args.update_app, args.extract, args.only)
            print("\n".join(str(p) for p in files))
        else:
            print(json.dumps([asdict(e) for e in parse_update_app(args.update_app)], indent=2))
    elif args.cmd == "payload":
        if args.extract:
            files = extract_payload_bin(args.payload_bin, args.extract, args.only)
            print("\n".join(str(p) for p in files))
        else:
            m = parse_payload_bin(args.payload_bin)
            print(json.dumps({
                "version": m.version,
                "block_size": m.block_size,
                "partitions": [{"name": p.name, "size_bytes": p.size_bytes, "ops": len(p.operations)} for p in m.partitions],
            }, indent=2))
