#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rekit -- reverse engineering toolkit (v1).

A single-file, standard-library-only reverse engineering CLI for triage,
inspection, searching, extraction and light-weight disassembly of binaries.
Only the ``disasm`` command has an optional dependency (capstone).

Usage:
    python rekit.py <command> [options]

Contract: docs/SPEC-rekit.md.  Quick reference: README.md next to this file.
"""

import argparse
import datetime
import hashlib
import heapq
import json
import math
import os
import re
import shutil
import struct
import sys
import zipfile
from collections import Counter

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Exit codes (SPEC section 3)
# ---------------------------------------------------------------------------
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_DEP = 3
EXIT_FORMAT = 4
EXIT_PARTIAL = 5

CHUNK = 1 << 20            # streaming chunk: 1 MiB (SPEC section 2)
SCAN_OVERLAP = 16          # scan overlap (SPEC section 2)
HIGH_ENTROPY = 7.2         # per-section / per-block high entropy threshold
MAX_JSON_LIST = 500        # ELF symbol list truncation (SPEC section 3.3)
MAX_HITS = 10000           # defensive cap for scan/search results
MAX_STRINGS = 5000000      # defensive hard cap for --limit 0
MAX_SECTION_ENTROPY = 256 << 20  # avoid pathological entropy work on broken headers

MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "ARM",
    0x01C2: "Thumb",
    0x01C4: "ARMv7",
    0x0166: "MIPS R4000",
    0x0162: "MIPS R3000",
    0x01A2: "SH3",
    0x01A6: "SH4",
    0x01F0: "PowerPC",
    0x01F1: "PowerPC FP",
    0x0200: "IA64",
    0xAA64: "ARM64",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
    0x5128: "RISC-V 128",
}

SUBSYSTEM_NAMES = {
    0: "unknown",
    1: "native",
    2: "windows_gui",
    3: "windows_cui",
    5: "os2_cui",
    7: "posix_cui",
    8: "native_windows",
    9: "windows_ce_gui",
    10: "efi_application",
    11: "efi_boot_service_driver",
    12: "efi_runtime_driver",
    13: "efi_rom",
    14: "xbox",
    16: "windows_boot_application",
}

SUBSYSTEM_DESCRIPTION = {
    1: "native",
    2: "GUI",
    3: "console",
    5: "OS/2 console",
    7: "POSIX console",
    9: "Windows CE GUI",
    10: "EFI application",
    11: "EFI boot service driver",
    12: "EFI runtime driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows boot application",
}

DLL_CHARACTERISTIC_BITS = [
    (0x0020, "high_entropy_va"),
    (0x0040, "aslr"),
    (0x0080, "force_integrity"),
    (0x0100, "dep"),
    (0x0200, "no_isolation"),
    (0x0400, "no_seh"),
    (0x0800, "no_bind"),
    (0x1000, "app_container"),
    (0x2000, "wdm_driver"),
    (0x4000, "cfg"),
    (0x8000, "ts_aware"),
]

SECTION_CHARACTERISTIC_NAMES = [
    (0x00000004, "TYPE_NO_PAD"),
    (0x00000020, "CNT_CODE"),
    (0x00000040, "CNT_INITIALIZED_DATA"),
    (0x00000080, "CNT_UNINITIALIZED_DATA"),
    (0x00000100, "LNK_OTHER"),
    (0x00000200, "LNK_INFO"),
    (0x00000800, "LNK_REMOVE"),
    (0x00001000, "LNK_COMDAT"),
    (0x02000000, "MEM_DISCARDABLE"),
    (0x04000000, "MEM_NOT_CACHED"),
    (0x08000000, "MEM_NOT_PAGED"),
    (0x10000000, "MEM_SHARED"),
    (0x20000000, "MEM_EXECUTE"),
    (0x40000000, "MEM_READ"),
    (0x80000000, "MEM_WRITE"),
]

# Suspicious / known-packer section names (lower-case prefix match).
SUSPICIOUS_SECTION_PREFIXES = [
    ("upx0", "upx"),
    ("upx1", "upx"),
    ("upx2", "upx"),
    (".upx", "upx"),
    (".vlizer", "vlizer"),
    (".themida", "themida"),
    (".vmp0", "vmprotect"),
    (".vmp1", "vmprotect"),
    (".vmp2", "vmprotect"),
    (".aspack", "aspack"),
    (".adata", "aspack"),
    (".packed", "packed"),
    (".mpress", "mpress"),
    (".nsp0", "nspack"),
    (".nsp1", "nspack"),
    (".enigma", "enigma"),
    (".petite", "petite"),
    (".pec", "pecompact"),
    (".boom", "boom"),
    (".ccg", "ccg"),
    (".perplex", "perplex"),
    (".taz", "taz"),
    (".winapi", "winapi"),
    (".y0da", "yodas-protector"),
]

RT_NAMES = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    7: "RT_FONTDIR",
    8: "RT_FONT",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    17: "RT_DLGINCLUDE",
    19: "RT_PLUGPLAY",
    20: "RT_VXD",
    21: "RT_ANICURSOR",
    22: "RT_ANIICON",
    23: "RT_HTML",
    24: "RT_MANIFEST",
}

# (name, magic, description, category) used by scan and magic sniffing.
SCAN_SIGNATURES = [
    ("elf", b"\x7fELF", "ELF executable", "elf"),
    ("zip", b"PK\x03\x04", "zip local file header", "archives"),
    ("gzip", b"\x1f\x8b", "gzip compressed data", "archives"),
    ("bzip2", b"BZh", "bzip2 compressed data", "archives"),
    ("xz", b"\xfd\x37\x7a\x58\x5a\x00", "xz compressed data", "archives"),
    ("lzma", b"\x5d\x00\x00", "lzma raw stream", "archives"),
    ("zstd", b"\x28\xb5\x2f\xfd", "zstandard compressed data", "archives"),
    ("7z", b"7z\xbc\xaf\x27\x1c", "7-zip archive", "archives"),
    ("rar", b"Rar!", "RAR archive", "archives"),
    ("squashfs", b"hsqs", "squashfs filesystem", "filesystems"),
    ("squashfs", b"sqsh", "squashfs filesystem (big-endian)", "filesystems"),
    ("cramfs", b"\x45\x3d\xcd\x28", "cramfs filesystem", "filesystems"),
    ("jffs2", b"\x85\x19\x03\x20", "JFFS2 filesystem", "filesystems"),
    ("uimage", b"\x27\x05\x19\x56", "U-Boot uImage", "filesystems"),
    ("ubi", b"UBI#", "UBI image", "filesystems"),
    ("png", b"\x89PNG\r\n\x1a\n", "PNG image", "images"),
    ("jpeg", b"\xff\xd8\xff", "JPEG image", "images"),
    ("pdf", b"%PDF-", "PDF document", "documents"),
    ("sqlite", b"SQLite format 3\x00", "SQLite database", "files"),
    ("java_class", b"\xca\xfe\xba\xbe", "Java class file", "files"),
    ("dex", b"dex\n", "Dalvik dex file", "files"),
    ("macho", b"\xfe\xed\xfa\xce", "Mach-O 32-bit big-endian", "executables"),
    ("macho", b"\xce\xfa\xed\xfe", "Mach-O 32-bit little-endian", "executables"),
    ("macho", b"\xfe\xed\xfa\xcf", "Mach-O 64-bit big-endian", "executables"),
    ("macho", b"\xcf\xfa\xed\xfe", "Mach-O 64-bit little-endian", "executables"),
    ("ole_cfb", b"\xd0\xcf\x11\xe0", "OLE compound file", "files"),
]

FIND_CATEGORIES = {
    "all": None,
    "pe": {"pe"},
    "elf": {"elf"},
    "archives": {"zip", "gzip", "bzip2", "xz", "lzma", "zstd", "7z", "rar"},
    "filesystems": {"squashfs", "cramfs", "jffs2", "uimage", "ubi", "ext"},
}


# ---------------------------------------------------------------------------
# Errors / output helpers
# ---------------------------------------------------------------------------
class RekitError(Exception):
    """Fatal, user-facing error carrying a SPEC exit code."""

    def __init__(self, message, code=EXIT_FORMAT):
        Exception.__init__(self, message)
        self.message = message
        self.code = code


class Warnings(object):
    """Collects non-fatal parse warnings (deterministic, de-duplicated)."""

    def __init__(self):
        self.items = []

    def add(self, message):
        if len(self.items) < 200 and message not in self.items:
            self.items.append(message)

    def extend(self, messages):
        for message in messages:
            self.add(message)

    def as_list(self):
        return list(self.items)


def configure_streams():
    """Force UTF-8 on stdout/stderr (SPEC section 2)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def emit_json(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, indent=2))
    sys.stdout.write("\n")
    sys.stdout.flush()


def stderr(message):
    sys.stderr.write(str(message) + "\n")
    sys.stderr.flush()


def warn(message):
    stderr("warning: " + str(message))


def _auto_int(value):
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("invalid integer value: %r" % (value,))


def _non_negative_int(value):
    ivalue = _auto_int(value)
    if ivalue < 0:
        raise argparse.ArgumentTypeError("expected a non-negative integer")
    return ivalue


# ---------------------------------------------------------------------------
# Low-level file IO (all parsing goes through bounded pread / streaming)
# ---------------------------------------------------------------------------
def open_read(path):
    try:
        return open(path, "rb")
    except OSError as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise RekitError("cannot open %s: %s" % (path, reason), EXIT_FORMAT)


def file_size(fd):
    try:
        fd.seek(0, os.SEEK_END)
        size = fd.tell()
        fd.seek(0)
        return size
    except OSError as exc:
        raise RekitError("cannot determine file size: %s" % (exc,), EXIT_FORMAT)


def pread(fd, offset, length):
    """Bounded positional read; never raises, returns b'' on short/invalid."""
    if offset is None or length is None:
        return b""
    if offset < 0 or length <= 0:
        return b""
    try:
        fd.seek(offset)
        return fd.read(length)
    except (OSError, ValueError):
        return b""


def read_region(fd, offset, length):
    return pread(fd, offset, length)


def u16(data, offset):
    if len(data) >= offset + 2:
        return struct.unpack_from("<H", data, offset)[0]
    return None


def u32(data, offset):
    if len(data) >= offset + 4:
        return struct.unpack_from("<I", data, offset)[0]
    return None


def u64(data, offset):
    if len(data) >= offset + 8:
        return struct.unpack_from("<Q", data, offset)[0]
    return None


def timestamp_to_utc(value):
    if value is None:
        return None
    try:
        moment = datetime.datetime.fromtimestamp(int(value), datetime.timezone.utc)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def now_unix():
    try:
        return int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    except (OverflowError, OSError, ValueError):
        return 0


def _round(value, digits=4):
    try:
        return round(float(value), digits)
    except (TypeError, ValueError):
        return 0.0


# ---------------------------------------------------------------------------
# Hashing (streaming)
# ---------------------------------------------------------------------------
def hash_stream(fd, warnings=None):
    """Return {'md5','sha1','sha256'} and the number of bytes hashed."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    total = 0
    try:
        fd.seek(0)
        while True:
            chunk = fd.read(CHUNK)
            if not chunk:
                break
            total += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    except OSError as exc:
        if warnings is not None:
            warnings.add("hash read error: %s" % (exc,))
    fd.seek(0)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }, total


# ---------------------------------------------------------------------------
# Entropy (streaming)
# ---------------------------------------------------------------------------
def entropy_of_counter(counter, total):
    if total <= 0:
        return 0.0
    result = 0.0
    for count in counter.values():
        if count:
            probability = count / float(total)
            result -= probability * math.log2(probability)
    return _round(result)


def entropy_of_bytes(data):
    if not data:
        return 0.0
    return entropy_of_counter(Counter(data), len(data))


def entropy_of_region(fd, offset, length, warnings=None):
    """Entropy of fd[offset:offset+length], streamed in 1 MiB chunks."""
    if length is None or length <= 0:
        return 0.0
    if length > MAX_SECTION_ENTROPY:
        if warnings is not None:
            warnings.add("entropy skipped for oversized region (offset=%d size=%d)" % (offset, length))
        return 0.0
    counter = Counter()
    total = 0
    position = offset
    remaining = length
    while remaining > 0:
        chunk = pread(fd, position, min(CHUNK, remaining))
        if not chunk:
            break
        counter.update(chunk)
        total += len(chunk)
        position += len(chunk)
        remaining -= len(chunk)
    return entropy_of_counter(counter, total)


def scan_entropy(fd, size, block_size, top_n=20, include_blocks=False):
    """Stream the whole file; return summary + (optional) full block profile."""
    overall = Counter()
    total = 0
    block_count = 0
    block_sum = 0.0
    high_blocks = 0
    top_heap = []
    blocks = [] if include_blocks else None
    truncated_blocks = False

    def push_top(ent, off):
        key = (ent, -off)
        if len(top_heap) < top_n:
            heapq.heappush(top_heap, key)
        elif top_n > 0 and key > top_heap[0]:
            heapq.heapreplace(top_heap, key)

    try:
        fd.seek(0)
        base = 0
        while True:
            chunk = fd.read(CHUNK)
            if not chunk:
                break
            overall.update(chunk)
            total += len(chunk)
            for start in range(0, len(chunk), block_size):
                block = chunk[start:start + block_size]
                if not block:
                    continue
                ent = entropy_of_bytes(block)
                block_count += 1
                block_sum += ent
                if ent >= HIGH_ENTROPY:
                    high_blocks += 1
                offset = base + start
                if top_n > 0:
                    push_top(ent, offset)
                if include_blocks:
                    if len(blocks) < 1000000:
                        blocks.append({"offset": offset, "entropy": ent})
                    else:
                        truncated_blocks = True
            base += len(chunk)
    except OSError:
        pass
    fd.seek(0)

    top = [{"offset": -neg_off, "entropy": ent} for ent, neg_off in top_heap]
    top.sort(key=lambda item: (-item["entropy"], item["offset"]))
    max_block = top[0]["entropy"] if top else 0.0
    max_block_offset = top[0]["offset"] if top else 0
    summary = {
        "overall": entropy_of_counter(overall, total),
        "max_block": max_block,
        "max_block_offset": max_block_offset,
        "block_size": block_size,
        "mean": _round(block_sum / block_count) if block_count else 0.0,
        "high_block_count": high_blocks,
        "block_count": block_count,
        "top": top,
    }
    if include_blocks:
        summary["blocks"] = blocks
        summary["blocks_truncated"] = truncated_blocks
    return summary


# ---------------------------------------------------------------------------
# Magic sniffing / format detection
# ---------------------------------------------------------------------------
def looks_like_pe(fd, size):
    if size < 0x40:
        return False
    head = pread(fd, 0, 0x40)
    if len(head) < 0x40 or head[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew < 4 or e_lfanew + 4 > size:
        return False
    return pread(fd, e_lfanew, 4) == b"PE\x00\x00"


def describe_magic(head):
    """Best-effort human description for -- and info about -- non-PE/ELF files."""
    if not head:
        return "empty file"
    if head.startswith(b"MZ"):
        return "DOS MZ executable (no valid PE header)"
    matched = magic_matches(head, 0)
    if matched:
        return matched[0][2]
    printable = sum(1 for byte in head[:16] if 32 <= byte < 127)
    if printable >= 12:
        return "ASCII/UTF-8 text"
    return "data"


def magic_matches(buffer, base_offset=0):
    """Return [(absolute_offset, name, description, category)] for every match."""
    hits = []
    length = len(buffer)
    for name, magic, description, category in SCAN_SIGNATURES:
        start = 0
        while True:
            index = buffer.find(magic, start)
            if index < 0:
                break
            hits.append((base_offset + index, name, description, category))
            start = index + 1
            if start >= length:
                break
    # cafebabe disambiguation: java class vs Mach-O universal binary.
    fat = b"\xca\xfe\xba\xbe"
    start = 0
    while True:
        index = buffer.find(fat, start)
        if index < 0:
            break
        if index + 8 <= length:
            nfat = struct.unpack_from(">I", buffer, index + 4)[0]
            if 0 < nfat <= 0x20:
                hits = [hit for hit in hits
                        if not (hit[1] == "java_class" and hit[0] == base_offset + index)]
                hits.append((base_offset + index, "macho", "Mach-O universal binary", "executables"))
        start = index + 1
    return hits


def detect_file_type(fd, size):
    """Return (format, description); format in {pe, elf, zip, macho, unknown}."""
    head = pread(fd, 0, 0x1000)
    if not head:
        return "unknown", "empty file"
    if looks_like_pe(fd, size):
        return "pe", "PE executable"
    if head.startswith(b"\x7fELF"):
        return "elf", "ELF binary"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") or head.startswith(b"PK\x07\x08"):
        return "zip", "Zip archive data"
    if head.startswith(b"\xfe\xed\xfa\xce") or head.startswith(b"\xfe\xed\xfa\xcf"):
        return "macho", "Mach-O binary (big-endian)"
    if head.startswith(b"\xce\xfa\xed\xfe") or head.startswith(b"\xcf\xfa\xed\xfe"):
        return "macho", "Mach-O binary (little-endian)"
    if head.startswith(b"\xca\xfe\xba\xbe") and len(head) >= 8:
        nfat = struct.unpack_from(">I", head, 4)[0]
        if 0 < nfat <= 0x20:
            return "macho", "Mach-O universal binary"
    return "unknown", describe_magic(head)


def format_hint(head):
    """Short format tag for extract's format_hint field."""
    if not head:
        return "empty"
    if head[:2] == b"MZ":
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!"):
        return "rar"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "ole_cfb"
    return "unknown"


# ---------------------------------------------------------------------------
# PE parser (fully defensive; returns partial data + warnings on damage)
# ---------------------------------------------------------------------------
PTR_SIZE = {32: 4, 64: 8}


def _string_from(raw):
    return raw.split(b"\x00", 1)[0].decode("latin-1", "replace")


class PEFile(object):
    """Minimal-but-careful PE/PE+ parser built on bounded preads."""

    MAX_IMPORT_DESCRIPTORS = 4096
    MAX_THUNKS = 65536
    MAX_EXPORTS = 100000
    MAX_RESOURCE_NODES = 20000

    def __init__(self, fd, size, warnings=None, path=""):
        self.fd = fd
        self.size = size
        self.warnings = warnings if warnings is not None else Warnings()
        self.path = path
        self.valid = False
        self.e_lfanew = 0
        self.machine = None
        self.machine_name = None
        self.section_count = 0
        self.timestamp = 0
        self.characteristics = 0
        self.opt_size = 0
        self.pe_magic = None
        self.bitness = 0
        self.pe32plus = False
        self.linkmagic = None
        self.linker_version = ""
        self.entrypoint_rva = 0
        self.base_of_code = 0
        self.base_of_data = 0
        self.image_base = 0
        self.section_alignment = 0
        self.file_alignment = 0
        self.size_of_image = 0
        self.size_of_headers = 0
        self.checksum = 0
        self.subsystem = 0
        self.subsystem_name = "unknown"
        self.dll_characteristics_value = 0
        self.datadirs = [(0, 0)] * 16
        self.sections = []
        self.imports = {}
        self.delay_imports = {}
        self.exports = []
        self.resources = {"count": 0, "types": [], "has_manifest": False}
        self.tls = None
        self.debug = None
        self.signature = {"has_security_dir": False, "cert_size": 0}
        self.overlay = {"offset": 0, "size": 0}
        self.imports_summary = {"dll_count": 0, "function_count": 0, "ordinal_only_count": 0}
        self.packer_hints = []
        self._now = now_unix()

    # -- parsing ---------------------------------------------------------
    def parse(self):
        try:
            self._parse_headers()
            self._parse_sections()
            self._parse_imports()
            self._parse_delay_imports()
            self._parse_exports()
            self._parse_resources()
            self._parse_tls()
            self._parse_debug()
            self._parse_signature()
            self._compute_overlay()
            self._summarize_imports()
            self.packer_hints = self._build_packer_hints()
            self.valid = True
        except (ValueError, struct.error, IndexError, OverflowError) as exc:
            self.warnings.add("PE parse error: %s" % (exc,))
        return self

    def _parse_headers(self):
        if self.size < 0x40:
            raise ValueError("file too small for a DOS header")
        head = pread(self.fd, 0, 0x40)
        if len(head) < 0x40 or head[:2] != b"MZ":
            raise ValueError("missing MZ signature")
        self.e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if self.e_lfanew + 24 > self.size:
            raise ValueError("e_lfanew points beyond end of file")
        signature = pread(self.fd, self.e_lfanew, 4)
        if signature != b"PE\x00\x00":
            raise ValueError("missing PE signature at e_lfanew")
        coff = pread(self.fd, self.e_lfanew + 4, 20)
        if len(coff) < 20:
            raise ValueError("truncated COFF header")
        (self.machine, self.section_count, self.timestamp, _sym_ptr,
         _sym_count, self.opt_size, self.characteristics) = struct.unpack("<HHIIIHH", coff)
        self.machine_name = MACHINE_NAMES.get(self.machine, "unknown(0x%04x)" % self.machine)
        if self.opt_size <= 0:
            raise ValueError("missing optional header")
        opt = pread(self.fd, self.e_lfanew + 24, self.opt_size)
        if len(opt) < 20:
            raise ValueError("truncated optional header")
        magic = u16(opt, 0)
        if magic == 0x10B:
            self.pe_magic = "PE32"
            self.bitness = 32
            self.pe32plus = False
            self.image_base = u32(opt, 28) or 0
            data_dir_offset = 96
            ndirs = u32(opt, 92) or 0
        elif magic == 0x20B:
            self.pe_magic = "PE32+"
            self.bitness = 64
            self.pe32plus = True
            self.image_base = u64(opt, 24) or 0
            data_dir_offset = 112
            ndirs = u32(opt, 108) or 0
        else:
            self.warnings.add("unknown optional header magic 0x%04x" % magic)
            self.pe_magic = "unknown"
            return
        self.linkmagic = magic
        self.linker_version = "%d.%d" % (opt[2] if len(opt) > 2 else 0,
                                        opt[3] if len(opt) > 3 else 0)
        self.entrypoint_rva = u32(opt, 16) or 0
        self.base_of_code = u32(opt, 20) or 0
        if not self.pe32plus:
            self.base_of_data = u32(opt, 24) or 0
        self.section_alignment = u32(opt, 32) or 0
        self.file_alignment = u32(opt, 36) or 0
        self.size_of_image = u32(opt, 56) or 0
        self.size_of_headers = u32(opt, 60) or 0
        self.checksum = u32(opt, 64) or 0
        self.subsystem = u16(opt, 68) or 0
        self.subsystem_name = SUBSYSTEM_NAMES.get(self.subsystem, "unknown(%d)" % self.subsystem)
        self.dll_characteristics_value = u16(opt, 70) or 0
        dirs = []
        for index in range(min(ndirs, 16)):
            if data_dir_offset + index * 8 + 8 > len(opt):
                self.warnings.add("optional header too small for all data directories")
                break
            rva = struct.unpack_from("<I", opt, data_dir_offset + index * 8)[0]
            entry_size = struct.unpack_from("<I", opt, data_dir_offset + index * 8 + 4)[0]
            dirs.append((rva, entry_size))
        while len(dirs) < 16:
            dirs.append((0, 0))
        self.datadirs = dirs

    def _parse_sections(self):
        table_offset = self.e_lfanew + 24 + self.opt_size
        count = self.section_count
        if count > 4096:
            self.warnings.add("implausible section count %d, truncating" % count)
            count = 4096
        sections = []
        for index in range(count):
            raw = pread(self.fd, table_offset + index * 40, 40)
            if len(raw) < 40:
                self.warnings.add("truncated section table at index %d" % index)
                break
            name = _string_from(raw[:8])
            virtual_size = struct.unpack_from("<I", raw, 8)[0]
            virtual_address = struct.unpack_from("<I", raw, 12)[0]
            raw_size = struct.unpack_from("<I", raw, 16)[0]
            raw_offset = struct.unpack_from("<I", raw, 20)[0]
            chars = struct.unpack_from("<I", raw, 36)[0]
            entropy = 0.0
            if raw_offset and raw_size:
                if raw_offset + raw_size > self.size:
                    self.warnings.add("section %s extends past end of file" % name)
                    raw_size_clamped = max(0, self.size - raw_offset)
                    entropy = entropy_of_region(self.fd, raw_offset, raw_size_clamped, self.warnings)
                else:
                    entropy = entropy_of_region(self.fd, raw_offset, raw_size, self.warnings)
            flags = {
                "read": bool(chars & 0x40000000),
                "write": bool(chars & 0x80000000),
                "execute": bool(chars & 0x20000000),
            }
            characteristic_names = [label for bit, label in SECTION_CHARACTERISTIC_NAMES if chars & bit]
            suspicious = bool(flags["write"] and flags["execute"]) or entropy >= HIGH_ENTROPY
            lowered = name.lower()
            for prefix, _label in SUSPICIOUS_SECTION_PREFIXES:
                if lowered.startswith(prefix):
                    suspicious = True
                    break
            if name and not re.match(r"^[\x20-\x7e]+$", name):
                suspicious = True
            sections.append({
                "name": name,
                "rva": virtual_address,
                "vsize": virtual_size,
                "raw_offset": raw_offset,
                "raw_size": raw_size,
                "entropy": entropy,
                "characteristics": characteristic_names,
                "flags": flags,
                "suspicious": suspicious,
            })
        self.sections = sections

    def rva_to_off(self, rva):
        if rva is None or rva < 0:
            return None
        if self.size_of_headers and rva < self.size_of_headers and rva < self.size:
            return rva
        for section in self.sections:
            span = max(section["vsize"], section["raw_size"])
            if section["rva"] <= rva < section["rva"] + span:
                delta = rva - section["rva"]
                if delta < section["raw_size"] and section["raw_offset"] + delta < self.size:
                    return section["raw_offset"] + delta
                return None
        return None

    def va_to_off(self, va):
        if va is None or not self.image_base or va < self.image_base:
            return None
        rva = (va - self.image_base) & 0xFFFFFFFFFFFF
        return self.rva_to_off(rva)

    def read_rva_string(self, rva, max_length=512):
        offset = self.rva_to_off(rva)
        if offset is None:
            return ""
        return _string_from(pread(self.fd, offset, max_length))

    def _read_unicode_string(self, base_offset, relative):
        header = pread(self.fd, base_offset + relative, 2)
        if len(header) < 2:
            return None
        length = struct.unpack("<H", header)[0]
        if length <= 0 or length > 512:
            return None
        body = pread(self.fd, base_offset + relative + 2, length * 2)
        if len(body) < length * 2:
            return None
        try:
            return body.decode("utf-16-le", "replace")
        except (UnicodeDecodeError, LookupError):
            return None

    def _thunk_name(self, value, ordinal_flag):
        if value & ordinal_flag:
            return "#ordinal %d" % (value & 0xFFFF)
        name_offset = self.rva_to_off(value & 0x7FFFFFFF)
        if name_offset is None:
            return "#invalid"
        raw = pread(self.fd, name_offset + 2, 256)
        return _string_from(raw)

    def _read_thunks(self, thunk_rva):
        funcs = []
        offset = self.rva_to_off(thunk_rva)
        if offset is None:
            return funcs, False
        step = 8 if self.pe32plus else 4
        ordinal_flag = (1 << 63) if self.pe32plus else (1 << 31)
        batch = 1024
        for batch_start in range(0, self.MAX_THUNKS, batch):
            raw = pread(self.fd, offset + batch_start * step, batch * step)
            if not raw:
                break
            entries = len(raw) // step
            for entry in range(entries):
                value = int.from_bytes(raw[entry * step:(entry + 1) * step], "little")
                if value == 0:
                    return funcs, False
                funcs.append(self._thunk_name(value, ordinal_flag))
            if entries < batch:
                break
        return funcs, False

    def _parse_imports(self):
        imports = {}
        rva, size = self.datadirs[1]
        if not rva or not size:
            self.imports = imports
            return
        base = self.rva_to_off(rva)
        if base is None:
            self.warnings.add("import directory RVA does not map to a file offset")
            self.imports = imports
            return
        for index in range(self.MAX_IMPORT_DESCRIPTORS):
            raw = pread(self.fd, base + index * 20, 20)
            if len(raw) < 20:
                break
            original_thunk, _stamp, _chain, name_rva, first_thunk = struct.unpack("<IIIII", raw)
            if not original_thunk and not name_rva and not first_thunk:
                break
            dll_name = self.read_rva_string(name_rva) if name_rva else ""
            if not dll_name:
                dll_name = "#invalid_dll_%d" % index
            funcs, _bad = self._read_thunks(original_thunk or first_thunk)
            if dll_name in imports:
                imports[dll_name].extend(funcs)
            else:
                imports[dll_name] = funcs
        self.imports = imports

    def _parse_delay_imports(self):
        result = {}
        rva, size = self.datadirs[13]
        if not rva or not size:
            self.delay_imports = result
            return
        base = self.rva_to_off(rva)
        if base is None:
            self.delay_imports = result
            return

        def to_rva(value):
            if not value:
                return 0
            if value >= self.image_base:
                return (value - self.image_base) & 0xFFFFFFFF
            return None

        rva_based = True
        for index in range(1024):
            raw = pread(self.fd, base + index * 32, 32)
            if len(raw) < 32:
                break
            (attributes, name_rva, _hmod, iat, int_rva, _bound, _unload,
             _stamp) = struct.unpack("<IIIIIIII", raw)
            if not any((attributes, name_rva, _hmod, iat, int_rva, _bound, _unload, _stamp)):
                break
            rva_based = bool(attributes & 1)
            if rva_based:
                dll_rva = name_rva
                thunk_rva = int_rva or iat
            else:
                dll_rva = to_rva(name_rva)
                thunk_rva = to_rva(int_rva) or to_rva(iat)
            if dll_rva is None or thunk_rva is None:
                self.warnings.add("delay import entry %d uses an invalid address" % index)
                continue
            dll_name = self.read_rva_string(dll_rva) or "#invalid_delay_dll_%d" % index
            funcs, _bad = self._read_thunks(thunk_rva)
            if dll_name in result:
                result[dll_name].extend(funcs)
            else:
                result[dll_name] = funcs
        self.delay_imports = result

    def _parse_exports(self):
        exports = []
        rva, size = self.datadirs[0]
        if not rva or not size:
            self.exports = exports
            return
        base = self.rva_to_off(rva)
        if base is None:
            self.warnings.add("export directory RVA does not map to a file offset")
            self.exports = exports
            return
        raw = pread(self.fd, base, 40)
        if len(raw) < 40:
            self.warnings.add("truncated export directory")
            self.exports = exports
            return
        (_chars, _stamp, _major, _minor, _name, base_ordinal, number_of_functions,
         number_of_names, address_of_functions, address_of_names,
         address_of_name_ordinals) = struct.unpack("<IIHHIIIIIII", raw)
        number_of_functions = min(number_of_functions, self.MAX_EXPORTS)
        number_of_names = min(number_of_names, self.MAX_EXPORTS)
        funcs_off = self.rva_to_off(address_of_functions)
        names_off = self.rva_to_off(address_of_names)
        ords_off = self.rva_to_off(address_of_name_ordinals)
        name_by_index = {}
        if names_off is not None and ords_off is not None:
            name_table = pread(self.fd, names_off, number_of_names * 4)
            ord_table = pread(self.fd, ords_off, number_of_names * 2)
            usable = min(len(name_table) // 4, len(ord_table) // 2)
            for index in range(usable):
                name_rva = struct.unpack_from("<I", name_table, index * 4)[0]
                ordinal_index = struct.unpack_from("<H", ord_table, index * 2)[0]
                resolved = self.read_rva_string(name_rva, 256)
                if resolved:
                    name_by_index.setdefault(ordinal_index, resolved)
        if funcs_off is not None:
            func_table = pread(self.fd, funcs_off, number_of_functions * 4)
            usable = len(func_table) // 4
            for index in range(usable):
                func_rva = struct.unpack_from("<I", func_table, index * 4)[0]
                if func_rva == 0:
                    continue
                ordinal = base_ordinal + index
                name = name_by_index.get(index)
                if not name:
                    name = "#ordinal %d" % ordinal
                exports.append({
                    "name": name,
                    "ordinal": ordinal,
                    "rva": func_rva,
                    "va": (self.image_base + func_rva) & 0xFFFFFFFFFFFFFFFF,
                })
        exports.sort(key=lambda item: (item["ordinal"], item["name"]))
        self.exports = exports

    def _parse_resources(self):
        info = {"count": 0, "types": [], "has_manifest": False}
        rva, size = self.datadirs[2]
        if not rva or not size:
            self.resources = info
            return
        base = self.rva_to_off(rva)
        if base is None:
            self.warnings.add("resource directory RVA does not map to a file offset")
            self.resources = info
            return
        types = []
        seen_types = set()
        state = {"count": 0}

        def walk(relative, depth, type_name):
            if depth > 3 or state["count"] > self.MAX_RESOURCE_NODES:
                return
            header = pread(self.fd, base + relative, 16)
            if len(header) < 16:
                return
            named = struct.unpack_from("<H", header, 12)[0]
            ids = struct.unpack_from("<H", header, 14)[0]
            total = named + ids
            if total > 4096:
                self.warnings.add("resource directory with implausible entry count")
                total = 4096
            for index in range(total):
                entry = pread(self.fd, base + relative + 16 + index * 8, 8)
                if len(entry) < 8:
                    return
                name_field, data_field = struct.unpack("<II", entry)
                current_type = type_name
                if depth == 0:
                    if name_field & 0x80000000:
                        current_type = self._read_unicode_string(base, name_field & 0x7FFFFFFF)
                    if current_type is None:
                        current_type = RT_NAMES.get(name_field & 0x7FFFFFFF,
                                                    "#id %d" % (name_field & 0x7FFFFFFF))
                    if current_type not in seen_types:
                        seen_types.add(current_type)
                        types.append(current_type)
                    if current_type == "RT_MANIFEST" or (name_field & 0x7FFFFFFF) == 24:
                        info["has_manifest"] = True
                if data_field & 0x80000000:
                    walk(data_field & 0x7FFFFFFF, depth + 1, current_type)
                else:
                    state["count"] += 1
                    if state["count"] > self.MAX_RESOURCE_NODES:
                        self.warnings.add("resource count capped at %d" % self.MAX_RESOURCE_NODES)
                        return

        walk(0, 0, None)
        info["count"] = state["count"]
        info["types"] = types
        self.resources = info

    def _parse_tls(self):
        rva, size = self.datadirs[9]
        if not rva or not size:
            self.tls = None
            return
        offset = self.rva_to_off(rva)
        if offset is None:
            self.warnings.add("TLS directory RVA does not map to a file offset")
            self.tls = None
            return
        callbacks = 0
        if self.pe32plus:
            raw = pread(self.fd, offset, 40)
            if len(raw) < 40:
                self.warnings.add("truncated TLS directory")
                self.tls = {"callbacks_rva": [], "callbacks_va": []}
                return
            callbacks = struct.unpack_from("<Q", raw, 24)[0]
        else:
            raw = pread(self.fd, offset, 24)
            if len(raw) < 24:
                self.warnings.add("truncated TLS directory")
                self.tls = {"callbacks_rva": [], "callbacks_va": []}
                return
            callbacks = struct.unpack_from("<I", raw, 12)[0]
        callbacks_va = []
        callbacks_rva = []
        if callbacks:
            cb_offset = self.va_to_off(callbacks)
            if cb_offset is None:
                self.warnings.add("TLS callback array outside image")
            else:
                step = 8 if self.pe32plus else 4
                for index in range(256):
                    raw = pread(self.fd, cb_offset + index * step, step)
                    if len(raw) < step:
                        break
                    value = int.from_bytes(raw, "little")
                    if value == 0:
                        break
                    callbacks_va.append(value)
                    callbacks_rva.append((value - self.image_base) & 0xFFFFFFFFFFFFFFFF)
        self.tls = {"callbacks_rva": callbacks_rva, "callbacks_va": callbacks_va}

    def _parse_debug(self):
        rva, size = self.datadirs[6]
        if not rva or not size:
            self.debug = None
            return
        offset = self.rva_to_off(rva)
        if offset is None:
            self.warnings.add("debug directory RVA does not map to a file offset")
            self.debug = None
            return
        count = min(size // 28, 4096)
        for index in range(count):
            raw = pread(self.fd, offset + index * 28, 28)
            if len(raw) < 28:
                break
            (_chars, stamp, _major, _minor, debug_type, data_size, address_raw,
             pointer_raw) = struct.unpack("<IIHHIIII", raw)
            if debug_type != 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
                continue
            blob = b""
            if pointer_raw and data_size:
                blob = pread(self.fd, pointer_raw, min(data_size, 4096))
            if len(blob) < 16 and address_raw:
                rva_off = self.rva_to_off(address_raw)
                if rva_off is not None:
                    blob = pread(self.fd, rva_off, min(data_size, 4096))
            pdb_path = ""
            if blob[:4] in (b"RSDS", b"NB10") and len(blob) >= 16:
                start = 24 if blob[:4] == b"RSDS" else 16
                pdb_path = _string_from(blob[start:start + 260])
            self.debug = {"pdb_path": pdb_path, "timestamp": stamp}
            return
        self.debug = None

    def _parse_signature(self):
        rva, size = self.datadirs[4]
        self.signature = {"has_security_dir": bool(rva and size), "cert_size": int(size or 0)}

    def _compute_overlay(self):
        end = min(self.size_of_headers, self.size)
        for section in self.sections:
            raw_end = section["raw_offset"] + section["raw_size"]
            if raw_end <= self.size:
                end = max(end, raw_end)
        if end > self.size:
            end = self.size
        overlay_size = max(0, self.size - end)
        self.overlay = {"offset": end if overlay_size else self.size, "size": overlay_size}

    def _summarize_imports(self):
        dll_count = len(self.imports)
        function_count = 0
        ordinal_only = 0
        for funcs in self.imports.values():
            function_count += len(funcs)
            ordinal_only += sum(1 for name in funcs if name.startswith("#ordinal"))
        self.imports_summary = {
            "dll_count": dll_count,
            "function_count": function_count,
            "ordinal_only_count": ordinal_only,
        }

    def _build_packer_hints(self):
        hints = []
        for section in self.sections:
            lowered = section["name"].lower()
            for prefix, label in SUSPICIOUS_SECTION_PREFIXES:
                if lowered.startswith(prefix):
                    if label not in hints:
                        hints.append(label)
                    break
        if not self.sections:
            hints.append("no_sections")
        if self.imports_summary["dll_count"] == 0:
            hints.append("no_imports")
        elif self.imports_summary["function_count"] < 10:
            hints.append("few_imports")
        high_entropy_sections = sum(1 for section in self.sections if section["entropy"] >= HIGH_ENTROPY)
        if high_entropy_sections >= 2:
            hints.append("high_entropy_sections")
        if self.entrypoint_rva and not self.entrypoint_inside_sections():
            hints.append("entrypoint_outside_sections")
        if self.sections and len(self.sections) > 16:
            hints.append("many_sections")
        return hints

    def entrypoint_inside_sections(self):
        rva = self.entrypoint_rva
        if not rva:
            return False
        for section in self.sections:
            span = max(section["vsize"], section["raw_size"])
            if section["rva"] <= rva < section["rva"] + span:
                return True
        return False

    # -- serialization ---------------------------------------------------
    def dll_characteristics_list(self):
        result = []
        for bit, label in DLL_CHARACTERISTIC_BITS:
            if self.dll_characteristics_value & bit:
                result.append(label)
        if "dep" in result and "nx" not in result:
            result.append("nx")
        return result

    def dll_characteristics_dict(self):
        value = self.dll_characteristics_value
        return {
            "aslr": bool(value & 0x0040),
            "dep": bool(value & 0x0100),
            "seh": not bool(value & 0x0400),
            "cfg": bool(value & 0x4000),
            "high_entropy_va": bool(value & 0x0020),
            "nx": bool(value & 0x0100),
            "ts_aware": bool(value & 0x8000),
        }

    def headers_dict(self):
        return {
            "machine": self.machine_name,
            "bitness": self.bitness,
            "pe_magic": self.pe_magic,
            "subsystem": self.subsystem_name,
            "timestamp": self.timestamp,
            "timestamp_utc": timestamp_to_utc(self.timestamp),
            "entrypoint_rva": self.entrypoint_rva,
            "entrypoint_va": (self.image_base + self.entrypoint_rva) & 0xFFFFFFFFFFFFFFFF,
            "image_base": self.image_base,
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "checksum": self.checksum,
            "linker_version": self.linker_version,
            "dll_characteristics": self.dll_characteristics_dict(),
        }

    def to_dict(self):
        return {
            "ok": True,
            "path": self.path,
            "warnings": self.warnings.as_list(),
            "headers": self.headers_dict(),
            "sections": self.sections,
            "imports": self.imports,
            "delay_imports": self.delay_imports,
            "exports": self.exports,
            "resources": self.resources,
            "tls": self.tls,
            "debug": self.debug,
            "signature": self.signature,
            "overlay": self.overlay,
            "imports_summary": self.imports_summary,
        }

    def info_summary(self):
        """Compact pe block used by the info command (SPEC 3.1)."""
        return {
            "machine": self.machine_name,
            "bitness": self.bitness,
            "subsystem": self.subsystem_name,
            "timestamp": self.timestamp,
            "timestamp_utc": timestamp_to_utc(self.timestamp),
            "entrypoint_rva": self.entrypoint_rva,
            "image_base": self.image_base,
            "size_of_image": self.size_of_image,
            "dll_characteristics": self.dll_characteristics_list(),
            "section_count": len(self.sections),
            "import_dlls": sorted(self.imports.keys()),
            "import_function_count": self.imports_summary["function_count"],
            "has_signature": self.signature["has_security_dir"],
            "overlay": self.overlay,
            "packer_hints": self.packer_hints,
        }

    def description(self):
        subsystem = SUBSYSTEM_DESCRIPTION.get(self.subsystem, self.subsystem_name)
        machine = self.machine_name
        if self.bitness == 32 and self.machine == 0x014C:
            machine = "Intel 386"
        return "%s executable (%s) %s" % (self.pe_magic, subsystem, machine)

    def indicators(self, overall_entropy):
        result = []
        if overall_entropy >= 7.0:
            result.append("high_entropy_overall")
        for section in self.sections:
            if section["entropy"] >= HIGH_ENTROPY:
                result.append("high_entropy_section:%s" % section["name"])
            if section["flags"]["write"] and section["flags"]["execute"]:
                result.append("wx_section:%s" % section["name"])
            if section["suspicious"]:
                result.append("suspicious_section:%s" % section["name"])
        summary = self.imports_summary
        if summary["dll_count"] == 0:
            result.append("no_imports")
        elif summary["function_count"] < 10:
            result.append("few_imports")
        if self.timestamp == 0:
            result.append("timestamp_zero")
        elif self.timestamp > self._now + 86400:
            result.append("timestamp_in_future")
        if self.overlay["size"] > 0 and (
                self.overlay["size"] > 16 * 1024 or self.overlay["size"] > 0.2 * max(1, self.size)):
            result.append("overlay_large")
        if self.entrypoint_rva and not self.entrypoint_inside_sections():
            result.append("entrypoint_outside_sections")
        if self.tls and self.tls["callbacks_va"]:
            result.append("tls_callbacks_present")
        if self.signature["has_security_dir"]:
            result.append("security_directory_present")
        for hint in self.packer_hints:
            result.append("packer_hint:%s" % hint)
        return result


# ---------------------------------------------------------------------------
# ELF parser (defensive; works on stripped / truncated / synthetic headers)
# ---------------------------------------------------------------------------
ELF_TYPE_NAMES = {
    0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE",
}
ELF_MACHINE_NAMES = {
    0: "none", 2: "SPARC", 3: "Intel 80386", 8: "MIPS", 20: "PowerPC",
    21: "PowerPC64", 40: "ARM", 42: "SuperH", 50: "IA-64", 62: "x86-64",
    183: "AArch64", 243: "RISC-V", 258: "LoongArch",
}
ELF_OSABI_NAMES = {
    0: "System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux", 6: "Solaris",
    7: "AIX", 8: "IRIX", 9: "FreeBSD", 12: "OpenBSD", 13: "OpenVMS",
    14: "NSK", 15: "AROS", 16: "FenixOS", 64: "ARM", 97: "ARM",
    255: "Standalone",
}
ELF_SECTION_TYPE_NAMES = {
    0: "SHT_NULL", 1: "SHT_PROGBITS", 2: "SHT_SYMTAB", 3: "SHT_STRTAB",
    4: "SHT_RELA", 5: "SHT_HASH", 6: "SHT_DYNAMIC", 7: "SHT_NOTE",
    8: "SHT_NOBITS", 9: "SHT_REL", 10: "SHT_SHLIB", 11: "SHT_DYNSYM",
    14: "SHT_INIT_ARRAY", 15: "SHT_FINI_ARRAY", 16: "SHT_PREINIT_ARRAY",
    17: "SHT_GROUP", 18: "SHT_SYMTAB_SHNDX",
}
ELF_PROGRAM_TYPE_NAMES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
    4: "PT_NOTE", 5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY",
}

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_DYNSYM = 11

DT_NEEDED = 1
DT_SONAME = 14
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1


class ELFFile(object):
    """Defensive ELF32/ELF64 parser (headers, sections, dynamic, symbols)."""

    MAX_SECTIONS = 65535
    MAX_SYMBOLS = 2000000
    MAX_SECTION_BYTES = 64 << 20

    def __init__(self, fd, size, warnings=None, path=""):
        self.fd = fd
        self.size = size
        self.warnings = warnings if warnings is not None else Warnings()
        self.path = path
        self.valid = False
        self.ident = b""
        self.bitness = 0
        self.class_name = ""
        self.endian = ""
        self.prefix = "<"
        self.osabi = 0
        self.osabi_name = ""
        self.e_type = 0
        self.e_machine = 0
        self.e_version = 0
        self.entry_va = 0
        self.e_phoff = 0
        self.e_shoff = 0
        self.e_flags = 0
        self.e_ehsize = 0
        self.e_phentsize = 0
        self.e_phnum = 0
        self.e_shentsize = 0
        self.e_shnum = 0
        self.e_shstrndx = 0
        self.program_headers = []
        self.sections = []
        self.section_names = []
        self.dynamic = {"needed": [], "rpath": None, "runpath": None, "soname": None,
                        "bind_now": False, "flags": 0, "flags_1": 0}
        self.imported = []
        self.exported = []
        self.imported_count = 0
        self.exported_count = 0
        self.notes = {"go_buildid": False, "rustc": False, "comment": ""}
        self.hardening = {"nx": False, "pie": False, "relro": "none", "canary": False, "bind_now": False}

    # -- helpers ---------------------------------------------------------
    def _read_section(self, section, cap=None):
        size = section["size"]
        if not size or not section["offset"]:
            return b""
        if cap is not None and size > cap:
            self.warnings.add("section %s truncated for analysis" % (section["name"] or "?"))
            size = cap
        end = min(section["offset"] + size, self.size)
        if end <= section["offset"]:
            return b""
        return pread(self.fd, section["offset"], end - section["offset"])

    def _cstr(self, data, offset):
        if offset is None or offset < 0 or offset >= len(data):
            return ""
        end = data.find(b"\x00", offset)
        if end < 0:
            end = min(len(data), offset + 512)
        return data[offset:end].decode("latin-1", "replace")

    def _vaddr_to_offset(self, vaddr):
        for phdr in self.program_headers:
            if phdr["type_id"] == PT_LOAD:
                span = phdr["filesz"]
                if phdr["vaddr"] <= vaddr < phdr["vaddr"] + span:
                    delta = vaddr - phdr["vaddr"]
                    if phdr["offset"] + delta < self.size:
                        return phdr["offset"] + delta
        return None

    # -- parsing ---------------------------------------------------------
    def parse(self):
        try:
            self._parse_headers()
            self._parse_program_headers()
            self._parse_sections()
            self._parse_dynamic()
            self._parse_symbols()
            self._parse_notes()
            self._compute_hardening()
            self.valid = True
        except (ValueError, struct.error, IndexError, OverflowError) as exc:
            self.warnings.add("ELF parse error: %s" % (exc,))
        return self

    def _parse_headers(self):
        ident = pread(self.fd, 0, 16)
        if len(ident) < 16 or ident[:4] != b"\x7fELF":
            raise ValueError("missing ELF magic")
        self.ident = ident
        elf_class = ident[4]
        if elf_class == 1:
            self.bitness = 32
            self.class_name = "ELF32"
        elif elf_class == 2:
            self.bitness = 64
            self.class_name = "ELF64"
        else:
            raise ValueError("unsupported ELF class %d" % elf_class)
        data_encoding = ident[5]
        if data_encoding == 1:
            self.endian = "little"
            self.prefix = "<"
        elif data_encoding == 2:
            self.endian = "big"
            self.prefix = ">"
        else:
            raise ValueError("unsupported ELF data encoding %d" % data_encoding)
        self.osabi = ident[7]
        self.osabi_name = ELF_OSABI_NAMES.get(self.osabi, "unknown(%d)" % self.osabi)
        header_size = 52 if self.bitness == 32 else 64
        raw = pread(self.fd, 0, header_size)
        if len(raw) < header_size:
            raise ValueError("truncated ELF header")
        if self.bitness == 64:
            (self.e_type, self.e_machine, self.e_version, self.entry_va,
             self.e_phoff, self.e_shoff, self.e_flags, self.e_ehsize,
             self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum,
             self.e_shstrndx) = struct.unpack_from(self.prefix + "HHIQQQIHHHHHH", raw, 16)
        else:
            (self.e_type, self.e_machine, self.e_version, self.entry_va,
             self.e_phoff, self.e_shoff, self.e_flags, self.e_ehsize,
             self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum,
             self.e_shstrndx) = struct.unpack_from(self.prefix + "HHIIIIIHHHHHH", raw, 16)

    def _parse_program_headers(self):
        headers = []
        if not self.e_phoff or not self.e_phnum:
            self.program_headers = headers
            return
        expected = 56 if self.bitness == 64 else 32
        stride = self.e_phentsize if self.e_phentsize >= expected else expected
        count = self.e_phnum
        if count == 0xFFFF:
            count = 0  # resolved later via section 0 if needed
        if count > 65535:
            self.warnings.add("implausible program header count")
            count = 65535
        for index in range(count):
            raw = pread(self.fd, self.e_phoff + index * stride, expected)
            if len(raw) < expected:
                self.warnings.add("truncated program header table at index %d" % index)
                break
            if self.bitness == 64:
                (ptype, pflags, offset, vaddr, paddr, filesz, memsz,
                 align) = struct.unpack_from(self.prefix + "IIQQQQQQ", raw, 0)
            else:
                (ptype, offset, vaddr, paddr, filesz, memsz, pflags,
                 align) = struct.unpack_from(self.prefix + "IIIIIIII", raw, 0)
            flag_names = []
            if pflags & 4:
                flag_names.append("R")
            if pflags & 2:
                flag_names.append("W")
            if pflags & 1:
                flag_names.append("X")
            headers.append({
                "type": ELF_PROGRAM_TYPE_NAMES.get(ptype, "PT_0x%x" % ptype),
                "type_id": ptype,
                "flags": flag_names,
                "flags_int": pflags,
                "vaddr": vaddr,
                "filesz": filesz,
                "memsz": memsz,
                "align": align,
                "offset": offset,
            })
        self.program_headers = headers

    def _parse_sections(self):
        if not self.e_shoff or not self.e_shentsize:
            self.warnings.add("no section header table")
            self.sections = []
            self.section_names = []
            return
        expected = 64 if self.bitness == 64 else 40
        stride = self.e_shentsize if self.e_shentsize >= expected else expected
        count = self.e_shnum
        section0 = None
        if count == 0:
            raw0 = pread(self.fd, self.e_shoff, expected)
            if len(raw0) >= expected:
                section0 = raw0
                if self.bitness == 64:
                    count = struct.unpack_from(self.prefix + "Q", raw0, 32)[0]
                else:
                    count = struct.unpack_from(self.prefix + "I", raw0, 20)[0]
        if count > self.MAX_SECTIONS:
            self.warnings.add("implausible section count %d, truncating" % count)
            count = self.MAX_SECTIONS
        raw_table = pread(self.fd, self.e_shoff, count * stride)
        usable = len(raw_table) // stride
        if usable < count:
            self.warnings.add("truncated section header table")
        sections = []
        for index in range(usable):
            base = index * stride
            if self.bitness == 64:
                (name_offset, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                 sh_link, sh_info, sh_addralign,
                 sh_entsize) = struct.unpack_from(self.prefix + "IIQQQQIIQQ", raw_table, base)
            else:
                (name_offset, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                 sh_link, sh_info, sh_addralign,
                 sh_entsize) = struct.unpack_from(self.prefix + "IIIIIIIIII", raw_table, base)
            entropy = 0.0
            if sh_type != SHT_NOBITS and sh_size:
                end = min(sh_offset + sh_size, self.size)
                if end > sh_offset:
                    entropy = entropy_of_region(self.fd, sh_offset, end - sh_offset, self.warnings)
            sections.append({
                "name_offset": name_offset,
                "name": "",
                "type_id": sh_type,
                "type": ELF_SECTION_TYPE_NAMES.get(sh_type, "SHT_0x%x" % sh_type),
                "flags_int": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
                "entropy": entropy,
            })
        self.sections = sections

        # Resolve section names through the section header string table.
        shstrndx = self.e_shstrndx
        if shstrndx == 0xFFFF and section0 is not None:
            if self.bitness == 64:
                shstrndx = struct.unpack_from(self.prefix + "I", section0, 40)[0]
            else:
                shstrndx = struct.unpack_from(self.prefix + "I", section0, 24)[0]
        names = []
        if sections:
            if 0 < shstrndx < len(sections):
                strtab_section = sections[shstrndx]
                strtab = self._read_section(strtab_section, cap=16 << 20)
                names = [self._cstr(strtab, section["name_offset"]) for section in sections]
            else:
                if any(section["name_offset"] for section in sections):
                    self.warnings.add("invalid section name string table index %d" % shstrndx)
                names = ["" for _ in sections]
        for section, name in zip(sections, names):
            section["name"] = name
        self.section_names = names

    def _parse_dynamic(self):
        dynamic = {"needed": [], "rpath": None, "runpath": None, "soname": None,
                   "bind_now": False, "flags": 0, "flags_1": 0}
        entries = []
        strtab = b""
        step = 16 if self.bitness == 64 else 8
        fmt = self.prefix + ("qQ" if self.bitness == 64 else "iI")

        dynamic_sections = [section for section in self.sections if section["type_id"] == SHT_DYNAMIC]
        if dynamic_sections:
            section = dynamic_sections[0]
            data = self._read_section(section, cap=self.MAX_SECTION_BYTES)
            for offset in range(0, len(data) - step + 1, step):
                try:
                    tag, value = struct.unpack_from(fmt, data, offset)
                except struct.error:
                    break
                entries.append((tag, value))
            link = section["link"]
            if 0 < link < len(self.sections):
                strtab = self._read_section(self.sections[link], cap=16 << 20)
            if not strtab:
                self.warnings.add("dynamic string table unavailable")
        else:
            # Fallback: PT_DYNAMIC + DT_STRTAB via PT_LOAD mapping.
            segments = [phdr for phdr in self.program_headers if phdr["type_id"] == PT_DYNAMIC]
            if segments:
                segment = segments[0]
                data = pread(self.fd, segment["offset"], min(segment["filesz"], self.MAX_SECTION_BYTES))
                for offset in range(0, len(data) - step + 1, step):
                    try:
                        tag, value = struct.unpack_from(fmt, data, offset)
                    except struct.error:
                        break
                    if tag == 0:
                        break
                    entries.append((tag, value))
                strtab_vaddr = None
                for tag, value in entries:
                    if tag == 5:  # DT_STRTAB
                        strtab_vaddr = value
                if strtab_vaddr is not None:
                    offset = self._vaddr_to_offset(strtab_vaddr)
                    if offset is not None:
                        # dynstr size unknown; read a bounded window + scan by name indexes
                        strtab = pread(self.fd, offset, 1 << 20)
        for tag, value in entries:
            if tag == DT_NEEDED:
                name = self._cstr(strtab, value)
                if name and name not in dynamic["needed"]:
                    dynamic["needed"].append(name)
            elif tag == DT_SONAME:
                dynamic["soname"] = self._cstr(strtab, value) or None
            elif tag == DT_RPATH:
                dynamic["rpath"] = self._cstr(strtab, value) or None
            elif tag == DT_RUNPATH:
                dynamic["runpath"] = self._cstr(strtab, value) or None
            elif tag == DT_BIND_NOW:
                dynamic["bind_now"] = True
            elif tag == DT_FLAGS:
                dynamic["flags"] = value
            elif tag == DT_FLAGS_1:
                dynamic["flags_1"] = value
        if dynamic["flags"] & DF_BIND_NOW or dynamic["flags_1"] & DF_1_NOW:
            dynamic["bind_now"] = True
        self.dynamic = dynamic

    def _parse_symbols(self):
        imported = []
        exported = []
        seen_imported = set()
        seen_exported = set()
        imported_count = 0
        exported_count = 0
        processed = 0
        for section in self.sections:
            if section["type_id"] not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            link = section["link"]
            if not (0 < link < len(self.sections)):
                self.warnings.add("symbol table %s has an invalid string table link" % (section["name"] or "?"))
                continue
            strtab = self._read_section(self.sections[link], cap=32 << 20)
            default_entry = 24 if self.bitness == 64 else 16
            entsize = section["entsize"] if section["entsize"] and section["entsize"] >= default_entry \
                else default_entry
            data = self._read_section(section, cap=self.MAX_SECTION_BYTES)
            limit = min(len(data) // entsize, self.MAX_SYMBOLS - processed)
            for index in range(limit):
                base = index * entsize
                if self.bitness == 64:
                    (name_offset, info, _other, shndx, value,
                     _sym_size) = struct.unpack_from(self.prefix + "IBBHQQ", data, base)
                else:
                    (name_offset, value, _sym_size, info, _other,
                     shndx) = struct.unpack_from(self.prefix + "IIIBBH", data, base)
                processed += 1
                if not name_offset:
                    continue
                name = self._cstr(strtab, name_offset)
                if not name:
                    continue
                bind = info >> 4
                sym_type = info & 0xF
                if shndx == 0:
                    if bind in (1, 2):
                        imported_count += 1
                        if name not in seen_imported and len(imported) < MAX_JSON_LIST:
                            seen_imported.add(name)
                            imported.append(name)
                else:
                    if bind in (1, 2) and sym_type in (0, 1, 2, 10):
                        exported_count += 1
                        if name not in seen_exported and len(exported) < MAX_JSON_LIST:
                            seen_exported.add(name)
                            exported.append(name)
            if processed >= self.MAX_SYMBOLS:
                self.warnings.add("symbol table processing capped at %d entries" % self.MAX_SYMBOLS)
                break
        self.imported = imported
        self.exported = exported
        self.imported_count = imported_count
        self.exported_count = exported_count

    def _parse_notes(self):
        notes = {"go_buildid": False, "rustc": False, "comment": ""}
        section_names = set(self.section_names)
        notes["go_buildid"] = bool(
            section_names & {".note.go.buildid", ".go.buildinfo", ".note.gnu.build-id"}
            and ".note.go.buildid" in section_names
        )
        if any(name.startswith(".note.go") for name in self.section_names):
            notes["go_buildid"] = True
        comment_parts = []
        for section in self.sections:
            if section["name"] in (".comment", ".note.ABI-tag"):
                data = self._read_section(section, cap=64 << 10)
                text = data.replace(b"\x00", b" ").decode("latin-1", "replace").strip()
                if text:
                    comment_parts.append(text)
        comment = "; ".join(comment_parts)[:500]
        notes["comment"] = comment
        lowered = comment.lower()
        notes["rustc"] = "rustc" in lowered or any(
            name.startswith(".rustc") or "rustc" in name for name in self.section_names)
        self.notes = notes

    def _compute_hardening(self):
        hardening = {"nx": False, "pie": self.e_type == 3, "relro": "none",
                     "canary": False, "bind_now": bool(self.dynamic["bind_now"])}
        stack_segments = [phdr for phdr in self.program_headers if phdr["type_id"] == PT_GNU_STACK]
        if stack_segments:
            hardening["nx"] = not bool(stack_segments[0]["flags_int"] & 1)
        else:
            self.warnings.add("no PT_GNU_STACK segment; NX reported as disabled")
        if any(phdr["type_id"] == PT_GNU_RELRO for phdr in self.program_headers):
            hardening["relro"] = "full" if hardening["bind_now"] else "partial"
        canary_names = {"__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local"}
        hardening["canary"] = any(name in canary_names or "stack_chk" in name
                                  for name in self.imported)
        self.hardening = hardening

    # -- serialization ---------------------------------------------------
    def description(self):
        type_name = ELF_TYPE_NAMES.get(self.e_type, "ET_0x%x" % self.e_type)
        machine = ELF_MACHINE_NAMES.get(self.e_machine, "machine-%d" % self.e_machine)
        return "%s %s-endian %s (%s)" % (self.class_name, self.endian, type_name, machine)

    def to_dict(self):
        sections = []
        for section in self.sections:
            sections.append({
                "name": section["name"],
                "type": section["type"],
                "addr": section["addr"],
                "offset": section["offset"],
                "size": section["size"],
                "entropy": section["entropy"],
                "flags": {
                    "write": bool(section["flags_int"] & 0x1),
                    "alloc": bool(section["flags_int"] & 0x2),
                    "exec": bool(section["flags_int"] & 0x4),
                },
            })
        program_headers = []
        for phdr in self.program_headers:
            program_headers.append({
                "type": phdr["type"],
                "flags": phdr["flags"],
                "vaddr": phdr["vaddr"],
                "filesz": phdr["filesz"],
                "memsz": phdr["memsz"],
                "align": phdr["align"],
            })
        return {
            "ok": True,
            "path": self.path,
            "class": self.class_name,
            "bitness": self.bitness,
            "endian": self.endian,
            "osabi": self.osabi_name,
            "type": ELF_TYPE_NAMES.get(self.e_type, "ET_0x%x" % self.e_type),
            "machine": ELF_MACHINE_NAMES.get(self.e_machine, "machine-%d" % self.e_machine),
            "entry_va": self.entry_va,
            "program_headers": program_headers,
            "sections": sections,
            "needed": self.dynamic["needed"],
            "rpath": self.dynamic["rpath"],
            "runpath": self.dynamic["runpath"],
            "soname": self.dynamic["soname"],
            "symbols": {
                "imported": self.imported,
                "exported": self.exported,
                "imported_count": self.imported_count,
                "exported_count": self.exported_count,
            },
            "notes": self.notes,
            "hardening": self.hardening,
            "warnings": self.warnings.as_list(),
        }

    def info_summary(self):
        return {
            "class": self.class_name,
            "bitness": self.bitness,
            "endian": self.endian,
            "type": ELF_TYPE_NAMES.get(self.e_type, "ET_0x%x" % self.e_type),
            "machine": ELF_MACHINE_NAMES.get(self.e_machine, "machine-%d" % self.e_machine),
            "entry_va": self.entry_va,
            "needed_count": len(self.dynamic["needed"]),
            "hardening": self.hardening,
        }


# ---------------------------------------------------------------------------
# Shared command helpers
# ---------------------------------------------------------------------------
INFO_ENTROPY_BLOCK = 256  # SPEC 3.1 example block_size


def _open_target(path):
    fd = open_read(path)
    try:
        size = file_size(fd)
    except Exception:
        fd.close()
        raise
    return fd, size


def _usage(message):
    return RekitError(message, EXIT_USAGE)


def _clamp_region(size, offset, length):
    """Resolve (offset, length) into a bounded byte range; -1 length means EOF."""
    if offset < 0:
        raise _usage("offset must be >= 0")
    if offset > size:
        raise RekitError("offset 0x%x is beyond end of file (size %d)" % (offset, size), EXIT_FORMAT)
    if length is None or length == -1 or length > size - offset:
        length = size - offset
    elif length < 0:
        raise _usage("length must be >= 0 or -1 (EOF)")
    return offset, length


def _read_exact(fd, offset, length):
    if length <= 0:
        return b""
    try:
        fd.seek(offset)
        return fd.read(length) or b""
    except OSError:
        return b""


def _pe_parser(fd, size, warnings, path):
    parser = PEFile(fd, size, warnings, path)
    try:
        parser.parse()
    except Exception as exc:  # parser is already defensive; never traceback
        warnings.add("PE parser internal error: %s" % (exc,))
    return parser


def _elf_parser(fd, size, warnings, path):
    parser = ELFFile(fd, size, warnings, path)
    try:
        parser.parse()
    except Exception as exc:
        warnings.add("ELF parser internal error: %s" % (exc,))
    return parser


def _elf_indicators(elf, overall_entropy):
    result = []
    if overall_entropy >= 7.0:
        result.append("high_entropy_overall")
    for section in elf.sections:
        if section["entropy"] >= HIGH_ENTROPY:
            result.append("high_entropy_section:%s" % (section["name"] or "?"))
        if section["flags_int"] & 0x1 and section["flags_int"] & 0x4:
            result.append("wx_section:%s" % (section["name"] or "?"))
    if elf.e_type == 3 and not elf.hardening["pie"]:
        result.append("shared_object_without_pie")
    return result


def _zip_summary(path, warnings):
    try:
        with zipfile.ZipFile(path, "r") as archive:
            names = [info.filename for info in archive.infolist()]
            return {"entry_count": len(names), "names": names[:50]}
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        warnings.add("zip summary failed: %s" % (exc,))
        return None


# ---------------------------------------------------------------------------
# info / hash
# ---------------------------------------------------------------------------
def cmd_hash(args):
    fd, size = _open_target(args.path)
    try:
        hashes, total = hash_stream(fd)
    finally:
        fd.close()
    emit_json({
        "ok": True,
        "path": args.path,
        "size": total,
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
    })
    return EXIT_OK


def cmd_info(args):
    fd, size = _open_target(args.path)
    warnings = Warnings()
    try:
        hashes, total = hash_stream(fd, warnings)
        fmt, description = detect_file_type(fd, size)
        entropy = scan_entropy(fd, size, INFO_ENTROPY_BLOCK, top_n=1)
        info = {
            "ok": True,
            "path": args.path,
            "size": total,
            "hashes": hashes,
            "file_type": {"format": fmt, "description": description},
            "entropy": {
                "overall": entropy["overall"],
                "max_block": entropy["max_block"],
                "max_block_offset": entropy["max_block_offset"],
                "block_size": INFO_ENTROPY_BLOCK,
            },
            "pe": None,
            "elf": None,
            "zip": None,
            "indicators": [],
            "warnings": [],
        }
        if fmt == "pe":
            parser = _pe_parser(fd, size, warnings, args.path)
            if parser.valid:
                info["pe"] = parser.info_summary()
                info["file_type"]["description"] = parser.description()
                info["indicators"] = parser.indicators(entropy["overall"])
            else:
                warnings.add("PE structure could not be parsed; see warnings")
        elif fmt == "elf":
            elf = _elf_parser(fd, size, warnings, args.path)
            if elf.valid:
                info["elf"] = elf.info_summary()
                info["file_type"]["description"] = elf.description()
                info["indicators"] = _elf_indicators(elf, entropy["overall"])
            else:
                warnings.add("ELF structure could not be parsed; see warnings")
        elif fmt == "zip":
            info["zip"] = _zip_summary(args.path, warnings)
        if fmt == "unknown" and size == 0:
            info["indicators"].append("empty_file")
        info["warnings"] = warnings.as_list()
    finally:
        fd.close()
    emit_json(info)
    return EXIT_OK


# ---------------------------------------------------------------------------
# pe / elf
# ---------------------------------------------------------------------------
def cmd_pe(args):
    if not os.path.isfile(args.path):
        raise RekitError("cannot open %s: not a file" % args.path, EXIT_FORMAT)
    fd, size = _open_target(args.path)
    warnings = Warnings()
    try:
        parser = _pe_parser(fd, size, warnings, args.path)
    finally:
        fd.close()
    if not parser.valid:
        detail = warnings.as_list()
        message = "not a parseable PE file"
        if detail:
            message += ": " + detail[-1]
        raise RekitError(message, EXIT_FORMAT)
    emit_json(parser.to_dict())
    return EXIT_OK


def cmd_elf(args):
    if not os.path.isfile(args.path):
        raise RekitError("cannot open %s: not a file" % args.path, EXIT_FORMAT)
    fd, size = _open_target(args.path)
    warnings = Warnings()
    try:
        elf = _elf_parser(fd, size, warnings, args.path)
    finally:
        fd.close()
    if not elf.valid:
        detail = warnings.as_list()
        message = "not a parseable ELF file"
        if detail:
            message += ": " + detail[-1]
        raise RekitError(message, EXIT_FORMAT)
    emit_json(elf.to_dict())
    return EXIT_OK


# ---------------------------------------------------------------------------
# entropy / hexdump
# ---------------------------------------------------------------------------
def cmd_entropy(args):
    if args.block <= 0:
        raise _usage("--block must be > 0")
    if args.top < 0:
        raise _usage("--top must be >= 0")
    fd, size = _open_target(args.path)
    try:
        summary = scan_entropy(fd, size, args.block, top_n=args.top,
                               include_blocks=bool(args.profile))
    finally:
        fd.close()
    payload = {
        "ok": True,
        "path": args.path,
        "block_size": args.block,
        "overall": summary["overall"],
        "mean": summary["mean"],
        "high_block_count": summary["high_block_count"],
        "top": summary["top"],
    }
    if args.profile:
        payload["blocks"] = summary["blocks"]
        payload["blocks_truncated"] = summary["blocks_truncated"]
    emit_json(payload)
    return EXIT_OK


def _printable_byte(byte):
    return 32 <= byte <= 126


def cmd_hexdump(args):
    if args.width <= 0 or args.width > 64:
        raise _usage("--width must be between 1 and 64")
    if args.length < 0:
        raise _usage("--length must be >= 0")
    fd, size = _open_target(args.path)
    try:
        offset, length = _clamp_region(size, args.offset, args.length)
        if length and offset + length > size:
            length = size - offset
        if args.offset >= size:
            stderr("note: offset 0x%x is at or beyond end of file (size %d)" % (args.offset, size))
        requested_end = args.offset + args.length
        if requested_end > size and args.length:
            stderr("note: requested range truncated at end of file (0x%x)" % size)
        data = _read_exact(fd, offset, length)
    finally:
        fd.close()
    width = args.width
    for start in range(0, len(data), width):
        block = data[start:start + width]
        hex_part = " ".join("%02x" % byte for byte in block)
        ascii_part = "".join(chr(byte) if _printable_byte(byte) else "." for byte in block)
        sys.stdout.write("%08x  %-*s  |%s|\n" % (offset + start, width * 3 - 1, hex_part, ascii_part))
    sys.stdout.flush()
    return EXIT_OK


# ---------------------------------------------------------------------------
# strings
# ---------------------------------------------------------------------------
STRING_ENCODINGS = ("ascii", "utf16le", "utf16be")
MAX_STRING_RUN = 1 << 20  # cap a single string at 1 MiB, fragments beyond that


def _unit_printable(data, index, unit_size, order):
    if unit_size == 1:
        return 32 <= data[index] <= 126
    low = data[index]
    high = data[index + 1]
    unit = (low | (high << 8)) if order == "le" else ((low << 8) | high)
    return 32 <= unit <= 126


def _decode_units(raw, encoding):
    if encoding == "ascii":
        return raw.decode("latin-1", "replace")
    if encoding == "utf16le":
        return raw.decode("utf-16-le", "replace")
    return raw.decode("utf-16-be", "replace")


def _escape_text(text):
    escaped = []
    for char in text:
        code = ord(char)
        if code < 32 or code == 127:
            escaped.append("\\x%02x" % code)
        else:
            escaped.append(char)
    return "".join(escaped)


def _scan_strings(fd, encoding, min_len, regex, limit):
    unit_size = 1 if encoding == "ascii" else 2
    order = "be" if encoding == "utf16be" else "le"
    results = []
    carry = b""
    base = 0
    fd.seek(0)
    while True:
        try:
            chunk = fd.read(CHUNK)
        except OSError:
            break
        eof = not chunk
        data = carry + chunk
        total = len(data)
        index = 0
        deferred = False
        while index + unit_size <= total:
            if not _unit_printable(data, index, unit_size, order):
                index += unit_size
                continue
            start = index
            cursor = index
            while cursor + unit_size <= total and _unit_printable(data, cursor, unit_size, order):
                cursor += unit_size
            if cursor + unit_size > total and not eof:
                run_units = (cursor - start) // unit_size
                if run_units >= MAX_STRING_RUN // unit_size:
                    text = _decode_units(data[start:cursor], encoding)
                    text = text[:MAX_STRING_RUN]
                    if regex is None or regex.search(text):
                        results.append((base + start, encoding, _escape_text(text)))
                        if limit and len(results) >= limit:
                            return results
                    index = cursor
                    continue
                carry = data[start:]
                base = base + start
                deferred = True
                break
            count = (cursor - start) // unit_size
            if count >= min_len:
                text = _decode_units(data[start:cursor], encoding)
                if len(text) > MAX_STRING_RUN:
                    text = text[:MAX_STRING_RUN]
                if regex is None or regex.search(text):
                    results.append((base + start, encoding, _escape_text(text)))
                    if limit and len(results) >= limit:
                        return results
            index = cursor
        if not deferred:
            leftover = total - index
            if leftover and not eof:
                carry = data[index:]
                base = base + index
            else:
                carry = b""
                base = base + total
        if eof:
            break
    return results


def cmd_strings(args):
    if args.min < 1:
        raise _usage("--min must be >= 1")
    if args.limit < 0:
        raise _usage("--limit must be >= 0")
    regex = None
    if args.regex:
        try:
            regex = re.compile(args.regex)
        except re.error as exc:
            raise _usage("invalid --regex pattern: %s" % exc)
    requested = args.limit if args.limit else MAX_STRINGS
    if requested > MAX_STRINGS:
        requested = MAX_STRINGS
    encodings = list(STRING_ENCODINGS) if args.enc == "all" else [args.enc]
    fd, _size = _open_target(args.path)
    collected = []
    try:
        for encoding in encodings:
            try:
                found = _scan_strings(fd, encoding, args.min, regex, requested)
            finally:
                fd.seek(0)
            collected.extend(found)
            if args.limit and len(collected) >= args.limit:
                break
    finally:
        fd.close()
    collected.sort(key=lambda item: (item[0], item[1], item[2]))
    if args.limit and len(collected) > args.limit:
        collected = collected[:args.limit]
    if not args.limit and len(collected) >= MAX_STRINGS:
        stderr("note: string extraction capped at %d results; use --limit to tune" % MAX_STRINGS)
    for offset, encoding, text in collected:
        if args.no_offset:
            sys.stdout.write("%s\t%s\n" % (encoding, text))
        else:
            sys.stdout.write("0x%x\t%s\t%s\n" % (offset, encoding, text))
    sys.stdout.flush()
    return EXIT_OK


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------
def _is_pe_at(fd, size, offset):
    if offset + 0x40 > size:
        return False
    head = pread(fd, offset, 0x40)
    if len(head) < 0x40 or head[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew < 4 or offset + e_lfanew + 4 > size:
        return False
    return pread(fd, offset + e_lfanew, 4) == b"PE\x00\x00"


def _scan_file(fd, size, limit_size, categories, warnings):
    hits = []
    seen = set()
    want_pe = categories is None or "pe" in categories
    want_ext = categories is None or "ext" in categories
    tail = b""
    pos = 0
    capped = False
    try:
        fd.seek(0)
    except OSError:
        return [], False
    while pos < limit_size:
        try:
            chunk = fd.read(min(CHUNK, limit_size - pos))
        except OSError:
            warnings.add("read error while scanning; results incomplete")
            break
        if not chunk:
            break
        data = tail + chunk
        data_base = pos - len(tail)
        for abs_off, name, description, category in magic_matches(data, data_base):
            if abs_off >= limit_size:
                continue
            if categories is not None and name not in categories:
                continue
            key = (abs_off, name)
            if key in seen:
                continue
            seen.add(key)
            hits.append({"offset": abs_off, "type": name, "detail": description})
            if len(hits) >= MAX_HITS:
                capped = True
                break
        if capped:
            break
        if want_pe:
            start = 0
            while True:
                index = data.find(b"MZ", start)
                if index < 0:
                    break
                start = index + 1
                abs_off = data_base + index
                if abs_off >= limit_size or (abs_off, "pe") in seen:
                    continue
                if _is_pe_at(fd, size, abs_off):
                    seen.add((abs_off, "pe"))
                    hits.append({"offset": abs_off, "type": "pe", "detail": "PE executable"})
                    if len(hits) >= MAX_HITS:
                        capped = True
                        break
        if capped:
            break
        if want_ext:
            start = 0
            while True:
                index = data.find(b"\x53\xef", start)
                if index < 0:
                    break
                start = index + 1
                abs_off = data_base + index
                if abs_off >= limit_size or abs_off < 0x438:
                    continue
                if (abs_off - 0x438) % 1024 != 0:
                    continue
                if (abs_off, "ext") in seen:
                    continue
                seen.add((abs_off, "ext"))
                hits.append({"offset": abs_off, "type": "ext",
                             "detail": "ext2/3/4 filesystem superblock"})
                if len(hits) >= MAX_HITS:
                    capped = True
                    break
        if capped:
            break
        if len(data) > SCAN_OVERLAP:
            tail = data[-SCAN_OVERLAP:]
        else:
            tail = data
        pos += len(chunk)
    hits.sort(key=lambda item: (item["offset"], item["type"], item["detail"]))
    return hits, capped


def cmd_scan(args):
    if args.max_size < 0:
        raise _usage("--max-size must be >= 0")
    fd, size = _open_target(args.path)
    warnings = Warnings()
    try:
        limit_size = size if not args.max_size else min(size, args.max_size)
        categories = FIND_CATEGORIES.get(args.find)
        hits, capped = _scan_file(fd, size, limit_size, categories, warnings)
    finally:
        fd.close()
    if capped:
        stderr("warning: scan hit cap (%d) reached; results truncated" % MAX_HITS)
    emit_json({"ok": True, "path": args.path, "size": size, "hits": hits})
    return EXIT_OK


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------
def _search_pattern_bytes(args):
    if args.hex is not None:
        cleaned = re.sub(r"\s+", "", args.hex)
        if cleaned[:2].lower() == "0x":
            cleaned = cleaned[2:]
        if not cleaned:
            raise _usage("--hex pattern is empty")
        if len(cleaned) % 2:
            raise _usage("--hex pattern must contain an even number of hex digits")
        try:
            pattern = bytes.fromhex(cleaned)
        except ValueError:
            raise _usage("--hex pattern contains non-hex characters")
        return "hex", pattern
    if args.ascii is not None:
        if not args.ascii:
            raise _usage("--ascii pattern is empty")
        return "ascii", args.ascii.encode("utf-8", "replace")
    if not args.utf16:
        raise _usage("--utf16 pattern is empty")
    return "utf16le", args.utf16.encode("utf-16-le")


def cmd_search(args):
    if args.limit < 0:
        raise _usage("--limit must be >= 0")
    mode, pattern = _search_pattern_bytes(args)
    if not pattern:
        raise _usage("empty search pattern")
    fd, size = _open_target(args.path)
    matches = []
    count = 0
    capped = False
    pending = b""
    pending_base = 0
    next_abs = 0
    pattern_len = len(pattern)
    try:
        fd.seek(0)
        while True:
            try:
                chunk = fd.read(CHUNK)
            except OSError:
                break
            if not chunk:
                break
            data = pending + chunk
            base = pending_base
            search_from = next_abs - base
            if search_from < 0:
                search_from = 0
            index = data.find(pattern, search_from)
            while index >= 0:
                abs_off = base + index
                count += 1
                if not args.limit or len(matches) < args.limit:
                    ctx_start = max(0, index - 8)
                    ctx_end = min(len(data), index + pattern_len + 8)
                    matches.append({"offset": abs_off,
                                    "context_hex": data[ctx_start:ctx_end].hex()})
                next_abs = abs_off + 1
                if count >= MAX_HITS:
                    capped = True
                    break
                search_from = next_abs - base
                index = data.find(pattern, search_from)
            if capped:
                break
            keep = min(pattern_len - 1, len(data))
            if keep > 0:
                pending = data[len(data) - keep:]
                pending_base = base + len(data) - keep
            else:
                pending = b""
                pending_base = base + len(data)
    finally:
        fd.close()
    if capped:
        stderr("warning: search hit cap (%d) reached" % MAX_HITS)
    truncated = capped or count > len(matches)
    emit_json({
        "ok": True,
        "path": args.path,
        "mode": mode,
        "matches": matches,
        "count": count,
        "truncated": truncated,
    })
    return EXIT_OK


# ---------------------------------------------------------------------------
# xor / xor-brute
# ---------------------------------------------------------------------------
def _parse_hex_bytes(text):
    cleaned = re.sub(r"\s+", "", text or "")
    if cleaned[:2].lower() == "0x":
        cleaned = cleaned[2:]
    if not cleaned:
        raise _usage("--key is empty")
    if len(cleaned) % 2:
        raise _usage("--key must contain an even number of hex digits")
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise _usage("--key contains non-hex characters")


def _xor_bytes(data, key):
    if not data:
        return b""
    if len(key) == 1:
        table = bytes(byte ^ key[0] for byte in range(256))
        return data.translate(table)
    repeats = (len(data) + len(key) - 1) // len(key)
    stream = (key * repeats)[:len(data)]
    mixed = int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")
    return mixed.to_bytes(len(data), "big")


def _printable_ratio(data):
    if not data:
        return 0.0
    printable = sum(1 for byte in data
                    if 32 <= byte <= 126 or byte in (9, 10, 13))
    return _round(float(printable) / len(data), 4)


def _preview_text(data):
    return "".join(chr(byte) if (32 <= byte <= 126 or byte in (9, 10, 13)) else "."
                   for byte in data)


def cmd_xor(args):
    key = _parse_hex_bytes(args.key) if args.key else None
    if key is None:
        if not args.key_string:
            raise _usage("provide --key or --key-string")
        key = args.key_string.encode("utf-8", "replace")
    if args.preview < 0:
        raise _usage("--preview must be >= 0")
    fd, size = _open_target(args.path)
    counts_before = Counter()
    counts_after = Counter()
    written = 0
    preview = b""
    try:
        offset, length = _clamp_region(size, args.offset, args.length)
        if args.out:
            out_dir = os.path.dirname(os.path.abspath(args.out))
            if out_dir and not os.path.isdir(out_dir):
                raise RekitError("output directory does not exist: %s" % out_dir, EXIT_FORMAT)
            try:
                out_fd = open(args.out, "wb")
            except OSError as exc:
                raise RekitError("cannot write %s: %s" % (args.out, exc), EXIT_FORMAT)
            try:
                fd.seek(offset)
                remaining = length
                while remaining > 0:
                    chunk = fd.read(min(CHUNK, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    decoded = _xor_bytes(chunk, key)
                    out_fd.write(decoded)
                    counts_before.update(chunk)
                    counts_after.update(decoded)
                    written += len(decoded)
            except OSError as exc:
                raise RekitError("I/O error during xor: %s" % (exc,), EXIT_FORMAT)
            finally:
                out_fd.close()
        else:
            preview_size = min(args.preview, length) if args.preview else 0
            fd.seek(offset)
            chunk = fd.read(preview_size) if preview_size else b""
            preview = _xor_bytes(chunk, key)
            counts_before.update(chunk)
            counts_after.update(preview)
    finally:
        fd.close()
    if args.out:
        emit_json({
            "ok": True,
            "out": args.out,
            "size": written,
            "entropy_before": entropy_of_counter(counts_before, sum(counts_before.values())),
            "entropy_after": entropy_of_counter(counts_after, sum(counts_after.values())),
        })
    else:
        emit_json({
            "ok": True,
            "preview_hex": preview.hex(),
            "printable_ratio": _printable_ratio(preview),
            "preview_text": _preview_text(preview),
        })
    return EXIT_OK


def _alnum_score(data):
    """Tie-breaker for xor-brute: real text is usually alphanumeric-heavy."""
    return sum(1 for byte in data
               if 48 <= byte <= 57 or 65 <= byte <= 90 or 97 <= byte <= 122)


def cmd_xor_brute(args):
    if args.top <= 0:
        raise _usage("--top must be > 0")
    if args.length < 0:
        raise _usage("--length must be >= 0")
    fd, size = _open_target(args.path)
    try:
        offset, length = _clamp_region(size, args.offset, args.length)
        if length > (1 << 20):
            length = 1 << 20
        sample = _read_exact(fd, offset, length)
    finally:
        fd.close()
    candidates = []
    preview_size = 80
    for key in range(256):
        table = bytes(byte ^ key for byte in range(256))
        decoded = sample.translate(table)
        candidates.append({
            "key": key,
            "printable_ratio": _printable_ratio(decoded),
            "preview_text": _preview_text(decoded[:preview_size]),
            "_alnum": _alnum_score(decoded),
        })
    candidates.sort(key=lambda item: (-item["printable_ratio"], -item["_alnum"], item["key"]))
    for candidate in candidates:
        candidate.pop("_alnum", None)
    emit_json({"ok": True, "candidates": candidates[:args.top]})
    return EXIT_OK


# ---------------------------------------------------------------------------
# disasm
# ---------------------------------------------------------------------------
DISASM_ARCH_ALIASES = {
    "auto": "auto",
    "x86": "x86",
    "x64": "x64",
    "arm": "arm",
    "arm64": "arm64",
}


def _detect_disasm_arch(fd, size):
    head = pread(fd, 0, 0x1000)
    if head.startswith(b"\x7fELF") and len(head) >= 20 and head[4] in (1, 2):
        endian = ">" if head[5] == 2 else "<"
        try:
            machine = struct.unpack_from(endian + "H", head, 18)[0]
        except struct.error:
            machine = 0
        if machine == 62:
            return "x64"
        if machine == 3:
            return "x86"
        if machine in (40,):
            return "arm"
        if machine == 183:
            return "arm64"
    if looks_like_pe(fd, size):
        warnings = Warnings()
        parser = _pe_parser(fd, size, warnings, "")
        if parser.valid:
            if parser.machine == 0x8664:
                return "x64"
            if parser.machine == 0x014C:
                return "x86"
            if parser.machine in (0xAA64,):
                return "arm64"
            if parser.machine in (0x01C0, 0x01C2, 0x01C4):
                return "arm"
    return "x64"


def _offset_to_va(fd, size, offset):
    if looks_like_pe(fd, size):
        parser = _pe_parser(fd, size, Warnings(), "")
        if parser.valid:
            for section in parser.sections:
                if section["raw_size"] and section["raw_offset"] <= offset < \
                        section["raw_offset"] + section["raw_size"]:
                    delta = offset - section["raw_offset"]
                    return (parser.image_base + section["rva"] + delta) & 0xFFFFFFFFFFFFFFFF
    elif pread(fd, 0, 4) == b"\x7fELF":
        elf = _elf_parser(fd, size, Warnings(), "")
        if elf.valid:
            for section in elf.sections:
                if section["type_id"] == SHT_NOBITS or not section["offset"]:
                    continue
                if section["offset"] <= offset < section["offset"] + section["size"]:
                    return section["addr"] + (offset - section["offset"])
    return offset


def cmd_disasm(args):
    try:
        import capstone
    except ImportError:
        stderr("capstone not installed; run: python -m pip install capstone")
        return EXIT_DEP
    if args.count is not None and args.count <= 0 and args.length is None:
        raise _usage("--count must be > 0")
    if args.length is not None and args.length < 0:
        raise _usage("--length must be >= 0")
    fd, size = _open_target(args.path)
    try:
        offset, available = _clamp_region(size, args.offset, -1)
        arch = args.arch
        if arch == "auto":
            arch = _detect_disasm_arch(fd, size)
        if args.length is not None:
            read_len = min(args.length, available, 64 << 20)
            count_limit = None
        else:
            count = args.count if args.count else 32
            read_len = min(count * 16, available, 64 << 20)
            count_limit = count
        data = _read_exact(fd, offset, read_len)
        if args.va is not None:
            va = args.va
        else:
            va = _offset_to_va(fd, size, offset)
    finally:
        fd.close()
    if not data:
        stderr("note: no bytes available at offset 0x%x" % args.offset)
        return EXIT_OK
    arch_modes = {
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
        "arm64": (getattr(capstone, "CS_ARCH_ARM64", capstone.CS_ARCH_ARM),
                  capstone.CS_MODE_ARM),
    }
    if arch not in arch_modes:
        raise _usage("unsupported --arch %r" % arch)
    cs_arch, cs_mode = arch_modes[arch]
    machine = capstone.Cs(cs_arch, cs_mode)
    try:
        machine.skipdata = True
    except (AttributeError, TypeError):
        pass
    if args.syntax == "att":
        att = getattr(capstone, "CS_OPT_SYNTAX_ATT", None)
        if att is not None:
            try:
                machine.syntax = att
            except (AttributeError, TypeError):
                pass
    emitted = 0
    try:
        for instruction in machine.disasm(data, va):
            mnemonic = instruction.mnemonic or ".byte"
            operands = instruction.op_str or ""
            text = (mnemonic + " " + operands).strip()
            sys.stdout.write("0x%x: %s  %s\n" % (instruction.address,
                                                 instruction.bytes.hex(), text))
            emitted += 1
            if count_limit is not None and emitted >= count_limit:
                break
    except Exception as exc:  # capstone should not raise, but stay defensive
        stderr("disasm stopped early: %s" % (exc,))
    sys.stdout.flush()
    return EXIT_OK


# ---------------------------------------------------------------------------
# extract
# ---------------------------------------------------------------------------
def _section_range_pe(fd, size, name, path):
    parser = _pe_parser(fd, size, Warnings(), path)
    if not parser.valid:
        return None
    for section in parser.sections:
        if section["name"] == name and section["raw_size"]:
            start = section["raw_offset"]
            end = min(start + section["raw_size"], size)
            if end > start:
                return start, end - start
            return None
    return None


def _section_range_elf(fd, size, name, path):
    elf = _elf_parser(fd, size, Warnings(), path)
    if not elf.valid:
        return None
    for section in elf.sections:
        if section["name"] == name and section["type_id"] != SHT_NOBITS and section["size"]:
            end = min(section["offset"] + section["size"], size)
            if end > section["offset"]:
                return section["offset"], end - section["offset"]
            return None
    return None


def cmd_extract(args):
    if not args.out:
        raise _usage("--out is required")
    if args.section is not None and args.offset is not None:
        raise _usage("use either --section or --offset/--length, not both")
    if args.section is None and args.offset is None:
        raise _usage("provide --section NAME or --offset N --length L")
    if args.offset is not None and args.offset < 0:
        raise _usage("--offset must be >= 0")
    if args.length is not None and args.length < -1:
        raise _usage("--length must be >= 0 or -1 (EOF)")
    try:
        if os.path.abspath(args.out) == os.path.abspath(args.path):
            raise _usage("refusing to overwrite the input file")
    except OSError:
        pass
    fd, size = _open_target(args.path)
    try:
        if args.section is not None:
            fmt, _description = detect_file_type(fd, size)
            if fmt == "pe":
                region = _section_range_pe(fd, size, args.section, args.path)
            elif fmt == "elf":
                region = _section_range_elf(fd, size, args.section, args.path)
            else:
                raise RekitError("cannot extract a section from a %s file" % fmt, EXIT_PARTIAL)
            if region is None:
                raise RekitError("section not found or empty: %s" % args.section, EXIT_PARTIAL)
            start, length = region
        else:
            start, length = _clamp_region(size, args.offset,
                                          -1 if args.length is None else args.length)
        out_dir = os.path.dirname(os.path.abspath(args.out))
        if out_dir and not os.path.isdir(out_dir):
            raise RekitError("output directory does not exist: %s" % out_dir, EXIT_FORMAT)
        digest = hashlib.sha256()
        total = 0
        head = b""
        try:
            fd.seek(start)
            out_fd = open(args.out, "wb")
        except OSError as exc:
            raise RekitError("cannot write %s: %s" % (args.out, exc), EXIT_FORMAT)
        try:
            remaining = length
            while remaining > 0:
                try:
                    chunk = fd.read(min(CHUNK, remaining))
                except OSError as exc:
                    raise RekitError("I/O error while extracting: %s" % (exc,), EXIT_FORMAT)
                if not chunk:
                    break
                out_fd.write(chunk)
                digest.update(chunk)
                if len(head) < 512:
                    head += chunk[:512 - len(head)]
                total += len(chunk)
                remaining -= len(chunk)
        finally:
            out_fd.close()
    finally:
        fd.close()
    emit_json({
        "ok": True,
        "out": args.out,
        "size": total,
        "sha256": digest.hexdigest(),
        "format_hint": format_hint(head),
    })
    return EXIT_OK


# ---------------------------------------------------------------------------
# zip
# ---------------------------------------------------------------------------
def _safe_zip_member(name):
    if not name:
        return False
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return False
    if re.match(r"^[A-Za-z]:", normalized):
        return False
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return False
    return True


def _zip_entries(archive):
    entries = []
    for info in archive.infolist():
        entries.append({
            "name": info.filename,
            "size": info.file_size,
            "compressed_size": info.compress_size,
            "crc32": info.CRC & 0xFFFFFFFF,
            "is_dir": info.is_dir(),
        })
    entries.sort(key=lambda item: item["name"])
    return entries


def cmd_zip(args):
    if not os.path.isfile(args.path):
        raise RekitError("cannot open %s: not a file" % args.path, EXIT_FORMAT)
    if args.extract and args.extract_all:
        raise _usage("--extract and --extract-all are mutually exclusive")
    try:
        archive = zipfile.ZipFile(args.path, "r")
    except zipfile.BadZipFile as exc:
        raise RekitError("not a zip archive: %s" % exc, EXIT_FORMAT)
    except (OSError, RuntimeError, ValueError) as exc:
        raise RekitError("cannot read zip archive: %s" % exc, EXIT_FORMAT)
    with archive:
        if not args.extract and not args.extract_all:
            entries = _zip_entries(archive)
            emit_json({"ok": True, "path": args.path, "entries": entries,
                       "count": len(entries)})
            return EXIT_OK
        if args.extract_all:
            if not args.outdir:
                raise _usage("--extract-all requires --outdir")
            outdir = args.outdir
            members = [info for info in archive.infolist() if not info.is_dir()]
        else:
            outdir = args.outdir or "."
            members = [info for info in archive.infolist()
                       if info.filename == args.extract and not info.is_dir()]
            if not members:
                raise RekitError("zip entry not found: %s" % args.extract, EXIT_PARTIAL)
        try:
            os.makedirs(outdir, exist_ok=True)
        except OSError as exc:
            raise RekitError("cannot create output directory %s: %s" % (outdir, exc), EXIT_FORMAT)
        extracted = []
        errors = []
        for info in members:
            name = info.filename
            if not _safe_zip_member(name):
                errors.append({"name": name, "error": "unsafe path rejected"})
                continue
            relative = name.replace("\\", "/")
            parts = [part for part in relative.split("/") if part not in ("", ".")]
            destination = os.path.join(outdir, *parts) if parts else None
            if not destination:
                errors.append({"name": name, "error": "empty member name"})
                continue
            parent = os.path.dirname(destination)
            try:
                if parent:
                    os.makedirs(parent, exist_ok=True)
                written = 0
                with archive.open(info) as source, open(destination, "wb") as target:
                    while True:
                        chunk = source.read(CHUNK)
                        if not chunk:
                            break
                        target.write(chunk)
                        written += len(chunk)
            except (OSError, zipfile.BadZipFile, RuntimeError, ValueError) as exc:
                errors.append({"name": name, "error": str(exc)})
                continue
            extracted.append({"name": name, "out": destination, "size": written})
    payload = {"ok": not errors, "extracted": extracted, "errors": errors}
    emit_json(payload)
    return EXIT_OK if not errors else EXIT_PARTIAL


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
STRUCTURED_COMMANDS = {
    "info", "pe", "elf", "entropy", "scan", "search",
    "xor", "xor-brute", "extract", "zip", "hash",
}


def _add_path(sub, name, help_text):
    parser = sub.add_parser(name, help=help_text)
    parser.add_argument("path", help="target file")
    return parser


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rekit.py",
        description="rekit v1 - defensive reverse-engineering toolkit (read-only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="\n".join([
            "commands:",
            "  info       triage summary as JSON (hash/entropy/PE/ELF/indicators)",
            "  pe         parse PE headers/sections/imports/exports/resources",
            "  elf        parse ELF headers/sections/dynamic/symbols/hardening",
            "  strings    extract ASCII/UTF-16 strings (text output)",
            "  entropy    Shannon entropy profile (JSON)",
            "  hexdump    hex + ASCII dump (text output)",
            "  scan       find embedded magics (PE/ELF/archives/filesystems)",
            "  search     byte pattern search with context",
            "  xor        XOR a region with a repeating key",
            "  xor-brute  brute force a single-byte XOR key",
            "  disasm     disassemble bytes (text output, requires capstone)",
            "  extract    extract an offset range or a section to a file",
            "  zip        list or extract zip container members",
            "  hash       md5/sha1/sha256 of a file",
            "",
            "exit codes: 0 ok, 2 usage, 3 missing optional dependency,",
            "            4 unreadable/unparseable, 5 target not extractable",
        ]),
    )
    parser.add_argument("--version", action="version", version="rekit %s" % VERSION)
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = _add_path(sub, "info", "triage summary (JSON)")
    p.set_defaults(handler=cmd_info)

    p = _add_path(sub, "pe", "parse PE file (JSON)")
    p.set_defaults(handler=cmd_pe)

    p = _add_path(sub, "elf", "parse ELF file (JSON)")
    p.set_defaults(handler=cmd_elf)

    p = _add_path(sub, "strings", "extract strings (text)")
    p.add_argument("--min", type=_non_negative_int, default=4, metavar="N",
                   help="minimum string length (default 4)")
    p.add_argument("--enc", choices=["all", "ascii", "utf16le", "utf16be"],
                   default="all", help="encoding (default all = ascii + utf16le)")
    p.add_argument("--limit", type=_non_negative_int, default=2000, metavar="N",
                   help="max results, 0 = unlimited (default 2000)")
    p.add_argument("--no-offset", action="store_true", help="do not print offsets")
    p.add_argument("--regex", metavar="PATTERN", help="only print matching strings")
    p.set_defaults(handler=cmd_strings)

    p = _add_path(sub, "entropy", "entropy profile (JSON)")
    p.add_argument("--block", type=_non_negative_int, default=256, metavar="N",
                   help="block size (default 256)")
    p.add_argument("--top", type=_non_negative_int, default=20, metavar="N",
                   help="top-N high entropy blocks (default 20)")
    p.add_argument("--profile", action="store_true", help="include every block")
    p.set_defaults(handler=cmd_entropy)

    p = _add_path(sub, "hexdump", "hex dump (text)")
    p.add_argument("--offset", type=_non_negative_int, default=0, metavar="N")
    p.add_argument("--length", type=_non_negative_int, default=256, metavar="N")
    p.add_argument("--width", type=_non_negative_int, default=16, metavar="N")
    p.set_defaults(handler=cmd_hexdump)

    p = _add_path(sub, "scan", "scan for embedded magics (JSON)")
    p.add_argument("--max-size", type=_non_negative_int, default=0, metavar="N",
                   help="scan only the first N bytes (0 = whole file)")
    p.add_argument("--find", choices=sorted(FIND_CATEGORIES.keys()), default="all",
                   help="restrict result category (default all)")
    p.set_defaults(handler=cmd_scan)

    p = _add_path(sub, "search", "byte pattern search (JSON)")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--hex", metavar="HEXSTR", help="hex byte pattern")
    group.add_argument("--ascii", metavar="TEXT", help="ASCII/UTF-8 text pattern")
    group.add_argument("--utf16", metavar="TEXT", help="UTF-16LE text pattern")
    p.add_argument("--limit", type=_non_negative_int, default=50, metavar="N",
                   help="max matches, 0 = unlimited (default 50)")
    p.set_defaults(handler=cmd_search)

    p = _add_path(sub, "xor", "XOR with a repeating key (JSON)")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--key", metavar="HEXSTR", help="hex key bytes")
    group.add_argument("--key-string", metavar="TEXT", dest="key_string",
                       help="key given as UTF-8 text")
    p.add_argument("--offset", type=_non_negative_int, default=0, metavar="N")
    p.add_argument("--length", type=_auto_int, default=-1, metavar="N",
                   help="bytes to process, -1 = to EOF (default -1)")
    p.add_argument("--out", metavar="PATH", help="write decoded bytes here")
    p.add_argument("--preview", type=_non_negative_int, default=256, metavar="N",
                   help="preview size when --out is absent (default 256)")
    p.set_defaults(handler=cmd_xor)

    p = _add_path(sub, "xor-brute", "single-byte XOR brute force (JSON)")
    p.add_argument("--top", type=_non_negative_int, default=5, metavar="N")
    p.add_argument("--offset", type=_non_negative_int, default=0, metavar="N")
    p.add_argument("--length", type=_non_negative_int, default=4096, metavar="N")
    p.set_defaults(handler=cmd_xor_brute)

    p = _add_path(sub, "disasm", "disassemble (text, needs capstone)")
    p.add_argument("--arch", choices=sorted(DISASM_ARCH_ALIASES.keys()), default="auto",
                   help="architecture (default auto)")
    p.add_argument("--offset", type=_non_negative_int, default=0, metavar="N")
    p.add_argument("--va", type=_non_negative_int, default=None, metavar="V",
                   help="starting virtual address")
    p.add_argument("--length", type=_non_negative_int, default=None, metavar="L",
                   help="bytes to disassemble (wins over --count)")
    p.add_argument("--count", type=_non_negative_int, default=32, metavar="N",
                   help="instruction count (default 32)")
    p.add_argument("--syntax", choices=["intel", "att"], default="intel")
    p.set_defaults(handler=cmd_disasm)

    p = _add_path(sub, "extract", "extract a range or section (JSON)")
    p.add_argument("--offset", type=_non_negative_int, default=None, metavar="N")
    p.add_argument("--length", type=_auto_int, default=None, metavar="L")
    p.add_argument("--section", metavar="NAME", help="PE/ELF section name")
    p.add_argument("--out", metavar="PATH", required=True)
    p.set_defaults(handler=cmd_extract)

    p = _add_path(sub, "zip", "list or extract a zip container (JSON)")
    p.add_argument("--list", action="store_true", dest="list_only",
                   help="list entries (default action)")
    p.add_argument("--extract", metavar="NAME", help="extract one member")
    p.add_argument("--extract-all", action="store_true", dest="extract_all")
    p.add_argument("--outdir", metavar="DIR", help="destination directory")
    p.set_defaults(handler=cmd_zip)

    p = _add_path(sub, "hash", "file hashes (JSON)")
    p.set_defaults(handler=cmd_hash)
    return parser


def _report_error(command, error):
    message = getattr(error, "message", str(error))
    emit_ok = False
    if command in STRUCTURED_COMMANDS:
        try:
            emit_json({"ok": False, "error": message})
            emit_ok = True
        except Exception:
            emit_ok = False
    stderr("error: %s" % message)
    return emit_ok


def main(argv=None):
    configure_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None) or not hasattr(args, "handler"):
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    try:
        result = args.handler(args)
        if result is None:
            return EXIT_OK
        return int(result)
    except RekitError as exc:
        _report_error(args.command, exc)
        return exc.code
    except BrokenPipeError:
        return EXIT_OK
    except KeyboardInterrupt:
        stderr("interrupted")
        return 130
    except SystemExit:
        raise
    except Exception as exc:  # never leak a traceback (SPEC section 2)
        _report_error(args.command,
                      RekitError("internal error: %s: %s" % (type(exc).__name__, exc),
                                 EXIT_FORMAT))
        return EXIT_FORMAT


if __name__ == "__main__":
    sys.exit(main())




