#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Automated self-tests for rekit.py (subprocess driven, standard library only).

Run:  python test_rekit.py
Pass: prints "ALL TESTS PASSED (n)" and exits 0.
Fail: prints the failing checks and exits 1.
"""

import gzip
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REKIT = os.path.join(HERE, "rekit.py")
PYTHON = sys.executable
NOTEPAD = r"C:\Windows\System32\notepad.exe"
CMD = r"C:\Windows\System32\cmd.exe"
CALC = r"C:\Windows\System32\calc.exe"

COMMANDS = [
    "info", "pe", "elf", "strings", "entropy", "hexdump", "scan", "search",
    "xor", "xor-brute", "disasm", "extract", "zip", "hash",
]

CHECKS = [0]
FAILURES = []


def check(condition, label, detail=""):
    CHECKS[0] += 1
    if condition:
        print("ok   %s" % label)
    else:
        message = label if not detail else "%s (%s)" % (label, detail)
        FAILURES.append(message)
        print("FAIL %s" % message)


def run(*args, **kwargs):
    timeout = kwargs.pop("timeout", 180)
    try:
        return subprocess.run([PYTHON, REKIT] + [str(arg) for arg in args],
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([], -1, b"", b"timeout")


def stdout_text(result):
    return result.stdout.decode("utf-8", "replace")


def stderr_text(result):
    return result.stderr.decode("utf-8", "replace")


def run_json(*args):
    result = run(*args)
    if result.returncode != 0:
        return result, None
    try:
        return result, json.loads(stdout_text(result))
    except ValueError:
        return result, None


def no_traceback(result):
    return "Traceback (most recent call last)" not in stderr_text(result)


def write_bytes(path, data):
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def make_fake_pe(size=0x100):
    """Structurally valid minimal PE image: MZ + e_lfanew@0x3c + PE\\0\\0."""
    blob = bytearray(size)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x40)
    blob[0x40:0x44] = b"PE\x00\x00"
    return bytes(blob)


def make_elf64():
    """Minimal synthetic ELF64 header plus one (null) section header."""
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack("<HHIQQQIHHHHHH",
                                 2,      # e_type = ET_EXEC
                                 62,     # e_machine = x86-64
                                 1,      # e_version
                                 0x400000,  # e_entry
                                 0,      # e_phoff
                                 64,     # e_shoff
                                 0,      # e_flags
                                 64,     # e_ehsize
                                 0,      # e_phentsize
                                 0,      # e_phnum
                                 64,     # e_shentsize
                                 1,      # e_shnum
                                 0)      # e_shstrndx
    assert len(header) == 64
    return header + struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)


def fixture_dir():
    return tempfile.mkdtemp(prefix="rekit_test_")


def check_help():
    result = run("--help")
    text = stdout_text(result)
    check(result.returncode == 0, "--help exits 0")
    missing = [name for name in COMMANDS if name not in text]
    check(not missing, "--help lists every command", "missing=%r" % (missing,))
    result = run("--version")
    check(result.returncode == 0 and "rekit" in stdout_text(result).lower(),
          "--version prints a version")
    result = run("definitely-not-a-command")
    check(result.returncode == 2, "unknown command exits 2",
          "exit=%d" % result.returncode)
    check(no_traceback(result), "unknown command has no traceback")


def check_real_samples(tmp):
    if not os.path.isfile(NOTEPAD):
        print("skip notepad.exe sample (not present)")
        return
    notepad_hash = hashlib.sha256(open(NOTEPAD, "rb").read()).hexdigest()

    result, info = run_json("info", NOTEPAD)
    check(result.returncode == 0 and info is not None, "info notepad exit 0 + JSON")
    if info:
        check(info.get("size") == os.path.getsize(NOTEPAD), "info size matches file size")
        check(info["file_type"]["format"] == "pe", "info format is pe")
        check(info["hashes"]["sha256"] == notepad_hash, "info sha256 matches hashlib")
        check(info["entropy"]["block_size"] == 256, "info entropy block_size == 256")
        check(0.0 <= info["entropy"]["overall"] <= 8.0, "info overall entropy in range")
        check("pe" in info and info["pe"] is not None, "info includes pe block")
        pe = info["pe"] or {}
        check(pe.get("bitness") == 64 and pe.get("machine") == "x86-64",
              "info pe bitness/machine", "got=%r/%r" % (pe.get("bitness"), pe.get("machine")))
        check(pe.get("section_count", 0) > 0, "info pe section_count > 0")
        check(len(pe.get("import_dlls", [])) > 0, "info pe import_dlls non-empty")
        check(isinstance(info.get("indicators"), list), "info indicators is a list")

    result = run("strings", NOTEPAD, "--min", "6", "--limit", "5")
    lines = stdout_text(result).splitlines()
    check(result.returncode == 0, "strings notepad exit 0")
    check(len(lines) == 5, "strings --limit 5 returns 5 lines", "got=%d" % len(lines))
    fields_ok = all(len(line.split("\t")) == 3 for line in lines)
    check(fields_ok, "strings lines have offset/enc/text fields")
    offsets_ok = all(line.split("\t")[0].startswith("0x") for line in lines)
    check(offsets_ok, "strings offsets are 0x-prefixed hex")

    result = run("strings", NOTEPAD, "--min", "6", "--limit", "3", "--no-offset")
    lines = stdout_text(result).splitlines()
    check(result.returncode == 0 and len(lines) == 3 and
          all(len(line.split("\t")) == 2 for line in lines),
          "strings --no-offset drops the offset column")

    result = run("hexdump", NOTEPAD, "--offset", "0x40", "--length", "32", "--width", "16")
    lines = stdout_text(result).splitlines()
    check(result.returncode == 0 and len(lines) == 2, "hexdump 32 bytes/width 16 = 2 lines",
          "lines=%d" % len(lines))
    check(lines and lines[0].startswith("00000040  ") and "|" in lines[0],
          "hexdump line format", lines[0] if lines else "")

    result, entropy = run_json("entropy", CALC if os.path.isfile(CALC) else NOTEPAD,
                               "--block", "1024", "--top", "5")
    check(result.returncode == 0 and entropy is not None, "entropy exit 0 + JSON")
    if entropy:
        check(len(entropy["top"]) <= 5, "entropy respects --top")
        values = [item["entropy"] for item in entropy["top"]]
        check(values == sorted(values, reverse=True), "entropy top sorted desc")
        check("blocks" not in entropy, "entropy omits blocks without --profile")
    result, profile = run_json("entropy", NOTEPAD, "--block", "4096", "--top", "1", "--profile")
    check(result.returncode == 0 and profile is not None and "blocks" in profile,
          "entropy --profile includes blocks")

    result, found = run_json("search", NOTEPAD, "--ascii", "!This program cannot", "--limit", "3")
    check(result.returncode == 0 and found is not None and found["count"] >= 1,
          "search ascii finds DOS stub message")
    if found:
        check(found["mode"] == "ascii" and found["matches"][0]["offset"] == 0x4D,
              "search mode/offset", "mode=%r offset=%r" %
              (found.get("mode"), found["matches"][0]["offset"] if found["matches"] else None))

    try:
        import capstone  # noqa: F401
        have_capstone = True
    except ImportError:
        have_capstone = False
    result = run("disasm", NOTEPAD, "--length", "32")
    if have_capstone:
        lines = stdout_text(result).splitlines()
        check(result.returncode == 0 and len(lines) > 0, "disasm exit 0 with output")
        regex_ok = lines and all(line.startswith("0x") and ": " in line and "  " in line
                                 for line in lines)
        check(bool(regex_ok), "disasm line format", lines[0] if lines else "")
        result = run("disasm", NOTEPAD, "--length", "64", "--count", "3")
        check(result.returncode == 0 and len(stdout_text(result).splitlines()) >= 3,
              "disasm --length disassembles multiple instructions")
        result = run("disasm", NOTEPAD, "--count", "3")
        check(result.returncode == 0 and len(stdout_text(result).splitlines()) == 3,
              "disasm --count 3 returns exactly 3 lines")
    else:
        check(result.returncode == 3, "disasm without capstone exits 3",
              "exit=%d" % result.returncode)
        check("capstone not installed" in stderr_text(result),
              "disasm missing capstone message")
    result = run("disasm", NOTEPAD, "--arch", "bogus")
    check(result.returncode == 2, "disasm invalid --arch exits 2")

    result, notepad_pe = run_json("pe", NOTEPAD)
    check(result.returncode == 0 and notepad_pe is not None, "pe notepad exit 0 + JSON")
    if notepad_pe:
        direct_dlls = [name.lower() for name in notepad_pe["imports"].keys()]
        check("kernel32.dll" in direct_dlls,
              "notepad.exe imports direct KERNEL32.dll", "dll_count=%d" % len(direct_dlls))

    if os.path.isfile(CMD):
        result, pe = run_json("pe", CMD)
        check(result.returncode == 0 and pe is not None, "pe cmd.exe exit 0 + JSON")
        if pe:
            dlls = [name.lower() for name in pe["imports"].keys()]
            # Windows 11 cmd.exe imports the KERNEL32 API set rather than
            # KERNEL32.dll directly (verified against pefile), so accept either.
            kernel_related = [name for name in dlls if "kernel32" in name]
            check(len(dlls) > 0, "cmd.exe imports non-empty")
            check("kernel32.dll" in dlls or kernel_related,
                  "cmd.exe imports include KERNEL32.dll (directly or via API set)",
                  "dll_count=%d kernel_related=%r" % (len(dlls), kernel_related[:2]))
            check(pe["headers"]["bitness"] == 64 and pe["headers"]["pe_magic"] == "PE32+",
                  "cmd.exe headers are PE32+ x64")
            check(len(pe["sections"]) > 0, "cmd.exe has sections")
            check(isinstance(pe.get("warnings"), list), "pe warnings is a list")

    result, info = run_json("info", CALC) if os.path.isfile(CALC) else (result, None)
    check(result.returncode == 0 and info is not None and info["file_type"]["format"] == "pe",
          "info calc.exe exit 0 + pe format")

    result, hashed = run_json("hash", NOTEPAD)
    check(result.returncode == 0 and hashed is not None and
          hashed["sha256"] == notepad_hash and len(hashed["md5"]) == 32 and
          len(hashed["sha1"]) == 40, "hash matches hashlib for notepad")


def check_fixtures(tmp):
    # --- zip container ---------------------------------------------------
    zip_path = os.path.join(tmp, "sample.zip")
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("hello.txt", b"hello rekit\n")
        archive.writestr("data/blob.bin", bytes(range(256)))
    result, listing = run_json("zip", zip_path)
    check(result.returncode == 0 and listing is not None and listing["count"] == 2,
          "zip lists 2 entries", "exit=%d" % result.returncode)
    outdir = os.path.join(tmp, "unzipped")
    result, extracted = run_json("zip", zip_path, "--extract-all", "--outdir", outdir)
    check(result.returncode == 0 and extracted is not None and not extracted["errors"],
          "zip --extract-all succeeds")
    check(os.path.isfile(os.path.join(outdir, "hello.txt")) and
          open(os.path.join(outdir, "hello.txt"), "rb").read() == b"hello rekit\n",
          "zip extracted file content preserved")
    result, single = run_json("zip", zip_path, "--extract", "data/blob.bin",
                              "--outdir", outdir)
    check(result.returncode == 0 and single is not None and len(single["extracted"]) == 1,
          "zip --extract single member")
    result, missing = run_json("zip", zip_path, "--extract", "nope.txt", "--outdir", outdir)
    check(result.returncode == 5, "zip missing member exits 5", "exit=%d" % result.returncode)
    traversal_zip = os.path.join(tmp, "evil.zip")
    with zipfile.ZipFile(traversal_zip, "w") as archive:
        archive.writestr("../evil.txt", b"nope")
    evil_out = os.path.join(tmp, "evil_out")
    result = run("zip", traversal_zip, "--extract-all", "--outdir", evil_out)
    try:
        evil = json.loads(stdout_text(result))
    except ValueError:
        evil = None
    check(result.returncode == 5 and evil is not None and evil["errors"] and
          evil["ok"] is False, "zip path traversal refused with errors",
          "exit=%d" % result.returncode)
    check(not os.path.exists(os.path.join(tmp, "evil.txt")),
          "zip path traversal wrote nothing outside outdir")
    result = run("zip", NOTEPAD)
    check(result.returncode == 4 and no_traceback(result),
          "zip on non-zip exits 4", "exit=%d" % result.returncode)

    # --- gzip + embedded PE scan fixture --------------------------------
    compressed = gzip.compress(b"compressed payload for scan\n" * 8)
    embedded = compressed + b"\x00" * 32 + make_fake_pe()
    scan_path = write_bytes(os.path.join(tmp, "scan.bin"), embedded)
    result, scan = run_json("scan", scan_path)
    check(result.returncode == 0 and scan is not None, "scan exit 0 + JSON")
    types = [hit["type"] for hit in (scan or {}).get("hits", [])]
    check("gzip" in types, "scan finds gzip magic", "types=%r" % (types,))
    check("pe" in types, "scan finds embedded PE", "types=%r" % (types,))
    pe_hits = [hit for hit in (scan or {}).get("hits", []) if hit["type"] == "pe"]
    check(pe_hits and pe_hits[0]["offset"] == len(compressed) + 32,
          "scan embedded PE offset correct",
          "got=%r" % ([hit["offset"] for hit in pe_hits],))
    result, only_pe = run_json("scan", scan_path, "--find", "pe")
    check(result.returncode == 0 and only_pe is not None and
          all(hit["type"] == "pe" for hit in only_pe["hits"]),
          "scan --find pe filters categories")
    result, capped = run_json("scan", scan_path, "--max-size", "16")
    check(result.returncode == 0 and capped is not None and len(capped["hits"]) <= 2,
          "scan --max-size limits the scanned prefix")

    random_with_mz = bytearray(os.urandom(4096))
    random_with_mz[256:258] = b"MZ"
    mz_path = write_bytes(os.path.join(tmp, "mz_random.bin"), bytes(random_with_mz))
    result, mz_scan = run_json("scan", mz_path)
    pe_types = [hit["type"] for hit in (mz_scan or {}).get("hits", []) if hit["type"] == "pe"]
    check(result.returncode == 0 and not pe_types,
          "random bytes with bare MZ are not reported as PE")

    # --- truncated / random / empty robustness --------------------------
    if os.path.isfile(NOTEPAD):
        with open(NOTEPAD, "rb") as handle:
            head64 = handle.read(64)
        truncated = write_bytes(os.path.join(tmp, "truncated.exe"), head64)
        result = run("pe", truncated)
        check(result.returncode == 4 and no_traceback(result),
              "truncated PE (64 bytes) pe exits 4 without traceback",
              "exit=%d" % result.returncode)
        result = run("info", truncated)
        check(result.returncode == 0 and no_traceback(result),
              "info on truncated PE still exits 0")
    random_path = write_bytes(os.path.join(tmp, "random_1m.bin"), os.urandom(1 << 20))
    result, info = run_json("info", random_path)
    check(result.returncode == 0 and info is not None and
          info["file_type"]["format"] == "unknown", "info random 1 MiB exit 0")
    result, scan = run_json("scan", random_path)
    check(result.returncode == 0 and scan is not None, "scan random 1 MiB exit 0")
    result = run("strings", random_path, "--limit", "100")
    check(result.returncode == 0 and no_traceback(result), "strings random 1 MiB exit 0")
    empty = write_bytes(os.path.join(tmp, "empty.bin"), b"")
    result, info = run_json("info", empty)
    check(result.returncode == 0 and info is not None and info["size"] == 0,
          "info empty file exit 0")
    result = run("pe", empty)
    check(result.returncode == 4 and no_traceback(result), "pe empty file exits 4")

    # --- synthetic ELF ---------------------------------------------------
    elf_path = write_bytes(os.path.join(tmp, "synthetic.elf"), make_elf64())
    result, elf = run_json("elf", elf_path)
    check(result.returncode == 0 and elf is not None, "elf synthetic exit 0 + JSON")
    if elf:
        check(elf["class"] == "ELF64" and elf["bitness"] == 64,
              "elf synthetic class/bitness", "got=%r/%r" % (elf.get("class"), elf.get("bitness")))
        check(elf["machine"] == "x86-64" and elf["type"] == "ET_EXEC",
              "elf synthetic machine/type")
        check(isinstance(elf["hardening"], dict), "elf hardening block present")
    result, info = run_json("info", elf_path)
    check(result.returncode == 0 and info is not None and
          info["file_type"]["format"] == "elf", "info synthetic ELF format")
    result = run("elf", NOTEPAD) if os.path.isfile(NOTEPAD) else None
    if result is not None:
        check(result.returncode == 4 and no_traceback(result),
              "elf on PE exits 4", "exit=%d" % result.returncode)

    # --- search modes ----------------------------------------------------
    utf16_path = write_bytes(os.path.join(tmp, "utf16.bin"),
                             b"A" * 32 + "hello world".encode("utf-16-le") + b"B" * 32)
    result, found = run_json("search", utf16_path, "--utf16", "hello world")
    check(result.returncode == 0 and found is not None and found["count"] == 1,
          "search --utf16 finds UTF-16LE text")
    if found and found["matches"]:
        check(found["matches"][0]["offset"] == 32, "search --utf16 offset correct",
              "offset=%r" % found["matches"][0]["offset"])
    result = run("search", utf16_path)
    check(result.returncode == 2, "search without a pattern exits 2")
    result = run("search", utf16_path, "--hex", "zz")
    check(result.returncode == 2, "search invalid hex exits 2")
    result, found = run_json("search", random_path, "--hex", "00", "--limit", "10")
    check(result.returncode == 0 and found is not None and
          len(found["matches"]) <= 10, "search --hex respects --limit")

    # --- xor / xor-brute -------------------------------------------------
    plaintext = b"flag{xor_key_123}"
    xor_path = write_bytes(os.path.join(tmp, "xor.bin"),
                           bytes(byte ^ 0x42 for byte in plaintext))
    result, xor = run_json("xor", xor_path, "--key", "42")
    check(result.returncode == 0 and xor is not None and
          "flag{xor_key_123}" in xor["preview_text"],
          "xor preview recovers plaintext", str(xor)[:120] if xor else "")
    check(xor is not None and xor["printable_ratio"] == 1.0, "xor printable_ratio 1.0")
    decoded_path = os.path.join(tmp, "xor_decoded.bin")
    result, xor_out = run_json("xor", xor_path, "--key", "42", "--out", decoded_path)
    check(result.returncode == 0 and xor_out is not None and
          open(decoded_path, "rb").read() == plaintext, "xor --out writes decoded bytes")
    if xor_out:
        check("entropy_before" in xor_out and "entropy_after" in xor_out,
              "xor --out reports entropy before/after")
    xor_path2 = write_bytes(os.path.join(tmp, "xor2.bin"),
                            bytes(byte ^ 0x42 for byte in plaintext))
    result, brute = run_json("xor-brute", xor_path2, "--top", "5")
    check(result.returncode == 0 and brute is not None and
          len(brute["candidates"]) == 5, "xor-brute returns --top candidates")
    if brute and brute["candidates"]:
        ratios = [item["printable_ratio"] for item in brute["candidates"]]
        check(ratios == sorted(ratios, reverse=True), "xor-brute candidates sorted by ratio")
        check(all(0 <= item["key"] <= 255 for item in brute["candidates"]),
              "xor-brute candidate keys are bytes")
    # On a 17-byte payload many keys decode to 100% printable text, so the
    # correct key is checked in the full candidate list (tie-break is heuristic).
    result, brute_all = run_json("xor-brute", xor_path2, "--top", "256")
    check(result.returncode == 0 and brute_all is not None and
          len(brute_all["candidates"]) == 256, "xor-brute --top 256 enumerates all keys")
    matching = [item for item in (brute_all or {}).get("candidates", [])
                if item["key"] == 0x42]
    check(bool(matching) and matching[0]["printable_ratio"] == 1.0 and
          matching[0]["preview_text"] == "flag{xor_key_123}",
          "xor-brute candidate key 0x42 decodes the flag",
          "got=%r" % (matching[0] if matching else None,))
    english = b"The quick brown fox jumps over the lazy dog. " * 3
    english_path = write_bytes(os.path.join(tmp, "xor_english.bin"),
                               bytes(byte ^ 0x5A for byte in english))
    result, brute_en = run_json("xor-brute", english_path, "--top", "3")
    check(result.returncode == 0 and brute_en is not None and
          brute_en["candidates"] and brute_en["candidates"][0]["key"] == 0x5A,
          "xor-brute top candidate is 0x5A for English text",
          "got=%r" % (brute_en["candidates"][0]["key"] if brute_en and brute_en["candidates"] else None))
    result = run("xor", xor_path)
    check(result.returncode == 2, "xor without a key exits 2")

    # --- extract ---------------------------------------------------------
    random_extract = write_bytes(os.path.join(tmp, "extract_me.bin"), bytes(range(256)) * 4)
    extract_out = os.path.join(tmp, "range.bin")
    result, extracted = run_json("extract", random_extract, "--offset", "16",
                                 "--length", "32", "--out", extract_out)
    expected = bytes(range(256))[16:48] * 1
    check(result.returncode == 0 and extracted is not None and
          extracted["size"] == 32, "extract range size correct")
    check(open(extract_out, "rb").read() == expected, "extract range bytes correct")
    if extracted:
        check(extracted["sha256"] == hashlib.sha256(expected).hexdigest(),
              "extract sha256 correct")
    result, missing = run_json("extract", random_extract, "--section", ".nope",
                               "--out", os.path.join(tmp, "nope.bin"))
    check(result.returncode == 5, "extract missing section exits 5",
          "exit=%d" % result.returncode)
    if os.path.isfile(NOTEPAD):
        section_out = os.path.join(tmp, "text_section.bin")
        result, section = run_json("extract", NOTEPAD, "--section", ".text",
                                   "--out", section_out)
        check(result.returncode == 0 and section is not None and section["size"] > 0,
              "extract PE .text section")
        check(os.path.isfile(section_out) and
              os.path.getsize(section_out) == (section or {}).get("size"),
              "extract PE section file size matches JSON")
    result = run("extract", random_extract)
    check(result.returncode == 2, "extract without --out exits 2")

    # --- usage errors / missing files -----------------------------------
    result = run("info", os.path.join(tmp, "does-not-exist.bin"))
    check(result.returncode == 4 and no_traceback(result),
          "info missing file exits 4", "exit=%d" % result.returncode)
    result, error_json = run_json("hash", os.path.join(tmp, "does-not-exist.bin"))
    check(result.returncode == 4 and '"ok": false' in stdout_text(result),
          "structured command emits ok:false JSON on error")
    result = run("entropy", random_path, "--block", "0")
    check(result.returncode == 2, "entropy --block 0 exits 2")
    result = run("hexdump", random_path, "--width", "0")
    check(result.returncode == 2, "hexdump --width 0 exits 2")
    result = run("scan", random_path, "--find", "bogus")
    check(result.returncode == 2, "scan invalid --find exits 2")
    result = run("strings", random_path, "--regex", "[")
    check(result.returncode == 2, "strings invalid --regex exits 2")


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    if not os.path.isfile(REKIT):
        print("FAIL rekit.py not found next to test_rekit.py: %s" % REKIT)
        return 1
    print("rekit self-test (python %s)" % sys.version.split()[0])
    print("rekit.py: %s" % REKIT)
    tmp = fixture_dir()
    try:
        check_help()
        check_real_samples(tmp)
        check_fixtures(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("")
    if FAILURES:
        print("TESTS FAILED (%d failed of %d checks)" % (len(FAILURES), CHECKS[0]))
        for failure in FAILURES:
            print("  - %s" % failure)
        return 1
    print("ALL TESTS PASSED (%d)" % CHECKS[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
