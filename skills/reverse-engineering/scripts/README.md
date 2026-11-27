# rekit — reverse-engineering CLI (v1)

Single-file, read-only triage toolkit for binaries. Standard library only;
`disasm` additionally needs [capstone](https://www.capstone-engine.org/).
Never executes or modifies analyzed samples.

```
python rekit.py <command> <path> [options]
python rekit.py --help
python rekit.py --version
```

JSON commands print one JSON document (`ensure_ascii=False, indent=2`);
`strings`, `hexdump` and `disasm` print plain text only.

Exit codes: `0` ok, `2` usage error, `3` missing optional dependency,
`4` unreadable/unparseable target, `5` target not extractable.

## Commands

| Command | Output | Purpose |
|---|---|---|
| `info` | JSON | one-shot triage: hashes, format, entropy, PE/ELF/ZIP summary, indicators |
| `pe` | JSON | headers, sections, imports/delay imports, exports, resources, TLS, debug, signature, overlay |
| `elf` | JSON | class/bitness/endian, program headers, sections, dynamic, symbols, hardening, notes |
| `strings` | text | ASCII + UTF-16 strings: `0x<off>\t<enc>\t<escaped>` |
| `entropy` | JSON | block entropy, overall mean, high-entropy block list |
| `hexdump` | text | `%08x  <hex>  |<ascii>|` |
| `scan` | JSON | embedded magics: PE/ELF/ZIP/gzip/xz/zstd/7z/RAR/PNG/PDF/… |
| `search` | JSON | byte/string search with context hex |
| `xor` | JSON | XOR a region with a repeating key, optional output file |
| `xor-brute` | JSON | single-byte XOR brute force ranked by printable ratio |
| `disasm` | text | capstone disassembly: `<va>: <bytes>  <mnemonic operands>` |
| `extract` | JSON | write an offset range or a section's raw data to a file |
| `zip` | JSON | list or extract ZIP members (APK/JAR/wheel/docx too) |
| `hash` | JSON | streaming md5/sha1/sha256 |

## Common options

- Numeric offsets/`--va` accept decimal or `0x` hex.
- `--offset`/`--length` select a region; `--length` omitted or `-1` means "to EOF".
- `extract` requires `--out`; `zip --extract-all` requires `--outdir`.
- ZIP extraction refuses absolute paths and `..` members.

## Examples

```bat
:: triage any file
python rekit.py info C:\Windows\System32\notepad.exe

:: PE import table of a system binary
python rekit.py pe C:\Windows\System32\cmd.exe

:: first strings, no offsets
python rekit.py strings sample.bin --min 6 --limit 20 --no-offset

:: hexdump a header
python rekit.py hexdump sample.bin --offset 0 --length 128 --width 16

:: entropy profile, 4 KiB blocks, only top 10 blocks in the summary
python rekit.py entropy sample.bin --block 4096 --top 10 --profile

:: carve embedded executables/archives, scan only the first 16 MiB
python rekit.py scan disk.img --max-size 0x1000000 --find all

:: find an ASCII pattern (or --hex 4d5a / --utf16 hello)
python rekit.py search sample.bin --ascii "MZ" --limit 20

:: XOR a region and brute force a single-byte key
python rekit.py xor sample.bin --key 42
python rekit.py xor-brute sample.bin --top 5

:: disassemble 64 bytes from the entry point's section offset, AT&T syntax
python rekit.py disasm notepad.exe --arch auto --offset 0x1000 --length 64 --syntax att

:: extract ranges, list/extract ZIP containers, hashes
python rekit.py extract sample.bin --offset 0x40 --length 0x20 --out chunk.bin
python rekit.py zip bundle.zip --extract-all --outdir unpacked
python rekit.py hash sample.bin
```

## Sample JSON shapes

```json
// info
{"ok": true, "path": "...", "size": 200704,
 "hashes": {"md5": "...", "sha1": "...", "sha256": "..."},
 "file_type": {"format": "pe", "description": "PE32+ executable (GUI) x86-64"},
 "entropy": {"overall": 6.3093, "max_block": 7.263, "max_block_offset": 160768,
             "block_size": 256},
 "pe": {"machine": "x86-64", "bitness": 64, "section_count": 7, "indicator_count": 1},
 "indicators": ["timestamp_in_future"], "warnings": []}

// scan: {"ok": true, "size": 1234, "hits": [{"offset": 0, "type": "gzip", ...}]}

// xor-brute
{"ok": true, "candidates": [{"key": 66, "printable_ratio": 1.0,
                             "preview_text": "flag{xor_key_123}"}]}
```

## Tests

```bat
python test_rekit.py
```

Runs subprocess-level tests against real Windows binaries and synthetic
fixtures (`zip`, `gzip`, truncated PE, random data, minimal ELF64, XOR samples).
Success prints `ALL TESTS PASSED (n)` and exits 0.

## Notes and limitations

- `disasm` needs capstone; without it, exit code 3 with an install hint.
- `strings --min` counts bytes (not characters); UTF-16 strings need
  `--min` even values to match naturally.
- `xor-brute` ranks by printable ratio then alphanumeric density. For very
  short payloads (< ~24 bytes) many keys decode to 100% printable text, so the
  correct key may not be ranked first; inspect the candidate list.
- PE unresolved imports show `#ordinal N`; v1 does not decompile, emulate or execute samples.
