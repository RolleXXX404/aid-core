#!/usr/bin/env python3
"""Подмножество GNU Unifont для aid-fbcon: python3 gen-font.py unifont-16.0.04.hex.gz > src/font.rs

Берутся только узкие глифы 8×16 (32 шестнадцатеричных знака): ASCII, кириллица и знаки,
которые встречаются в журнале ядра и программ.
"""
import gzip, sys

CODES = list(range(0x20, 0x7F)) + list(range(0x400, 0x460)) + [
    0xAB, 0xB0, 0xB1, 0xB7, 0xBB, 0xD7,
    0x2013, 0x2014, 0x2026, 0x2116, 0x2190, 0x2192, 0x2212, 0x2264, 0x2265,
]

glyphs = {}
with gzip.open(sys.argv[1], "rt") as f:
    for line in f:
        code, bits = line.strip().split(":")
        code = int(code, 16)
        if code in CODES and len(bits) == 32:
            glyphs[code] = bytes.fromhex(bits)

missing = [hex(c) for c in CODES if c not in glyphs]
if missing:
    sys.exit(f"нет узких глифов: {missing}")
print("//! Подмножество GNU Unifont 16.0.04 (SIL Open Font License 1.1 — `FONT-LICENSE.txt`):")
print("//! глифы 8×16. Сгенерировано `gen-font.py` — не править руками.")
print()
print(f"pub static GLYPHS: [(u32, [u8; 16]); {len(CODES)}] = [")
for code in sorted(glyphs):
    row = ", ".join(f"0x{b:02x}" for b in glyphs[code])
    print(f"    (0x{code:04x}, [{row}]),")
print("];")
