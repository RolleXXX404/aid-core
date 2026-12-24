#!/usr/bin/env python3
"""Подмножество GNU Unifont для aid-fbcon.

python3 gen-font.py unifont-16.0.04.hex.gz > src/font.rs

Помимо исходного набора включены узкие глифы 8×16 для латиницы,
кириллицы, греческого письма и диакритики. Готовые пары получены
нормализацией NFC. Нормализация применяется только при отрисовке.
"""
import gzip
import hashlib
import sys
import unicodedata
from pathlib import Path

FONT = Path(sys.argv[1])
if hashlib.sha256(FONT.read_bytes()).hexdigest() not in {
    "f9c8c7802453f47be02677176aeac2342ee96d354fad7a26cedcce48e68e1d9f",
    "20e8b505f602488697979eefc69857f7f6106bceab702f5ac559f4f84e0e7494",
}:
    sys.exit("нужен unifont-16.0.04.hex.gz или unifont_all-16.0.04.hex.gz")

CODES = list(range(0x20, 0x7F)) + list(range(0x400, 0x460)) + [
    0xAB, 0xB0, 0xB1, 0xB7, 0xBB, 0xD7,
    0x2013, 0x2014, 0x2026, 0x2116, 0x2190, 0x2192, 0x2212, 0x2264, 0x2265,
]

extra = {
    c
    for lo, hi in [
        (0xA0, 0x250), (0x300, 0x530), (0x1AB0, 0x1B00),
        (0x1DC0, 0x2000), (0x20D0, 0x2100),
    ]
    for c in range(lo, hi)
    if unicodedata.category(chr(c))[0] in "LMNSP"
}
selected = set(CODES) | extra
glyphs = {}
with gzip.open(FONT, "rt", encoding="ascii") as f:
    for line in f:
        code, bits = line.strip().split(":")
        code = int(code, 16)
        if code in selected and len(bits) == 32:
            glyphs[code] = bytes.fromhex(bits)

missing = [hex(c) for c in CODES if c not in glyphs]
if missing:
    sys.exit(f"нет узких глифов: {missing}")
marks = sorted(c for c in glyphs if unicodedata.category(chr(c)).startswith("M"))
pairs = []
for base in sorted(glyphs.keys() - set(marks)):
    for mark in marks:
        text = unicodedata.normalize("NFC", chr(base) + chr(mark))
        if len(text) == 1 and ord(text) in glyphs and ord(text) != base:
            pairs.append(((base << 16) | mark, ord(text)))

print("// SPDX-License-Identifier: OFL-1.1")
print("//! Подмножество GNU Unifont 16.0.04 (SIL Open Font License 1.1, `FONT-LICENSE.txt`).")
print("//! Глифы 8×16 и пары NFC. Таблицы создаёт `gen-font.py`.")
print()
print(f"pub static GLYPHS: [(u32, [u8; 16]); {len(glyphs)}] = [")
for code in sorted(glyphs):
    row = ", ".join(f"0x{b:02x}" for b in glyphs[code])
    print(f"    (0x{code:04x}, [{row}]),")
print("];")
print()
print(f"pub static COMPOSE: [(u32, u16); {len(pairs)}] = [")
for key, composed in pairs:
    print(f"    (0x{key:08x}, 0x{composed:04x}),")
print("];")
