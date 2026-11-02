#!/usr/bin/env python3
"""Журнал ядра AID из QR-кодов на экране (ADR 049).

Вход — видео (кадры вынимает ffmpeg), снимки (PNG, JPEG, PPM) или каталоги с ними. В каждом
кадре ищутся QR-символы; страница журнала — двоичные данные с заголовком (`aid_qr::page_header`):
подпись `AQ`, версия 1, сеанс, номер страницы, число страниц, длина сжатого журнала и его
CRC32 (little-endian). Страницы собираются по сеансу в любом порядке, повторы отбрасываются,
CRC32 сверяется, сжатое распаковывается inflate (deflate без обёртки) — это и есть журнал.

Нужны: Python 3, Pillow, zxing-cpp (`pip install zxing-cpp`), для видео — ffmpeg.
Вывод: журнал в файл (`--out`, по умолчанию LOG-QR.TXT рядом с первым входом) и итог —
строкой или JSON (`--json`, его разбирает `cargo aidctl qr`).
"""

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HEADER = 19
MAGIC = b"AQ"
VIDEO = {".mp4", ".mov", ".mkv", ".webm", ".avi", ".3gp", ".m4v"}
IMAGE = {".png", ".jpg", ".jpeg", ".ppm", ".pgm", ".bmp", ".webp"}


def fail(msg, as_json, code=2, **extra):
    if as_json:
        print(json.dumps({"ok": False, "error": msg, **extra}, ensure_ascii=False))
    else:
        print(f"qrlog: {msg}", file=sys.stderr)
    sys.exit(code)


def frames_of(path, workdir, fps):
    """Пути кадров: видео — через ffmpeg в `workdir`, снимок — он сам, каталог — его файлы."""
    if os.path.isdir(path):
        for name in sorted(os.listdir(path)):
            yield from frames_of(os.path.join(path, name), workdir, fps)
        return
    ext = os.path.splitext(path)[1].lower()
    if ext in IMAGE:
        yield path
    elif ext in VIDEO:
        out = tempfile.mkdtemp(prefix="frames-", dir=workdir)
        subprocess.run(
            ["ffmpeg", "-loglevel", "error", "-i", path, "-vf", f"fps={fps}", os.path.join(out, "f%05d.png")],
            check=True,
        )
        for name in sorted(os.listdir(out)):
            yield os.path.join(out, name)


def parse_page(raw):
    if len(raw) < HEADER or raw[:2] != MAGIC or raw[2] != 1:
        return None
    session, page, pages, total, crc = struct.unpack_from("<IHHII", raw, 3)
    if pages == 0 or page >= pages:
        return None
    return session, page, pages, total, crc, raw[HEADER:]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--out")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fps", type=float, default=5.0)
    args = ap.parse_args()
    try:
        import zxingcpp
        from PIL import Image, ImageOps
    except ImportError as e:
        fail(f"нет модуля Python ({e.name}): pip install zxing-cpp pillow", args.json, code=3)
    if any(os.path.splitext(p)[1].lower() in VIDEO for p in args.inputs) and not shutil.which("ffmpeg"):
        fail("для видео нужен ffmpeg", args.json, code=3)

    # Сеанс → {номер: (данные, число страниц, длина, crc)}.
    sessions = {}
    frames = decoded = 0
    with tempfile.TemporaryDirectory(prefix="qrlog-") as work:
        for frame in (f for p in args.inputs for f in frames_of(p, work, args.fps)):
            frames += 1
            try:
                img = Image.open(frame)
                img.load()
            except OSError:
                continue
            found = zxingcpp.read_barcodes(img, formats=zxingcpp.BarcodeFormat.QRCode)
            if not found:
                # Снимок с экрана бывает тусклым: вторая попытка — серое с растяжкой.
                found = zxingcpp.read_barcodes(ImageOps.autocontrast(ImageOps.grayscale(img)), formats=zxingcpp.BarcodeFormat.QRCode)
            for r in found:
                page = parse_page(bytes(r.bytes))
                if page is None:
                    continue
                decoded += 1
                session, n, pages, total, crc, data = page
                sessions.setdefault(session, {})[n] = (data, pages, total, crc)
    if not sessions:
        fail(f"ни одной страницы журнала в {frames} кадрах", args.json, frames=frames)
    # Сеанс с наибольшей долей собранных страниц.
    def completeness(item):
        pages = next(iter(item[1].values()))[1]
        return len(item[1]) / pages
    session, got = max(sessions.items(), key=completeness)
    _, pages, total, crc = next(iter(got.values()))
    missing = [n for n in range(pages) if n not in got]
    summary = {
        "session": f"{session:#010x}",
        "pages": pages,
        "got": len(got),
        "missing": missing,
        "frames": frames,
        "decoded": decoded,
        "compressed": total,
        "crc": f"{crc:#010x}",
    }
    if missing:
        fail(f"не хватает страниц {missing} из {pages}", args.json, **summary)
    data = b"".join(got[n][0] for n in range(pages))[:total]
    if len(data) != total or zlib.crc32(data) != crc:
        fail("CRC32 сжатого журнала не сошлась", args.json, **summary)
    try:
        log = zlib.decompress(data, -15)
    except zlib.error as e:
        fail(f"inflate: {e}", args.json, **summary)
    out = args.out or os.path.join(os.path.dirname(os.path.abspath(args.inputs[0])), "LOG-QR.TXT")
    with open(out, "wb") as f:
        f.write(log)
    summary.update(ok=True, log_bytes=len(log), out=out)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    else:
        print(f"qrlog: сеанс {summary['session']}, страниц {pages}, журнал {len(log)} байт → {out}")


if __name__ == "__main__":
    main()
