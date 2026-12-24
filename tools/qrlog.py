#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Восстановление журнала ядра AID из QR на снимках и видео (ADR 049, 111).

Принимает файлы и каталоги. Проверяет заголовки AQ версии 1, комплект
страниц, CRC32 и поток deflate. Сохраняет только целый журнал.
Для выбора одного из нескольких сеансов служит --session 0x1234abcd.
Нужны Pillow и zxing-cpp. Для видео также нужен ffmpeg.
"""

import argparse
import json
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HEADER = struct.Struct("<2sBIHHII")
# Согласованы с kernel/nucleus/src/qrlog.rs.
COPY_MAX = 256 << 10
OUT_MAX = 128 << 10
PAGE_MAX = 2048
VIDEO = {".mp4", ".mov", ".mkv", ".webm", ".avi", ".3gp", ".m4v"}
IMAGE = {".png", ".jpg", ".jpeg", ".ppm", ".pgm", ".bmp", ".webp"}


class MissingTool(Exception):
    pass


def recordings(inputs):
    for path in inputs:
        if path.is_dir():
            for base, dirs, names in os.walk(path, followlinks=False):
                dirs.sort()
                for name in sorted(names):
                    p = Path(base, name)
                    if p.suffix.lower() in VIDEO | IMAGE and p.is_file():
                        yield p
        elif path.suffix.lower() in VIDEO | IMAGE and path.is_file():
            yield path
        else:
            raise ValueError(f"не удалось открыть снимок или видео {path}")


def pgm(stream):
    """Один кадр в формате P5 из image2pipe. Границы не зависят от блоков pipe."""
    magic = stream.readline(16)
    if not magic:
        return None
    size = stream.readline(64).split()
    if magic != b"P5\n" or len(size) != 2 or not all(n.isdigit() for n in size):
        raise ValueError("неверный заголовок кадра ffmpeg")
    w, h = map(int, size)
    if not (0 < w <= 16384 and 0 < h <= 16384 and w * h <= 64 << 20):
        raise ValueError(f"неподдерживаемая геометрия кадра {w}×{h}")
    if stream.readline(16) != b"255\n":
        raise ValueError("неверная глубина цвета ffmpeg")
    data = stream.read(w * h)
    if len(data) != w * h:
        raise ValueError("видео оборвалось внутри кадра")
    return (w, h), data


def video_frames(path, fps):
    if not shutil.which("ffmpeg"):
        raise MissingTool("для видео нужен ffmpeg")
    cmd = ["ffmpeg", "-v", "error", "-nostdin", "-threads", "2",
           "-i", str(path.resolve()), "-map", "0:v:0", "-an", "-sn", "-dn",
           "-vf", f"fps={fps}", "-c:v", "pgm", "-pix_fmt", "gray", "-threads", "1",
           "-f", "image2pipe", "pipe:1"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        try:
            while (frame := pgm(proc.stdout)) is not None:
                yield frame
            if proc.wait() != 0:
                raise ValueError(f"ffmpeg не смог прочитать {path}")
        finally:
            if proc.poll() is None:
                proc.terminate()


def frames_of(path, fps):
    from PIL import Image, ImageOps

    if path.suffix.lower() in VIDEO:
        for size, data in video_frames(path, fps):
            with Image.frombytes("L", size, data) as img:
                yield img
    else:
        try:
            with Image.open(path) as src:
                image = ImageOps.exif_transpose(src)
        except Image.DecompressionBombError as e:
            raise ValueError(f"слишком большой снимок {path}") from e
        except OSError:
            # Промежуточный снимок может быть оборван на смене режима.
            return
        with image:
            yield image


def parse_page(raw):
    if not HEADER.size < len(raw) <= PAGE_MAX:
        return None
    magic, version, session, page, pages, total, crc = HEADER.unpack_from(raw)
    if magic != b"AQ" or version != 1 or not page < pages <= total <= OUT_MAX:
        return None
    return session, page, pages, total, crc, raw[HEADER.size:]


class Pages:
    def __init__(self, wanted):
        self.wanted = wanted
        self.runs = {}
        self.frames = self.decoded = 0

    def add(self, raw):
        parsed = parse_page(raw)
        if parsed is None:
            return
        session, n, pages, total, crc, data = parsed
        if self.wanted is not None and session != self.wanted:
            return
        if session not in self.runs:
            if len(self.runs) == 64:
                raise ValueError("больше 64 сеансов, выберите нужный через --session")
            self.runs[session] = [(pages, total, crc), {}, 0]
        run = self.runs[session]
        got = run[1]
        if run[0] != (pages, total, crc) or (n in got and got[n] != data):
            raise ValueError(f"противоречивые данные сеанса {session:#010x}, страница {n}")
        if n not in got:
            if run[2] + len(data) > total:
                raise ValueError("общий объём страниц превышает длину журнала")
            run[2] += len(data)
            got[n] = data
        self.decoded += 1

    def assemble(self, summary):
        if not self.runs:
            raise ValueError(f"ни одной подходящей страницы в {self.frames} кадрах")
        complete = [s for s, ((count, _, _), got, _) in self.runs.items() if len(got) == count]
        if len(complete) > 1:
            ids = [f"{s:#010x}" for s in sorted(complete)]
            summary["sessions"] = ids
            raise ValueError("несколько полных журналов, укажите --session из " + ", ".join(ids))
        session = complete[0] if complete else max(
            self.runs, key=lambda s: len(self.runs[s][1]) / self.runs[s][0][0]
        )
        (pages, total, crc), got, _ = self.runs[session]
        missing = [n for n in range(pages) if n not in got]
        summary.update(session=f"{session:#010x}", pages=pages, got=len(got), missing=missing,
                       frames=self.frames, decoded=self.decoded, compressed=total, crc=f"{crc:#010x}")
        if missing:
            shown = [n + 1 for n in missing]
            raise ValueError(f"не хватает страниц {shown} из {pages} по нумерации на экране")
        data = b"".join(got[n] for n in range(pages))
        if len(data) != total or zlib.crc32(data) != crc:
            raise ValueError("длина или CRC32 сжатого журнала не сошлась")
        decoder = zlib.decompressobj(-15)
        log = decoder.decompress(data, COPY_MAX + 1)
        if not log or len(log) > COPY_MAX or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError("неверные границы потока deflate или размер журнала")
        return log


def save_log(out, log):
    """Заменять только готовым результатом. Временный файл на том же томе."""
    if out.is_symlink() or (out.exists() and not out.is_file()):
        raise ValueError("для журнала нужен обычный файл")
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=out.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write(log)
        os.replace(tmp, out)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def decode(args, summary):
    try:
        import zxingcpp
        from PIL import ImageOps
    except ImportError as e:
        raise MissingTool(f"нет модуля Python {e.name}, нужны zxing-cpp и Pillow") from e
    if not math.isfinite(args.fps) or not 0 < args.fps <= 60:
        raise ValueError("частота съёмки должна быть положительной и не выше 60")
    wanted = int(args.session, 16) if args.session is not None else None
    if wanted is not None and not 0 <= wanted < 1 << 32:
        raise ValueError("номер сеанса вне 32 бит")
    pages = Pages(wanted)
    out = args.out or args.inputs[0].absolute().parent / "LOG-QR.TXT"
    for src in recordings(args.inputs):
        if out.exists() and out.samefile(src):
            raise ValueError("выходной файл совпадает с исходной записью")
        for img in frames_of(src, args.fps):
            pages.frames += 1
            qr = zxingcpp.BarcodeFormat.QRCode
            found = zxingcpp.read_barcodes(img, formats=qr)
            if not found:
                gray = ImageOps.autocontrast(ImageOps.grayscale(img))
                found = zxingcpp.read_barcodes(gray, formats=qr)
            for record in found:
                pages.add(bytes(record.bytes))
    log = pages.assemble(summary)
    save_log(out, log)
    summary.update(ok=True, log_bytes=len(log), out=str(out))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("inputs", nargs="+", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--session")
    ap.add_argument("--fps", type=float, default=5.0)
    args = ap.parse_args()
    summary = {}
    code = 0
    try:
        decode(args, summary)
    except (OSError, ValueError, MissingTool, zlib.error) as e:
        code = 3 if isinstance(e, MissingTool) else 2
        summary.update(ok=False, error=str(e))
    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    elif code:
        print(f"qrlog: {summary['error']}", file=sys.stderr)
    else:
        print(f"qrlog: сеанс {summary['session']}, страниц {summary['pages']}, "
              f"журнал {summary['log_bytes']} байт → {summary['out']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
