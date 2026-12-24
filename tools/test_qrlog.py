#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Проверки сборки видеожурнала на стандартной библиотеке Python."""
import io
from pathlib import Path
import tempfile
import unittest
import zlib

import qrlog


def compress(data):
    enc = zlib.compressobj(5, zlib.DEFLATED, -15)
    return enc.compress(data) + enc.flush()


def pages(session, wire, chunk=11):
    n = (len(wire) + chunk - 1) // chunk
    crc = zlib.crc32(wire)
    return [
        qrlog.HEADER.pack(b"AQ", 1, session, i, n, len(wire), crc)
        + wire[i * chunk:(i + 1) * chunk]
        for i in range(n)
    ]


def assembled(data, wanted=None):
    bag = qrlog.Pages(wanted)
    for record in data:
        bag.add(record)
    return bag.assemble({})


class TestQrlog(unittest.TestCase):
    def test_pgm_stream_keeps_binary_whitespace(self):
        frame = b"P5\n2 3\n255\n \x00\n\xff\t#"
        stream = io.BytesIO(frame * 2)
        for _ in range(2):
            self.assertEqual(qrlog.pgm(stream), ((2, 3), frame[-6:]))
        self.assertIsNone(qrlog.pgm(stream))
        for bad in [frame[:-1], b"P6\n2 3\n255\n", b"P5\n0 3\n255\n", b"P5\n16384 16384\n255\n"]:
            with self.assertRaises(ValueError):
                qrlog.pgm(io.BytesIO(bad))

    def test_pages_are_a_single_complete_consistent_stream(self):
        original = "AID журнал ядра\n@aid:init exit=0\n@aid:done status=ok\n".encode()
        first = pages(1, compress(original))
        second = pages(2, compress(b"other record"))
        self.assertEqual(assembled(first[::-1] + first), original)
        self.assertEqual(assembled(second[:1] + first), original)
        self.assertEqual(assembled(first + second, 2), b"other record")
        changed = first[0][:-1] + bytes([first[0][-1] ^ 1])
        for bad in [first + second, first[:-1], first + [changed], [changed] + first[1:],
                    first + pages(1, compress(b"another run")), first + [first[-1] + b"!"]]:
            with self.assertRaises(ValueError):
                assembled(bad)
        with self.assertRaises(ValueError):
            assembled(first, 9)

    def test_exact_size_and_end_of_deflate(self):
        original = b"A" * qrlog.COPY_MAX
        wire = compress(original)
        self.assertEqual(assembled(pages(1, wire)), original)
        for bad in [wire[:-1], wire + b"\x00", wire * 2, compress(original + b"B"), compress(b"")]:
            with self.assertRaises((ValueError, zlib.error)):
                assembled(pages(1, bad))

    def test_publication_preserves_unrelated_files(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d, "LOG-QR.TXT")
            other = Path(d, "previous")
            other.write_bytes(b"old")
            target.symlink_to(other)
            with self.assertRaises(ValueError):
                qrlog.save_log(target, b"new")
            self.assertEqual(other.read_bytes(), b"old")
            target.unlink()
            qrlog.save_log(target, b"new")
            self.assertEqual(target.read_bytes(), b"new")
            self.assertEqual(set(Path(d).iterdir()), {target, other})


if __name__ == "__main__":
    unittest.main()
