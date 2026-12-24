#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Проверка кода взвода aid-boot на модели SBSA без прошивки и дисков."""
from pathlib import Path
import os
import select
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "boot/aid-boot/src/sbsa.S"
# Описание sbsa-ref взято из info mtree и info qtree QEMU 10.
CONTROL = 0x50011000
REFRESH = 0x50010000
HANDOFF = 0x10000100000
HZ = 1_000_000_000


def rom(path, ticks, busy):
    prearm = ""
    if busy:
        prearm = """
        mov w1, #0xffffffff
        str w1, [x21, #8]
        mov w1, #1
        str w1, [x21]
        dsb sy
        """
    code = SOURCE.read_text() + f"""
        .text
        .global _start
        _start:
        ldr x20, ={HANDOFF}
        ldr x21, ={CONTROL}
        ldr x22, ={ticks}
        {prearm}
        aid_arm_sbsa 108
        mov w0, #3
        str w0, [x20]
        dsb sy
    0:  wfi
        b 0b
    """
    subprocess.run([
        "clang", "-target", "aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
        "-Wl,--image-base=0", "-Wl,-Ttext=0", "-Wl,--oformat=binary",
        "-x", "assembler", "-o", str(path), "-",
    ], input=code, text=True, check=True, timeout=30)


def check(test, why):
    if not test:
        raise RuntimeError(why)


def exercise(path, ticks, busy=False, expire=False):
    rom(path, ticks, busy)
    args = [
        os.environ.get("AID_QEMU", "qemu-system-aarch64"), "-M", "sbsa-ref",
        "-accel", "tcg", "-nodefaults", "-display", "none", "-monitor", "none",
        "-serial", "none", "-m", "256M", "-qtest", "stdio", "-qtest-log", os.devnull,
        "-bios", str(path), "-action", "watchdog=poweroff", "-no-reboot",
    ]
    guest = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def access(addr, value=None):
        op = f"readl {addr:#x}" if value is None else f"writel {addr:#x} {value:#x}"
        guest.stdin.write(op + "\n")
        guest.stdin.flush()
        if not select.select([guest.stdout], [], [], 5)[0]:
            raise TimeoutError(op)
        reply = guest.stdout.readline().split()
        check(reply and reply[0] == "OK", f"{op} -> {reply}")
        if value is None:
            return int(reply[1], 16)

    try:
        until = time.monotonic() + 10
        while access(HANDOFF) != 3:
            check(time.monotonic() < until, "нет выхода из aid_arm_sbsa")
            time.sleep(.01)
        armed = 0 < ticks < (1 << 48) and not busy
        check(access(HANDOFF + 108) == int(armed), "ошибочная метка BootInfo")
        check(access(CONTROL) & 1 == int(armed or busy), "неверный WCS")
        offset = access(CONTROL + 8) | (access(CONTROL + 12) << 32)
        check(offset == (ticks if armed else 0xffffffff if busy else 0), "перезаписан WOR")
        if expire:
            until = time.monotonic() + 5
            while not access(CONTROL) & 2:
                check(time.monotonic() < until, "нет сигнала WS0")
                time.sleep(.01)
            access(REFRESH, 0)
            check(access(CONTROL) == 1, "обновление не сняло WS0")
            access(CONTROL, 0)
            time.sleep(2 * ticks / HZ + .2)
            check(access(CONTROL) == 0, "сторож остался включён")
            before = time.monotonic()
            access(CONTROL, 1)
            check(guest.wait(timeout=8) == 0, "нет штатной реакции QEMU на WS1")
            check(time.monotonic() - before > ticks / HZ, "выключение на первом этапе")
        print(f"SBSA OK   ticks={ticks}   busy={busy}   WS0/WS1={expire}")
    finally:
        if guest.poll() is None:
            guest.terminate()
            try:
                guest.wait(timeout=3)
            except subprocess.TimeoutExpired:
                guest.kill()
                guest.wait(timeout=3)
        guest.stdin.close()
        guest.stdout.close()


def main():
    with tempfile.TemporaryDirectory(prefix="aid-sbsa-") as work:
        path = Path(work) / "sbsa.bin"
        exercise(path, 0)
        exercise(path, 1 << 48)
        exercise(path, HZ, busy=True)
        exercise(path, 7 * HZ)
        exercise(path, HZ, expire=True)


if __name__ == "__main__":
    main()
