// SPDX-License-Identifier: Apache-2.0
//! Проверка двух окон моста на pci-testdev в QEMU (ADR 071).

use aid_abi::{Error, device::REGION_SHIFT, pci, sys};
use aid_sys::{failed_with, ok, syscall, write};

use super::Checks;

pub const TESTDEV: u32 = 0x0005_1b36;

/// Перед запуском pcid на машинах pci-bar64* отдельно проверяем приём
/// конфигурации ядром. Декодирование на время проверки остаётся выключенным.
pub fn rejected(t: &mut Checks, host: u64) {
    let get = |at| syscall(sys::MMIO_READ, [host, at, 4, 0]);
    let set = |at, value| ok(syscall(sys::MMIO_WRITE, [host, at, 4, value]));
    let found = (0..32u64).map(|d| d << 15).find(|&at| {
        let v = get(at);
        ok(v) && v[1] == u64::from(TESTDEV)
    });
    let Some(at) = found else {
        t.check("PCI: на корневой шине есть pci-testdev", false);
        return;
    };
    let [0, bus, _, _] = syscall(sys::PCI_HOST_INFO, [host, pci::BUSES, 0, 0]) else {
        t.check("PCI: доступен номер корневой шины", false);
        return;
    };
    let rid = (bus << 8) | (at >> 12);
    let status = get(at + 4);
    let saved = [get(at + 0x10), get(at + 0x18), get(at + 0x1c)];
    if !ok(status) || status[1] & 6 != 0 || !saved.iter().copied().all(ok) {
        t.check("PCI: начальное состояние pci-testdev", false);
        return;
    }
    let [s, low, _, _] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW32, 0, 0]);
    let [s2, high, size, _] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW64, 0, 0]);
    // В большой конфигурации ставим BAR2 сразу за правой границей окна,
    // в малой — поверх BAR0. Проверяем причину отказа, затем возвращаем оба BAR.
    let (bad, err) = if size == 0 {
        (low, Error::Busy)
    } else {
        (high.saturating_add(size), Error::OutOfRange)
    };
    let configured = s == 0
        && s2 == 0
        && set(at + 0x10, low)
        && set(at + 0x18, bad & 0xffff_ffff)
        && set(at + 0x1c, bad >> 32);
    let refused = configured && failed_with(syscall(sys::PCI_ATTACH, [host, rid, 0, 0]), err);
    let mut restored = true;
    for (reg, value) in [0x10, 0x18, 0x1c].into_iter().zip(saved) {
        restored &= set(at + reg, value[1]) && get(at + reg)[1] == value[1];
    }
    t.check(
        "PCI_ATTACH: ядро отклонило недопустимое расположение BAR",
        refused && restored,
    );
}

pub const NEC_XHCI: u32 = 0x0194_1033;

/// На машине с NEC xHCI верхнее окно имеет физические адреса шины.
/// Сверяем адреса в ECAM и MMIO_REGION, читаем действующий регистр HCIVERSION.
pub fn xhci(t: &mut Checks, log: u64, host: u64, off: u64, m: u64) {
    let [st, base, size, flags] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW64, 0, 0]);
    let [r, addr, len, _] = syscall(sys::MMIO_REGION, [m, 0, 0, 0]);
    let lo = syscall(sys::MMIO_READ, [host, off + 0x10, 4, 0]);
    let hi = syscall(sys::MMIO_READ, [host, off + 0x14, 4, 0]);
    let ver = syscall(sys::MMIO_READ, [m, 0, 4, 0]);
    let valid = st == 0
        && r == 0
        && flags == 0
        && size != 0
        && base >= 1 << 32
        && ok(lo)
        && ok(hi)
        && lo[1] & 7 == 4
        && ((hi[1] << 32) | (lo[1] & !15)) == addr
        && addr >= base
        && len >= 4
        && (addr - base)
            .checked_add(len)
            .is_some_and(|end| end <= size)
        && ok(ver)
        && (0x100..=0x12f).contains(&(ver[1] >> 16));
    t.check("PCI: регистр версии xHCI доступен в верхнем окне", valid);
    if valid {
        write(log, "PCI: регистр версии xHCI прочитан выше 4 ГиБ");
    }
}

/// У pci-testdev BAR0 — 32-битная память, BAR1 — порты, BAR2 и BAR3 — одна
/// 64-битная область без подложки. В неё не обращаемся. Размер 8 ГиБ не
/// помещается внизу даже при полностью свободном младшем окне.
pub fn check(t: &mut Checks, log: u64, host: u64, off: u64, m: u64) {
    let read = |reg| syscall(sys::MMIO_READ, [host, off + reg, 4, 0]);
    let region = |n| syscall(sys::MMIO_REGION, [m, n, 0, 0]);
    let [st, base32, len32, _] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW32, 0, 0]);
    let [st64, base64, len64, _] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW64, 0, 0]);
    let [r0, addr0, size0, _] = region(0);
    let [r2, addr2, size2, _] = region(2);
    let (b0, b2, b3) = (read(0x10), read(0x18), read(0x1c));
    let bar2 = (b3[1] << 32) | (b2[1] & !15);
    // В этих двух машинах у моста одинаковые адреса на шине и на ЦП.
    let first = base32.checked_next_multiple_of(4096);
    let low = st == 0
        && len32 >= 4096
        && r0 == 0
        && ok(b0)
        && size0 == 4096
        && b0[1] & 7 == 0
        && b0[1] & !15 == addr0
        && first == Some(addr0);
    let wide = st64 == 0 && r2 == 0 && ok(b2) && ok(b3) && b2[1] & 7 == 4 && bar2 == addr2;
    let high = len64 != 0;
    let placed = if high {
        size2 == 8 << 30
            && base64 >= 1 << 32
            && len64 >= size2
            && base64.checked_next_multiple_of(size2) == Some(addr2)
    } else {
        size2 == 2 << 20
            && addr2 < 1 << 32
            && addr0
                .checked_add(size0)
                .and_then(|end| end.checked_next_multiple_of(size2))
                == Some(addr2)
    };
    t.check(
        "PCI: после отката обе области начинаются с первого подходящего адреса",
        low && wide && placed,
    );
    let empty = |n| {
        let r = region(n);
        ok(r)
            && r[2] == 0
            && failed_with(
                syscall(sys::MMIO_READ, [m, n << REGION_SHIFT, 1, 0]),
                Error::OutOfRange,
            )
    };
    t.check(
        "PCI: порт и старшая половина BAR не открывают отдельных областей",
        empty(1) && empty(3),
    );
    let past = (2 << REGION_SHIFT) | size2;
    t.check(
        "PCI: за концом 64-битного BAR доступа нет",
        failed_with(syscall(sys::MMIO_READ, [m, past, 1, 0]), Error::OutOfRange)
            && failed_with(syscall(sys::MMIO_WRITE, [m, past, 1, 0]), Error::OutOfRange),
    );
    if low && wide && placed {
        write(
            log,
            if high {
                "PCI: BAR размером 8 ГиБ в верхнем окне"
            } else {
                "PCI: 64-битный BAR в нижнем окне"
            },
        );
    }
}
