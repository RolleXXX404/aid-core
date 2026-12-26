// SPDX-License-Identifier: Apache-2.0
//! Проверки маршрута за корневым портом PCIe из EL0 (ADR 076).
#![forbid(unsafe_code)]

use aid_abi::{
    Error,
    pci::{
        self,
        bridge::{ACS_REQUIRED, RootPort},
    },
    sys,
};
use aid_sys::{decimal, failed_with, ok, syscall, write, write_parts};

use super::{Checks, EDU_IDS, close, has_arg, mmio_put, pci_bars};

const M: u64 = 1 << 20;
const PORT0: u64 = 6 << 15;
const PORT1: u64 = 7 << 15;
/// Контроллер QEMU без диска в pci-port-nvme.
const NVME: u64 = 0x0010_1b36;

fn read(host: u64, off: u64) -> Option<u64> {
    let r = syscall(sys::MMIO_READ, [host, off, 4, 0]);
    ok(r).then_some(r[1])
}

fn put(host: u64, off: u64, word: u64) -> bool {
    ok(mmio_put(host, off, 4, word)) && read(host, off) == Some(word)
}

fn denied(host: u64, off: u64, value: u64) -> bool {
    let old = read(host, off);
    old.is_some()
        && failed_with(mmio_put(host, off, 4, value), Error::AccessDenied)
        && read(host, off) == old
}

/// Отдельная машина с двумя неразмеченными портами. Обе проверки
/// PCI_ATTACH обязаны оставить старые окна, ACS и выключенный COMMAND.
fn invalid_routes(host: u64) -> Option<bool> {
    let buses = PORT0 + 0x18;
    let [0, base, _, _] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW32, 0, 0]) else {
        return None;
    };
    let old = read(host, buses)?;
    let acs = RootPort::inspect(|r| read(host, PORT0 + r as u64).map(|w| w as u32))?.acs as u64;
    let image = || [4, 0x20, 0x24, 0x28, 0x2c, acs].map(|r| read(host, PORT0 + r));
    let before = image();
    if old & 0x00ff_ffff != 0
        || !failed_with(
            syscall(sys::PCI_ATTACH, [host, 0x100, 0, 0]),
            Error::NotSupported,
        )
        || !failed_with(mmio_put(host, buses, 4, 0x0001_0101), Error::OutOfRange)
        || read(host, buses)? != old
        || !put(host, buses, 0x0001_0100)
    {
        return None;
    }
    let own = read(host, PORT0 + 0x10)?;
    let child = read(host, M + 0x10)?;
    let conflicts = read(host, M)? == EDU_IDS
        && failed_with(mmio_put(host, PORT1 + 0x18, 4, 0x0001_0100), Error::Busy)
        && denied(host, PORT0 + 0x20, 0x1000_1000)
        && denied(host, PORT0 + acs, 0)
        && denied(host, M + 4, 6)
        && put(host, PORT0 + 0x10, base + 4096)
        && put(host, M + 0x10, base)
        && failed_with(syscall(sys::PCI_ATTACH, [host, 0x100, 0, 0]), Error::Busy)
        && image() == before;
    let fault = conflicts
        && put(host, PORT0 + 0x10, base + 2 * M)
        && failed_with(
            syscall(sys::PCI_ATTACH, [host, 0x100, pci::ATTACH_FAULT, 0]),
            Error::NoResources,
        )
        && before.iter().all(Option::is_some)
        && image() == before
        && read(host, M + 4)? & 7 == 0;
    let restored =
        put(host, M + 0x10, child) & put(host, PORT0 + 0x10, own) & put(host, buses, old);
    Some(fault && restored)
}

/// На этой машине два вложенных коммутатора и соседний порт
/// с многофункциональным устройством. Отказ на пятом переходе обязан
/// вернуть исходные регистры всех ступеней.
fn switch_rollback(host: u64) -> Option<bool> {
    let [0, base, _, _] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW32, 0, 0]) else {
        return None;
    };
    let links = [PORT0, M, 2 * M + (1 << 15), 3 * M, 4 * M + (1 << 15)];
    let words = [
        0x0007_0100,
        0x0007_0201,
        0x0005_0302,
        0x0005_0403,
        0x0005_0504,
    ];
    let mut old = [0; 5];
    for (n, &p) in links.iter().enumerate() {
        old[n] = read(host, p + 0x18)?;
        if old[n] & 0xffffff != 0 || !put(host, p + 0x18, words[n]) {
            return None;
        }
    }
    let neighbour = 2 * M + (2 << 15);
    let refused = failed_with(
        mmio_put(host, neighbour + 0x18, 4, 0x0006_0502),
        Error::Busy,
    ) && failed_with(
        mmio_put(host, neighbour + 0x18, 4, 0x0008_0602),
        Error::OutOfRange,
    ) && failed_with(mmio_put(host, PORT0 + 0x18, 4, 0x0004_0100), Error::Busy)
        && failed_with(mmio_put(host, M + 0x18, 4, 0), Error::Busy)
        && denied(host, links[2] + 0x20, 0)
        && denied(host, links[4] + 4, 6);
    let acs = RootPort::inspect(|r| read(host, PORT0 + r as u64).map(|v| v as u32))?.acs as u64;
    let snapshot = || links.map(|p| [4, 0x18, 0x20, 0x24, 0x28, 0x2c].map(|r| read(host, p + r)));
    let before = snapshot();
    let control = read(host, PORT0 + acs)?;
    let own = read(host, PORT0 + 0x10)?;
    let child = read(host, 5 * M + 0x10)?;
    let rollback = read(host, 5 * M)? == EDU_IDS
        && put(host, PORT0 + 0x10, base + 2 * M)
        && put(host, 5 * M + 0x10, base)
        && failed_with(
            syscall(sys::PCI_ATTACH, [host, 0x500, pci::ATTACH_FAULT, 0]),
            Error::NoResources,
        )
        && before.iter().flatten().all(Option::is_some)
        && snapshot() == before
        && read(host, PORT0 + acs)? == control
        && read(host, 5 * M + 4)? & 7 == 0;
    let mut restored = put(host, 5 * M + 0x10, child) & put(host, PORT0 + 0x10, own);
    for (p, saved) in links.into_iter().zip(old).rev() {
        restored &= put(host, p + 0x18, saved);
    }
    Some(refused && rollback && restored)
}

fn groups(devs: u64, functions: &[(u32, u32, u32)]) -> Option<bool> {
    let index = |rid| {
        functions
            .iter()
            .find(|f| f.1 == rid)
            .map(|f| u64::from(f.0))
    };
    let (a, b, c, d, e) = (
        index(0x500)?,
        index(0x600)?,
        index(0x700)?,
        index(0x800)?,
        index(0x801)?,
    );
    let switch = (1u64 << a) | (1u64 << b) | (1u64 << c);
    let slot = (1u64 << d) | (1u64 << e);
    for (i, expected, depth) in [
        (a, switch, 5),
        (b, switch, 5),
        (c, switch, 3),
        (d, slot, 1),
        (e, slot, 1),
    ] {
        let r = aid_sys::ipc_raw(
            sys::DEVICE_INFO,
            devs,
            [i, aid_abi::device::INFO_PCI_ROUTE, 0, 0, 0, 0, 0],
        );
        if r.status != 0 || r.w[3] != expected || r.w[2] != depth {
            return None;
        }
    }
    let take = |i| syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]);
    let busy = |i| failed_with(super::claim_and_drop(devs, i).0, Error::Busy);
    let [0, m, h, dom] = take(a) else { return None };
    let peers = busy(b) && busy(c);
    let independent = if let [0, m2, h2, dom2] = take(d) {
        let gated = dom2 != 0 && busy(e);
        for x in [m2, h2, dom2] {
            close(x);
        }
        gated
    } else {
        false
    };
    close(m);
    close(h);
    let held = dom != 0 && busy(b);
    close(dom);
    Some(
        held && peers
            && independent
            && super::claim_and_drop(devs, b).1
            && super::claim_and_drop(devs, e).1,
    )
}

pub(super) fn group_test(t: &mut Checks, log: u64, devs: u64, functions: &[(u32, u32, u32)]) {
    if has_arg("aid.pci_tree_test=1") || has_arg("aid.pci_tree_test=firmware") {
        let isolated = groups(devs, functions) == Some(true);
        t.check(
            "PCIe: две независимые группы и запрет параллельной выдачи соседей",
            isolated,
        );
        if isolated {
            write(log, "@pci-groups branches=2 endpoints=5 depth=5");
        }
    }
}

pub(super) fn before(t: &mut Checks, log: u64, host: u64) {
    if has_arg("aid.pci_tree_test=1") {
        let restored = switch_rollback(host) == Some(true);
        t.check(
            "PCIe: откат всех пяти переходов и проверка соседних диапазонов",
            restored,
        );
        if restored {
            write(log, "@pci-rollback levels=5 verified=1");
        }
    }
    if has_arg("aid.pci_test=ports") {
        let safe = invalid_routes(host) == Some(true);
        t.check(
            "PCIe: номера шин, конфликт BAR порта, откат окон и ACS",
            safe,
        );
        if safe {
            write(log, "PCIe: конфликт отвергнут, окна и ACS восстановлены");
        }
    }
    if has_arg("aid.pci_test=no-acs") {
        // IOH3420: корневой порт Intel с единственной расширенной
        // возможностью AER (ID 1, Next = 0). Отсутствие устройства,
        // ошибка чтения или неизвестная цепочка не доказывают отказ ACS.
        let model = read(host, PORT0) == Some(0x3420_8086)
            && read(host, PORT0 + 8).is_some_and(|v| v >> 8 == 0x060400)
            && read(host, PORT0 + 12).is_some_and(|v| v >> 16 & 0x7f == 1)
            && read(host, PORT0 + 0x100).is_some_and(|v| v & 0xffff == 1 && v >> 20 == 0);
        t.check("PCIe: IOH3420, заголовок моста и AER без ACS", model);
        let blocked = model && denied(host, PORT0 + 0x18, 0x0001_0100)
            && failed_with(
                syscall(sys::PCI_ATTACH, [host, 0x100, 0, 0]),
                Error::NotSupported,
            );
        t.check("PCIe: порт без ACS не принимает маршрут", blocked);
        if blocked {
            write(log, "@pci-acs port=ioh3420 present=0");
            write(log, "PCIe: порт без ACS оставлен закрытым");
        }
    }
}

pub(super) fn after(t: &mut Checks, log: u64, host: u64, n: usize) {
    if has_arg("aid.pci_tree_test=off") {
        let isolated = n == 0
            && read(host, 5 * M) == Some(EDU_IDS)
            && [
                PORT0,
                PORT1,
                M,
                2 * M + (1 << 15),
                2 * M + (2 << 15),
                3 * M,
                4 * M + (1 << 15),
                4 * M + (2 << 15),
                5 * M,
                6 * M,
                7 * M,
                8 * M,
                8 * M + (1 << 12),
            ]
            .into_iter()
            .all(|off| read(host, off + 4).is_some_and(|v| v & 7 == 0))
            && failed_with(
                syscall(sys::PCI_ATTACH, [host, 0x500, 0, 0]),
                Error::NotSupported,
            );
        t.check(
            "PCIe: без домена закрыты все маршруты за коммутаторами",
            isolated,
        );
        if isolated {
            write(log, "@pci-tree isolated=1");
        }
    }
    if has_arg("aid.pci_test=empty-first") {
        let reused = n == 1
            && read(host, PORT0 + 0x18).is_some_and(|v| v & 0x00ff_ffff == 0)
            && read(host, PORT0 + 4).is_some_and(|v| v & 7 == 0)
            && read(host, PORT1 + 0x18).is_some_and(|v| v & 0x00ff_ffff == 0x0001_0100)
            && read(host, M) == Some(EDU_IDS);
        t.check("PCIe: пустой порт не занимает номер шины", reused);
        if reused {
            write(log, "PCIe: номер пустого порта передан соседу");
        }
    }
    if has_arg("aid.pci_test=no-domain") {
        let safe = n == 0
            && read(host, PORT0 + 0x18).is_some_and(|v| v & 0x00ff_ffff == 0x0001_0100)
            && read(host, M) == Some(EDU_IDS)
            && read(host, PORT0 + 4).is_some_and(|v| v & 7 == 0)
            && read(host, M + 4).is_some_and(|v| v & 7 == 0)
            && failed_with(
                syscall(sys::PCI_ATTACH, [host, 0x100, 0, 0]),
                Error::NotSupported,
            );
        t.check("PCIe: без SMMU пересылка и DMA выключены", safe);
        if safe {
            write(log, "PCIe: без SMMU функция за портом отвергнута");
        }
    }
}

/// Адрес конца уже размещённых в младшем окне областей. За диском
/// UEFI первый свободный адрес для edu может быть больше базы окна.
pub(super) fn advance(host: u64, off: u64, m: u64, mut next: u64, end: u64) -> Option<u64> {
    for b in 0..6 {
        let [0, _, size, _] = syscall(sys::MMIO_REGION, [m, b, 0, 0]) else {
            return None;
        };
        if size == 0 {
            continue;
        }
        let reg = off + 0x10 + 4 * b;
        let v = read(host, reg)?;
        let hi = if v & 6 == 4 { read(host, reg + 4)? } else { 0 };
        let addr = hi << 32 | (v & !15);
        if addr >= next && addr < end {
            next = addr.checked_add(size)?;
        }
    }
    Some(next)
}

/// Смещения — относительно первой шины данного ECAM. Проверяем
/// маршрут по регистрам независимо от таблицы ядра.
struct Route {
    root: u64,
    leaf: u64,
    depth: u64,
    first: u64,
}

fn path(host: u64, first: u64, root: u64, bus: u64, bits: u64) -> Option<(u64, u64)> {
    use aid_abi::pci::{bridge::Port, topology::Kind};
    let mut at = root;
    let mut primary = first;
    let mut last = 255;
    let mut expected = Kind::Root;
    for depth in 1..=255 {
        let p = Port::inspect(|r| read(host, at + r as u64).map(|w| w as u32))?;
        let word = read(host, at + 0x18)?;
        let secondary = (word >> 8) & 255;
        let end = (word >> 16) & 255;
        if p.kind != expected
            || word & 255 != primary
            || secondary <= primary
            || secondary > bus
            || end < bus
            || end > last
            || read(host, at + 4)? & 7 != bits
        {
            return None;
        }
        if let Some(acs) = p.acs
            && read(host, at + acs as u64)? >> 16 != u64::from(ACS_REQUIRED)
        {
            return None;
        }
        if bus == secondary {
            return p.kind.point_to_point().then_some((at, depth));
        }
        let base = (secondary - first) << 20;
        if p.kind.point_to_point() {
            at = base;
            expected = Kind::Upstream;
        } else {
            let mut selected = None;
            for slot in 0..32 {
                let next = base + (slot << 15);
                if matches!(read(host, next)? & 0xffff, 0 | 0xffff) {
                    continue;
                }
                let w = read(host, next + 0x18)?;
                if (w >> 8) & 255 <= bus
                    && (w >> 16) & 255 >= bus
                    && selected.replace(next).is_some()
                {
                    return None;
                }
            }
            at = selected?;
            expected = Kind::Downstream;
        }
        primary = secondary;
        last = end;
    }
    None
}

fn route(host: u64, devs: u64, i: u64, rid: u32) -> Option<Route> {
    let [0, first, _, _] = syscall(sys::PCI_HOST_INFO, [host, pci::BUSES, 0, 0]) else {
        return None;
    };
    let r = aid_sys::ipc_raw(
        sys::DEVICE_INFO,
        devs,
        [i, aid_abi::device::INFO_PCI_ROUTE, 0, 0, 0, 0, 0],
    );
    if r.status != 0 || r.w[0] != u64::from(rid) || r.w[3] & (1u64 << i) == 0 {
        return None;
    }
    let root = (r.w[1].checked_sub(1)?).checked_sub(first << 8)?;
    if root > 255 {
        return None;
    }
    let root = root << 12;
    let (leaf, depth) = path(host, first, root, u64::from(rid >> 8), 0)?;
    (r.w[2] == depth).then_some(Route {
        root,
        leaf,
        depth,
        first,
    })
}

/// BAR2 тестового устройства не имеет подложки. Сравниваем адреса
/// с окном порта, а живую пересылку проверяем на заголовке BAR0.
fn testdev(host: u64, p: u64, off: u64, m: u64) -> bool {
    let byte = |at| syscall(sys::MMIO_READ, [m, at, 1, 0]);
    if !ok(mmio_put(m, 0, 1, 0))
        || !b"mmio".iter().enumerate().all(|(i, &b)| {
            let r = byte(16 + i as u64);
            ok(r) && r[1] == u64::from(b)
        })
    {
        return false;
    }
    if !has_arg("aid.pci_test=ports") && !(has_arg("aid.pci_tree_test=1") && off == 6 * M) {
        return true;
    }
    let [0, addr, size, _] = syscall(sys::MMIO_REGION, [m, 2, 0, 0]) else {
        return false;
    };
    let Some(lo) = read(host, off + 0x18) else {
        return false;
    };
    let Some(hi) = read(host, off + 0x1c) else {
        return false;
    };
    let Some(pref) = read(host, p + 0x24) else {
        return false;
    };
    let Some(upper) = read(host, p + 0x28) else {
        return false;
    };
    let Some(limit) = read(host, p + 0x2c) else {
        return false;
    };
    let start = (upper << 32) | ((pref & 0xfff0) << 16);
    let last = (limit << 32) | (pref & 0xfff0_0000) | 0xfffff;
    size == 8 << 30
        && addr >= 1 << 32
        && lo & 15 == 12
        && ((hi << 32) | (lo & !15)) == addr
        && pref & 0x000f_000f == 0x0001_0001
        && start == addr
        && last.checked_sub(start) == Some(size - 1)
}

pub(super) fn check(
    t: &mut Checks,
    log: u64,
    host: u64,
    devs: u64,
    i: u64,
    off: u64,
    rid: u32,
) -> Option<u64> {
    let bus = u64::from(rid >> 8);
    let Some(route) = route(host, devs, i, rid) else {
        t.check("PCIe: найден корневой порт", false);
        return None;
    };
    let p = route.root;
    let Some(caps) = RootPort::inspect(|r| read(host, p + r as u64).map(|w| w as u32)) else {
        t.check("PCIe: тип и ACS порта подтверждены", false);
        return None;
    };
    let gate = |bits: u64| {
        read(host, off + 4).is_some_and(|v| v & 7 == bits)
            && path(host, route.first, p, bus, bits) == Some((route.leaf, route.depth))
    };
    let acs = p + caps.acs as u64;
    let protected = gate(0)
        && read(host, acs).is_some_and(|v| v >> 16 == u64::from(ACS_REQUIRED))
        && [
            0x04,
            0x10,
            0x14,
            0x18,
            0x20,
            0x24,
            0x28,
            0x2c,
            0x3c,
            caps.acs as u64,
        ]
        .iter()
        .all(|r| denied(host, p + r, 0))
        && denied(host, route.leaf + 0x20, 0)
        && denied(host, route.leaf + 0x18, 0)
        && denied(host, off + 0x10, 0)
        && failed_with(
            syscall(sys::PCI_ATTACH, [host, u64::from(rid), 0, 0]),
            Error::AlreadyExists,
        );
    t.check(
        "PCIe: окно, ACS и номера шин защищены после регистрации",
        protected,
    );
    let [0, m, irq, domain] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]) else {
        t.check("PCIe: функция за портом взята", false);
        return None;
    };
    let active = domain != 0 && gate(6);
    let ids = read(host, off);
    let mut live = true;
    let mem = read(host, route.leaf + 0x20).unwrap_or(0);
    let base = (mem & 0xfff0) << 16;
    let limit = (mem & 0xfff0_0000) | 0xfffff;
    let usb = ids == Some(u64::from(pci_bars::NEC_XHCI)) && has_arg("aid.kbd_test=1");
    let nvme = ids == Some(NVME) && has_arg("aid.pci_test=nvme");
    if ids == Some(EDU_IDS) || ids == Some(u64::from(pci_bars::TESTDEV)) || usb || nvme {
        let [st, addr, size, _] = syscall(sys::MMIO_REGION, [m, 0, 0, 0]);
        live = st == 0
            && size != 0
            && base <= addr
            && addr.checked_add(size - 1).is_some_and(|end| end <= limit)
            && read(host, off + 0x10).is_some_and(|v| v & !15 == addr);
        if live && ids == Some(u64::from(pci_bars::TESTDEV)) {
            live = testdev(host, route.leaf, off, m);
        }
        if live && (usb || nvme) {
            live = read(host, off + 0x14) == Some(0)
                && read(host, off + 0x10).is_some_and(|v| v & 15 == 4);
        }
        if live && nvme {
            // CAP.MQES и VS.MJR. Очереди не заводим, регистры не меняем.
            live = read(m, 0).is_some_and(|v| v & 0xffff != 0)
                && read(m, 8).is_some_and(|v| (1..=2).contains(&(v >> 16)));
            if live {
                write(
                    log,
                    "PCIe: через окно порта прочитаны CAP и VS контроллера NVMe",
                );
            }
        }
        if live && usb {
            let version = syscall(sys::MMIO_READ, [m, 0, 4, 0]);
            live = ok(version) && (0x100..=0x12f).contains(&(version[1] >> 16));
            if live {
                write(log, "PCIe: xHCI доступен в 32-битном окне порта");
            }
        }
    }
    for h in [m, irq, domain].into_iter().filter(|&h| h != 0) {
        close(h);
    }
    let released = gate(0);
    t.check(
        "PCIe: порт и функция включены только при взятии с доменом",
        active && released,
    );
    t.check("PCIe: BAR конечной функции доступен через окно моста", live);
    if active && live && protected && released {
        let mut b = [0; 20];
        write_parts(log, &["@pci-port bus=", decimal(bus, &mut b), " checked=1"]);
        return Some(if base <= limit { limit + 1 } else { 0 });
    }
    None
}
