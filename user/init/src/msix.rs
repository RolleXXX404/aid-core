// SPDX-License-Identifier: Apache-2.0
//! Проверка нескольких событий одной функции PCIe в EL0 (ADR 077).
//! e1000e подключён только к изолированному hub в QEMU. Команда ICS
//! вызывает прерывания очередей без передачи кадров и без сетевого стека.
#![forbid(unsafe_code)]

use super::{Checks, WATCHDOG_BIT, close, dup, has_arg, mmio_put, port_wait, wait_bits};
use aid_abi::{ANY_CORE, Error, device, irq, port, rights, sys};
use aid_sys::{call1, failed_with, ipc_raw, new_handle, ok, syscall, syscall8, write};

const E1000E: u64 = 0x10d3_8086;
const ICR: u64 = 0xc0;
const ICS: u64 = 0xc8;
const IMS: u64 = 0xd0;
const IMC: u64 = 0xd8;
const IVAR: u64 = 0xe4;
const RX: u64 = 1 << 20;
const TX: u64 = 1 << 22;
const TABLE: u64 = 3 << device::REGION_SHIFT;
const KEY: u64 = 0x1e04;

fn vector(irq: u64, event: u64, assigned: u64, last: u64) -> bool {
    let v = ipc_raw(sys::IRQ_VECTOR_INFO, irq, [event, 0, 0, 0, 0, 0, 0]);
    let mode = if assigned == 0 { 0 } else { irq::MSIX };
    v.status == 0 && v.w[..4] == [5, assigned, last, mode]
}

fn protected(m: u64) -> bool {
    let region = syscall(sys::MMIO_REGION, [m, 3, 0, 0]);
    ok(region)
        && region[2] >= 0x2008
        && [(0, 8), (12, 4), (79, 1), (0x2000, 8), (0x2007, 1)]
            .into_iter()
            .all(|(off, w)| {
                failed_with(
                    syscall(sys::MMIO_READ, [m, TABLE | off, w, 0]),
                    Error::AccessDenied,
                ) && failed_with(mmio_put(m, TABLE | off, w, 0), Error::AccessDenied)
            })
}

fn notification() -> (u64, u64) {
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let timer = new_handle(syscall(sys::TIMER_CREATE, [n, WATCHDOG_BIT, 0, 0]));
    (n, timer)
}

/// Сброс MAC останавливает таймеры EITR. Разрешение MSI-X в ECAM
/// и привязки ITS при этом остаются за драйвером.
fn reset(m: u64) -> bool {
    const CTRL_RST: u64 = 1 << 26;
    let [0, value, _, _] = syscall(sys::MMIO_READ, [m, 0, 4, 0]) else {
        return false;
    };
    ok(mmio_put(m, 0, 4, value | CTRL_RST))
        && matches!(syscall(sys::MMIO_READ, [m, 0, 4, 0]), [0, v, _, _] if v & CTRL_RST == 0)
}

fn exercise(t: &mut Checks, m: u64, h: u64, port: u64, n: u64, timer: u64) {
    let set = |off, value| ok(mmio_put(m, off, 4, value));
    let bind = |h, to, bits, event, cpu, flags| {
        syscall8(sys::IRQ_VECTOR_BIND, [h, to, bits, event, cpu, flags, 0, 0])
    };
    let weak = new_handle(dup(h, rights::INSPECT));
    t.check(
        "MSI-X: права, номера событий и недоступное ЦП-ядро",
        weak != 0
            && vector(weak, 0, 0, 0)
            && failed_with(bind(weak, n, 1, 0, 0, 0), Error::AccessDenied)
            && failed_with(bind(h, n, 1, 5, 0, 0), Error::OutOfRange)
            && failed_with(bind(h, n, 1, 0x1_0000, 0, 0), Error::OutOfRange)
            && failed_with(bind(h, n, 1, 0, 127, 0), Error::OutOfRange)
            && failed_with(bind(h, n, 1, 0, 0, 2), Error::InvalidArgs)
            && failed_with(bind(h, port, 1, 0, 0, 0), Error::WrongType)
            && failed_with(
                syscall(sys::IRQ_VECTOR_INFO, [h, 5, 0, 0]),
                Error::OutOfRange,
            )
            && vector(h, 0, 0, 0),
    );
    close(weak);
    // IVAR.RXQ0 = 0 и IVAR.TXQ0 = 4, оба с битом Valid.
    let ready = reset(m)
        && set(IMC, u64::from(u32::MAX))
        && set(ICR, u64::from(u32::MAX))
        && set(IVAR, 0x0c08)
        && ok(bind(h, n, 1, 0, 0, 0))
        && vector(h, 0, 1, 0)
        && ok(bind(h, port, KEY, 4, 1, irq::PORT))
        && vector(h, 4, 2, 0)
        && vector(h, 2, 0, 0)
        && set(IMS, RX | TX);
    t.check("MSI-X: отдельные адресаты событий 0 и 4", ready);
    t.check(
        "MSI-X: чужая коллекция не подменяет действующую",
        ready
            && failed_with(bind(h, n, 8, 4, 0, 0), Error::Busy)
            && vector(h, 4, 2, 0)
            && protected(m),
    );
    let rx = ready
        && set(ICS, RX)
        && wait_bits(n, timer, 1) == 1
        && vector(h, 0, 1, 1)
        && vector(h, 4, 2, 0)
        && set(ICR, RX);
    t.check("MSI-X: событие 0 пришло на ЦП-ядро 0 в уведомление", rx);
    let tx = ready
        && set(ICS, TX)
        && {
            let pkt = port_wait(port, 2_000_000_000);
            pkt.0 == 0 && pkt.1 == KEY && pkt.2 == port::IRQ
        }
        && vector(h, 4, 2, 2)
        && set(ICR, TX);
    t.check("MSI-X: событие 4 пришло на ЦП-ядро 1 в порт", tx);
    // При истечении EITR модель может повторить сообщение даже после
    // сброса ICR. Уже накопленные биты старого уведомления принадлежат
    // ему. Для каждого нового адресата проверяем точную маску отдельно.
    let (a, ta) = notification();
    let (b, tb) = notification();
    let switched = rx
        && tx
        && reset(m)
        && [a, ta, b, tb].iter().all(|&x| x != 0)
        && ok(syscall(sys::IRQ_BIND, [h, a, 2, 0]))
        && vector(h, 0, 1, 0)
        && vector(h, 4, 2, 2)
        && ok(bind(h, b, 4, 4, ANY_CORE, 0))
        && vector(h, 4, 2, 0)
        && set(IVAR, 0x0c08)
        && set(IMS, RX | TX);
    t.check("MSI-X: смена целей сохраняет оба маршрута", switched);
    let next_rx = switched
        && set(ICS, RX)
        && wait_bits(a, ta, 2) == 2
        && vector(h, 0, 1, 1)
        && vector(h, 4, 2, 0)
        && set(ICR, RX);
    t.check("MSI-X: повторное событие 0 у нового получателя", next_rx);
    let next_tx = switched
        && set(ICS, TX)
        && wait_bits(b, tb, 4) == 4
        && vector(h, 4, 2, 2)
        && ok(call1(sys::IRQ_ACK, h))
        && set(ICR, TX);
    t.check("MSI-X: повторное событие 4 у нового получателя", next_tx);
    t.check("MSI-X: MAC остановлен перед возвратом устройства", reset(m));
    for cap in [ta, tb, a, b].into_iter().filter(|&x| x != 0) {
        close(cap);
    }
}

pub(super) fn check(t: &mut Checks, log: u64, devs: u64) {
    if !has_arg("aid.pci_test=msix") {
        return;
    }
    let before = t.failed;
    let Some(i) = (0..64).find(|&i| {
        let r = ipc_raw(sys::DEVICE_INFO, devs, [i, 0, 0, 0, 0, 0, 0]);
        r.status == 0 && r.w[0] == device::PCI && r.w[3] >> 32 == E1000E
    }) else {
        t.check("MSI-X: e1000e на вторичной шине", false);
        return;
    };
    for pass in 0..2 {
        let [0, m, h, dom] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]) else {
            t.check("MSI-X: взятие и повторное взятие устройства", false);
            return;
        };
        let (n, tm) = notification();
        let p = new_handle(call1(sys::PORT_CREATE, 0));
        t.check(
            "MSI-X: таблица и PBA закрыты до первой привязки",
            dom != 0 && protected(m) && vector(h, 4, 0, 0),
        );
        if dom != 0 && n != 0 && tm != 0 && p != 0 {
            exercise(t, m, h, p, n, tm);
        } else {
            t.check("MSI-X: ресурсы для проверки выделены", false);
        }
        for cap in [n, tm, p].into_iter().filter(|&x| x != 0) {
            close(cap);
        }
        if pass == 0 {
            close(h);
            t.check(
                "MSI-X: после закрытия Interrupt таблица и PBA закрыты",
                protected(m),
            );
            close(m);
            close(dom);
        } else {
            close(dom);
            close(m);
            close(h);
        }
    }
    if before == t.failed {
        write(log, "@msix events=2 cpus=2 reclaims=1");
    }
}
