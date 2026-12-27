// SPDX-License-Identifier: Apache-2.0
//! Проверка нескольких событий одной функции PCIe в EL0 (ADR 077).
//! e1000e подключён только к изолированному hub в QEMU. Команда ICS
//! вызывает прерывания очередей без передачи кадров и без сетевого стека.
#![forbid(unsafe_code)]

use super::{Checks, WATCHDOG_BIT, close, dup, has_arg, mmio_put, port_wait, wait_bits};
use aid_abi::{ANY_CORE, Error, device, irq, port, rights, sys};
use aid_sys::{
    call1, decimal, failed_with, ipc_raw, new_handle, ok, syscall, syscall8, write, write_parts,
};

mod observation;
use observation::{MARK, Sample};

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

fn sample(h: u64, event: u64) -> Option<Sample> {
    let v = ipc_raw(
        sys::IRQ_VECTOR_INFO,
        h,
        [event, irq::INFO_COUNT, 0, 0, 0, 0, 0],
    );
    (v.status == 0 && v.w[0] == 5).then_some(Sample {
        assigned: v.w[1],
        last: v.w[2],
        count: v.w[3],
    })
}

/// Счётчик идёт по вектору. После замены цели до первой доставки
/// последний принявший ЦП в INFO равен нулю.
fn deliveries(h: u64, event: u64, cpu: u64) -> Option<u64> {
    let v = sample(h, event)?;
    (v.assigned == cpu && (v.last == 0 || v.last == cpu)).then_some(v.count)
}

struct Signal {
    event: u64,
    cpu: u64,
    cause: u64,
    target: (u64, u64),
    bits: u64,
}

impl Signal {
    /// Уведомление только этого вектора. Отдельный бит позволяет
    /// забрать накопленное, даже когда повторного прерывания нет.
    fn take_pending(&self) -> Result<bool, &'static str> {
        let (n, timer) = self.target;
        if !ok(syscall(sys::NOTIFY_SIGNAL, [n, MARK, 0, 0])) {
            return Err("marker");
        }
        observation::pending(wait_bits(n, timer, MARK), self.bits)
    }

    /// Биты уведомления объединяются. Одно уже накопленное значение
    /// может предшествовать снимку. Требуем и точную маску, и новую
    /// доставку после снимка в подтверждённую коллекцию.
    fn trigger(&self, m: u64, h: u64) -> bool {
        let Some(before) = deliveries(h, self.event, self.cpu) else {
            return false;
        };
        self.trigger_after(m, h, before)
    }

    fn trigger_after(&self, m: u64, h: u64, before: u64) -> bool {
        if !ok(mmio_put(m, ICS, 4, self.cause)) {
            return false;
        }
        for _ in 0..2 {
            if wait_bits(self.target.0, self.target.1, self.bits) != self.bits {
                return false;
            }
            if deliveries(h, self.event, self.cpu).is_some_and(|count| count > before) {
                return vector(h, self.event, self.cpu, self.cpu)
                    && ok(mmio_put(m, ICR, 4, self.cause));
            }
        }
        false
    }
}

fn route(h: u64, event: u64, cpu: u64) -> [u64; 4] {
    syscall(sys::IRQ_VECTOR_ROUTE, [h, event, cpu, 0])
}

fn route_back(proc_h: u64, h: u64) -> bool {
    let base = aid_abi::vm::MAP_BASE + (61 << 30);
    let Some((rh, mo, mut ring)) = super::ring_at(proc_h, base, 8) else {
        return false;
    };
    let op = super::sqe(sys::IRQ_VECTOR_ROUTE, 0, 0x106, [h, 4, 1, 0, 0, 0]);
    let passed = ring.push(&op)
        && ok(ring.enter(1, 1, 0))
        && super::next_is(&mut ring, 0x106, 0)
        && ring.pop().is_none();
    super::ring_drop(proc_h, base, 8, rh, mo);
    passed
}

/// Сначала переносим событие 4 к событию 0, затем возвращаем через
/// кольцо. После переноса два отдельных вызова ICS: единственный
/// запоздавший повтор старого сигнала не докажет работу нового пути.
fn move_tx(proc_h: u64, h: u64, m: u64, tx: &Signal) -> Result<u64, &'static str> {
    let mut probes = 0;
    for (prev, next) in [(2, 1), (1, 2)] {
        if !reset(m) {
            return Err("reset");
        }
        let after = observation::transfer(
            prev,
            next,
            || sample(h, tx.event).ok_or("info"),
            || tx.take_pending(),
            || {
                let moved = if next == 1 {
                    ok(route(h, tx.event, 0))
                } else {
                    route_back(proc_h, h)
                };
                moved && ok(route(h, tx.event, next - 1)) && vector(h, 0, 1, 1)
            },
        )?;
        let signal = Signal { cpu: next, ..*tx };
        if !ok(mmio_put(m, IVAR, 4, 0x0c08)) || !ok(mmio_put(m, IMS, 4, RX | TX)) {
            return Err("arm");
        }
        if !signal.trigger_after(m, h, after.count) {
            return Err("first");
        }
        probes += 1;
        if !signal.trigger(m, h) || !vector(h, 0, 1, 1) {
            return Err("second");
        }
        probes += 1;
    }
    Ok(probes)
}

fn exercise(t: &mut Checks, m: u64, h: u64, port: u64, n: u64, timer: u64, proc_h: u64) -> u64 {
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
            && failed_with(route(weak, 0, 0), Error::AccessDenied)
            && failed_with(route(n, 0, 0), Error::WrongType)
            && failed_with(route(h, 0, 0), Error::NotFound)
            && failed_with(route(h, 0x1_0000, 0), Error::OutOfRange)
            && failed_with(route(h, 0, ANY_CORE), Error::OutOfRange)
            && failed_with(
                syscall8(sys::IRQ_VECTOR_ROUTE, [h, 0, 0, 0, 0, 0, 0, 1]),
                Error::InvalidArgs,
            )
            && failed_with(bind(h, n, 1, 5, 0, 0), Error::OutOfRange)
            && failed_with(bind(h, n, 1, 0x1_0000, 0, 0), Error::OutOfRange)
            && failed_with(bind(h, n, 1, 0, 127, 0), Error::OutOfRange)
            && failed_with(bind(h, n, 1, 0, 0, 2), Error::InvalidArgs)
            && failed_with(bind(h, port, 1, 0, 0, 0), Error::WrongType)
            && failed_with(
                syscall(sys::IRQ_VECTOR_INFO, [h, 5, 0, 0]),
                Error::OutOfRange,
            )
            && failed_with(
                syscall(sys::IRQ_VECTOR_INFO, [h, 0, 2, 0]),
                Error::InvalidArgs,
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
            && failed_with(route(h, 2, 0), Error::NotFound)
            && failed_with(route(h, 5, 0), Error::OutOfRange)
            && failed_with(route(h, 4, 127), Error::OutOfRange)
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
    t.check(
        "MSI-X: зарегистрированы доставки обоих событий",
        deliveries(h, 0, 1).is_some_and(|n| n > 0) && deliveries(h, 4, 2).is_some_and(|n| n > 0),
    );
    let switched = rx
        && tx
        && reset(m)
        && [a, ta, b, tb].iter().all(|&x| x != 0)
        && ok(syscall(sys::IRQ_BIND, [h, a, 2, 0]))
        && deliveries(h, 0, 1).is_some_and(|n| n > 0)
        && vector(h, 4, 2, 2)
        && ok(bind(h, b, 4, 4, ANY_CORE, 0))
        && deliveries(h, 4, 2).is_some_and(|n| n > 0)
        && set(IVAR, 0x0c08)
        && set(IMS, RX | TX);
    t.check("MSI-X: смена целей сохраняет оба маршрута", switched);
    let next_rx = Signal {
        event: 0,
        cpu: 1,
        cause: RX,
        target: (a, ta),
        bits: 2,
    };
    let next_tx = Signal {
        event: 4,
        cpu: 2,
        cause: TX,
        target: (b, tb),
        bits: 4,
    };
    t.check(
        "MSI-X: повторное событие 0 у нового получателя",
        switched && next_rx.trigger(m, h),
    );
    t.check(
        "MSI-X: повторное событие 4 у нового получателя",
        switched && next_tx.trigger(m, h) && ok(call1(sys::IRQ_ACK, h)),
    );
    let moves = if switched {
        move_tx(proc_h, h, m, &next_tx)
    } else {
        Err("bind")
    };
    if let Err(stage) = moves {
        write_parts(t.log, &["@msix-error stage=", stage]);
    }
    t.check(
        "MSI-X: перенос события 4 командой MOVI и возврат через кольцо с сохранением адресата",
        moves == Ok(4),
    );
    t.check("MSI-X: MAC остановлен перед возвратом устройства", reset(m));
    for cap in [ta, tb, a, b].into_iter().filter(|&x| x != 0) {
        close(cap);
    }
    moves.unwrap_or(0)
}

/// Вторая функция за своей SMMU. Пока e1000e владеет страницей
/// GICv2m, edu должна получить BUSY, в том числе после закрытия IRQ.
fn edu_page(devs: u64, busy: bool) -> bool {
    let Some(i) = (0..64).find(|&i| {
        let r = ipc_raw(sys::DEVICE_INFO, devs, [i, 0, 0, 0, 0, 0, 0]);
        r.status == 0 && r.w[0] == device::PCI && r.w[3] >> 32 == super::EDU_IDS
    }) else {
        return false;
    };
    let [0, m, irq, dom] = syscall(sys::DEVICE_CLAIM, [devs, i, 0, 0]) else {
        return false;
    };
    let (n, tm) = notification();
    let r = syscall(sys::IRQ_BIND, [irq, n, 1, 0]);
    let passed = dom != 0
        && n != 0
        && tm != 0
        && if busy {
            failed_with(r, Error::Busy)
        } else {
            ok(r)
                && ok(mmio_put(m, 0x60, 4, 1))
                && wait_bits(n, tm, 1) == 1
                && super::mmio_read(m, 0x24) & 1 != 0
                && ok(mmio_put(m, 0x64, 4, 1))
        };
    for cap in [tm, n, irq, m, dom] {
        close(cap);
    }
    passed
}

pub(super) fn check(t: &mut Checks, log: u64, devs: u64, proc_h: u64) {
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
    let v2m = has_arg("aid.v2m_test=1");
    let mut probes = 0;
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
            probes += exercise(t, m, h, p, n, tm, proc_h);
        } else {
            t.check("MSI-X: ресурсы для проверки выделены", false);
        }
        for cap in [n, tm, p].into_iter().filter(|&x| x != 0) {
            close(cap);
        }
        if pass == 0 {
            if v2m {
                t.check("GICv2m — окно занято первой функцией", edu_page(devs, true));
            }
            close(h);
            t.check(
                "MSI-X: после закрытия Interrupt таблица и PBA закрыты",
                protected(m),
            );
            close(m);
            if v2m {
                t.check(
                    "GICv2m — окно удерживает оставшийся домен",
                    edu_page(devs, true),
                );
            }
            close(dom);
        } else {
            close(dom);
            close(m);
            if v2m {
                t.check(
                    "GICv2m — окно удерживает оставшийся IRQ",
                    edu_page(devs, true),
                );
            }
            close(h);
        }
        if v2m {
            t.check(
                "GICv2m — окно вернулось, MSI второй функции доставлен",
                edu_page(devs, false),
            );
        }
    }
    if before == t.failed {
        write_parts(
            log,
            &[
                "@msix events=2 cpus=2 reclaims=1 moves=4 ring=2 probes=",
                decimal(probes, &mut [0; 20]),
            ],
        );
        if v2m {
            write(log, "@v2m-exclusive busy=3 reclaimed=2 delivered=2");
        }
    }
}
