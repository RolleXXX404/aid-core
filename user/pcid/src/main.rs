// SPDX-License-Identifier: Apache-2.0
//! pcid — сервис шины PCI (раздел 12.6, ADR 035, 071, 075, 076, 079).
//!
//! От супервизора получает capability моста PCIe (`Mmio` устройства `PCI_HOST`: его
//! конфигурация через ECAM), канал для отчёта и журнал. Обходит корневую и вторичные шины, назначает
//! функциям BAR памяти в окнах моста и регистрирует их в ядре (`PCI_ATTACH`) — дальше
//! это устройства, которые супервизор раздаёт драйверам. Отчёт — в канал: на функцию — номер
//! устройства, RID и идентификаторы (по 4 байта); последняя запись — номер `END` и число
//! функций. Включить функции память или DMA сервис не может: это делает ядро, когда функцию
//! берёт драйвер.
//!
//! Назначение и регистрация функции — целиком или никак (ADR 041): ядро не приняло функцию
//! — её BAR получают прежние значения, оба окна — прежние границы свободного места, а
//! декодирование остаётся выключенным. Проверочная команда супервизора `attach-fault` (первым
//! сообщением в канал) заказывает у отладочного ядра отказ первой регистрации — после отката
//! функция регистрируется заново и ложится туда же, куда легла бы без отказа.
#![no_std]
#![no_main]

mod tree;

use core::panic::PanicInfo;

use aid_abi::pci::bridge::{BUS_NUMBERS, BusMap, Buses, RootPort, single_endpoint};
use aid_abi::pci::{BarIo, Probe, ScanRecord, Window, Windows};
use aid_abi::{Error, features, obj, pci, port, sys};
use aid_sys::{
    call1, decimal, exit, message, ok, start_info, syscall, syscall8, write, write_parts,
};

const COMMAND: u64 = 0x04;
const CLASS: u64 = 0x08;
const HEADER: u64 = 0x0c;
const BAR0: u64 = 0x10;
/// Биты «память» и «DMA» команды: снять можно, поставить — только ядру.
const CMD_DECODE: u32 = 0b110;
const CLASS_HOST_BRIDGE: u32 = 0x0600;
const REPORT_FAILED: u64 = 96;
const REPORT_TIMEOUT_NS: u64 = 20_000_000_000;

fn read(host: u64, off: u64) -> Option<u32> {
    let r = syscall(sys::MMIO_READ, [host, off, 4, 0]);
    ok(r).then_some(r[1] as u32)
}

fn put(host: u64, off: u64, v: u32) -> bool {
    ok(syscall(sys::MMIO_WRITE, [host, off, 4, u64::from(v)]))
}

struct Report {
    ch: u64,
    port: u64,
}

impl Report {
    /// После PCI_ATTACH повторять можно только отправку той же записи.
    /// Порт нужен при первом заполнении очереди. Если init уже освободил
    /// место, PORT_BIND сразу доставит WRITABLE (ADR 062).
    fn send(&mut self, record: ScanRecord) {
        let b = record.to_bytes();
        loop {
            match message::send(self.ch, &b, &[]) {
                Ok(()) => return,
                Err(Error::WouldBlock) => {}
                Err(_) => exit(REPORT_FAILED),
            }
            if self.port == 0 {
                let [0, p, _, _] = call1(sys::PORT_CREATE, 0) else {
                    exit(REPORT_FAILED);
                };
                if !ok(syscall(sys::PORT_BIND, [p, self.ch, 0, 0])) {
                    exit(REPORT_FAILED);
                }
                self.port = p;
            }
            let [0, _, info, _] = syscall(sys::PORT_WAIT, [self.port, REPORT_TIMEOUT_NS, 0, 0])
            else {
                exit(REPORT_FAILED);
            };
            if port::signals(info) & port::WRITABLE == 0 {
                exit(REPORT_FAILED);
            }
        }
    }
}

struct Config {
    host: u64,
    off: u64,
}

impl BarIo for Config {
    fn read(&self, i: usize) -> Option<u32> {
        read(self.host, self.off + BAR0 + 4 * i as u64)
    }

    fn write(&self, i: usize, value: u32) -> bool {
        put(self.host, self.off + BAR0 + 4 * i as u64, value)
    }
}

fn window(host: u64, what: u64) -> Option<Window> {
    let [0, base, size, flags] = syscall(sys::PCI_HOST_INFO, [host, what, 0, 0]) else {
        return None;
    };
    Window::new(base, size, flags)
}

/// Если восстановить конфигурацию не удалось, не сообщать об успешном откате.
/// Декодирование остаётся выключенным до взятия устройства у ядра.
fn restore(log: u64, cfg: &Config, saved: &Probe) {
    if !saved.restore(cfg) {
        write(log, "pcid: устройство не подтвердило восстановление BAR");
        exit(93);
    }
}

/// Оба окна остаются у вызывающего неизменными до успешной регистрации.
fn assign(
    log: u64,
    cfg: &Config,
    windows: Windows,
    behind: Option<bool>,
) -> Option<(Probe, Windows)> {
    let command = cfg.off + COMMAND;
    let cmd = read(cfg.host, command)? & 0xffff;
    let mask = if behind.is_some() { 7 } else { CMD_DECODE };
    if !put(cfg.host, command, cmd & !mask) || read(cfg.host, command)? & mask != 0 {
        return None;
    }
    let saved = Probe::read(cfg)?;
    let (at, after) = match behind {
        Some(wide) => saved.place_behind(windows, wide)?,
        None => saved.place(windows)?,
    };
    if !saved.program(cfg, &at) {
        restore(log, cfg, &saved);
        return None;
    }
    Some((saved, after))
}

/// После первого PCI_ATTACH запись в мосты запрещена. Сначала собираем
/// номера всех портов из прошивки, затем размечаем оставшиеся шины.
#[derive(Clone, Copy)]
enum Slot {
    Empty,
    Reserved,
    Root(u32),
    Port { numbers: u32, wide: bool },
    Child { bus: u8, ids: u32, wide: bool },
}

struct Scan {
    log: u64,
    host: u64,
    first: u8,
    last: u8,
    windows: Windows,
    report: Report,
    found: u32,
    fault: bool,
}

impl Scan {
    fn collect(&self, slots: &mut [Slot; 256], ports: bool) -> Option<BusMap> {
        let mut used = BusMap::EMPTY;
        for dev in 0..32usize {
            for func in 0..8 {
                let slot = (dev << 3) | func;
                let off = (slot as u64) << 12;
                let get = |reg| read(self.host, off + reg);
                let ids = get(0)?;
                if matches!(ids & 0xffff, 0 | 0xffff) {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let header = (get(HEADER)? >> 16) as u8;
                let class = get(CLASS)? >> 16;
                if header & 0x7f == 0 {
                    if class != CLASS_HOST_BRIDGE && class >> 8 != 3 {
                        slots[slot] = Slot::Root(ids);
                    }
                } else if ports && header & 0x7f == 1 {
                    let numbers = get(BUS_NUMBERS as u64)?;
                    if !used.insert(Buses::decode(self.first, self.last, numbers)?) {
                        return None;
                    }
                    if let Some(port) = RootPort::inspect(|reg| get(reg as u64)) {
                        slots[slot] = Slot::Port {
                            numbers,
                            wide: port.wide,
                        };
                    } else {
                        slots[slot] = Slot::Reserved;
                        write(
                            self.log,
                            "pcid: порт без подтверждённой изоляции ACS пропущен",
                        );
                    }
                }
                if func == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
        Some(used)
    }

    /// Локальные BAR портов занимают место с верхнего края до
    /// регистрации первой функции. Декодирование портов пока выключено.
    fn reserve_port(&mut self, cfg: &Config, bus: u8, wide: bool) -> Option<Slot> {
        let off = u64::from(bus.checked_sub(self.first)?) << 20;
        let ids = read(self.host, off)?;
        if matches!(ids & 0xffff, 0 | 0xffff) {
            return None;
        }
        if !single_endpoint(
            ids,
            read(self.host, off + HEADER)?,
            read(self.host, off + CLASS)?,
        ) {
            write(
                self.log,
                "pcid: за портом нет одиночной поддерживаемой функции",
            );
            return None;
        }
        if read(self.host, cfg.off + COMMAND)? & 7 != 0 {
            return None;
        }
        let saved = Probe::read_port(cfg)?;
        let (at, free) = saved.place_port(self.windows)?;
        if !saved.program(cfg, &at) {
            restore(self.log, cfg, &saved);
            return None;
        }
        self.windows = free;
        Some(Slot::Child { bus, ids, wide })
    }

    fn prepare(&mut self, slots: &mut [Slot; 256], mut used: BusMap) -> Option<()> {
        for (i, slot) in slots.iter_mut().enumerate() {
            let Slot::Port { numbers, wide } = *slot else {
                continue;
            };
            *slot = Slot::Empty;
            let cfg = Config {
                host: self.host,
                off: (i as u64) << 12,
            };
            let reg = cfg.off + BUS_NUMBERS as u64;
            let current = Buses::decode(self.first, self.last, numbers)?.secondary;
            let bus = if current == 0 {
                let Some(bus) = used.next(self.first, self.last) else {
                    write(self.log, "pcid: нет свободного номера вторичной шины");
                    continue;
                };
                let word = Buses::single(self.first, bus, numbers);
                if !put(self.host, reg, word) || read(self.host, reg)? != word {
                    return None;
                }
                bus
            } else {
                current
            };
            if let Some(child) = self.reserve_port(&cfg, bus, wide) {
                if current == 0
                    && !used.insert(Buses {
                        secondary: bus,
                        subordinate: bus,
                    })
                {
                    return None;
                }
                *slot = child;
            } else if current == 0 {
                // Пустой порт не отнимает номер у следующего.
                if !put(self.host, reg, numbers) || read(self.host, reg)? != numbers {
                    return None;
                }
            }
        }
        Some(())
    }

    fn register(&mut self, rid: u32, ids: u32, behind: Option<bool>) {
        let off = u64::from(rid - (u32::from(self.first) << 8)) << 12;
        let cfg = Config {
            host: self.host,
            off,
        };
        loop {
            let Some((saved, after)) = assign(self.log, &cfg, self.windows, behind) else {
                write(
                    self.log,
                    "pcid: ошибка конфигурации или нет места для BAR в окнах моста",
                );
                return;
            };
            let fault = if core::mem::take(&mut self.fault) {
                pci::ATTACH_FAULT
            } else {
                0
            };
            let r = syscall(sys::PCI_ATTACH, [self.host, u64::from(rid), fault, 0]);
            if ok(r) {
                self.windows = after;
                self.report.send(ScanRecord::Function {
                    index: r[1] as u32,
                    rid,
                    ids,
                });
                if behind.is_some() {
                    let mut b = [0; 20];
                    write_parts(
                        self.log,
                        &["@pci-child rid=", decimal(u64::from(rid), &mut b)],
                    );
                }
                self.found += 1;
                return;
            }
            restore(self.log, &cfg, &saved);
            write(
                self.log,
                "pcid: ядро не приняло функцию — BAR и окно восстановлены",
            );
            if fault == 0 {
                return;
            }
        }
    }

    fn run(&mut self, ports: bool, tree: bool) -> Option<()> {
        let mut slots = [Slot::Empty; 256];
        let used = self.collect(&mut slots, ports)?;
        if ports && tree {
            return tree::scan(self, &slots);
        }
        self.prepare(&mut slots, used)?;
        for (i, slot) in slots.iter().enumerate() {
            if let Slot::Root(ids) = *slot {
                self.register((u32::from(self.first) << 8) | i as u32, ids, None);
            }
        }
        for slot in &slots {
            if let Slot::Child { bus, ids, wide } = *slot {
                self.register(u32::from(bus) << 8, ids, Some(wide));
            }
        }
        Some(())
    }
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(host), Some(ch)) = (
        info.find(obj::LOG),
        info.find(obj::MMIO),
        info.find(obj::CHANNEL),
    ) else {
        exit(91)
    };
    let (log, host, ch) = (u64::from(log), u64::from(host), u64::from(ch));
    let mut report = Report { ch, port: 0 };
    let (Some(low), Some(high), [0, bus, last, _]) = (
        window(host, pci::WINDOW32),
        window(host, pci::WINDOW64),
        syscall(sys::PCI_HOST_INFO, [host, pci::BUSES, 0, 0]),
    ) else {
        report.send(ScanRecord::End(0));
        exit(92);
    };
    // До ADR 071 ядро сообщало описание WINDOW64, но PCI_ATTACH его не принимал.
    let mut windows = Windows { low, high };
    let features = syscall(sys::SYSTEM_INFO, [0; 4])[2];
    if features & features::PCI_BAR64 == 0 {
        windows.high = Window::default();
    }
    if bus > last || last > 255 {
        exit(92);
    }
    // Проверочная команда супервизора — первым сообщением, если есть.
    let mut cmd = [0u8; 16];
    let r = syscall8(
        sys::CHANNEL_READ,
        [ch, cmd.as_mut_ptr() as u64, cmd.len() as u64, 0, 0, 0, 0, 0],
    );
    let mut scan = Scan {
        log,
        host,
        first: bus as u8,
        last: last as u8,
        windows,
        report,
        found: 0,
        fault: ok(r) && &cmd[..r[1] as usize] == b"attach-fault",
    };
    if scan.run(features & features::PCI_ROOT_PORTS != 0, features & features::PCI_TREE != 0).is_none() {
        exit(94);
    }
    let Scan {
        mut report, found, ..
    } = scan;
    report.send(ScanRecord::End(found));
    if report.port != 0 {
        write(log, "pcid: отчёт передан после WRITABLE");
    }
    let mut number = [0u8; 20];
    let mut buf = [0u8; 20];
    write_parts(
        log,
        &[
            "pcid: корневая шина ",
            decimal(bus, &mut number),
            ", функций зарегистрировано — ",
            decimal(u64::from(found), &mut buf),
        ],
    );
    exit(0)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
