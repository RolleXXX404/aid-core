// SPDX-License-Identifier: Apache-2.0
//! pcid — сервис шины PCI (раздел 12.6, ADR 035).
//!
//! От супервизора получает capability моста PCIe (`Mmio` устройства `PCI_HOST`: его
//! конфигурация через ECAM), канал для отчёта и журнал. Обходит первую шину моста, назначает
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

use core::panic::PanicInfo;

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
fn assign(log: u64, cfg: &Config, windows: Windows) -> Option<(Probe, Windows)> {
    let command = cfg.off + COMMAND;
    let cmd = read(cfg.host, command)? & 0xffff;
    if !put(cfg.host, command, cmd & !CMD_DECODE) || read(cfg.host, command)? & CMD_DECODE != 0 {
        return None;
    }
    let saved = Probe::read(cfg)?;
    let (at, after) = saved.place(windows)?;
    if !saved.program(cfg, &at) {
        restore(log, cfg, &saved);
        return None;
    }
    Some((saved, after))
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
    let (Some(low), Some(high), [0, bus, _, _]) = (
        window(host, pci::WINDOW32),
        window(host, pci::WINDOW64),
        syscall(sys::PCI_HOST_INFO, [host, pci::BUSES, 0, 0]),
    ) else {
        report.send(ScanRecord::End(0));
        exit(92);
    };
    // До ADR 071 ядро сообщало описание WINDOW64, но PCI_ATTACH его не принимал.
    let mut windows = Windows { low, high };
    if syscall(sys::SYSTEM_INFO, [0; 4])[2] & features::PCI_BAR64 == 0 {
        windows.high = Window::default();
    }
    let mut found = 0u32;
    // Проверочная команда супервизора — первым сообщением, если есть.
    let mut cmd = [0u8; 16];
    let r = syscall8(
        sys::CHANNEL_READ,
        [ch, cmd.as_mut_ptr() as u64, cmd.len() as u64, 0, 0, 0, 0, 0],
    );
    let mut fault_once = ok(r) && &cmd[..r[1] as usize] == b"attach-fault";
    for dev in 0..32u64 {
        for func in 0..8u64 {
            let off = (dev << 15) | (func << 12);
            let Some(ids) = read(host, off) else {
                exit(94);
            };
            if ids & 0xffff == 0xffff {
                if func == 0 {
                    break;
                }
                continue;
            }
            let (Some(header), Some(class)) = (read(host, off + HEADER), read(host, off + CLASS)) else {
                exit(94);
            };
            let header = (header >> 16) & 0xff;
            let class = class >> 16;
            if header & 0x7f != 0 {
                write(log, "pcid: мост — шины за ним пока не обходятся");
            } else if class != CLASS_HOST_BRIDGE {
                let rid = ((bus as u32) << 8) | ((dev as u32) << 3) | func as u32;
                let cfg = Config { host, off };
                loop {
                    let Some((saved, after)) = assign(log, &cfg, windows) else {
                        write(log, "pcid: ошибка конфигурации или нет места для BAR в окнах моста");
                        break;
                    };
                    let fault = if core::mem::take(&mut fault_once) {
                        pci::ATTACH_FAULT
                    } else {
                        0
                    };
                    let r = syscall(sys::PCI_ATTACH, [host, u64::from(rid), fault, 0]);
                    if ok(r) {
                        windows = after;
                        report.send(ScanRecord::Function {
                            index: r[1] as u32,
                            rid,
                            ids,
                        });
                        found += 1;
                        break;
                    }
                    restore(log, &cfg, &saved);
                    write(
                        log,
                        "pcid: ядро не приняло функцию — BAR и окно восстановлены",
                    );
                    // Повтор — только после заказанного отказа.
                    if fault == 0 {
                        break;
                    }
                }
            }
            // Однофункциональное устройство: функций 1..7 нет.
            if func == 0 && header & 0x80 == 0 {
                break;
            }
        }
    }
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
