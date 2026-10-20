//! pcid — сервис шины PCI (раздел 12.6, ADR 035).
//!
//! От супервизора получает capability моста PCIe (`Mmio` устройства `PCI_HOST`: его
//! конфигурация через ECAM), канал для отчёта и журнал. Обходит первую шину моста, назначает
//! функциям BAR памяти в 32-битном окне моста и регистрирует их в ядре (`PCI_ATTACH`) — дальше
//! это устройства, которые супервизор раздаёт драйверам. Отчёт — в канал: на функцию — номер
//! устройства, RID и идентификаторы (по 4 байта); последняя запись — номер `END` и число
//! функций. Включить функции память или DMA сервис не может: это делает ядро, когда функцию
//! берёт драйвер.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::pci::{BARS, Bar, place_bars};
use aid_abi::{obj, pci, sys};
use aid_sys::{decimal, exit, ok, start_info, syscall, syscall8, write, write_parts};

const COMMAND: u64 = 0x04;
const CLASS: u64 = 0x08;
const HEADER: u64 = 0x0c;
const BAR0: u64 = 0x10;
/// Биты «память» и «DMA» команды: снять можно, поставить — только ядру.
const CMD_DECODE: u32 = 0b110;
const CLASS_HOST_BRIDGE: u32 = 0x0600;
/// Номер в последней записи отчёта.
const END: u32 = u32::MAX;

fn read(host: u64, off: u64) -> u32 {
    syscall(sys::MMIO_READ, [host, off, 4, 0])[1] as u32
}

fn put(host: u64, off: u64, v: u32) -> bool {
    ok(syscall(sys::MMIO_WRITE, [host, off, 4, u64::from(v)]))
}

fn report(ch: u64, index: u32, rid: u32, ids: u32) {
    let mut b = [0u8; 12];
    b[0..4].copy_from_slice(&index.to_le_bytes());
    b[4..8].copy_from_slice(&rid.to_le_bytes());
    b[8..12].copy_from_slice(&ids.to_le_bytes());
    syscall8(
        sys::CHANNEL_WRITE,
        [ch, b.as_ptr() as u64, b.len() as u64, 0, 0, 0, 0, 0],
    );
}

/// Замерить BAR памяти функции (её конфигурация — с `off`): каждый BAR после замера
/// получает прежнее значение. BAR ввода-вывода не нужен — его размер 0.
fn size_bars(host: u64, off: u64) -> [Bar; BARS] {
    let mut bars = [Bar::default(); BARS];
    let mut i = 0;
    while i < BARS {
        let reg = off + BAR0 + 4 * i as u64;
        let old = read(host, reg);
        let wide = old & 1 == 0 && (old >> 1) & 0b11 == 0b10 && i + 1 < BARS;
        if old & 1 != 0 {
            i += 1;
            continue;
        }
        let old_hi = if wide { read(host, reg + 4) } else { 0 };
        put(host, reg, u32::MAX);
        let lo = read(host, reg) & !0xf;
        put(host, reg, old);
        let hi = if wide {
            put(host, reg + 4, u32::MAX);
            let hi = read(host, reg + 4);
            put(host, reg + 4, old_hi);
            hi
        } else {
            u32::MAX
        };
        if lo != 0 || wide && hi != 0 {
            let size = (!((u64::from(hi) << 32) | u64::from(lo))).wrapping_add(1);
            bars[i] = Bar { size, wide };
        }
        i += if wide { 2 } else { 1 };
    }
    bars
}

/// Назначить BAR памяти функции (её конфигурация — с `off`) в окне `[*next, end)`, каждый —
/// выровненный на свой размер. Целиком или никак: сначала замер (значения BAR тут же
/// восстанавливаются), затем расчёт, и только он удался — запись адресов и сдвиг `next`.
/// `false` — не поместились: BAR и `next` прежние. Декодирование функции остаётся
/// выключенным — его включает ядро, когда функцию берёт драйвер.
fn assign(host: u64, off: u64, next: &mut u64, end: u64) -> bool {
    let cmd = read(host, off + COMMAND) & 0xffff;
    put(host, off + COMMAND, cmd & !CMD_DECODE);
    let bars = size_bars(host, off);
    let Some((at, top)) = place_bars(&bars, *next, end) else {
        return false;
    };
    for (i, b) in bars.iter().enumerate().filter(|(_, b)| b.size != 0) {
        let reg = off + BAR0 + 4 * i as u64;
        put(host, reg, at[i] as u32);
        if b.wide {
            put(host, reg + 4, (at[i] >> 32) as u32);
        }
    }
    *next = top;
    true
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
    let [st, base, size, _] = syscall(sys::PCI_HOST_INFO, [host, pci::WINDOW32, 0, 0]);
    let [st2, bus, _, _] = syscall(sys::PCI_HOST_INFO, [host, pci::BUSES, 0, 0]);
    if st != 0 || st2 != 0 || size == 0 {
        report(ch, END, 0, 0);
        exit(92);
    }
    let (mut next, end) = (base, base + size);
    let mut found = 0u32;
    for dev in 0..32u64 {
        for func in 0..8u64 {
            let off = (dev << 15) | (func << 12);
            let ids = read(host, off);
            if ids & 0xffff == 0xffff {
                if func == 0 {
                    break;
                }
                continue;
            }
            let header = (read(host, off + HEADER) >> 16) & 0xff;
            let class = read(host, off + CLASS) >> 16;
            if header & 0x7f != 0 {
                write(log, "pcid: мост — шины за ним пока не обходятся");
            } else if class != CLASS_HOST_BRIDGE {
                let rid = ((bus as u32) << 8) | ((dev as u32) << 3) | func as u32;
                if !assign(host, off, &mut next, end) {
                    write(log, "pcid: BAR функции не поместились в 32-битное окно");
                } else {
                    let r = syscall(sys::PCI_ATTACH, [host, u64::from(rid), 0, 0]);
                    if ok(r) {
                        report(ch, r[1] as u32, rid, ids);
                        found += 1;
                    } else {
                        write(log, "pcid: ядро не приняло функцию");
                    }
                }
            }
            // Однофункциональное устройство: функций 1..7 нет.
            if func == 0 && header & 0x80 == 0 {
                break;
            }
        }
    }
    report(ch, END, found, 0);
    let mut buf = [0u8; 20];
    write_parts(
        log,
        &[
            "pcid: шина обойдена, функций зарегистрировано — ",
            decimal(u64::from(found), &mut buf),
        ],
    );
    exit(0)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
