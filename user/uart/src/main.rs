// SPDX-License-Identifier: Apache-2.0
//! uart — драйвер UART PL011 консоли в EL0 (веха M-b; Э3, ADR 062): устройство терминала для
//! сервера терминалов `tty` по протоколу `aid.term.Device`. Ядро продолжает писать в тот же порт
//! свой журнал.
//!
//! Супервизор (init) передаёт регистры, прерывание и конец канала Device (другой его конец он
//! отдаёт `tty`); памяти очередей и DMA у UART нет. Драйвер строку не ведёт и вывод не толкует:
//! принятые байты уходят `tty` как есть (`INPUT`), BREAK линии — отдельным сообщением (`BREAK`,
//! это SAK), вывод `tty` (`OUTPUT`) — в порт.
//!
//! В порт вывод идёт через ядро (`CONSOLE_WRITE`, ADR 054): тот же UART пишет журнал ядра, и
//! ядро не даёт кускам драйвера и своим строкам перемешаться. Драйвер — последняя ступень
//! фильтра вывода (`aid_term::port::Shield`, В-Э3-5): о строке ядра вовремя знает только тот, кто
//! пишет в порт. Готовый вывод `tty` проходит модель экрана ещё раз, куски пишутся с
//! `console::QUIET` — и `@` не встаёт в столбец 0 экрана оператора, что бы ни прислал `tty`. О
//! строках ядра `tty` узнаёт сообщением `KLINES` (перерисовать строку ввода); перед вводом
//! драйвер спрашивает ядро пробой — пустым куском, — и `KLINES` приходит раньше набранного.
//!
//! Приём — регистры устройства напрямую; устройство недоверенное: разбор приёма за проход
//! ограничен (`RX_BURST`). Сообщение вывода — одно за проход: между ними драйвер смотрит приём,
//! Ctrl+C и BREAK не ждут конца потока вывода. При полной очереди канала малые чтения
//! собираются в одном сообщении до WRITABLE. BREAK стирает отложенное. Пока он не ушёл,
//! ввод не идёт вовсе: набранное после SAK прежнему сеансу не достаётся.
//!
//! `aid.uart.pace=<бод>` (проверка, ADR 061) — отдавать вывод темпом настоящего порта (10 бит на
//! байт): в QEMU порт мгновенный, и очереди каналов не заполняются — так проверяется, что
//! клиенты ждут места, а не теряют вывод (на плате — 115200 бод).
//!
//! Коды выхода: 0 — `tty` закрыл канал; 95 — `tty` нарушил протокол или паника (прерывания
//! замаскированы); 90–94 — запуск (стартовое сообщение, журнал и канал, конфигурация, порт,
//! прерывание); 101 — паника до получения устройства.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_abi::term::INPUT_MAX;
use aid_abi::term::device::{self, FromDriver, Info, ToDriver};
use aid_abi::{Error, channel, console, obj, sys};
use aid_sys::{call1, decimal, exit, new_handle, ok, start_info, syscall, syscall8, write, write_parts};
use aid_term::port::{Port, RX_BURST, Shield, UartInput, Wrote, read_uart_burst};

const DR: u64 = 0x000;
/// `DR`: ошибка кадра, чётности, BREAK линии, переполнение FIFO (PL011 TRM, 3.3.1).
const DR_FE: u64 = 1 << 8;
const DR_PE: u64 = 1 << 9;
const DR_BE: u64 = 1 << 10;
const DR_OE: u64 = 1 << 11;
const FR: u64 = 0x018;
const FR_RXFE: u64 = 1 << 4;
/// Писать драйверу можно только в маску и сброс прерываний (ADR 059): прочее — `ACCESS_DENIED`.
const IMSC: u64 = aid_abi::device::UART_IMSC;
const ICR: u64 = aid_abi::device::UART_ICR;
/// Прерывания приёма и тайм-аута приёма.
const RX_IRQS: u64 = (1 << 4) | (1 << 6);
/// Все источники прерываний PL011 (сброс того, что включила прошивка).
const ALL_IRQS: u64 = 0x7ff;

/// Ключи пакетов порта: прерывание устройства, канал Device (`tty`), команды супервизора.
const KEY_IRQ: u64 = 0;
const KEY_TTY: u64 = 1;
const KEY_CTL: u64 = 2;

/// Данных в одном `OUTPUT` (`INFO.chunk`): сообщение `tty` — один кусок `CONSOLE_WRITE`, с
/// запасом под `\` щита.
const CHUNK: u16 = 480;

const _: () = assert!(CHUNK as usize <= console::WRITE_MAX && RX_BURST <= INPUT_MAX);

/// Регистры устройства — для паники: замаскировать прерывания перед выходом.
static MMIO: AtomicU64 = AtomicU64::new(0);

/// `aid.uart.pace=<бод>` из параметров ядра: наносекунд на байт (10 бит); нет или меньше 300 —
/// 0.
fn pace_ns() -> u64 {
    let mut buf = [0u8; 1024];
    let [st, len, _, _] = syscall(sys::SYSTEM_ARGS, [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0]);
    let args = buf.get(..len as usize).filter(|_| st == 0).unwrap_or(&[]);
    core::str::from_utf8(args)
        .unwrap_or("")
        .split_ascii_whitespace()
        .find_map(|a| a.strip_prefix("aid.uart.pace="))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&baud| baud >= 300)
        .map_or(0, |baud| 10_000_000_000 / baud)
}

/// Подождать `ns` без часов: `WAIT_ADDR` со сроком на своём слове.
fn pause(ns: u64) {
    let word = AtomicU64::new(0);
    syscall(sys::WAIT_ADDR, [word.as_ptr() as u64, 0, ns.max(1), 0]);
}

fn r32(mmio: u64, off: u64) -> u64 {
    syscall(sys::MMIO_READ, [mmio, off, 4, 0])[1]
}

fn w32(mmio: u64, off: u64, v: u64) {
    syscall(sys::MMIO_WRITE, [mmio, off, 4, v]);
}

fn ch_write(end: u64, data: &[u8]) -> [u64; 4] {
    syscall8(
        sys::CHANNEL_WRITE,
        [end, data.as_ptr() as u64, data.len() as u64, 0, 0, 0, 0, 0],
    )
}

/// Порт через ядро (`CONSOLE_WRITE`, ADR 054): тот же UART пишет журнал ядра, и ядро не даёт
/// их строкам перемешаться. Порт мёртв — ядро вернёт 0, вывод теряется (как у ядра).
struct Wire {
    mmio: u64,
    /// Наносекунд на байт вывода (`aid.uart.pace`); 0 — темп порта.
    pace_ns: u64,
}

impl Port for Wire {
    fn write(&mut self, chunk: &[u8], quiet: bool) -> Wrote {
        let flags = if quiet { console::QUIET } else { 0 };
        let [st, sent, lines, added] = loop {
            let r = syscall(sys::CONSOLE_WRITE, [self.mmio, chunk.as_ptr() as u64, chunk.len() as u64, flags]);
            if r[0] as i64 != Error::WouldBlock.status() {
                break r;
            }
            // Ещё ничего не передано. На повторе ядро заново сверит QUIET.
            pause(1_000_000);
        };
        if st != 0 {
            return Wrote::default();
        }
        if self.pace_ns != 0 && sent != 0 {
            pause(self.pace_ns.saturating_mul(sent));
        }
        Wrote {
            sent: sent as usize,
            lines: lines as u32,
            added: added as usize,
        }
    }
}

struct Dev {
    wire: Wire,
    irq: u64,
    /// Конец канала Device (к `tty`).
    tty: u64,
    log: u64,
    shield: Shield,
    rx: UartInput,
    /// Отброшено байт ввода из-за переполнения или смены сеанса.
    dropped: u32,
    /// Байт с ошибкой кадра или чётности отброшено; переполнений FIFO приёма.
    errors: u32,
    overruns: u32,
    /// О чём в журнал уже сказано (по разу: журнал программы ограничен бюджетом, ADR 059).
    told: u8,
}

/// Биты `Dev::told`.
const TOLD_DROPPED: u8 = 1;
const TOLD_ERRORS: u8 = 2;
const TOLD_MISMATCH: u8 = 4;
const TOLD_REJECTED: u8 = 8;

impl Dev {
    /// Сообщение `tty`; `false` — не ушло (очередь полна или канал закрыт: закрытие увидит
    /// чтение).
    fn tell(tty: u64, m: FromDriver<'_>) -> bool {
        let mut b = [0u8; aid_abi::term::HEADER + INPUT_MAX];
        m.encode(&mut b).is_some_and(|n| ok(ch_write(tty, &b[..n])))
    }

    /// В журнал — один раз на вид события.
    fn tell_once(&mut self, bit: u8, text: &str) {
        if self.told & bit == 0 {
            self.told |= bit;
            write(self.log, text);
        }
    }

    /// Отложенное `tty` — пока его очередь берёт.
    fn flush(&mut self) {
        let tty = self.tty;
        self.rx.flush(|m| Self::tell(tty, m));
    }

    /// Принятые байты — `tty`.
    fn input(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        // Строки ядра — `tty` раньше набранного: строка ввода перерисуется до эха.
        let w = self.wire.write(&[], false);
        if w.lines != 0 {
            self.shield.kernel_lines();
            self.rx.lines(w.lines);
        }
        self.flush();
        if self.rx.push(bytes) {
            self.flush();
        } else {
            self.dropped = self.dropped.saturating_add(bytes.len() as u32);
            self.tell_once(TOLD_DROPPED, "uart: ввод отброшен — буфер полон или идёт BREAK (дальше — счётом)");
        }
    }

    /// Не более `RX_BURST` чтений. При полном проходе возвращаемся
    /// к FIFO после обслуживания каналов, даже если IRQ больше нет.
    fn receive(&mut self) -> bool {
        let mut bytes = [0u8; RX_BURST];
        let mut n = 0;
        let mmio = self.wire.mmio;
        let more = read_uart_burst(
            || (r32(mmio, FR) & FR_RXFE == 0).then(|| r32(mmio, DR)),
            |dr| {
                if dr & DR_BE != 0 {
                    // BREAK линии (байт данных при нём — ноль, не ввод): принятое до него — раньше.
                    self.input(&bytes[..n]);
                    n = 0;
                    self.dropped = self.dropped.saturating_add(self.rx.break_line() as u32);
                    self.flush();
                    return;
                }
                if dr & DR_OE != 0 {
                    // Сам байт верен: потеряны следующие за ним.
                    self.overruns = self.overruns.saturating_add(1);
                }
                if dr & (DR_FE | DR_PE) != 0 {
                    self.errors = self.errors.saturating_add(1);
                    return;
                }
                bytes[n] = dr as u8;
                n += 1;
            },
        );
        self.input(&bytes[..n]);
        if self.errors != 0 || self.overruns != 0 {
            self.tell_once(
                TOLD_ERRORS,
                "uart: ошибки приёма (кадр, чётность или переполнение FIFO) — дальше счётом",
            );
        }
        more
    }

    /// Вывод `tty` — в порт через щит.
    fn output(&mut self, data: &[u8]) {
        let lines = self.shield.output(data, &mut self.wire);
        self.rx.lines(lines);
        if self.shield.mismatched() != 0 {
            self.tell_once(TOLD_MISMATCH, "uart: вставки ядра разошлись с моделью экрана — порт выровнен переводом строки");
        }
        if self.shield.rejected() != 0 {
            self.tell_once(TOLD_REJECTED, "uart: в выводе tty — единицы не из канонического вывода, отброшены");
        }
    }

    /// Конец работы: прерывания устройства замаскированы (DMA у UART нет — это и есть сброс).
    fn leave(&mut self, why: &str, code: u64) -> ! {
        w32(self.wire.mmio, IMSC, 0);
        write(self.log, why);
        let counts = [
            ("uart: ввода отброшено байт — ", self.dropped),
            ("uart: байт с ошибкой приёма — ", self.errors),
            ("uart: переполнений FIFO приёма — ", self.overruns),
            ("uart: расхождений с защитой ядра — ", self.shield.mismatched()),
            ("uart: единиц вывода отброшено — ", self.shield.rejected()),
        ];
        for (what, n) in counts {
            if n != 0 {
                let mut d = [0u8; 20];
                write_parts(self.log, &[what, decimal(u64::from(n), &mut d)]);
            }
        }
        exit(code)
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
    let (Some(log), Some(ctl)) = (info.find(obj::LOG), info.find(obj::CHANNEL)) else {
        exit(91)
    };
    let (log, ctl) = (u64::from(log), u64::from(ctl));
    // Конфигурация: адрес памяти (у UART не используется) и три capabilities.
    let mut cfg = [0u8; 8];
    let mut caps = [0u32; channel::CAPS_MAX];
    let r = syscall8(
        sys::CHANNEL_READ,
        [
            ctl,
            cfg.as_mut_ptr() as u64,
            8,
            caps.as_mut_ptr() as u64,
            caps.len() as u64,
            channel::WAIT,
            0,
            0,
        ],
    );
    if !ok(r) || r[2] != 3 {
        exit(92);
    }
    let mut d = Dev {
        wire: Wire {
            mmio: u64::from(caps[0]),
            pace_ns: pace_ns(),
        },
        irq: u64::from(caps[1]),
        tty: u64::from(caps[2]),
        log,
        // Размера терминал за портом не сообщает: и щит, и `tty` считают по умолчанию.
        shield: Shield::new(true, 0),
        rx: UartInput::new(),
        dropped: 0,
        errors: 0,
        overruns: 0,
        told: 0,
    };
    MMIO.store(d.wire.mmio, Ordering::Relaxed);
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    if port == 0 {
        exit(93);
    }
    if !ok(syscall(sys::PORT_BIND, [port, d.irq, KEY_IRQ, 0])) {
        write(log, "uart: прерывание не привязано");
        exit(94);
    }
    // Источники, включённые прошивкой (передача и прочие), — выключить: обработчик снимает
    // только приём.
    w32(d.wire.mmio, ICR, ALL_IRQS);
    w32(d.wire.mmio, IMSC, RX_IRQS);
    syscall(sys::PORT_BIND, [port, d.tty, KEY_TTY, 0]);
    syscall(sys::PORT_BIND, [port, ctl, KEY_CTL, 0]);
    // Первым драйвер называет себя: ANSI-терминал за портом, BREAK бывает, порт делится с ядром.
    Dev::tell(d.tty, FromDriver::Info(Info {
        kind: device::UART,
        flags: device::ANSI | device::HAS_BREAK | device::GUARDED,
        cols: 0,
        rows: 0,
        chunk: CHUNK,
    }));
    d.shield.start(&mut d.wire);
    write(log, "uart: консоль PL011 готова");
    ch_write(ctl, b"ready");
    let mut buf = [0u8; channel::DATA_MAX];
    let mut caps = [0u32; channel::CAPS_MAX];
    // В канале `tty` могут быть сообщения: читать по одному, между ними — только забирать пакеты.
    let mut more = true;
    // Начальное чтение подбирает ввод, накопившийся до привязки IRQ.
    let mut rx_more = true;
    loop {
        let [st, key, _, _] = syscall(sys::PORT_WAIT, [port, u64::from(more || rx_more), 0, 0]);
        let irq = st == 0 && key == KEY_IRQ;
        if st == 0 {
            match key {
                KEY_IRQ => {
                    // Сначала снять прерывание, потом читать FIFO: байт, пришедший после
                    // последнего чтения, поднимет тайм-аут приёма снова, а не застрянет до
                    // следующего нажатия.
                    w32(d.wire.mmio, ICR, RX_IRQS);
                    rx_more = true;
                }
                // Сообщения, место в очереди к `tty` или закрытие — покажет чтение.
                KEY_TTY => more = true,
                KEY_CTL => {
                    // Команд от супервизора у UART нет: прочитать и отбросить.
                    let r = syscall8(
                        sys::CHANNEL_READ,
                        [ctl, buf.as_mut_ptr() as u64, buf.len() as u64, caps.as_mut_ptr() as u64, caps.len() as u64, 0, 0, 0],
                    );
                    if r[0] == 0 {
                        for &h in &caps[..(r[2] as usize).min(caps.len())] {
                            call1(sys::HANDLE_CLOSE, u64::from(h));
                        }
                    }
                }
                _ => {}
            }
        }
        if rx_more {
            rx_more = d.receive();
        }
        // Программная проверка остатка не подтверждает чужое прерывание.
        if irq && !ok(call1(sys::IRQ_ACK, d.irq)) {
            d.leave("uart: контроллер не подтвердил завершение прерывания", 95);
        }
        if more {
            let r = syscall8(
                sys::CHANNEL_READ,
                [d.tty, buf.as_mut_ptr() as u64, buf.len() as u64, caps.as_mut_ptr() as u64, caps.len() as u64, 0, 0, 0],
            );
            if r[0] == 0 {
                let (len, n) = ((r[1] as usize).min(buf.len()), (r[2] as usize).min(caps.len()));
                // Capabilities в протоколе нет: закрыть (и это нарушение).
                for &h in &caps[..n] {
                    call1(sys::HANDLE_CLOSE, u64::from(h));
                }
                match device::parse_to_driver(&buf[..len], n) {
                    Ok(ToDriver::Output(data)) => d.output(data),
                    // Всё прежнее уже отдано порту (запись в него — до конца): ответить.
                    Ok(ToDriver::Barrier) => d.rx.barrier(),
                    Err(_) => d.leave("uart: tty нарушил протокол — драйвер завершается", 95),
                }
            } else {
                more = false;
                if r[0] as i64 == Error::PeerClosed.status() {
                    d.leave("uart: tty закрыл канал — драйвер завершается", 0);
                }
            }
        }
        d.flush();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // DMA у UART нет: «сброс» устройства — маска прерываний; после неё — код 95.
    let mmio = MMIO.load(Ordering::Relaxed);
    if mmio == 0 {
        exit(101)
    }
    w32(mmio, IMSC, 0);
    exit(95)
}
