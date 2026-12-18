// SPDX-License-Identifier: Apache-2.0
//! Э5, ADR 069. Экранный драйвер EL0. Первый канал — от kbd, второй —
//! устройство tty. Обоим достаточно Device, передачи прав в сообщениях нет.
//! Отдельные экраны оболочки и журнала используют одну capability вывода.
#![no_std]
#![no_main]

use aid_abi::term::device::{self, FromDriver, ToDriver};
use aid_abi::{Error, channel, framebuffer as fb, log, obj, port, sys};
use aid_sys::{call1, exit, failed_with, new_handle, ok, start_info, syscall, syscall8};
use aid_term::screen::{BACKGROUND, CELLS, Cell, Display, Grid, Switch};
use core::cell::UnsafeCell;

struct Pages(UnsafeCell<[[Cell; CELLS]; 2]>);
// SAFETY: один поток. Обе страницы заимствуются только один раз в _start.
unsafe impl Sync for Pages {}
static PAGES: Pages = Pages(UnsafeCell::new([[Cell::EMPTY; CELLS]; 2]));

struct Frame(u64);
impl Frame {
    fn draw(&self, nr: u64, x: usize, y: usize, w: usize, h: usize, src: u64) -> bool {
        ok(syscall8(
            nr,
            [self.0, x as u64, y as u64, w as u64, h as u64, src, 0, 0],
        ))
    }

    fn clear(&mut self, w: usize, h: usize) {
        // Шаг кадра прошивки в EL0 неизвестен. Чистим только видимые
        // пиксели, в том числе поля вокруг целого числа знакомест.
        let step = fb::FILL_MAX / w;
        if step == 0 {
            exit(92);
        }
        for y in (0..h).step_by(step) {
            if !self.fill(0, y, w, (h - y).min(step), BACKGROUND) {
                exit(92);
            }
        }
    }
}

impl Display for Frame {
    fn present(&mut self, x: usize, y: usize, w: usize, h: usize, pixels: &[u32]) -> bool {
        w.checked_mul(h) == Some(pixels.len())
            && self.draw(sys::FB_PRESENT, x, y, w, h, pixels.as_ptr() as u64)
    }
    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) -> bool {
        self.draw(sys::FB_FILL, x, y, w, h, u64::from(color))
    }
}

/// Пусто — ждать пакет. Сообщение с правами не доставляется в буфер
/// без места для них, закрытие канала при выходе вернёт эти ссылки.
fn read(h: u64, b: &mut [u8]) -> Option<&[u8]> {
    let r = syscall8(
        sys::CHANNEL_READ,
        [h, b.as_mut_ptr() as u64, b.len() as u64, 0, 0, 0, 0, 0],
    );
    if ok(r) {
        Some(&b[..r[1] as usize])
    } else if failed_with(r, Error::WouldBlock) {
        None
    } else if failed_with(r, Error::PeerClosed) {
        exit(0)
    } else {
        exit(95)
    }
}

fn send(tty: u64, msg: FromDriver<'_>) -> bool {
    let mut b = [0; 32];
    let Some(n) = msg.encode(&mut b) else {
        exit(95)
    };
    let r = syscall8(
        sys::CHANNEL_WRITE,
        [tty, b.as_ptr() as u64, n as u64, 0, 0, 0, 0, 0],
    );
    if ok(r) {
        true
    } else if failed_with(r, Error::WouldBlock) {
        false
    } else if failed_with(r, Error::PeerClosed) {
        exit(0)
    } else {
        exit(95)
    }
}

const LOG_PERIOD: u64 = 250_000_000;
const BATCH: usize = 8;
struct Journal {
    log: u64,
    seq: Option<u64>,
    unavailable: bool,
}

impl Journal {
    /// Берём хвост, в том числе строки перед открытием страницы. Писатель
    /// не может задержать ввод: за проход ограничены байты и число чтений.
    fn update(&mut self, g: &mut Grid<'_>, buf: &mut [u8]) -> bool {
        if self.unavailable {
            return false;
        }
        if self.seq.is_none() {
            let [st, first, end, _] = syscall(sys::LOG_READ, [self.log, 0, 0, 0]);
            if st != 0 {
                self.unavailable = true;
                g.log(log::LEVEL_TEXT, "Журнал ядра недоступен".as_bytes(), false);
                return false;
            }
            self.seq = Some(end.saturating_sub(256).max(first));
        }
        for _ in 0..4 {
            let seq = self.seq.unwrap_or(0);
            let [st, next, n, lost] = syscall(
                sys::LOG_READ,
                [self.log, seq, buf.as_mut_ptr() as u64, buf.len() as u64],
            );
            if st != 0 {
                exit(94);
            }
            self.seq = Some(next);
            if lost != 0 {
                g.log(log::LEVEL_TEXT, "[пропуск записей]".as_bytes(), false);
            }
            if n == 0 {
                return false;
            }
            for item in aid_diag::log::records(&buf[..n as usize]) {
                let Ok(record) = item else { exit(94) };
                g.log(
                    record.meta.level,
                    record.text,
                    record.meta.flags & log::CONT != 0,
                );
            }
        }
        true
    }
}

struct Endpoints {
    kbd: u64,
    tty: u64,
    port: u64,
}

impl Endpoints {
    fn run<'a>(&self, mut frame: Frame, log: u64, mut shell: Grid<'a>, mut journal: Grid<'a>) -> ! {
        let mut switch = Switch::default();
        let mut reader = Journal {
            log,
            seq: None,
            unavailable: false,
        };
        let mut buf = [0; channel::DATA_MAX];
        let mut pending = Some(FromDriver::Info(shell.info()));
        let mut barrier = false;
        loop {
            let mut more = false;
            let old = switch.journal;
            // Не читаем следующую клавишу поверх неотданной. WRITABLE
            // снимает обратное давление даже без следующего нажатия.
            for i in 0..BATCH {
                if let Some(msg) = pending {
                    if !send(self.tty, msg) {
                        break;
                    }
                    pending = None;
                }
                let Some(b) = read(self.kbd, &mut buf) else {
                    break;
                };
                match device::parse_from_driver(b, 0) {
                    Ok(FromDriver::Keys(k)) => {
                        if switch.forward(k) {
                            pending = Some(FromDriver::Keys(k));
                        }
                    }
                    Ok(FromDriver::Break) => {
                        switch = Switch::default();
                        pending = Some(FromDriver::Break);
                    }
                    _ => exit(95),
                }
                more |= i + 1 == BATCH;
            }
            // Даже при полном канале ввода продолжаем освобождать вывод.
            // За барьер не идём, пока не передано подтверждение.
            if !barrier {
                for i in 0..BATCH {
                    let Some(b) = read(self.tty, &mut buf) else {
                        break;
                    };
                    match device::parse_to_driver(b, 0) {
                        Ok(ToDriver::Output(bytes)) if shell.output(bytes) == 0 => {}
                        Ok(ToDriver::Barrier) => {
                            barrier = true;
                            break;
                        }
                        _ => exit(95),
                    }
                    more |= i + 1 == BATCH;
                }
            }
            let active = if switch.journal {
                more |= reader.update(&mut journal, &mut buf);
                &mut journal
            } else {
                &mut shell
            };
            if old != switch.journal {
                active.invalidate();
            }
            active.status(&switch);
            if !active.flush(&mut frame) {
                exit(92);
            }
            if barrier && send(self.tty, FromDriver::Barrier) {
                barrier = false;
                more = true;
            }
            let timeout = if more {
                1
            } else if switch.journal && !reader.unavailable {
                LOG_PERIOD
            } else {
                0
            };
            let r = syscall(sys::PORT_WAIT, [self.port, timeout, 0, 0]);
            if ok(r) {
                if port::signals(r[2]) & port::PEER_CLOSED != 0 {
                    exit(0);
                }
            } else if !failed_with(r, Error::TimedOut) {
                exit(93);
            }
        }
    }
}

/// # Safety
/// x0 — адрес стартового сообщения из ядра в стеке единственного потока.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: ядро передаёт адрес и размер по соглашению о запуске.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let mut ends = info.caps[..info.count]
        .iter()
        .filter(|c| c.kind == obj::CHANNEL)
        .map(|c| u64::from(c.handle));
    let (Some(kbd), Some(tty), None, Some(fb), Some(log)) = (
        ends.next(),
        ends.next(),
        ends.next(),
        info.find(obj::FRAMEBUFFER),
        info.find(obj::LOG),
    ) else {
        exit(91)
    };
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    for h in [kbd, tty] {
        if !ok(syscall(sys::PORT_BIND, [port, h, h, 0])) {
            exit(93);
        }
    }
    let mut frame = Frame(u64::from(fb));
    let [0, w, h, fb::XRGB8888] = call1(sys::FB_INFO, frame.0) else {
        exit(92)
    };
    // SAFETY: обе страницы принадлежат этому потоку до его выхода,
    // других обращений к PAGES и других потоков нет.
    let [a, b] = unsafe { &mut *PAGES.0.get() };
    let (Some(shell), Some(journal)) = (
        Grid::new(w as u32, h as u32, a, true),
        Grid::new(w as u32, h as u32, b, false),
    ) else {
        exit(92)
    };
    frame.clear(w as usize, h as usize);
    Endpoints { kbd, tty, port }.run(frame, u64::from(log), shell, journal)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(101)
}
