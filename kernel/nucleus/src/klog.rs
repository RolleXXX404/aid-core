// SPDX-License-Identifier: Apache-2.0
//! Журнал ядра для EL0 (`klog`, ADR 060, концепт 7.4): кольцо записей в запасе ядра и
//! `LOG_READ`.
//!
//! Пишет путь консоли (`console::write_fmt*`): строка собирается в буфер строки и готовой
//! уходит в кольцо — раньше, чем в журнал в ОЗУ, UART и на экран; хвост без перевода строки
//! выводится сразу, а в кольцо попадает с концом строки. Строка длиннее `TEXT_MAX` — несколько
//! записей с `CONT`. Вывод драйвера консоли (`CONSOLE_WRITE`) в кольцо не идёт; текст программ
//! (`DEBUG_WRITE`) приходит уже экранированным — поддельной строки читатель не получит.
//! Строки до запуска кольца (сводка загрузки, `@aid:mm` со сдвигом KASLR) в него не попадают.
//!
//! Блокировка кольца — лист (`rank::KLOG`): печать бывает под любой блокировкой, а под этой —
//! ни печати, ни `write_user`. Буфер строки берётся только `try_lock` (печать без блокировки
//! консоли, вложенная печать) — занят: строка идёт мимо кольца. После `console::freeze`
//! (конец работы, паника) кольцо не пишется: читать его уже некому.
#![forbid(unsafe_code)]

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use aid_abi::Error;
use aid_abi::log::{CONT, LEVEL_MACHINE, LEVEL_TEXT, TEXT_MAX};
use aid_diag::log::{Meta, Ring};

use crate::console::Console;
use crate::lock::{Busy, SpinLock, rank};
use crate::{frames, kprintln, percore, timer, user};

/// Кольцо и его массивы (вечные блоки запаса ядра).
struct Klog {
    ring: Ring,
    data: &'static mut [u8],
    offs: &'static mut [u32],
}

static KLOG: SpinLock<Option<Klog>> = SpinLock::ranked(rank::KLOG, None);
/// Кольцо запущено: путь консоли пишет в него.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Источник строки: ядро или процесс (`DEBUG_WRITE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pid: u32,
    generation: u32,
}

impl Source {
    pub const KERNEL: Source = Source {
        pid: aid_abi::log::KERNEL,
        generation: 0,
    };

    pub fn process(id: crate::process::Ident) -> Source {
        Source {
            pid: id.pid,
            generation: id.generation(),
        }
    }
}

/// Строка, которую собирает путь консоли.
struct Line {
    buf: [u8; TEXT_MAX],
    len: usize,
    /// Байт строки, уже выведенных в консоль (хвост без перевода строки).
    shown: usize,
    source: Source,
    core: u16,
    time_ns: u64,
    /// Строка продолжает запись с `CONT`; `machine` — уровень её начала.
    cont: bool,
    machine: bool,
}

impl Line {
    const fn new() -> Line {
        Line {
            buf: [0; TEXT_MAX],
            len: 0,
            shown: 0,
            source: Source::KERNEL,
            core: u16::MAX,
            time_ns: 0,
            cont: false,
            machine: false,
        }
    }
}

/// Буфер строки — один: строки собираются под блокировкой консоли. Только `try_lock`.
static LINE: SpinLock<Line> = SpinLock::new(Line::new());

/// Запустить кольцо на `bytes` байт (после `frames::init`).
pub fn init(bytes: usize) {
    let slots = Ring::slots_for(bytes);
    let (Some(data), Some(offs)) = (frames::leak_bytes(bytes), frames::leak_u32(slots)) else {
        kprintln!("Журнал ядра: нет памяти под кольцо {} КиБ — LOG_READ недоступен", bytes >> 10);
        return;
    };
    let mut ring = Ring::new();
    if !ring.start(data, offs) {
        kprintln!("Журнал ядра: размер {bytes} не годится для кольца");
        return;
    }
    *KLOG.lock() = Some(Klog { ring, data, offs });
    ACTIVE.store(true, Ordering::Release);
    kprintln!("Журнал ядра: кольцо {} КиБ (LOG_READ), записей не больше {slots}", bytes >> 10);
    kprintln!("@aid:klog bytes={bytes} slots={slots}");
}

/// Записано всего и вытеснено (раздел SYS снимка); на аварийном пути кольцо не ждётся.
pub fn stats(crash: bool) -> Result<(u64, u64), Busy> {
    KLOG.peek(crash, |k| k.as_ref().map_or((0, 0), |k| (k.ring.next(), k.ring.oldest())))
}

/// Строка консоли от `source`: в кольцо и в консоль. Звать под блокировкой консоли.
pub fn tee(source: Source, args: fmt::Arguments<'_>) {
    let line = if ACTIVE.load(Ordering::Acquire) && !crate::console::frozen() {
        LINE.try_lock()
    } else {
        None
    };
    match line {
        Some(mut line) => {
            let mut t = Tee {
                line: &mut line,
                source,
            };
            let _ = t.write_fmt(args);
            t.show();
        }
        None => {
            let _ = Console.write_fmt(args);
        }
    }
}

struct Tee<'a> {
    line: &'a mut Line,
    source: Source,
}

impl Tee<'_> {
    /// Строка — этого источника и ЦП-ядра: чужая незаконченная уходит в кольцо (`CONT`), её
    /// продолжение будет новой записью.
    fn claim(&mut self) {
        let core = percore::current_index().map_or(u16::MAX, |i| i as u16);
        let l = &mut *self.line;
        if l.len > 0 && (l.source != self.source || l.core != core) {
            commit(l, CONT, false);
            l.cont = false;
        }
        if l.len == 0 && !l.cont {
            l.source = self.source;
            l.core = core;
            l.time_ns = timer::now_ns();
        }
    }

    /// Хвост без перевода строки — в консоль сразу.
    fn show(&mut self) {
        let l = &mut *self.line;
        if l.shown < l.len {
            out(&l.buf[l.shown..l.len]);
            l.shown = l.len;
        }
    }
}

/// Байты строки — в консоль (буфер собран из `&str` и режется по границам знаков).
fn out(b: &[u8]) {
    for chunk in b.utf8_chunks() {
        let _ = Console.write_str(chunk.valid());
    }
}

/// Записать собранное в кольцо (первым), затем — невыведенное в консоль; `newline` — строка
/// кончилась.
fn commit(l: &mut Line, flags: u8, newline: bool) {
    if !l.cont {
        l.machine = l.buf[..l.len].starts_with(b"@aid:");
    }
    let meta = Meta {
        time_ns: l.time_ns,
        pid: l.source.pid,
        generation: l.source.generation,
        core: l.core,
        level: if l.machine { LEVEL_MACHINE } else { LEVEL_TEXT },
        flags,
    };
    if let Some(k) = KLOG.lock().as_mut() {
        let Klog { ring, data, offs } = k;
        ring.push(data, offs, &meta, &l.buf[..l.len]);
    }
    if l.shown < l.len {
        out(&l.buf[l.shown..l.len]);
    }
    if newline {
        let _ = Console.write_str("\n");
    }
    l.len = 0;
    l.shown = 0;
    l.cont = flags & CONT != 0;
}

impl Write for Tee<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut rest = s;
        while !rest.is_empty() {
            self.claim();
            let (mut part, newline) = match rest.find('\n') {
                Some(i) => (&rest[..i], true),
                None => (rest, false),
            };
            rest = if newline { &rest[part.len() + 1..] } else { "" };
            loop {
                let l = &mut *self.line;
                let room = TEXT_MAX - l.len;
                if part.len() <= room {
                    l.buf[l.len..l.len + part.len()].copy_from_slice(part.as_bytes());
                    l.len += part.len();
                    break;
                }
                // Не влезает: до границы знака — в эту запись (`CONT`), остальное — в следующую.
                let mut cut = room;
                while !part.is_char_boundary(cut) {
                    cut -= 1;
                }
                l.buf[l.len..l.len + cut].copy_from_slice(&part.as_bytes()[..cut]);
                l.len += cut;
                commit(l, CONT, false);
                part = &part[cut..];
                self.claim();
            }
            if newline {
                commit(self.line, 0, true);
            }
        }
        Ok(())
    }
}

/// Байт, которые `LOG_READ` копирует под блокировкой кольца за раз.
const CHUNK: usize = 256;

/// `LOG_READ` (право READ у `Log` проверено вызывающим): записи с номера `cursor` в буфер
/// `ptr`, `len` процесса `pid`. Ответ — следующий курсор, байт, потеряно записей; длина 0 —
/// справка: самая старая запись, следующая, потеряно с курсора.
pub fn read(pid: u32, cursor: u64, ptr: u64, len: u64) -> Result<[u64; 4], Error> {
    let (oldest, next) = KLOG
        .lock()
        .as_ref()
        .map(|k| (k.ring.oldest(), k.ring.next()))
        .ok_or(Error::NotSupported)?;
    if cursor > next {
        return Err(Error::InvalidArgs);
    }
    if len == 0 {
        return Ok([oldest, next, oldest.saturating_sub(cursor), 0]);
    }
    let (mut seq, mut written, mut lost) = (cursor, 0u64, 0u64);
    let mut chunk = [0u8; CHUNK];
    // Не дальше конца на момент вызова: писатели не держат читателя бесконечно.
    while seq < next {
        let total = {
            let g = KLOG.lock();
            let Some(k) = g.as_ref() else {
                break;
            };
            if seq < k.ring.oldest() {
                lost += k.ring.oldest() - seq;
                seq = k.ring.oldest();
                continue;
            }
            k.ring.len_of(k.data, k.offs, seq)
        };
        let Some(total) = total else {
            lost += 1;
            seq += 1;
            continue;
        };
        if written + total as u64 > len {
            if written == 0 {
                return Err(Error::BufferTooSmall);
            }
            break;
        }
        let mut from = 0;
        while from < total {
            let n = KLOG
                .lock()
                .as_ref()
                .and_then(|k| k.ring.copy(k.data, k.offs, seq, from, &mut chunk));
            let Some(n) = n else {
                // Вытеснена посреди копии: не засчитана, байты за `written` читатель не смотрит.
                break;
            };
            let va = ptr
                .checked_add(written + from as u64)
                .ok_or(Error::OutOfRange)?;
            user::write_user(pid, va, &chunk[..n])?;
            from += n;
        }
        if from < total {
            lost += 1;
        } else {
            written += total as u64;
        }
        seq += 1;
    }
    Ok([seq, written, lost, 0])
}
