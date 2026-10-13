//! Ранняя консоль: PL011 из `/chosen/stdout-path` (раздел 5.4, этап S7).
//!
//! До включения MMU печатает одно ЦП-ядро и блокировки нет: атомарные RMW над
//! памятью Device на реальном железе не гарантированы. После MMU включается
//! спинлок с маской IRQ; ожидание ограничено, чтобы паника на ЦП-ядре, которое
//! держит блокировку, не подвесила остальные.

use core::fmt::{self, Write};
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::arch;

const UARTDR: usize = 0x000;
const UARTFR: usize = 0x018;
const FR_TXFF: u32 = 1 << 5;
/// Сколько раз ждать места в FIFO, прежде чем выбросить символ (не виснуть в панике).
const SPIN_LIMIT: u32 = 1_000_000;

static PL011_BASE: AtomicUsize = AtomicUsize::new(0);
static LOCK: AtomicBool = AtomicBool::new(false);
static LOCK_ENABLED: AtomicBool = AtomicBool::new(false);
/// Сколько раз ждать блокировку, прежде чем печатать без неё.
const LOCK_SPINS: u32 = 10_000_000;

/// Подключить PL011. Скорость уже настроила прошивка (как earlycon в Linux),
/// поэтому делитель и формат кадра не трогаем.
pub fn init_pl011(base: usize) {
    PL011_BASE.store(base, Ordering::Relaxed);
}

fn putc(base: usize, byte: u8) {
    // SAFETY: base — MMIO-окно PL011 из DT; MMU выключен, доступ идёт как Device-nGnRnE.
    unsafe {
        let mut spins = 0;
        while read_volatile((base + UARTFR) as *const u32) & FR_TXFF != 0 {
            spins += 1;
            if spins == SPIN_LIMIT {
                return;
            }
            core::hint::spin_loop();
        }
        write_volatile((base + UARTDR) as *mut u32, u32::from(byte));
    }
}

/// Включить блокировку консоли (память уже Normal — RMW-атомики разрешены).
pub fn enable_lock() {
    LOCK_ENABLED.store(true, Ordering::Release);
}

/// Напечатать одним куском под блокировкой (если она включена).
pub fn write_fmt(args: fmt::Arguments<'_>) {
    if !LOCK_ENABLED.load(Ordering::Acquire) {
        let _ = Console.write_fmt(args);
        return;
    }
    let saved = arch::irq_save();
    let mut spins = 0;
    let mut locked = true;
    while LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        spins += 1;
        if spins == LOCK_SPINS {
            locked = false;
            break;
        }
        core::hint::spin_loop();
    }
    let _ = Console.write_fmt(args);
    if locked {
        LOCK.store(false, Ordering::Release);
    }
    arch::irq_restore(saved);
}

/// Вывод в консоль; без UART — молча в никуда.
pub struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let base = PL011_BASE.load(Ordering::Relaxed);
        if base == 0 {
            return Ok(());
        }
        for b in s.bytes() {
            if b == b'\n' {
                putc(base, b'\r');
            }
            putc(base, b);
        }
        Ok(())
    }
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {
        $crate::console::write_fmt(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kprintln {
    () => {
        $crate::console::write_fmt(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::console::write_fmt(format_args!("{}\n", format_args!($($arg)*)))
    };
}

/// Значение в кавычках с экранированием — для машинных строк `@aid:`.
pub struct Quoted<T>(pub T);

impl<T: fmt::Display> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        write!(Escaper(f), "{}", self.0)?;
        f.write_char('"')
    }
}

struct Escaper<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl Write for Escaper<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            match c {
                '"' => self.0.write_str("\\\"")?,
                '\\' => self.0.write_str("\\\\")?,
                '\n' => self.0.write_str("\\n")?,
                '\r' => {}
                c => self.0.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// Размер в двоичных единицах: «512 МиБ», «1,5 ГиБ».
pub struct Size(pub u64);

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const UNITS: [(u64, &str); 4] = [
            (1 << 40, "ТиБ"),
            (1 << 30, "ГиБ"),
            (1 << 20, "МиБ"),
            (1 << 10, "КиБ"),
        ];
        for (unit, name) in UNITS {
            if self.0 >= unit {
                let whole = self.0 / unit;
                let tenth = (self.0 % unit) * 10 / unit;
                return if tenth == 0 {
                    write!(f, "{whole} {name}")
                } else {
                    write!(f, "{whole},{tenth} {name}")
                };
            }
        }
        write!(f, "{} Б", self.0)
    }
}

/// Частота: «62,5 МГц», «1 ГГц».
pub struct Hz(pub u64);

impl fmt::Display for Hz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const UNITS: [(u64, &str); 3] =
            [(1_000_000_000, "ГГц"), (1_000_000, "МГц"), (1_000, "кГц")];
        for (unit, name) in UNITS {
            if self.0 >= unit {
                let whole = self.0 / unit;
                let tenth = (self.0 % unit) * 10 / unit;
                return if tenth == 0 {
                    write!(f, "{whole} {name}")
                } else {
                    write!(f, "{whole},{tenth} {name}")
                };
            }
        }
        write!(f, "{} Гц", self.0)
    }
}
