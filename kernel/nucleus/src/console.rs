// SPDX-License-Identifier: Apache-2.0
//! Ранняя консоль: PL011 из `/chosen/stdout-path` (раздел 5.4, этап S7) и, если загрузчик
//! дал буфер (`aid.log=esp`, `aid_bootinfo::memlog`), копия вывода в ОЗУ — её сохранит в
//! файл `aid-boot` при следующем запуске.
//!
//! До включения MMU печатает одно ЦП-ядро и блокировки нет: атомарные RMW над
//! памятью Device на реальном железе не гарантированы. После MMU включается
//! спинлок с маской IRQ; ожидание ограничено, чтобы паника на ЦП-ядре, которое
//! держит блокировку, не подвесила остальные.

use core::fmt::{self, Write};
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use aid_bootinfo::memlog;
use aid_hwgraph::Mpidr;

use crate::arch;

pub mod frame;
mod tx;

const UARTDR: usize = 0x000;
const UARTFR: usize = 0x018;
const FR_TXFF: u32 = 1 << 5;
/// Сколько ждать места в FIFO, прежде чем выбросить символ: 2 мс (при 115200 бод символ
/// уходит за 87 мкс), но не меньше `SPIN_MIN` опросов — на случай нулевого CNTFRQ — и не
/// больше `SPIN_MAX` — на случай стоящего счётчика.
const SPIN_DIV: u64 = 500;
const SPIN_MIN: u32 = 1000;
const SPIN_MAX: u32 = 1_000_000;
/// Выброшенных символов подряд, после которых порт считается мёртвым (выключен, без
/// тактирования, держит CTS): вывод в него прекращается, журнал в ОЗУ остаётся. Иначе каждый
/// символ стоил бы срок ожидания под маской прерываний — ядро ползло бы, а сроки (самопроверки,
/// блокировки) срабатывали ложно.
const DEAD_AFTER: u32 = 8;
static STALLS: AtomicU32 = AtomicU32::new(0);

static PL011_BASE: AtomicUsize = AtomicUsize::new(0);
/// Кадровый буфер (ADR 046): до MMU — физический адрес, после — окно ядра; 0 — нет. Поля
/// меняет только печатающий (под блокировкой консоли, до неё — одно ЦП-ядро): load/store.
static FB_BASE: AtomicUsize = AtomicUsize::new(0);
static FB_STRIDE: AtomicU32 = AtomicU32::new(0);
/// Видимая область кадра, пикселей (для картинок поверх текста — `fb_show_qr`).
static FB_WIDTH: AtomicU32 = AtomicU32::new(0);
static FB_HEIGHT: AtomicU32 = AtomicU32::new(0);
static FB_COLS: AtomicU32 = AtomicU32::new(0);
static FB_ROWS: AtomicU32 = AtomicU32::new(0);
/// Состояние экрана (`aid_fbcon::Term::to_bits`): позиция и разбор последовательностей.
static FB_TERM: AtomicU64 = AtomicU64::new(0);
/// Цвет знака: серо-белый — одинаков в RGBX и BGRX.
const FB_INK: u32 = 0x00d0_d0d0;
/// Буфер журнала (заголовок `memlog`): до MMU — физический адрес, после — окно ядра; 0 — нет.
static MEMLOG: AtomicUsize = AtomicUsize::new(0);
/// Места под данные буфера — проверенное при подключении (заголовок в памяти не перечитывается).
static MEMLOG_CAP: AtomicUsize = AtomicUsize::new(0);
static LOCK: AtomicBool = AtomicBool::new(false);
static LOCK_ENABLED: AtomicBool = AtomicBool::new(false);
/// Консоль отдана ЦП-ядру, завершающему работу (MPIDR + 1; 0 — всем): последний экран и конец
/// журнала — его отчёт, другие ЦП-ядра его не затирают (`freeze`).
static OWNER: AtomicU64 = AtomicU64::new(0);
/// Сколько раз ждать блокировку, прежде чем печатать без неё.
const LOCK_SPINS: u32 = 10_000_000;
/// Драйвер консоли оставил в UART незаконченную строку (`el0_write`, ADR 054): строка ядра
/// начнётся с перевода строки. Меняется под блокировкой консоли.
static EL0_MID_LINE: AtomicBool = AtomicBool::new(false);
/// Защита строк журнала от вывода драйвера консоли (`aid_fbcon::Guard::to_bits`, Н1 в ADR 059):
/// где его строка для разбора журнала. Меняется под блокировкой консоли.
static GUARD: AtomicU32 = AtomicU32::new(0);
/// Печатей ядра в порт (`start_kernel_line`) и их счёт к прошлому куску драйвера консоли
/// (`el0_write`): x2 `CONSOLE_WRITE` (Э3, ADR 062). Меняются под блокировкой консоли, без RMW —
/// печать бывает и до MMU.
static KLINES: AtomicU32 = AtomicU32::new(0);
static KLINES_MARK: AtomicU32 = AtomicU32::new(0);

/// Подключить PL011. Скорость уже настроила прошивка (как earlycon в Linux),
/// поэтому делитель и формат кадра не трогаем.
pub fn init_pl011(base: usize) {
    PL011_BASE.store(base, Ordering::Relaxed);
}

/// Подключить кадровый буфер GOP: до MMU — по физическому адресу (`fb.base`).
pub fn init_fb(fb: &aid_bootinfo::Framebuffer) {
    let Some(screen) = aid_fbcon::Screen::new(fb.width, fb.height) else {
        return;
    };
    let base = fb.base as usize;
    let stride = fb.stride as usize;
    FB_STRIDE.store(fb.stride, Ordering::Relaxed);
    frame::RED_FIRST.store(fb.format == aid_bootinfo::FB_RGBX, Ordering::Relaxed);
    FB_WIDTH.store(fb.width, Ordering::Relaxed);
    FB_HEIGHT.store(fb.height, Ordering::Relaxed);
    FB_COLS.store(screen.cols, Ordering::Relaxed);
    FB_ROWS.store(screen.rows, Ordering::Relaxed);
    let at = aid_fbcon::start(screen, &mut |x, y, on| fb_put(base, stride, x, y, on));
    FB_TERM.store(aid_fbcon::Term::at(at).to_bits(), Ordering::Relaxed);
    FB_BASE.store(base, Ordering::Relaxed);
}

/// После MMU: кадровый буфер — по адресу в окне ядра (0 — не отобразился: выключить).
pub fn move_fb(va: usize) {
    if FB_BASE.load(Ordering::Relaxed) != 0 {
        FB_BASE.store(va, Ordering::Relaxed);
    }
}

/// Режим службы (В6, ADR 059): экран не показывает машинные строки `@aid:` — они для aidctl и
/// разбора журнала, в порт, журнал в ОЗУ и QR идут как прежде. Ответ — экран есть.
pub fn quiet_screen() -> bool {
    let mut on = false;
    locked(|| {
        if FB_BASE.load(Ordering::Relaxed) != 0 {
            let mut term = aid_fbcon::Term::from_bits(FB_TERM.load(Ordering::Relaxed));
            term.quiet = true;
            FB_TERM.store(term.to_bits(), Ordering::Relaxed);
            on = true;
        }
    });
    on
}

/// Размер экрана в пикселях, если консоль на кадровом буфере есть.
pub fn fb_pixels() -> Option<(u32, u32)> {
    (FB_BASE.load(Ordering::Relaxed) != 0)
        .then(|| (FB_WIDTH.load(Ordering::Relaxed), FB_HEIGHT.load(Ordering::Relaxed)))
}

/// Размер экрана в знаках, если консоль на кадровом буфере есть.
pub fn fb_screen() -> Option<(u32, u32)> {
    (FB_BASE.load(Ordering::Relaxed) != 0)
        .then(|| (FB_COLS.load(Ordering::Relaxed), FB_ROWS.load(Ordering::Relaxed)))
}

/// Текст на экран: ядра или программы (`program`: `@` в первом столбце — `\@`).
fn fb_write(base: usize, s: &str, program: bool) {
    let stride = FB_STRIDE.load(Ordering::Relaxed) as usize;
    let screen = aid_fbcon::Screen {
        cols: FB_COLS.load(Ordering::Relaxed),
        rows: FB_ROWS.load(Ordering::Relaxed),
    };
    if !frame::kernel_text(base, stride, screen) {
        return;
    }
    let mut term = aid_fbcon::Term::from_bits(FB_TERM.load(Ordering::Relaxed));
    let put = &mut |x, y, on| fb_put(base, stride, x, y, on);
    if program {
        aid_fbcon::write_program(screen, &mut term, s, put);
    } else {
        aid_fbcon::write(screen, &mut term, s, put);
    }
    FB_TERM.store(term.to_bits(), Ordering::Relaxed);
    // После MMU буфер отображён с объединением записей (Normal-NC): дотолкать их до экрана.
    arch::store_barrier();
}

/// Страница QR поверх экрана (ADR 049): символ `qr` — тёмные модули на белом поле с тихой
/// зоной 4 модуля, квадратом в левом верхнем углу, модуль — целое число пикселей; справа —
/// строки `caption` (по одной на строку текста). Без кадрового буфера — ничего.
pub fn fb_show_qr(qr: &aid_qr::qr::Matrix, caption: &[&str]) {
    let base = FB_BASE.load(Ordering::Relaxed);
    let n = qr.size();
    if base == 0 || n == 0 {
        return;
    }
    let stride = FB_STRIDE.load(Ordering::Relaxed) as usize;
    let (w, h) = (
        FB_WIDTH.load(Ordering::Relaxed) as usize,
        FB_HEIGHT.load(Ordering::Relaxed) as usize,
    );
    let quiet = 4;
    let module = w.min(h) / (n + 2 * quiet);
    if module == 0 {
        return;
    }
    let side = module * (n + 2 * quiet);
    for y in 0..h {
        for x in 0..w {
            let white = if x < side && y < side {
                let (mx, my) = (x / module, y / module);
                let inside = (quiet..quiet + n).contains(&mx) && (quiet..quiet + n).contains(&my);
                !(inside && qr.get(mx - quiet, my - quiet))
            } else {
                false
            };
            fb_pixel(base, stride, x, y, if white { 0x00ff_ffff } else { 0 });
        }
    }
    let screen = aid_fbcon::Screen {
        cols: FB_COLS.load(Ordering::Relaxed),
        rows: FB_ROWS.load(Ordering::Relaxed),
    };
    let col = (side / aid_fbcon::W as usize + 1) as u32;
    if col < screen.cols {
        for (row, line) in caption.iter().enumerate().take(screen.rows as usize) {
            let mut at = aid_fbcon::Cursor { col, row: row as u32 };
            for ch in line.chars() {
                if at.col >= screen.cols {
                    break;
                }
                draw_glyph(base, stride, at, ch);
                at.col += 1;
            }
        }
    }
    arch::store_barrier();
}

/// Знак `ch` в клетке `at` (светлым по чёрному).
fn draw_glyph(base: usize, stride: usize, at: aid_fbcon::Cursor, ch: char) {
    let g = aid_fbcon::glyph(ch);
    for (dy, row) in g.iter().enumerate() {
        for dx in 0..aid_fbcon::W {
            let on = row & (0x80 >> dx) != 0;
            let x = at.col * aid_fbcon::W + dx;
            let y = at.row * aid_fbcon::H + dy as u32;
            fb_put(base, stride, x, y, on);
        }
    }
}

fn fb_pixel(base: usize, stride: usize, x: usize, y: usize, color: u32) {
    let px = base + (y * stride + x) * 4;
    // SAFETY: base — кадровый буфер из BootInfo (`Framebuffer::is_valid`: `height` строк по
    // `stride` пикселей помещаются в его размер); вызывающий держит x < width ≤ stride,
    // y < height.
    unsafe { write_volatile(px as *mut u32, color) };
}

/// Копия журнала из буфера (`aid.log=esp`) в `out`: длиннее — начало (четверть `out`), строка
/// пропуска и конец. Буфер мимо кэша — читается побайтно. Ответ — длина копии (0 — буфера нет).
pub fn memlog_copy(out: &mut [u8]) -> usize {
    let base = MEMLOG.load(Ordering::Relaxed);
    if base == 0 {
        return 0;
    }
    let len = (memlog_word(base, memlog::OFF_LEN) as usize).min(MEMLOG_CAP.load(Ordering::Relaxed));
    let read = |i: usize| {
        // SAFETY: i < len ≤ cap — внутри данных буфера журнала (`init_memlog` проверил `cap`).
        unsafe { read_volatile((base + memlog::HEADER + i) as *const u8) }
    };
    if len <= out.len() {
        for (i, b) in out[..len].iter_mut().enumerate() {
            *b = read(i);
        }
        return len;
    }
    const GAP: &[u8] = b"\n[aid.qr: middle of the log skipped]\n";
    let head = out.len() / 4;
    let tail = out.len() - head - GAP.len();
    for (i, b) in out[..head].iter_mut().enumerate() {
        *b = read(i);
    }
    out[head..head + GAP.len()].copy_from_slice(GAP);
    for (i, b) in out[head + GAP.len()..].iter_mut().enumerate() {
        *b = read(len - tail + i);
    }
    out.len()
}

fn fb_put(base: usize, stride: usize, x: u32, y: u32, on: bool) {
    let px = base + (y as usize * stride + x as usize) * 4;
    // SAFETY: base — кадровый буфер из BootInfo (`Framebuffer::is_valid`: `height` строк по
    // `stride` пикселей помещаются в его размер); `aid_fbcon` ставит пиксели только внутри
    // экрана: x < cols·8 ≤ width ≤ stride, y < rows·16 ≤ height.
    unsafe { write_volatile(px as *mut u32, if on { FB_INK } else { 0 }) };
}

/// Подключить буфер журнала по адресу `base` (0 — отключить). Заголовок положил загрузчик;
/// не похож на свой (`memlog::parse`) — буфер не берётся. `room` — байт данных за заголовком.
pub fn init_memlog(base: usize, room: u32) {
    if base == 0 {
        MEMLOG.store(0, Ordering::Relaxed);
        return;
    }
    let mut h = [0u8; memlog::HEADER];
    for (i, b) in h.iter_mut().enumerate() {
        // SAFETY: base — буфер журнала из BootInfo (до MMU — физический адрес, после — окно
        // ядра на весь буфер); заголовок — в его начале.
        *b = unsafe { read_volatile((base + i) as *const u8) };
    }
    let found = memlog::parse(&h, room);
    MEMLOG_CAP.store(found.map_or(0, |f| f.cap as usize), Ordering::Relaxed);
    MEMLOG.store(if found.is_some() { base } else { 0 }, Ordering::Relaxed);
}

/// Буфер журнала подключён.
pub fn memlog_active() -> bool {
    MEMLOG.load(Ordering::Relaxed) != 0
}

/// Слово заголовка буфера журнала.
fn memlog_word(base: usize, off: usize) -> u32 {
    // SAFETY: base — подключённый буфер журнала (`init_memlog`), слово заголовка выровнено.
    unsafe { read_volatile((base + off) as *const u32) }
}

fn set_memlog_word(base: usize, off: usize, value: u32) {
    // SAFETY: как у `memlog_word`; буфер — наш, пока работает ядро.
    unsafe { write_volatile((base + off) as *mut u32, value) }
}

/// Дописать `s` в буфер журнала (под блокировкой консоли, если она включена).
fn memlog_append(base: usize, s: &str) {
    let len = memlog_word(base, memlog::OFF_LEN) as usize;
    let cap = MEMLOG_CAP.load(Ordering::Relaxed);
    let room = cap.saturating_sub(len);
    let n = s.len().min(room);
    let data = &s.as_bytes()[..n];
    for (i, &b) in data.iter().enumerate() {
        // SAFETY: запись внутри данных буфера: `len + i < cap`, а `cap` проверен при
        // подключении (не больше выделенного) и с тех пор не перечитывается.
        unsafe { write_volatile((base + memlog::HEADER + len + i) as *mut u8, b) };
    }
    let sum = memlog::sum(memlog_word(base, memlog::OFF_SUM), data);
    set_memlog_word(base, memlog::OFF_SUM, sum);
    set_memlog_word(base, memlog::OFF_LEN, (len + n) as u32);
    if n < s.len() {
        let flags = memlog_word(base, memlog::OFF_FLAGS);
        set_memlog_word(base, memlog::OFF_FLAGS, flags | memlog::FLAG_TRUNCATED);
    }
}

/// Итог в заголовок буфера журнала (`memlog::STATE_*`) и барьер: записи дошли до ОЗУ до
/// перезагрузки.
pub fn memlog_finish(state: u32) {
    let base = MEMLOG.load(Ordering::Relaxed);
    if base != 0 {
        set_memlog_word(base, memlog::OFF_STATE, state);
        arch::dsb_sy();
    }
}

/// Однократная попытка под блокировкой передатчика. При полном
/// FIFO повторит таймер, ожидания на регистре здесь нет.
fn try_putc(base: usize, byte: u8) -> bool {
    // SAFETY: base — уже установленное отображение PL011. Регистры
    // выровнены и входят в окно. DR доступен только при TXFF = 0.
    unsafe {
        if read_volatile((base + UARTFR) as *const u32) & FR_TXFF != 0 {
            return false;
        }
        write_volatile((base + UARTDR) as *mut u32, u32::from(byte));
    }
    true
}

pub fn enable_deferred_uart() {
    tx::start();
}

pub fn uart_busy() -> bool {
    tx::busy()
}

fn putc(base: usize, byte: u8) {
    let stalls = STALLS.load(Ordering::Relaxed);
    if stalls >= DEAD_AFTER {
        return;
    }
    // Срок — только если FIFO полон: на обычном пути счётчик не читается.
    let mut deadline = None;
    let mut spins = 0u32;
    // SAFETY: base — MMIO-окно PL011 из DT, отображённое как Device (до MMU — физический
    // адрес, Device-nGnRnE).
    while unsafe { read_volatile((base + UARTFR) as *const u32) } & FR_TXFF != 0 {
        let until = *deadline
            .get_or_insert_with(|| arch::counter().saturating_add(arch::counter_freq() / SPIN_DIV));
        spins = spins.saturating_add(1);
        if spins >= SPIN_MAX || (spins >= SPIN_MIN && arch::counter() >= until) {
            // Не RMW: до MMU память — Device, эксклюзивные обращения там запрещены (CLAUDE.md).
            // Гонка ЦП-ядер безвредна: худшее — заметка выйдет дважды или ни разу.
            STALLS.store(stalls + 1, Ordering::Relaxed);
            let log = MEMLOG.load(Ordering::Relaxed);
            if stalls + 1 == DEAD_AFTER && log != 0 {
                memlog_append(log, "\n[консоль: PL011 не передаёт — вывод в UART выключен]\n");
            }
            return;
        }
        core::hint::spin_loop();
    }
    if stalls != 0 {
        STALLS.store(0, Ordering::Relaxed);
    }
    // SAFETY: то же окно PL011; место в FIFO есть.
    unsafe { write_volatile((base + UARTDR) as *mut u32, u32::from(byte)) };
}

/// Включить блокировку консоли (память уже Normal — RMW-атомики разрешены).
pub fn enable_lock() {
    LOCK_ENABLED.store(true, Ordering::Release);
}

/// MMU включён и блокировка консоли работает: RMW-атомики (CAS, `try_lock`) разрешены.
pub fn lock_enabled() -> bool {
    LOCK_ENABLED.load(Ordering::Acquire)
}

/// Отдать консоль текущему ЦП-ядру до конца работы (конец работы, паника, сторож): вывод
/// остальных отбрасывается. Без RMW — годится и до MMU.
pub fn freeze() {
    OWNER.store((arch::mpidr() & Mpidr::AFF_MASK) + 1, Ordering::Release);
    tx::finish();
}

/// Строка ядра — с начала строки порта: драйвер консоли мог оставить свою незаконченной
/// (приглашение оболочки ждёт ввода). Дальше его вывод — снова с начала строки (`Guard`). Под
/// блокировкой консоли.
fn start_kernel_line() {
    // Без RMW: печать бывает и до MMU (память Device, CLAUDE.md); под блокировкой — гонки нет.
    KLINES.store(KLINES.load(Ordering::Relaxed).wrapping_add(1), Ordering::Relaxed);
    if GUARD.load(Ordering::Relaxed) != 0 {
        let mut g = aid_fbcon::Guard::from_bits(GUARD.load(Ordering::Relaxed));
        g.kernel_line();
        GUARD.store(g.to_bits(), Ordering::Relaxed);
    }
    if EL0_MID_LINE.load(Ordering::Relaxed) {
        EL0_MID_LINE.store(false, Ordering::Relaxed);
        let _ = Console.write_str("\n");
    }
}

/// Напечатать одним куском под блокировкой (если она включена); готовые строки — сначала в
/// журнал ядра (`klog`, ADR 060).
pub fn write_fmt(args: fmt::Arguments<'_>) {
    locked(|| {
        start_kernel_line();
        crate::klog::tee(crate::klog::Source::KERNEL, args);
    });
}

/// Строка журнала от `source` (`DEBUG_WRITE`: процесс), как `write_fmt`; ответ — сколько
/// наносекунд она печаталась под блокировкой консоли (ожидание блокировки — чужой вывод — не в
/// счёт): цена для доли консоли процесса (ADR 059).
pub fn write_fmt_from(source: crate::klog::Source, args: fmt::Arguments<'_>) -> u64 {
    let mut busy = 0;
    locked(|| {
        let t0 = crate::timer::now_ns();
        start_kernel_line();
        crate::klog::tee(source, args);
        busy = crate::timer::now_ns().saturating_sub(t0);
    });
    busy
}

/// Консоль отдана завершающему ЦП-ядру (`freeze`): конец работы или паника.
pub fn frozen() -> bool {
    OWNER.load(Ordering::Relaxed) != 0
}

/// Вывод драйвера консоли в UART (`CONSOLE_WRITE`, ADR 054): под той же блокировкой, что и
/// строки журнала ядра, — кусок драйвера и строка ядра не перемешиваются. Строки журнала ядро
/// защищает само, драйверу не доверяя (Н1, ADR 059): перед `@`, с которого вывод начал бы
/// строку для разбора журнала, — `\` (посреди последовательности — сначала её закрытие ST),
/// последовательность, не законченная к концу куска, закрывается ST (`aid_fbcon::Guard`). Ответ —
/// (передано байт программы, вставлено байт ядром, печатей ядра с прошлого куска — ADR 062); порт
/// не передаёт или консоль отдана завершающему ЦП-ядру — передано 0.
///
/// `quiet` (`console::QUIET`, ADR 062): ядро печатало с прошлого куска — кусок не передаётся
/// (драйвер собирал его под курсор, которого там уже нет: `@` мог бы встать в начало строки
/// экрана). Счёт печатей при этом начат заново, как и после пустого куска (пробы): защита и
/// «строка драйвера не закончена» остаются как были.
pub fn el0_write(bytes: &[u8], quiet: bool) -> (usize, usize, u32) {
    let base = PL011_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return (0, 0, 0);
    }
    let mut out = (0, 0, 0);
    locked(|| {
        let now = KLINES.load(Ordering::Relaxed);
        let lines = now.wrapping_sub(KLINES_MARK.load(Ordering::Relaxed));
        KLINES_MARK.store(now, Ordering::Relaxed);
        if bytes.is_empty() || (quiet && lines != 0) {
            out = (0, 0, lines);
            return;
        }
        let mut g = aid_fbcon::Guard::from_bits(GUARD.load(Ordering::Relaxed));
        let mut added = 0;
        for chunk in bytes.utf8_chunks() {
            let text = chunk.valid();
            let mut from = 0;
            for (i, c) in text.char_indices() {
                let insert = g.escape(c);
                if !insert.is_empty() {
                    el0_emit(base, &text[from..i]);
                    el0_emit(base, insert);
                    added += insert.len();
                    from = i;
                }
            }
            el0_emit(base, &text[from..]);
            if !chunk.invalid().is_empty() {
                // Неверный или оборванный концом куска знак: в порт — как есть (терминал соберёт
                // знак, разрезанный между кусками), в копии — «?».
                g.opaque(chunk.invalid());
                tx::send(base, chunk.invalid(), false);
                mirror_program("?");
            }
        }
        let close = g.finish();
        if !close.is_empty() {
            el0_emit(base, close);
            added += close.len();
        }
        GUARD.store(g.to_bits(), Ordering::Relaxed);
        // Перевод строки внутри закрытой последовательности терминал мог пропустить.
        EL0_MID_LINE.store(!close.is_empty() || bytes.last() != Some(&b'\n'), Ordering::Relaxed);
        let sent = if STALLS.load(Ordering::Relaxed) >= DEAD_AFTER { 0 } else { bytes.len() };
        out = (sent, added, lines);
    });
    out
}

/// Текст драйвера консоли: в порт — как есть, копия — в журнал в ОЗУ и на экран (журнал с
/// платы — копия вывода в порт: QR, `LOG.TXT`; на плате без UART сеанс оболочки виден на HDMI),
/// без `\r`.
fn el0_emit(base: usize, s: &str) {
    tx::send(base, s.as_bytes(), false);
    for part in s.split('\r') {
        mirror_program(part);
    }
}

/// Текст программы в журнал в ОЗУ и на экран (без UART: туда вывод драйвера уже ушёл); на
/// экране `@` в первом столбце — `\@` (`aid_fbcon::write_program`).
fn mirror_program(s: &str) {
    if s.is_empty() {
        return;
    }
    let log = MEMLOG.load(Ordering::Relaxed);
    if log != 0 {
        memlog_append(log, s);
    }
    let fb = FB_BASE.load(Ordering::Relaxed);
    if fb != 0 {
        fb_write(fb, s, true);
    }
}

/// Выполнить `f` под блокировкой консоли (если она включена); консоль отдана другому ЦП-ядру
/// (`freeze`) — не выполнять.
fn locked(f: impl FnOnce()) {
    with_lock(|_| f());
}

fn can_write() -> bool {
    let owner = OWNER.load(Ordering::Acquire);
    owner == 0 || owner == (arch::mpidr() & Mpidr::AFF_MASK) + 1
}

/// false — печать в обход застрявшей блокировки. Вызов службы экрана
/// в этом случае получит BUSY.
fn with_lock(f: impl FnOnce(bool)) {
    if !can_write() {
        return;
    }
    if !LOCK_ENABLED.load(Ordering::Acquire) {
        f(true);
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
    // Пока мы ждали LOCK (вплоть до аварийного обхода), другое ЦП-ядро
    // могло забрать консоль для отчёта о панике.
    if can_write() {
        f(locked);
    }
    if locked {
        LOCK.store(false, Ordering::Release);
    }
    arch::irq_restore(saved);
}

/// Вывод в консоль; без UART — молча в никуда.
pub struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // Порядок — от надёжного к рискованному: журнал в ОЗУ, UART, экран. Упади запись в
        // кадровый буфер (неверный адрес от прошивки), паника всё равно успеет в два первых.
        let log = MEMLOG.load(Ordering::Relaxed);
        if log != 0 {
            memlog_append(log, s);
        }
        let base = PL011_BASE.load(Ordering::Relaxed);
        if base != 0 {
            tx::send(base, s.as_bytes(), true);
        }
        let fb = FB_BASE.load(Ordering::Relaxed);
        if fb != 0 {
            fb_write(fb, s, false);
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

/// Текст программы как есть, но с экранированными управляющими символами: перевод строки
/// не начнёт новую строку журнала (машинные строки `@aid:` читает aidctl, их не подделать), а
/// терминалу не уйдут управляющие последовательности.
pub struct Escaped<T>(pub T);

impl<T: fmt::Display> fmt::Display for Escaped<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(Escaper(f), "{}", self.0)
    }
}

/// Длина форматированного текста, байт (ничего не печатая).
pub fn measure(args: fmt::Arguments<'_>) -> usize {
    struct Count(usize);
    impl Write for Count {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0 += s.len();
            Ok(())
        }
    }
    let mut c = Count(0);
    let _ = c.write_fmt(args);
    c.0
}

/// Самое длинное начало `text` по знакам, которое после экранирования (`Escaped`, `Quoted`)
/// не длиннее `max` байт: строка журнала из текста программы — не длиннее предела (ADR 059).
pub fn escaped_prefix(text: &str, max: usize) -> &str {
    let mut used = 0;
    for (i, c) in text.char_indices() {
        used += measure(format_args!("{}", Escaped(c)));
        if used > max {
            return &text[..i];
        }
    }
    text
}

struct Escaper<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl Write for Escaper<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            match c {
                '"' => self.0.write_str("\\\"")?,
                '\\' => self.0.write_str("\\\\")?,
                '\n' => self.0.write_str("\\n")?,
                '\r' => self.0.write_str("\\r")?,
                c if c.is_control() => write!(self.0, "\\u{{{:x}}}", u32::from(c))?,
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
