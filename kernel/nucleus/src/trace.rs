// SPDX-License-Identifier: Apache-2.0
//! Трассировка ядра (разделы 18.1–18.2, ADR 053). Статические точки — макрос `trace!`
//! (`trace!(sched::switch { prev, next, reason })`): схема события известна при компиляции, имена
//! полей сверяются с ней `const`-проверкой. Включение — битовая маска категорий ЦП-ядра
//! (предсказуемая ветка), без патчинга кода. Буфер — один объект памяти на все ЦП-ядра
//! (раскладка — `aid_trace`): кольцо записей каждого ЦП-ядра, метки времени — счётчик таймера.
//! Самописец (18.2) включён всегда: дешёвые категории (`cat::RECORDER`), кольцо
//! перезаписывается; его хвост печатается при панике (`dump_tail`). Режим потока — кольцо не
//! затирает то, что потребитель ещё не прочитал (`TRACE_CONSUMED`), лишнее теряется со счётом.
//!
//! Пишет кольцо только его ЦП-ядро, и только при замаскированных IRQ (AID Labs, H12): вложиться
//! в запись нечему, поэтому место, публикация номера и счёт потерь — обычные загрузки и записи
//! атомиков, без RMW. Обработчик исключения из EL0 (быстрый путь IPC) пишет сразу — маску
//! поставил вход (`trace!(here => …)`), прочий код — через `emit`, который маскирует IRQ на
//! время записи. Запись — seqlock: метаданные обнуляются, поля, метаданные последними
//! (Release). Состояние колец (номер записи, прочитанное, маска, режим) живёт в памяти ядра —
//! по строке кэша на ЦП-ядро, чтобы запись одного ЦП-ядра не отнимала строку у другого;
//! объект отображается программам только для чтения, и ядро из него не читает — заголовок лишь
//! публикует состояние для читателей.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering, fence};

use aid_abi::{Error, trace as abi};
use aid_trace::{Event, FIELDS, Layout, Line, Words, cat, hdr};

use crate::percore::Here;
use crate::racy::InitCell;
use crate::smp::MAX_CORES;
use crate::{arch, kprintln, percore, smp, vm};

/// Буфер не больше 2 МиБ: столько страниц адресует кадр-таблица объекта при грануле 4 КиБ.
const MAX_BYTES: usize = 2 << 20;
/// Записей в хвосте при панике: паникующего ЦП-ядра и каждого другого; строк от других — не
/// больше `DUMP_OTHERS_MAX` (на 64 ЦП-ядрах журнал не тонет).
const DUMP_SELF: u64 = 16;
const DUMP_OTHER: u64 = 4;
const DUMP_OTHERS_MAX: usize = 48;

const _: () = assert!(MAX_CORES <= aid_trace::MAX_CORES);

struct Buf {
    mem: vm::Wired,
    layout: Layout,
    memobj: u32,
}

static BUF: InitCell<Buf> = InitCell::new();

/// Неизменные адреса, подготовленные загрузочным ЦП до публикации
/// маски. Счётчики остаются в собственной строке кэша каждого ЦП.
struct Writer {
    records: vm::WiredRing,
    head: &'static AtomicU64,
}

static WRITERS: [InitCell<Writer>; MAX_CORES] = [const { InitCell::new() }; MAX_CORES];

/// Состояние кольца ЦП-ядра — своя строка кэша: номер записи пишет только его ЦП-ядро, на
/// каждом событии, и соседям его строку отбирать незачем.
#[repr(C, align(64))]
struct Ring {
    /// Номер следующей записи.
    head: AtomicU64,
    mask: AtomicU64,
    mode: AtomicU64,
    /// Поток: прочитано до этого номера (пишет потребитель, `TRACE_CONSUMED`).
    consumed: AtomicU64,
    dropped: AtomicU64,
    /// Номер следующей успешной записи после последней потери.
    /// При отказе STREAM голова не движется, разрыва seq не будет.
    lost_before: AtomicU64,
}

impl Ring {
    const fn new() -> Ring {
        Ring {
            head: AtomicU64::new(0),
            mask: AtomicU64::new(0),
            mode: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            lost_before: AtomicU64::new(0),
        }
    }
}

static RINGS: [Ring; MAX_CORES] = [const { Ring::new() }; MAX_CORES];

/// Статическая точка трассировки: `trace!(группа::событие { поле, поле: выражение, … })` —
/// событие из `aid_trace::events`, поля — по схеме и в её порядке (иначе ошибка сборки).
/// В обработчике исключения из EL0, где IRQ замаскированы входом, а ЦП-ядро уже известно, —
/// `trace!(here => группа::событие { … })`: запись без повторного чтения TPIDR и без маски IRQ.
/// `trace!(@point …)` проверяет и собирает поля для совместной записи с переключением.
macro_rules! trace {
    (@schema $group:ident :: $event:ident { $($field:ident),* }) => {{
        const EV: &aid_trace::Event = &aid_trace::events::$group::$event;
        const _: () = assert!(
            aid_trace::fields_match(EV, &[$(stringify!($field)),*]),
            "поля trace! не совпадают со схемой события"
        );
        EV
    }};
    (@point $group:ident :: $event:ident { $($field:ident $(: $value:expr)?),* $(,)? }) => {{
        const EV: &aid_trace::Event = $crate::trace::trace!(@schema $group::$event { $($field),* });
        $crate::trace::Point(EV, [$($crate::trace::trace!(@value $field $(: $value)?) as u64),*])
    }};
    ($here:expr => $group:ident :: $event:ident { $($field:ident $(: $value:expr)?),* $(,)? }) => {{
        const EV: &aid_trace::Event = $crate::trace::trace!(@schema $group::$event { $($field),* });
        let here: $crate::percore::Here = $here;
        if $crate::trace::enabled_at(here.index(), EV.cat) {
            $crate::trace::emit_masked(
                here,
                EV,
                [$($crate::trace::trace!(@value $field $(: $value)?) as u64),*],
            );
        }
    }};
    ($group:ident :: $event:ident { $($field:ident $(: $value:expr)?),* $(,)? }) => {{
        const EV: &aid_trace::Event = $crate::trace::trace!(@schema $group::$event { $($field),* });
        if let Some(core) = $crate::trace::enabled(EV.cat) {
            $crate::trace::emit(core, EV, [$($crate::trace::trace!(@value $field $(: $value)?) as u64),*]);
        }
    }};
    (@value $field:ident) => { $field };
    (@value $field:ident : $value:expr) => { $value };
}
pub(crate) use trace;

/// Категория `cat` включена на ЦП-ядре `core`.
#[inline(always)]
pub fn enabled_at(core: usize, cat: u64) -> bool {
    RINGS
        .get(core)
        .is_some_and(|r| r.mask.load(Ordering::Relaxed) & cat != 0)
}

/// ЦП-ядро, если категория `cat` на нём включена.
#[inline(always)]
pub fn enabled(cat: u64) -> Option<usize> {
    percore::current_index().filter(|&i| enabled_at(i, cat))
}

/// Записать событие в кольцо ЦП-ядра `core` — текущего (после `enabled`): IRQ на время записи
/// маскируются, вложенная запись невозможна.
#[inline(never)]
pub fn emit<const N: usize>(core: usize, ev: &Event, values: [u64; N]) {
    let daif = arch::irq_save();
    write(core, ev, &values, arch::counter);
    arch::irq_restore(daif);
}

/// Записать событие в кольцо текущего ЦП-ядра из обработчика исключения из EL0 (после
/// `enabled_at`): IRQ замаскированы входом — запись сразу (быстрый путь IPC).
#[inline(always)]
pub fn emit_masked<const N: usize>(here: Here, ev: &Event, values: [u64; N]) {
    debug_assert!(arch::irqs_masked(), "emit_masked при разрешённых IRQ");
    write(here.index(), ev, &values, arch::counter);
}

/// Поля уже проверены `trace!`. Оба события имеют по три поля.
pub struct Point(pub &'static Event, pub [u64; 3]);

/// Готовое сообщение и прямое переключение. Между снятием `at` и
/// этой точкой нет открытия IRQ и записей в самописец. Режим и маску
/// пары смотрим один раз. В STREAM на две записи может остаться одно
/// место, поэтому там резерв и отказ для каждого события свои.
/// У пары возвращаем отметку перед тремя завершающими записями:
/// время переключения, метаданные и голова. Ноль — взять время заново.
#[inline(always)]
pub fn transfer(here: Here, at: u64, ipc: Point, switched: Option<Point>) -> u64 {
    debug_assert!(arch::irqs_masked());
    let core = here.index();
    let ring = &RINGS[core];
    let mask = ring.mask.load(Ordering::Relaxed);
    let record_ipc = mask & ipc.0.cat != 0;
    let selected = switched.filter(|s| mask & s.0.cat != 0);
    if record_ipc && let Some(s) = &selected
        && ring.mode.load(Ordering::Relaxed) == abi::MODE_RECORDER
    {
        let Some(writer) = WRITERS[core].get() else { return 0 };
        const _: () = assert!(aid_trace::MIN_RECORDS >= 2);
        let first = ring.head.load(Ordering::Relaxed);
        let next = first.wrapping_add(1);
        let end = next.wrapping_add(1);
        let a = writer.records.line(first);
        let b = writer.records.line(next);
        ring.head.store(end, Ordering::Relaxed);
        a[1].store(0, Ordering::Relaxed);
        b[1].store(0, Ordering::Relaxed);
        fence(Ordering::Release);
        fill(a, core, first, ipc.0, &ipc.1, || at);
        let switched_at = fill(b, core, next, s.0, &s.1, arch::trace_tick);
        writer.head.store(end, Ordering::Release);
        return switched_at;
    }
    separate(core, record_ipc.then_some(ipc), at, selected);
    0
}

#[inline(never)]
fn separate(core: usize, ipc: Option<Point>, at: u64, switched: Option<Point>) {
    if let Some(Point(ev, words)) = ipc {
        write(core, ev, &words, || at);
    }
    if let Some(Point(ev, words)) = switched {
        write(core, ev, &words, arch::counter);
    }
}

/// Запись в кольцо своего ЦП-ядра при замаскированных IRQ: пишет его только это ЦП-ядро, а
/// вложиться нечему — место и номер берутся обычными загрузками и записями.
#[inline(always)]
fn write<const N: usize>(core: usize, ev: &Event, values: &[u64; N], at: impl FnOnce() -> u64) {
    const { assert!(N <= FIELDS) };
    let Some(writer) = WRITERS.get(core).and_then(InitCell::get) else {
        return;
    };
    let ring = &RINGS[core];
    let index = if ring.mode.load(Ordering::Relaxed) == abi::MODE_STREAM {
        match reserve_stream(core, ring) {
            Some(i) => i,
            None => return,
        }
    } else {
        let h = ring.head.load(Ordering::Relaxed);
        ring.head.store(h.wrapping_add(1), Ordering::Relaxed);
        h
    };
    let line = writer.records.line(index);
    line[1].store(0, Ordering::Relaxed);
    fence(Ordering::Release);
    let stamp = at();
    fill(line, core, index, ev, values, || stamp);
    writer.head.store(index.wrapping_add(1), Ordering::Release);
}

/// Строка уже помечена как занятая, барьер поставлен. Метаданные последними.
#[inline(always)]
fn fill<const N: usize>(
    line: &[AtomicU64; 8], core: usize, index: u64, ev: &Event, values: &[u64; N],
    at: impl FnOnce() -> u64,
) -> u64 {
    for (k, w) in line[2..].iter().enumerate() {
        w.store(if k < N { values[k] } else { 0 }, Ordering::Relaxed);
    }
    let meta = aid_trace::meta(ev.id, core as u8, N as u8, index);
    let stamp = at();
    line[0].store(stamp, Ordering::Relaxed);
    line[1].store(meta, Ordering::Release);
    stamp
}

/// Поток: место — только если потребитель не отстал на целое кольцо; иначе запись теряется
/// со счётом. IRQ замаскированы (`write`).
#[cold]
#[inline(never)]
fn reserve_stream(core: usize, ring: &Ring) -> Option<u64> {
    let b = BUF.get()?;
    let consumed = ring.consumed.load(Ordering::Acquire);
    let h = ring.head.load(Ordering::Relaxed);
    if h.wrapping_sub(consumed) >= u64::from(b.layout.records) {
        let lost = ring.dropped.load(Ordering::Relaxed).saturating_add(1);
        ring.lost_before.store(h, Ordering::Relaxed);
        ring.dropped.store(lost, Ordering::Release);
        publish(b, core, hdr::CTL_DROPPED, |w| w.store(lost, Ordering::Relaxed));
        return None;
    }
    ring.head.store(h + 1, Ordering::Relaxed);
    Some(h)
}

/// Слово блока управления ЦП-ядра в заголовке (для читателей).
fn publish(b: &Buf, core: usize, field: usize, f: impl FnOnce(&AtomicU64)) {
    if let Some(w) = b.mem.word(b.layout.ctl(core, field)) {
        f(w);
    }
}

/// Создать буфер: объект памяти на все ЦП-ядра таблицы, заголовок, схемы, самописец включён.
/// После MMU и пулов кадров, до запуска вторичных ЦП-ядер.
pub fn init() {
    let cores = smp::table().count.clamp(1, MAX_CORES);
    let max = MAX_BYTES;
    let Some(layout) = Layout::fit(cores, max) else {
        kprintln!("@aid:trace-init result=no_space cores={cores}");
        return;
    };
    let size = layout.size() as u64;
    let id = match vm::create(crate::pool::NONE, size) {
        Ok(id) => id,
        Err(e) => {
            kprintln!("@aid:trace-init result=error error={}", e.name());
            return;
        }
    };
    let mem = match vm::wire(id, size) {
        Ok(m) => m,
        Err(e) => {
            vm::release(id);
            kprintln!("@aid:trace-init result=error error={}", e.name());
            return;
        }
    };
    let store = |off: usize, v: u64| {
        if let Some(w) = mem.word(off) {
            w.store(v, Ordering::Relaxed);
        }
    };
    for (off, v) in layout.header_words(arch::counter_freq()) {
        store(off, v);
    }
    for (n, ev) in aid_trace::ALL_EVENTS.iter().enumerate() {
        for (off, v) in aid_trace::schema_words(n, ev) {
            store(off, v);
        }
    }
    for (c, writer) in WRITERS.iter().enumerate().take(cores) {
        store(layout.ctl(c, hdr::CTL_MASK), cat::RECORDER);
        store(layout.ctl(c, hdr::CTL_MODE), abi::MODE_RECORDER);
        let Some(records) = layout.ring(c).and_then(|addr| mem.ring(addr)) else {
            kprintln!("@aid:trace-init result=invalid_ring core={c}");
            return;
        };
        let Some(head) = mem.word(layout.ctl(c, hdr::CTL_HEAD)) else {
            kprintln!("@aid:trace-init result=invalid_head core={c}");
            return;
        };
        assert!(writer.set(Writer { records, head }).is_ok());
    }
    let records = layout.records;
    let _ = BUF.set(Buf {
        mem,
        layout,
        memobj: id,
    });
    // Маски — после буфера и адресов колец: категория включена, только когда писать уже есть
    // куда.
    for ring in RINGS.iter().take(cores) {
        ring.mode.store(abi::MODE_RECORDER, Ordering::Relaxed);
        ring.mask.store(cat::RECORDER, Ordering::Release);
    }
    kprintln!(
        "Трассировка: самописец на {cores} ЦП-ядрах, по {records} записей ({} КиБ), категории {:#x}",
        size / 1024,
        cat::RECORDER
    );
    kprintln!("@aid:trace-init cores={cores} records={records} bytes={size} mask={:#x}", cat::RECORDER);
}

/// `TRACE_INFO`: объект буфера (номер), ЦП-ядер, записей в кольце.
pub fn info() -> Result<(u32, u64, u64), Error> {
    let b = BUF.get().ok_or(Error::NotSupported)?;
    Ok((b.memobj, b.layout.cores as u64, u64::from(b.layout.records)))
}

/// `TRACE_CONTROL`: маска и режим кольца ЦП-ядра (или всех); прежняя маска (первого).
pub fn control(core: u64, mask: u64, mode: u64) -> Result<u64, Error> {
    let b = BUF.get().ok_or(Error::NotSupported)?;
    if mask & !cat::ALL != 0 || (mode != abi::MODE_RECORDER && mode != abi::MODE_STREAM) {
        return Err(Error::InvalidArgs);
    }
    let range = match core {
        abi::ALL_CORES => 0..b.layout.cores,
        c => match crate::arch::index_nospec(c, b.layout.cores) {
            Some(c) => c..c + 1,
            None => return Err(Error::InvalidArgs),
        },
    };
    let mut prev = None;
    for c in range {
        let Some(ring) = RINGS.get(c) else {
            continue;
        };
        // В поток — с чистого листа: записанное раньше считается прочитанным.
        if mode == abi::MODE_STREAM && ring.mode.load(Ordering::Relaxed) != abi::MODE_STREAM {
            ring.consumed
                .store(ring.head.load(Ordering::Relaxed), Ordering::Release);
        }
        ring.mode.store(mode, Ordering::Relaxed);
        let old = ring.mask.swap(mask, Ordering::Relaxed);
        prev.get_or_insert(old);
        publish(b, c, hdr::CTL_MASK, |w| w.store(mask, Ordering::Relaxed));
        publish(b, c, hdr::CTL_MODE, |w| w.store(mode, Ordering::Relaxed));
    }
    Ok(prev.unwrap_or(0))
}

/// `TRACE_CONSUMED`: поток прочитан до номера `upto` (не включая).
pub fn consumed(core: u64, upto: u64) -> Result<(), Error> {
    let b = BUF.get().ok_or(Error::NotSupported)?;
    let ring = crate::arch::index_nospec(core, b.layout.cores)
        .and_then(|c| RINGS.get(c))
        .ok_or(Error::InvalidArgs)?;
    if upto > ring.head.load(Ordering::Acquire) {
        return Err(Error::InvalidArgs);
    }
    ring.consumed.fetch_max(upto, Ordering::Release);
    Ok(())
}

/// Чтение буфера ядром (хвост при панике): слова — с Acquire.
struct KernelWords<'a>(&'a vm::Wired);

impl Words for KernelWords<'_> {
    fn load(&self, offset: usize) -> Option<u64> {
        self.0.word(offset).map(|w| w.load(Ordering::Acquire))
    }
}

/// Хвост самописца в журнал (18.2, 18.6): последние записи ЦП-ядра `me` (паникующего) и по
/// несколько — остальных. Без блокировок: рвущаяся запись отбрасывается.
pub fn dump_tail(me: Option<usize>) {
    let Some(b) = BUF.get() else {
        return;
    };
    let mut others = 0;
    let order = me.into_iter().chain((0..b.layout.cores).filter(|&c| Some(c) != me));
    for c in order {
        let mine = Some(c) == me;
        if !mine && others >= DUMP_OTHERS_MAX {
            break;
        }
        let n = if mine { DUMP_SELF } else { DUMP_OTHER };
        let given = dump_core(b, c, n);
        if !mine {
            others += given;
        }
    }
}

fn dump_core(b: &Buf, core: usize, n: u64) -> usize {
    let Some(ring) = RINGS.get(core) else { return 0 };
    let head = ring.head.load(Ordering::Acquire);
    let count = head.min(u64::from(b.layout.records)).min(n);
    let first = head - count;
    let freq = arch::counter_freq();
    let given = aid_trace::recent(&KernelWords(&b.mem), &b.layout, core, head, n, |rec| {
        kprintln!("@aid:trace {}", Line { rec, freq });
    });
    let dropped = ring.dropped.load(Ordering::Acquire);
    let lost_before = ring.lost_before.load(Ordering::Relaxed);
    kprintln!(
        "@aid:trace-window core={core} first={first} head={head} shown={given} dropped={dropped} lost_before={lost_before}"
    );
    given
}

/// Итог: записей во всех кольцах и потерянных (поток).
pub fn print_stats() {
    let Some(b) = BUF.get() else { return };
    let total: u64 = RINGS.iter().map(|r| r.head.load(Ordering::Relaxed)).sum();
    let dropped: u64 = RINGS.iter().map(|r| r.dropped.load(Ordering::Relaxed)).sum();
    kprintln!("@aid:trace-stats records={total} dropped={dropped}");
    // Штатная выгрузка только по запросу. Итоговое время измерено до
    // печати. Суммарный объём ограничен даже на машине со 128 ЦП.
    if let Some(n) = crate::bootargs::cmdline()
        .split_ascii_whitespace()
        .filter_map(|arg| arg.strip_prefix("aid.trace_tail="))
        .next_back()
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|n| *n > 0)
    {
        let count = n.min(2048 / b.layout.cores.max(1) as u64);
        for core in 0..b.layout.cores {
            dump_core(b, core, count);
        }
    }
}
