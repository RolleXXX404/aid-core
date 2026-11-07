//! Трассировка ядра (разделы 18.1–18.2, ADR 053). Статические точки — макрос `trace!`
//! (`trace!(sched::switch { prev, next, reason })`): схема события известна при компиляции, имена
//! полей сверяются с ней `const`-проверкой. Включение — битовая маска категорий ЦП-ядра
//! (предсказуемая ветка), без патчинга кода. Буфер — один объект памяти на все ЦП-ядра
//! (раскладка — `aid_trace`): кольцо записей каждого ЦП-ядра, метки времени — счётчик таймера.
//! Самописец (18.2) включён всегда: дешёвые категории (`cat::RECORDER`), кольцо
//! перезаписывается; его хвост печатается при панике (`dump_tail`). Режим потока — кольцо не
//! затирает то, что потребитель ещё не прочитал (`TRACE_CONSUMED`), лишнее теряется со счётом.
//!
//! Пишет кольцо только его ЦП-ядро, в том числе из вложенного прерывания: место берётся
//! атомарной прибавкой (в потоке — CAS), запись — seqlock: метаданные обнуляются, поля,
//! метаданные последними (Release). Состояние колец (номер записи, прочитанное, маска, режим)
//! живёт в памяти ядра: объект отображается программам только для чтения, и ядро из него не
//! читает — заголовок лишь публикует состояние для читателей.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering, fence};

use aid_abi::{Error, trace as abi};
use aid_trace::{Event, FIELDS, Layout, Line, Words, cat, hdr};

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

/// Номер следующей записи кольца ЦП-ядра.
static HEAD: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
/// Поток: прочитано до этого номера.
static CONSUMED: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
static MASK: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
static MODE: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
static DROPPED: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

/// Статическая точка трассировки: `trace!(группа::событие { поле, поле: выражение, … })` —
/// событие из `aid_trace::events`, поля — по схеме и в её порядке (иначе ошибка сборки).
macro_rules! trace {
    ($group:ident :: $event:ident { $($field:ident $(: $value:expr)?),* $(,)? }) => {{
        const EV: &aid_trace::Event = &aid_trace::events::$group::$event;
        const _: () = assert!(
            aid_trace::fields_match(EV, &[$(stringify!($field)),*]),
            "поля trace! не совпадают со схемой события"
        );
        if $crate::trace::enabled(EV.cat) {
            $crate::trace::emit(EV, &[$($crate::trace::trace!(@value $field $(: $value)?) as u64),*]);
        }
    }};
    (@value $field:ident) => { $field };
    (@value $field:ident : $value:expr) => { $value };
}
pub(crate) use trace;

/// Категория `cat` включена на этом ЦП-ядре.
#[inline(always)]
pub fn enabled(cat: u64) -> bool {
    percore::current_index()
        .and_then(|i| MASK.get(i))
        .is_some_and(|m| m.load(Ordering::Relaxed) & cat != 0)
}

/// Записать событие в кольцо этого ЦП-ядра (после `enabled`).
#[inline(never)]
pub fn emit(ev: &Event, values: &[u64]) {
    let (Some(b), Some(core)) = (BUF.get(), percore::current_index()) else {
        return;
    };
    if core >= b.layout.cores {
        return;
    }
    let Some(index) = reserve(b, core) else {
        return;
    };
    let Some(line) = b.mem.line(b.layout.record(core, index)) else {
        return;
    };
    line[1].store(0, Ordering::Relaxed);
    fence(Ordering::Release);
    line[0].store(arch::counter(), Ordering::Relaxed);
    for (k, w) in line[2..].iter().enumerate() {
        w.store(values.get(k).copied().unwrap_or(0), Ordering::Relaxed);
    }
    let n = values.len().min(FIELDS) as u8;
    line[1].store(aid_trace::meta(ev.id, core as u8, n, index), Ordering::Release);
    publish(b, core, hdr::CTL_HEAD, |w| {
        w.fetch_max(index + 1, Ordering::Release);
    });
}

/// Место под запись: самописец — следующее по кругу; поток — только если потребитель не отстал
/// на целое кольцо (CAS: вложенное прерывание не займёт место дважды).
fn reserve(b: &Buf, core: usize) -> Option<u64> {
    let head = &HEAD[core];
    if MODE[core].load(Ordering::Relaxed) != abi::MODE_STREAM {
        return Some(head.fetch_add(1, Ordering::Relaxed));
    }
    let consumed = CONSUMED[core].load(Ordering::Acquire);
    let mut h = head.load(Ordering::Relaxed);
    loop {
        if h.wrapping_sub(consumed) >= u64::from(b.layout.records) {
            let lost = DROPPED[core].fetch_add(1, Ordering::Relaxed) + 1;
            publish(b, core, hdr::CTL_DROPPED, |w| w.store(lost, Ordering::Relaxed));
            return None;
        }
        match head.compare_exchange_weak(h, h + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(h),
            Err(now) => h = now,
        }
    }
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
    let max = MAX_BYTES.min(vm::max_bytes() as usize);
    let Some(layout) = Layout::fit(cores, max) else {
        kprintln!("@aid:trace-init result=no_space cores={cores}");
        return;
    };
    let size = layout.size() as u64;
    let id = match vm::create(size) {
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
    for c in 0..cores {
        MASK[c].store(cat::RECORDER, Ordering::Relaxed);
        MODE[c].store(abi::MODE_RECORDER, Ordering::Relaxed);
        store(layout.ctl(c, hdr::CTL_MASK), cat::RECORDER);
        store(layout.ctl(c, hdr::CTL_MODE), abi::MODE_RECORDER);
    }
    let records = layout.records;
    let _ = BUF.set(Buf { mem, layout, memobj: id });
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
        c if (c as usize) < b.layout.cores => c as usize..c as usize + 1,
        _ => return Err(Error::InvalidArgs),
    };
    let mut prev = None;
    for c in range {
        // В поток — с чистого листа: записанное раньше считается прочитанным.
        if mode == abi::MODE_STREAM && MODE[c].load(Ordering::Relaxed) != abi::MODE_STREAM {
            CONSUMED[c].store(HEAD[c].load(Ordering::Relaxed), Ordering::Release);
        }
        MODE[c].store(mode, Ordering::Relaxed);
        let old = MASK[c].swap(mask, Ordering::Relaxed);
        prev.get_or_insert(old);
        publish(b, c, hdr::CTL_MASK, |w| w.store(mask, Ordering::Relaxed));
        publish(b, c, hdr::CTL_MODE, |w| w.store(mode, Ordering::Relaxed));
    }
    Ok(prev.unwrap_or(0))
}

/// `TRACE_CONSUMED`: поток прочитан до номера `upto` (не включая).
pub fn consumed(core: u64, upto: u64) -> Result<(), Error> {
    let b = BUF.get().ok_or(Error::NotSupported)?;
    let c = usize::try_from(core).ok().filter(|&c| c < b.layout.cores).ok_or(Error::InvalidArgs)?;
    if upto > HEAD[c].load(Ordering::Acquire) {
        return Err(Error::InvalidArgs);
    }
    CONSUMED[c].fetch_max(upto, Ordering::Release);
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
    let (words, freq) = (KernelWords(&b.mem), arch::counter_freq());
    let mut others = 0;
    let order = me.into_iter().chain((0..b.layout.cores).filter(|&c| Some(c) != me));
    for c in order {
        let mine = Some(c) == me;
        if !mine && others >= DUMP_OTHERS_MAX {
            break;
        }
        let n = if mine { DUMP_SELF } else { DUMP_OTHER };
        let head = HEAD[c].load(Ordering::Acquire);
        let given = aid_trace::recent(&words, &b.layout, c, head, n, |r| {
            kprintln!("@aid:trace {}", Line { rec: r, freq });
        });
        if !mine {
            others += given;
        }
    }
}

/// Итог: записей во всех кольцах и потерянных (поток).
pub fn print_stats() {
    if BUF.get().is_none() {
        return;
    }
    let total: u64 = HEAD.iter().map(|h| h.load(Ordering::Relaxed)).sum();
    let dropped: u64 = DROPPED.iter().map(|d| d.load(Ordering::Relaxed)).sum();
    kprintln!("@aid:trace-stats records={total} dropped={dropped}");
}
