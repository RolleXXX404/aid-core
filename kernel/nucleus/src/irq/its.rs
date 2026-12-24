// SPDX-License-Identifier: Apache-2.0
//! GICv3 ITS (раздел 12.2, ADR 034): MSI устройств превращаются в LPI.
//!
//! Устройство пишет номер события в `GITS_TRANSLATER`; ITS по DeviceID (у PCIe — из RID
//! через `msi-map`) находит таблицу трансляции устройства (ITT), по ней — LPI и коллекцию,
//! по коллекции — редистрибьютор. Таблицы ITS (устройства, коллекции), очередь команд и
//! таблицы LPI (настройки — общая, ожидающие — у редистрибьютора) лежат в кадрах ядра
//! (`frames::Block`) и читаются ITS когерентно (иначе — отказ при запуске).
//!
//! Для каждого участвующего ЦП-ядра создаём свою коллекцию и таблицу ожидающих.
//! Таблица свойств LPI общая. Приёмник публикуется только после MAPC и SYNC.
#![forbid(unsafe_code)]

use aid_abi::Error;
use aid_hwgraph::msi::{Controllers, MAX_ITS};

use super::{LPI_BASE, lpi_idbits, prepare_lpis};
use crate::frames::Block;
use crate::lock::SpinLock;
use crate::mmio::Window;
use crate::racy::InitCell;
use crate::{arch, kprintln, percore, smp, timer};
use core::sync::atomic::Ordering;

const GITS_CTLR: usize = 0x0000;
const GITS_TYPER: usize = 0x0008;
const GITS_CBASER: usize = 0x0080;
const GITS_CWRITER: usize = 0x0088;
const GITS_CREADR: usize = 0x0090;
const GITS_BASER: usize = 0x0100;
/// Кадр управления и кадр трансляции — по 64 КиБ.
const ITS_SIZE: u64 = aid_hwgraph::msi::SIZE;
/// Регистр, в который устройство пишет номер события: во втором кадре ITS.
const TRANSLATER: u64 = 0x1_0040;

const CTLR_ENABLED: u32 = 1 << 0;
const CTLR_QUIESCENT: u32 = 1 << 31;
const CREADR_STALLED: u64 = 1 << 0;
/// Смещение в очереди команд (`GITS_CWRITER`/`CREADR`), биты [19:5].
const QUEUE_OFFSET: u64 = 0xf_ffe0;
/// Очередь в отдельном блоке 64 КиБ. Виртуальный ITS может обнулить биты
/// [15:12] CBASER и начать читать команды из соседнего блока.
const CMDQ_BYTES: usize = 64 << 10;

const BASER_VALID: u64 = 1 << 63;
const BASER_TYPE: u32 = 56;
const BASER_TYPE_DEVICE: u64 = 1;
const BASER_TYPE_COLLECTION: u64 = 4;
const BASER_ESIZE: u32 = 48;
/// Write-Back с выделением (RaWaWb) и внутренняя разделяемость — и у таблиц, и у очереди.
const WB_IS: u64 = (0b111 << 59) | (0b01 << 10);
const SHAREABILITY: u64 = 0b11 << 10;
const BASER_PAGE_64K: u64 = 0b10 << 8;
const BASER_PAGE_SIZE: u64 = 0b11 << 8;
const TABLE_PAGE: usize = 64 << 10;
/// Адрес в `GITS_BASER` (страницы 64 КиБ) — биты [47:16]; в CBASER — [51:12].
const BASER_ADDR: u64 = 0x0000_ffff_ffff_0000;
const CBASER_ADDR: u64 = 0x000f_ffff_ffff_f000;
/// Адрес ITT в команде MAPD — биты [51:8].
const ITT_ADDR: u64 = 0x000f_ffff_ffff_ff00;

const CMD_MOVI: u64 = 0x01;
const CMD_SYNC: u64 = 0x05;
const CMD_MAPD: u64 = 0x08;
const CMD_MAPC: u64 = 0x09;
const CMD_MAPTI: u64 = 0x0a;
const CMD_INV: u64 = 0x0c;
const CMD_DISCARD: u64 = 0x0f;
const CMD_VALID: u64 = 1 << 63;

/// Бит номера прерывания минус 1 в таблице настроек LPI: номера до 2^14, то есть LPI
/// 8192..16383.
const IDBITS: u32 = 13;
const PROP_BYTES: usize = (1 << (IDBITS + 1)) - LPI_BASE as usize;
/// Таблица ожидающих: бит на номер (2 КиБ), но выровнена на 64 КиБ — берётся блок 64 КиБ.
const PEND_BYTES: usize = 64 << 10;
/// Из LPI выдаются первые 64.
const LPIS: u32 = super::LPI_MAX as u32;
const _: () = assert!(LPIS == u64::BITS);
/// Байт настройки LPI: приоритет (как у прерываний драйверов) и бит разрешения.
const LPI_ON: u8 = 0xa0 | 1;
/// DeviceID — не больше 2^16 (таблица устройств — 512 КиБ при записи в 8 байт).
const DEVBITS_MAX: u32 = 16;
/// Коллекций в памяти (если ITS не держит их сам, GITS_TYPER.HCC = 0).
const COLLECTIONS: usize = smp::MAX_CORES;
const _: () = assert!(COLLECTIONS <= u16::MAX as usize);
const WAIT_NS: u64 = 100_000_000;

struct State {
    unit: usize,
    phandle: u32,
    regs: Window,
    base: u64,
    cmdq: Block,
    cwriter: usize,
    /// Таблицы ITS (устройства, коллекции) — живут, пока ITS включён.
    _tables: [Option<Block>; 2],
    pta: bool,
    collection_limit: usize,
    ready: usize,
    next_cpu: usize,
    itt_entry: usize,
    dev_bits: u32,
    /// GITS_TYPER.IDbits — верхний бит номера события.
    id_bits: u32,
    /// Очередь команд встала (`CREADR.Stalled`): новых команд не подавать — заводить векторы
    /// больше нельзя (AUD2-02).
    stalled: bool,
}

/// Все контроллеры используют одну таблицу свойств LPI и одну
/// нумерацию INTID. У каждого своя очередь команд и свои DeviceID.
struct Lpis {
    prop: Block,
    used: u64,
}

struct Registry {
    states: [Option<State>; MAX_ITS],
    lpis: Option<Lpis>,
}
impl Registry {
    fn lookup(&self, phandle: u32) -> Option<&State> {
        self.states
            .iter()
            .flatten()
            .find(|s| s.phandle == phandle && !s.stalled)
    }
    fn first(&self) -> Option<&State> {
        self.states.iter().flatten().find(|s| !s.stalled)
    }
    fn pair(&mut self, unit: usize) -> Option<(&mut State, &mut Lpis)> {
        Some((self.states.get_mut(unit)?.as_mut()?, self.lpis.as_mut()?))
    }
}
static ITS: SpinLock<Registry> = SpinLock::ranked(
    crate::lock::rank::ITS,
    Registry {
        states: [const { None }; MAX_ITS],
        lpis: None,
    },
);

#[derive(Clone, Copy)]
struct Collection {
    id: u16,
    rd: u64,
}

/// Таблица ожидающих принадлежит одному редистрибьютору на ЦП-ядро.
/// Адрес команды SYNC и номер коллекции принадлежат конкретному ITS.
struct Target {
    _pend: Block,
    routes: [Option<Collection>; MAX_ITS],
}
static TARGETS: [InitCell<Target>; COLLECTIONS] = [const { InitCell::new() }; COLLECTIONS];

fn destination(unit: usize, cpu: usize) -> Option<Collection> {
    if percore::get(cpu)?.online.load(Ordering::Acquire) == 0 {
        return None;
    }
    *TARGETS.get(cpu)?.get()?.routes.get(unit)?
}

pub fn available(phandle: u32, cpu: usize) -> bool {
    ITS.lock()
        .lookup(phandle)
        .and_then(|s| destination(s.unit, cpu))
        .is_some()
}

pub fn count() -> usize {
    let g = ITS.lock();
    (0..COLLECTIONS)
        .filter(|&cpu| {
            g.states
                .iter()
                .flatten()
                .any(|s| !s.stalled && destination(s.unit, cpu).is_some())
        })
        .count()
}

/// Запуск на BSP и на вторичном ЦП-ядре. EnableLPIs выполняется один раз.
/// Отключение одного ITS не меняет опубликованные цели остальных.
pub fn join() -> Result<(), &'static str> {
    let mut guard = ITS.lock();
    if guard.first().is_none() {
        return Ok(());
    }
    let cpu = percore::current_index().ok_or("нет номера ЦП-ядра")?;
    let target = TARGETS.get(cpu).ok_or("ЦП-ядро вне таблицы ITS")?;
    if target.get().is_some() {
        return Err("коллекции уже установлены");
    }
    let prop = guard
        .lpis
        .as_ref()
        .ok_or("нет таблицы свойств LPI")?
        .prop
        .pa();
    let pend = Block::for_bytes(PEND_BYTES).ok_or("нет памяти под ожидающие LPI")?;
    let rd = prepare_lpis(prop, pend.pa(), IDBITS)?;
    let (pa, processor) = (rd.pa, rd.processor);
    if let Err(e) = rd.enable() {
        core::mem::forget(pend);
        return Err(e);
    }
    // После EnableLPIs память недоступна для повторного выделения,
    // даже если все команды создания коллекций завершились отказом.
    let mut value = Target {
        _pend: pend,
        routes: [None; MAX_ITS],
    };
    let mut any = false;
    for s in guard.states.iter_mut().flatten().filter(|s| !s.stalled) {
        let first = s.ready == 0;
        match s.add_collection(pa, processor) {
            Ok(c) => {
                value.routes[s.unit] = Some(c);
                any = true;
            }
            Err(e) => {
                // Если даже начальная коллекция не готова, новые
                // устройства на этом контроллере не регистрируем.
                if first {
                    s.stalled = true;
                }
                kprintln!("ITS {:#x} без коллекции для ЦП-ядра {cpu} — {e}", s.base);
            }
        }
    }
    target.set(value).map_err(|used| {
        core::mem::forget(used);
        "коллекции ITS уже установлены"
    })?;
    if !any {
        return Err("ни одна коллекция ITS не готова");
    }
    Ok(())
}

/// Векторов, удержанных навсегда (AUD2-02): ITS не подтвердил снятие, его таблица трансляции
/// и LPI не отдаются — ITS ещё мог бы писать в ITT и слать событие на этот LPI.
static HELD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Удержанных векторов (`@aid:objs its_held`).
pub fn held() -> u32 {
    HELD.load(core::sync::atomic::Ordering::Relaxed)
}

/// Заказанные отказы (отладочное ядро, по образцу `smmu::inject_failures`): следующие `count`
/// подач команд (`run`) исполняются, но считаются неподтверждёнными — путь «ITS не исполнил в
/// срок».
#[cfg(debug_assertions)]
static FAIL_LEFT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(debug_assertions)]
pub fn inject_failures(count: u32) {
    FAIL_LEFT.store(count, core::sync::atomic::Ordering::Relaxed);
}

/// Запущен ли ITS.
pub fn running() -> bool {
    ITS.lock().first().is_some()
}

/// Последний DeviceID таблицы устройств (самопроверка путей отказа: функций с ним нет).
#[cfg(debug_assertions)]
pub fn last_device() -> Option<u32> {
    let g = ITS.lock();
    let s = g.first()?;
    1u32.checked_shl(s.dev_bits)
        .map(|n| n - 1)
        .or(Some(u32::MAX))
}

/// LPI последнего удержанного вектора (самопроверка).
#[cfg(debug_assertions)]
static LAST_HELD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(debug_assertions)]
pub fn last_held_lpi() -> Option<u32> {
    Some(LAST_HELD.load(core::sync::atomic::Ordering::Relaxed)).filter(|&l| l != 0)
}

/// Сведения о запущенном ITS.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub unit: usize,
    pub count: usize,
    pub base: u64,
    pub dev_bits: u32,
    pub itt_entry: usize,
}

fn wait(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = timer::now_ns().saturating_add(WAIT_NS);
    loop {
        if cond() {
            return true;
        }
        if timer::now_ns() > deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Подготовить все описанные в DT контроллеры, один раз настроить
/// редистрибьютор BSP и опубликовать только готовые маршруты.
pub fn init(units: &Controllers) -> Result<Option<Info>, &'static str> {
    if !units.valid() {
        return Err("неоднозначная топология ITS");
    }
    if units.first().is_none() {
        return Ok(None);
    }
    let idbits = lpi_idbits().ok_or("GIC без LPI")?;
    if idbits < IDBITS {
        return Err("у GIC мало бит номера для LPI");
    }
    if ITS.lock().lpis.is_some() {
        return Err("повторная инициализация ITS");
    }
    let prop = Block::for_bytes(PROP_BYTES).ok_or("нет памяти под таблицы LPI")?;
    let mut ok = false;
    // Отказ первого контроллера не должен вынуждать поиск по первому
    // номеру слота. Отладочный режим оставляет нулевой слот свободным.
    let shifted = cfg!(debug_assertions)
        && units.iter().count() == 1
        && crate::bootargs::cmdline()
            .split_ascii_whitespace()
            .any(|t| t == "aid.its_test=second");
    for (i, u) in units.iter().enumerate() {
        let unit = i + usize::from(shifted);
        match prepare(unit, u.phandle, u.base) {
            Ok(state) => {
                ITS.lock().states[unit] = Some(state);
                ok = true;
            }
            Err(e) => kprintln!("ITS {:#x} пропущен — {e}", u.base),
        }
    }
    if !ok {
        return Err("нет доступных ITS");
    }
    ITS.lock().lpis = Some(Lpis { prop, used: 0 });
    if let Err(e) = join() {
        let mut g = ITS.lock();
        for s in g.states.iter_mut().flatten() {
            s.stalled = true;
        }
        return Err(e);
    }
    let g = ITS.lock();
    let first = g.first().ok_or("нет доступных ITS")?;
    Ok(Some(Info {
        base: first.base,
        unit: first.unit,
        count: g.states.iter().flatten().filter(|s| !s.stalled).count(),
        dev_bits: first.dev_bits,
        itt_entry: first.itt_entry,
    }))
}

fn prepare(unit: usize, phandle: u32, base: u64) -> Result<State, &'static str> {
    let regs = Window::map(base, ITS_SIZE).ok_or("окно ITS не отобразилось")?;
    if regs.read32(GITS_CTLR) & CTLR_ENABLED != 0 {
        regs.write32(GITS_CTLR, 0);
    }
    if !wait(|| regs.read32(GITS_CTLR) & CTLR_QUIESCENT != 0) {
        return Err("ITS не успокоился");
    }
    let typer = regs.read64(GITS_TYPER);
    if typer & 1 == 0 {
        return Err("ITS без физических LPI");
    }
    let itt_entry = ((typer >> 4) & 0xf) as usize + 1;
    let dev_bits = (((typer >> 13) & 0x1f) as u32 + 1).min(DEVBITS_MAX);
    let pta = typer & (1 << 19) != 0;
    let hcc = ((typer >> 24) & 0xff) as usize;
    let cid_bits = if typer & (1 << 36) == 0 {
        16
    } else {
        (typer >> 32 & 0xf) + 1
    };
    let collection_limit = (1usize << cid_bits)
        .min(if hcc == 0 { COLLECTIONS } else { hcc })
        .min(COLLECTIONS);

    let mut tables = [None, None];
    for n in 0..8 {
        let off = GITS_BASER + 8 * n;
        let b = regs.read64(off);
        let ty = (b >> BASER_TYPE) & 0b111;
        let esize = ((b >> BASER_ESIZE) & 0x1f) as usize + 1;
        let (entries, slot) = match ty {
            BASER_TYPE_DEVICE => (1usize << dev_bits, 0),
            BASER_TYPE_COLLECTION if hcc == 0 => (COLLECTIONS, 1),
            _ => continue,
        };
        let bytes = (entries * esize).next_multiple_of(TABLE_PAGE);
        let t = Block::for_bytes(bytes).ok_or("нет памяти под таблицы ITS")?;
        let pages = (bytes / TABLE_PAGE) as u64;
        if t.pa() & !BASER_ADDR != 0 || tables[slot].is_some() {
            return Err("недопустимый адрес или повторная таблица ITS");
        }
        regs.write64(
            off,
            BASER_VALID
                | WB_IS
                | (ty << BASER_TYPE)
                | ((esize as u64 - 1) << BASER_ESIZE)
                | (t.pa() & BASER_ADDR)
                | BASER_PAGE_64K
                | (pages - 1),
        );
        let back = regs.read64(off);
        if back & BASER_PAGE_SIZE != BASER_PAGE_64K {
            return Err("ITS не принял страницы таблиц по 64 КиБ");
        }
        // BASER[51:48] относится к размеру записи. При страницах 64 КиБ
        // старшие биты адреса хранятся в [15:12], у нас они равны нулю.
        let mask = BASER_VALID | BASER_ADDR | 0xf000 | 0xff;
        if back & mask != (BASER_VALID | t.pa() | (pages - 1)) {
            return Err("ITS не принял адрес или размер таблицы");
        }
        if back & SHAREABILITY == 0 {
            return Err("ITS читает таблицы некогерентно — пока не поддерживается");
        }
        tables[slot] = Some(t);
    }
    if tables[0].is_none() || (hcc == 0 && tables[1].is_none()) {
        return Err("ITS не предоставил таблицы устройств или коллекций");
    }
    let cmdq = Block::for_bytes(CMDQ_BYTES).ok_or("нет памяти под очередь ITS")?;
    // Размер — в страницах по 4 КиБ минус 1. CREADR продвигается и при
    // чтении чужих нулей, поэтому сверяем CBASER до включения ITS.
    if cmdq.pa() & !CBASER_ADDR != 0 || !cmdq.pa().is_multiple_of(64 << 10) {
        return Err("недопустимый адрес очереди ITS");
    }
    let queue = BASER_VALID | cmdq.pa() | (CMDQ_BYTES / 4096 - 1) as u64;
    regs.write64(GITS_CBASER, queue | WB_IS);
    let back = regs.read64(GITS_CBASER);
    if back & (BASER_VALID | CBASER_ADDR | 0xff) != queue || back & SHAREABILITY == 0 {
        return Err("ITS не принял адрес, размер или разделяемость очереди");
    }
    regs.write64(GITS_CWRITER, 0);
    Ok(State {
        unit,
        phandle,
        regs,
        base,
        cmdq,
        cwriter: 0,
        _tables: tables,
        pta,
        collection_limit,
        ready: 0,
        next_cpu: smp::boot_index(),
        itt_entry,
        dev_bits,
        id_bits: ((typer >> 8) & 31) as u32,
        stalled: false,
    })
}

impl State {
    fn add_collection(&mut self, pa: u64, processor: u64) -> Result<Collection, &'static str> {
        let base = if self.pta { pa } else { processor << 16 };
        if self.ready >= self.collection_limit
            || base & !0x0007_ffff_ffff_0000 != 0
            || TARGETS
                .iter()
                .filter_map(InitCell::get)
                .filter_map(|t| t.routes[self.unit])
                .any(|c| c.rd == base)
        {
            return Err("нет отдельной коллекции или редистрибьютора ITS");
        }
        let id = self.ready as u16;
        // Не выдаём повторно номер, уже увиденный контроллером.
        self.ready += 1;
        if id == 0 {
            arch::dma_wmb();
            self.regs.write32(GITS_CTLR, CTLR_ENABLED);
            if self.regs.read32(GITS_CTLR) & CTLR_ENABLED == 0 {
                return Err("ITS не включился");
            }
        }
        self.submit([CMD_MAPC, 0, CMD_VALID | base | u64::from(id), 0])?;
        self.submit([CMD_SYNC, 0, base, 0])?;
        self.wait_idle()?;
        Ok(Collection { id, rd: base })
    }

    fn choose(&mut self, cpu: Option<usize>) -> Result<(usize, Collection), Error> {
        if let Some(cpu) = cpu {
            return destination(self.unit, cpu)
                .map(|d| (cpu, d))
                .ok_or(Error::OutOfRange);
        }
        for _ in 0..COLLECTIONS {
            let cpu = self.next_cpu;
            self.next_cpu = (cpu + 1) % COLLECTIONS;
            if let Some(d) = destination(self.unit, cpu) {
                return Ok((cpu, d));
            }
        }
        Err(Error::NotSupported)
    }

    /// Подать команду (32 байта).
    fn submit(&mut self, cmd: [u64; 4]) -> Result<(), &'static str> {
        let next = (self.cwriter + 32) % CMDQ_BYTES;
        let regs = self.regs;
        if !wait(|| regs.read64(GITS_CREADR) & QUEUE_OFFSET != next as u64) {
            return Err("очередь команд ITS не освобождается");
        }
        let w = self.cwriter / 8;
        for (i, &v) in cmd.iter().enumerate() {
            self.cmdq.write(w + i, v);
        }
        arch::dma_wmb();
        self.cwriter = next;
        regs.write64(GITS_CWRITER, next as u64);
        Ok(())
    }

    /// Дождаться исполнения всего поданного.
    fn wait_idle(&mut self) -> Result<(), &'static str> {
        let (regs, target) = (self.regs, self.cwriter as u64);
        let done = wait(|| {
            let r = regs.read64(GITS_CREADR);
            r & QUEUE_OFFSET == target || r & CREADR_STALLED != 0
        });
        if regs.read64(GITS_CREADR) & CREADR_STALLED != 0 {
            kprintln!("ITS: команда отвергнута — очередь встала");
            self.stalled = true;
            return Err("ITS отверг команду");
        }
        if done {
            Ok(())
        } else {
            Err("ITS не исполнил команды")
        }
    }

}
impl Lpis {
    /// Байт настройки LPI с номером `i` (от 8192).
    fn set_lpi(&mut self, i: u32, v: u8) {
        let (w, shift) = (i as usize / 8, (i % 8) * 8);
        let old = self.prop.read(w) & !(0xff << shift);
        self.prop.write(w, old | (u64::from(v) << shift));
        arch::dma_wmb();
    }

}
impl State {
    fn run(&mut self, cmds: &[[u64; 4]]) -> Result<(), Error> {
        if self.stalled {
            return Err(Error::BadState);
        }
        for &c in cmds {
            self.submit(c).map_err(|_| Error::Internal)?;
        }
        self.wait_idle().map_err(|_| Error::Internal)?;
        #[cfg(debug_assertions)]
        {
            use core::sync::atomic::Ordering;
            if FAIL_LEFT.load(Ordering::Relaxed) > 0 {
                FAIL_LEFT.fetch_sub(1, Ordering::Relaxed);
                return Err(Error::Internal);
            }
        }
        Ok(())
    }
}

/// Адрес звонка ITS для устройств.
pub fn doorbell(phandle: u32) -> Option<u64> {
    ITS.lock().lookup(phandle).map(|s| s.base + TRANSLATER)
}

#[derive(Clone, Copy)]
struct Route {
    event: u16,
    cpu: u16,
}

#[derive(Clone, Copy)]
pub struct Vector {
    pub lpi: u32,
    pub cpu: usize,
    pub event: u16,
}

/// Одна ITT на весь срок владения DeviceID. Слот маршрута индексируется
/// по LPI, поэтому таблица не растёт вместе с числом записей MSI-X в BAR.
pub struct Device {
    unit: usize,
    id: u32,
    itt: Option<Block>,
    events: u16,
    size: u32,
    routes: [Route; super::LPI_MAX],
    used: u64,
    failed: bool,
}

impl Device {
    #[cfg(debug_assertions)]
    pub fn new(id: u32, events: u16) -> Result<Self, Error> {
        let phandle = ITS.lock().first().ok_or(Error::NotSupported)?.phandle;
        Self::at(phandle, id, events)
    }
    pub fn at(phandle: u32, id: u32, events: u16) -> Result<Self, Error> {
        let g = ITS.lock();
        let s = g.lookup(phandle).ok_or(Error::NotSupported)?;
        if id >> s.dev_bits != 0 || !(1..=2048).contains(&events) {
            return Err(Error::OutOfRange);
        }
        let entries = events.max(2).next_power_of_two();
        let size = entries.ilog2() - 1;
        if size > s.id_bits {
            return Err(Error::NotSupported);
        }
        let itt = Block::for_bytes(s.itt_entry * usize::from(entries)).ok_or(Error::NoMemory)?;
        if itt.pa() & !ITT_ADDR != 0 {
            return Err(Error::OutOfRange);
        }
        Ok(Self {
            unit: s.unit,
            id,
            itt: Some(itt),
            events,
            size,
            routes: [Route { event: 0, cpu: 0 }; super::LPI_MAX],
            used: 0,
            failed: false,
        })
    }

    pub fn vectors(&self) -> impl Iterator<Item = Vector> + '_ {
        self.routes.iter().enumerate().filter_map(|(i, r)| {
            (self.used & (1 << i) != 0).then_some(Vector {
                lpi: LPI_BASE + i as u32,
                cpu: usize::from(r.cpu),
                event: r.event,
            })
        })
    }

    pub fn get(&self, event: u16) -> Option<Vector> {
        self.vectors().find(|r| r.event == event)
    }

    /// MAPD нужен только для первого события. При отказе следующего
    /// снимаем только новое событие, сохраняя действующие привязки.
    pub fn add(&mut self, event: u16, cpu: Option<usize>) -> Result<Vector, Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if event >= self.events {
            return Err(Error::OutOfRange);
        }
        if self.get(event).is_some() {
            return Err(Error::AlreadyExists);
        }
        let mut g = ITS.lock();
        let (s, pool) = g.pair(self.unit).ok_or(Error::NotSupported)?;
        if s.stalled {
            return Err(Error::BadState);
        }
        let i = (!pool.used).trailing_zeros();
        if i >= LPIS {
            return Err(Error::NoResources);
        }
        let (cpu, target) = s.choose(cpu)?;
        let itt = self.itt.as_ref().ok_or(Error::BadState)?;
        let dev = u64::from(self.id) << 32;
        let lpi = LPI_BASE + i;
        let ev = u64::from(event);
        let first = self.used == 0;
        let sync = [CMD_SYNC, 0, target.rd, 0];
        let commands = [
            [
                CMD_MAPD | dev,
                u64::from(self.size),
                CMD_VALID | itt.pa(),
                0,
            ],
            [
                CMD_MAPTI | dev,
                (u64::from(lpi) << 32) | ev,
                u64::from(target.id),
                0,
            ],
            [CMD_INV | dev, ev, 0, 0],
            sync,
        ];
        pool.used |= 1 << i;
        pool.set_lpi(i, LPI_ON);
        let result = s.run(&commands[usize::from(!first)..]);
        if result.is_err() {
            pool.set_lpi(i, 0);
            let undo = if first {
                [CMD_MAPD | dev, 0, 0, 0]
            } else {
                [CMD_DISCARD | dev, ev, 0, 0]
            };
            if s.run(&[undo, sync]).is_ok() {
                pool.used &= !(1 << i);
                return Err(Error::Internal);
            }
            // Неизвестно, видит ли ITS эту запись. Блокируем новые
            // назначения. Drop сохранит всю ITT и занятые номера.
            self.failed = true;
        }
        self.used |= 1 << i;
        self.routes[i as usize] = Route {
            event,
            cpu: cpu as u16,
        };
        result.map(|()| Vector { lpi, cpu, event })
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Меняется только коллекция существующего события. Не освобождаем
    /// LPI и ITT, не меняем получателя или его статистику. Уже принятый
    /// старым ЦП сигнал может завершиться после переноса.
    pub fn route(&mut self, event: u16, cpu: usize) -> Result<(), Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if event >= self.events {
            return Err(Error::OutOfRange);
        }
        let v = self.get(event).ok_or(Error::NotFound)?;
        let old = destination(self.unit, v.cpu).ok_or(Error::BadState)?;
        let new = destination(self.unit, cpu).ok_or(Error::OutOfRange)?;
        let mut g = ITS.lock();
        let (s, _) = g.pair(self.unit).ok_or(Error::NotSupported)?;
        if s.stalled {
            return Err(Error::BadState);
        }
        if cpu == v.cpu {
            return Ok(());
        }
        // SYNC исходного редистрибьютора после MOVI. Ждём также
        // новый редистрибьютор, в том числе при обратном переносе.
        let move_to = |s: &mut State, from: Collection, to: Collection| {
            s.run(&[
                [
                    CMD_MOVI | (u64::from(self.id) << 32),
                    u64::from(event),
                    u64::from(to.id),
                    0,
                ],
                [CMD_SYNC, 0, from.rd, 0],
                [CMD_SYNC, 0, to.rd, 0],
            ])
        };
        if let Err(e) = move_to(s, old, new) {
            // Первая команда могла успеть изменить ITT. Если возврат
            // тоже не подтверждён, больше нельзя сообщать старую цель
            // как действующую или отдавать её номер другому устройству.
            if move_to(s, new, old).is_err() {
                self.failed = true;
            }
            return Err(e);
        }
        self.routes[(v.lpi - LPI_BASE) as usize].cpu = cpu as u16;
        Ok(())
    }

    /// Отменить только что добавленное событие. Последнюю запись
    /// снимает remove вместе с MAPD.
    pub fn discard(&mut self, v: Vector) -> bool {
        let Some(target) = destination(self.unit, v.cpu) else {
            return false;
        };
        if self.used.count_ones() < 2 || !self.get(v.event).is_some_and(|r| r.lpi == v.lpi) {
            return false;
        }
        let mut g = ITS.lock();
        let Some((s, pool)) = g.pair(self.unit) else {
            return false;
        };
        let i = v.lpi - LPI_BASE;
        pool.set_lpi(i, 0);
        let dev = u64::from(self.id) << 32;
        let done = s
            .run(&[
                [CMD_DISCARD | dev, u64::from(v.event), 0, 0],
                [CMD_SYNC, 0, target.rd, 0],
            ])
            .is_ok();
        if done {
            pool.used &= !(1 << i);
            self.used &= !(1 << i);
        } else {
            self.failed = true;
        }
        done
    }

    /// Функция уже замаскирована. Перед возвратом ITT ждём снятия
    /// каждой привязки на её редистрибьюторе и снятия самого DeviceID.
    pub fn remove(mut self) -> bool {
        if self.used == 0 {
            return true;
        }
        let mut g = ITS.lock();
        let Some((s, pool)) = g.pair(self.unit) else {
            return false;
        };
        let dev = u64::from(self.id) << 32;
        let mut last = None;
        let mut confirmed = !self.failed;
        for v in self.vectors() {
            pool.set_lpi(v.lpi - LPI_BASE, 0);
            let Some(target) = destination(self.unit, v.cpu) else {
                confirmed = false;
                continue;
            };
            let sync = [CMD_SYNC, 0, target.rd, 0];
            confirmed &= s
                .run(&[[CMD_DISCARD | dev, u64::from(v.event), 0, 0], sync])
                .is_ok();
            last = Some(sync);
        }
        if let Some(sync) = last {
            confirmed &= s.run(&[[CMD_MAPD | dev, 0, 0, 0], sync]).is_ok();
            if confirmed {
                pool.used &= !self.used;
                self.used = 0;
            }
        }
        self.used == 0
    }
}

/// Возвращать кадры при неподтверждённом откате или снятии нельзя.
/// Команды с ожиданием здесь не подаются, они выполняются в remove.
impl Drop for Device {
    fn drop(&mut self) {
        if self.used == 0 {
            return;
        }
        if let Some(itt) = self.itt.take() {
            core::mem::forget(itt);
        }
        HELD.fetch_add(self.used.count_ones(), Ordering::Relaxed);
        #[cfg(debug_assertions)]
        LAST_HELD.store(LPI_BASE + self.used.trailing_zeros(), Ordering::Relaxed);
        kprintln!(
            "ITS: снятие векторов устройства {} не подтверждено, ITT и {} LPI удержаны",
            self.id,
            self.used.count_ones()
        );
    }
}

#[cfg(debug_assertions)]
pub struct TestVector {
    pub lpi: u32,
    cpu: usize,
    device: Device,
}

#[cfg(debug_assertions)]
pub fn map_on(id: u32, cpu: Option<usize>) -> Result<TestVector, Error> {
    let mut device = Device::new(id, 1)?;
    let v = device.add(0, cpu)?;
    Ok(TestVector {
        lpi: v.lpi,
        cpu: v.cpu,
        device,
    })
}

#[cfg(debug_assertions)]
pub fn map_vector(id: u32) -> Result<TestVector, Error> {
    map_on(id, None)
}

#[cfg(debug_assertions)]
pub fn unmap_vector(v: TestVector) {
    v.device.remove();
}

/// Проверка коллекции без DMA. Событие принимает обычный диспетчер LPI.
#[cfg(debug_assertions)]
pub fn send_test(v: &TestVector) -> Result<(), Error> {
    const CMD_INT: u64 = 3;
    let target = destination(v.device.unit,v.cpu).ok_or(Error::BadState)?;
    ITS.lock().pair(v.device.unit).ok_or(Error::NotSupported)?.0.run(&[
        [CMD_INT | (u64::from(v.device.id) << 32), 0, 0, 0],
        [CMD_SYNC, 0, target.rd, 0],
    ])
}
