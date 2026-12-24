// SPDX-License-Identifier: Apache-2.0
//! SMMUv3 (раздел 12.5, ADR 033): SMMU программирует только ядро.
//!
//! Таблица потоков (STE на StreamID), контекстный дескриптор (CD) на домен, очередь команд
//! и очередь событий лежат в кадрах ядра (`frames::Block`); таблицы страниц домена — формат
//! VMSAv8-64 этапа 1 (`aid_mm::Mapper`) с атрибутами пользовательских страниц: запись
//! привязана к ASID домена (nG), доступна непривилегированной транзакции, не исполняется.
//! По умолчанию всё заблокировано: поток без домена отвергается (STE пуст или «abort»),
//! а пока SMMU выключена — глобальный обход тоже «abort» (GBPA).
//!
//! До четырёх выделенных SMMUv3 на платформу. Этап 1 без подпотоков (один CD
//! на домен); таблицы и очереди SMMU читает когерентно (`dma-coherent` и IDR0.COHACC);
//! завершение команд — опросом CMDQ_CONS. События разбирает `drain` — из прерывания
//! очереди событий и по требованию: отказы идут доменам (`dma::on_fault`) и в сводку.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use aid_abi::Error;
use aid_mm::{Attrs, Granule, Mapper, Retired, pte};

use crate::frames::{self, Block};
use crate::lock::SpinLock;
use crate::mm::{self, FrameStore};
use crate::mmio::Window;
use crate::platform::{Io, Smmu, MAX_SMMUS};
use crate::{arch, irq, kprintln, timer};

const IDR0: usize = 0x0;
const IDR1: usize = 0x4;
const IDR5: usize = 0x14;
const CR0: usize = 0x20;
const CR0ACK: usize = 0x24;
const CR1: usize = 0x28;
const CR2: usize = 0x2c;
const GBPA: usize = 0x44;
const IRQ_CTRL: usize = 0x50;
const IRQ_CTRLACK: usize = 0x54;
const GERROR: usize = 0x60;
const GERRORN: usize = 0x64;
const STRTAB_BASE: usize = 0x80;
const STRTAB_BASE_CFG: usize = 0x88;
const CMDQ_BASE: usize = 0x90;
const CMDQ_PROD: usize = 0x98;
const CMDQ_CONS: usize = 0x9c;
const EVTQ_BASE: usize = 0xa0;
/// Указатели очереди событий — на странице 1 регистров.
const EVTQ_PROD: usize = 0x1_00a8;
const EVTQ_CONS: usize = 0x1_00ac;
/// Регистров — две страницы по 64 КиБ.
const REGS_SIZE: u64 = 0x2_0000;

const CR0_SMMUEN: u32 = 1 << 0;
const CR0_EVTQEN: u32 = 1 << 2;
const CR0_CMDQEN: u32 = 1 << 3;
const GBPA_UPDATE: u32 = 1 << 31;
const GBPA_ABORT: u32 = 1 << 20;
/// CR1: очереди и таблицы — Write-Back с выделением, внутренняя разделяемость.
const CR1_WB_ISH: u32 = (1 << 0) | (1 << 2) | (3 << 4) | (1 << 6) | (1 << 8) | (3 << 10);
const CR2_RECINVSID: u32 = 1 << 1;
const CR2_PTM: u32 = 1 << 2;
const GERROR_CMDQ_ERR: u32 = 1 << 0;
const IRQ_GERROR: u32 = 1 << 0;
const IRQ_EVTQ: u32 = 1 << 2;
/// Приоритет прерываний SMMU: как у прерываний драйверов.
const IRQ_PRIORITY: u8 = 0xa0;
/// Признак переполнения очереди событий в EVTQ_PROD (его подтверждают в EVTQ_CONS).
const EVTQ_OVFLG: u32 = 1 << 31;
/// Адрес в регистрах `*_BASE`: биты [51:5] (таблица потоков — [51:6]).
const BASE_ADDR: u64 = 0x000f_ffff_ffff_ffe0;
/// Атрибут чтения (RA, у очереди событий — WA) в `*_BASE`.
const BASE_ALLOC: u64 = 1 << 62;

const CMD_CFGI_STE_RANGE: u64 = 0x04;
const CMD_CFGI_ALL: [u64; 2] = [CMD_CFGI_STE_RANGE, 31];
const CMD_TLBI_NH_ASID: u64 = 0x11;
const CMD_TLBI_EL2_ALL: u64 = 0x20;
const CMD_TLBI_NSNH_ALL: u64 = 0x30;
const CMD_SYNC: u64 = 0x46;

const STE_WORDS: usize = 8;
const STE_V: u64 = 1;
const STE_CFG_ABORT: u64 = 0;
const STE_CFG_S1: u64 = 5 << 1;
const STE_S1CTXPTR: u64 = 0x000f_ffff_ffff_ffc0;
/// Обход CD — Write-Back с выделением при чтении, внутренняя разделяемость; мир NS-EL1.
const STE1_S1_WB_ISH: u64 = (1 << 2) | (1 << 4) | (3 << 6);

const CD_EPD1: u64 = 1 << 30;
const CD_V: u64 = 1 << 31;
const CD_AA64: u64 = 1 << 41;
/// Отказы трансляции записываются в очередь событий.
const CD_R: u64 = 1 << 45;
/// Отказ завершает транзакцию ошибкой (а не чтением нулей).
const CD_A: u64 = 1 << 46;
/// ASID домена не делит пространство с широковещательными TLBI ЦП.
const CD_ASET: u64 = 1 << 47;
const CD_TTB0: u64 = 0x000f_ffff_ffff_fff0;

/// Двухуровневая таблица: в таблице второго уровня 2^8 STE (16 КиБ).
const SPLIT: u32 = 8;
/// При RID = StreamID для всех 256 шин PCIe нужны 16 бит.
const L1_LOG2_MAX: u32 = 16 - SPLIT;
const L1_MAX: usize = 1 << L1_LOG2_MAX;
/// Линейная таблица — не больше 2^10 STE (64 КиБ).
const LINEAR_LOG2_MAX: u32 = 10;
/// Разрядность IOVA домена: 512 ГиБ, три уровня таблиц у обеих гранул.
pub const IOVA_BITS: u32 = aid_abi::dma::IOVA_BITS;
/// ASID доменов: 1..ASIDS (0 не выдаётся).
const ASIDS: usize = 256;
/// Срок ожидания ответа SMMU (подтверждение CR0, исполнение команд).
const WAIT_NS: u64 = 100_000_000;

/// Очередь в кольцевом буфере: индекс с битом круга, как в регистрах PROD/CONS.
struct Queue {
    mem: Block,
    log2: u32,
    /// Своя сторона: PROD у очереди команд, CONS у очереди событий.
    pos: u32,
}

impl Queue {
    const fn mask(&self) -> u32 {
        (2 << self.log2) - 1
    }

    const fn index(&self, v: u32) -> usize {
        (v & ((1 << self.log2) - 1)) as usize
    }

    const fn next(&self, v: u32) -> u32 {
        (v + 1) & self.mask()
    }

    /// Полна: индексы равны, биты круга разные.
    const fn full(&self, prod: u32, cons: u32) -> bool {
        (prod ^ cons) & self.mask() == 1 << self.log2
    }
}

/// Таблица потоков: линейная или двухуровневая (таблицы второго уровня заводятся при
/// первой привязке потока из их диапазона).
struct Strtab {
    /// Линейная таблица STE или первый уровень двухуровневой.
    base: Block,
    two_level: bool,
}

struct State {
    regs: Window,
    cmdq: Queue,
    evtq: Queue,
    strtab: Strtab,
    /// StreamID таблицы: меньше 2^sid_bits.
    sid_bits: u32,
    granule: Granule,
    /// IPS доменов — кодом CD (как TCR_EL1.IPS).
    ips: u64,
    phandle: u32,
    polled: bool,
    asids: [u64; ASIDS / 64],
    /// Событий, потерянных при переполнении очереди.
    overflows: u32,
    faults: (u64, u32, u64),
}

/// Массив владельцев таблиц второго уровня сразу живёт в статической
/// памяти. Конструирование State на загрузочном стеке его не копирует.
type L2Tables = [Option<Block>; L1_MAX];

struct Controller {
    state: Option<State>,
    /// После отказа запуска оборудование ещё может использовать очереди.
    held: Option<State>,
    l2: L2Tables,
}

// Одна блокировка сохраняет порядок с доставкой ошибок, но таблицы,
// очереди, занятые ASID и удержанные ресурсы принадлежат конкретной SMMU.
static SMMU: SpinLock<[Controller; MAX_SMMUS]> = SpinLock::ranked(
    crate::lock::rank::SMMU,
    [const {
        Controller {
            state: None,
            held: None,
            l2: [const { None }; L1_MAX],
        }
    }; MAX_SMMUS],
);
/// Сведения о запущенной SMMU.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub unit: usize,
    pub ready: usize,
    pub base: u64,
    pub sid_bits: u32,
    pub two_level: bool,
    pub granule: Granule,
    pub oas_bits: u32,
    pub stage2: bool,
}

/// Ждать `cond` не дольше `WAIT_NS`.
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

fn write_cr0(regs: &Window, v: u32) -> Result<(), &'static str> {
    regs.write32(CR0, v);
    if wait(|| regs.read32(CR0ACK) == v) {
        Ok(())
    } else {
        Err("SMMU не подтвердила CR0")
    }
}

fn set_gbpa_abort(regs: &Window) -> Result<(), &'static str> {
    if !wait(|| regs.read32(GBPA) & GBPA_UPDATE == 0) {
        return Err("предыдущее обновление GBPA не завершено");
    }
    let current = regs.read32(GBPA);
    regs.write32(GBPA, current | GBPA_UPDATE | GBPA_ABORT);
    if wait(|| regs.read32(GBPA) & (GBPA_UPDATE | GBPA_ABORT) == GBPA_ABORT) {
        Ok(())
    } else {
        Err("SMMU не приняла GBPA")
    }
}

/// Каждый контроллер получает отдельную таблицу. Устройства с
/// неизвестным или неоднозначным владельцем не получают DMA.
pub fn init(
    io: &Io,
    handlers: &mut irq::Setup,
    msi: Option<core::ops::Range<u32>>,
) -> Result<Option<Info>, &'static str> {
    let units = io.smmus();
    if units.is_empty() {
        return Ok(None);
    }
    if SMMU
        .lock()
        .iter()
        .any(|c| c.state.is_some() || c.held.is_some())
    {
        return Err("повторная инициализация SMMU");
    }
    for (i, u) in units.iter().enumerate() {
        if matches!(u.phandle, 0 | u32::MAX)
            || u.base == 0
            || u.base.checked_add(u.size).is_none()
            || !u.base.is_multiple_of(0x1_0000)
            || units[..i].iter().any(|v| {
                v.phandle == u.phandle || (v.base + v.size > u.base && u.base + u.size > v.base)
            })
        {
            return Err("неоднозначная топология SMMU");
        }
    }
    let shifted = cfg!(debug_assertions)
        && units.len() == 1
        && crate::bootargs::cmdline()
            .split_ascii_whitespace()
            .any(|a| a == "aid.smmu_test=second");
    let mut first = None;
    let mut count = 0;
    let mut last = None;
    for (i, &desc) in units.iter().enumerate() {
        let unit = i + usize::from(shifted);
        if desc.foreign
            || !io.pci_hosts().iter().any(|p| {
                p.iommu_map[..p.iommu_count]
                    .iter()
                    .any(|m| m.phandle == desc.phandle)
            })
        {
            kprintln!(
                "@aid:smmu-unit base={:#x} state=firmware phandle={} size={:#x}",
                desc.base,
                desc.phandle,
                desc.size
            );
            continue;
        }
        let poll = msi
            .as_ref()
            .is_some_and(|span| span.contains(&desc.eventq) || span.contains(&desc.gerror));
        match init_one(unit, desc, handlers, msi.is_some(), poll) {
            Ok(info) => {
                kprintln!(
                    "@aid:smmu-unit base={:#x} state=active slot={unit} phandle={}",
                    desc.base,
                    desc.phandle
                );
                first.get_or_insert(info);
                count += 1;
            }
            Err(e) => {
                kprintln!("SMMU {:#x} пропущена — {e}", desc.base);
                last = Some(e);
            }
        }
    }
    let Some(mut info) = first else {
        // Если контроллеры целиком оставлены прошивке, попыток запуска не было.
        return last.map_or(Ok(None), Err);
    };
    info.ready = count;
    Ok(Some(info))
}

/// И таблица, и минимальное отображение домена должны помещаться
/// в один кадр ядра. Соседние кадры могут иметь разных владельцев.
pub(super) fn domain_granule(frame: Granule, k4: bool, k16: bool) -> Option<Granule> {
    match (frame, k4, k16) {
        (Granule::K16, _, true) => Some(Granule::K16),
        (_, true, _) => Some(Granule::K4),
        _ => None,
    }
}

fn init_one(
    unit: usize,
    desc: Smmu,
    handlers: &mut irq::Setup,
    msi4k: bool,
    polled: bool,
) -> Result<Info, &'static str> {
    if desc.size < REGS_SIZE {
        return Err("окно регистров SMMU меньше двух страниц");
    }
    let regs = Window::map(desc.base, REGS_SIZE).ok_or("окно регистров SMMU не отобразилось")?;
    // Сначала — запретить обход и выключить (если включила прошивка): SMMU, которую ядро
    // не смогло запустить, DMA не пропускает.
    set_gbpa_abort(&regs)?;
    write_cr0(&regs, 0)?;
    if crate::bootargs::smmu_off() {
        return Err("выключена параметром aid.smmu=off");
    }
    let (idr0, idr1, idr5) = (regs.read32(IDR0), regs.read32(IDR1), regs.read32(IDR5));
    if idr0 & (1 << 1) == 0 {
        return Err("SMMU без этапа 1");
    }
    if (idr0 >> 2) & 0b10 == 0 {
        return Err("SMMU без таблиц AArch64");
    }
    if (idr0 >> 21) & 0b11 == 0b11 {
        return Err("SMMU только с таблицами big-endian");
    }
    if idr0 & (1 << 4) == 0 || !desc.coherent || crate::bootargs::coherent_off() {
        return Err("SMMU без когерентного доступа к таблицам — пока не поддерживается");
    }
    if idr1 & (0b11 << 29) != 0 {
        return Err("предустановленные таблицы или очереди SMMU — не поддерживаются");
    }
    let frame = mm::state().granule;
    let supported = |bit: u32, disable: &str| {
        idr5 & (1u32 << bit) != 0
            && !(cfg!(debug_assertions)
                && crate::bootargs::cmdline()
                    .split_ascii_whitespace()
                    .any(|a| a == disable))
    };
    // Проверка может только убрать возможность, заявленную IDR5.
    let k4 = supported(4, "aid.smmu_test=16k-only");
    let k16 = supported(5, "aid.smmu_test=4k-only");
    // У GICv2m окно MSI ровно 4 КиБ. При наличии выбора не открываем
    // соседние регистры даже при грануле ядра 16 КиБ.
    let Some(granule) = domain_granule(frame, k4, k16 && !(k4 && msi4k)) else {
        kprintln!(
            "@aid:smmu-page frame={} k4={} k16={} state=blocked",
            frame.name(),
            u8::from(k4),
            u8::from(k16)
        );
        return Err("гранулы SMMU не помещаются в кадр ядра");
    };
    let oas = idr5 & 0b111;
    let oas_bits = [32, 36, 40, 42, 44, 48, 52]
        .get(oas as usize)
        .copied()
        .unwrap_or(48);
    // Выходные адреса aid-mm — до 48 бит.
    let ips = u64::from(oas.min(5));
    let hyp = idr0 & (1 << 9) != 0;
    let two_level_ok = (idr0 >> 27) & 0b11 == 0b01;
    let sid_size = idr1 & 0x3f;

    regs.write32(CR1, CR1_WB_ISH);
    regs.write32(CR2, CR2_PTM | CR2_RECINVSID);

    let two_level = two_level_ok && sid_size > LINEAR_LOG2_MAX;
    let (bytes, cfg, sid_bits) = if two_level {
        let log2 = sid_size.min(SPLIT + L1_LOG2_MAX);
        (
            (1 << (log2 - SPLIT)) * 8,
            (1 << 16) | (SPLIT << 6) | log2,
            log2,
        )
    } else {
        let log2 = sid_size.min(LINEAR_LOG2_MAX);
        ((1 << log2) * STE_WORDS * 8, log2, log2)
    };
    let free_before = frames::free_frames();
    let strtab = Strtab {
        base: Block::for_bytes(bytes).ok_or("нет памяти под SMMU")?,
        two_level,
    };
    if strtab.base.pa() & !STE_S1CTXPTR != 0 {
        return Err("недопустимый адрес таблицы потоков SMMU");
    }
    regs.write64(STRTAB_BASE, BASE_ALLOC | (strtab.base.pa() & STE_S1CTXPTR));
    regs.write32(STRTAB_BASE_CFG, cfg);
    if regs.read64(STRTAB_BASE) & STE_S1CTXPTR != strtab.base.pa()
        || regs.read32(STRTAB_BASE_CFG) != cfg
    {
        return Err("SMMU не приняла таблицу потоков");
    }

    let clog2 = ((idr1 >> 21) & 0x1f).min(8);
    let cmdq = Queue {
        mem: Block::for_bytes((1 << clog2) * 16).ok_or("нет памяти под SMMU")?,
        log2: clog2,
        pos: 0,
    };
    regs.write64(
        CMDQ_BASE,
        BASE_ALLOC | (cmdq.mem.pa() & BASE_ADDR) | u64::from(clog2),
    );
    regs.write32(CMDQ_PROD, 0);
    regs.write32(CMDQ_CONS, 0);
    let elog2 = ((idr1 >> 16) & 0x1f).min(7);
    let evtq = Queue {
        mem: Block::for_bytes((1 << elog2) * 32).ok_or("нет памяти под SMMU")?,
        log2: elog2,
        pos: 0,
    };
    regs.write64(
        EVTQ_BASE,
        BASE_ALLOC | (evtq.mem.pa() & BASE_ADDR) | u64::from(elog2),
    );
    regs.write32(EVTQ_PROD, 0);
    regs.write32(EVTQ_CONS, 0);
    for (offset, q) in [(CMDQ_BASE, &cmdq), (EVTQ_BASE, &evtq)] {
        if q.mem.pa() & !BASE_ADDR != 0
            || regs.read64(offset) & (BASE_ADDR | 31) != (q.mem.pa() | u64::from(q.log2))
        {
            return Err("SMMU не приняла адрес или размер очереди");
        }
    }
    arch::dma_wmb();

    let mut s = State {
        regs,
        cmdq,
        evtq,
        strtab,
        sid_bits,
        granule,
        ips,
        phandle: desc.phandle,
        polled,
        asids: [1, 0, 0, 0],
        overflows: 0,
        faults: (0, 0, 0),
    };
    // С момента первой записи CR0 ресурсы принадлежат контроллеру
    // вплоть до подтверждённого останова. В том числе при тайм-ауте.
    let mark = handlers.checkpoint();
    let mut begin = || -> Result<(), &'static str> {
        write_cr0(&s.regs, CR0_CMDQEN)?;
        #[cfg(debug_assertions)]
        if crate::bootargs::cmdline()
            .split_ascii_whitespace()
            .any(|a| a == "aid.smmu_test=init-abort")
        {
            return Err("контрольный отказ после включения очереди команд");
        }
        // Кэши конфигурации и TLB могли остаться от прошивки.
        s.submit(&[CMD_CFGI_ALL])?;
        if hyp {
            s.submit(&[[CMD_TLBI_EL2_ALL, 0]])?;
        }
        s.submit(&[[CMD_TLBI_NSNH_ALL, 0]])?;
        s.sync()
            .map_err(|_| "SMMU не исполнила начальные команды")?;
        write_cr0(&s.regs, CR0_CMDQEN | CR0_EVTQEN)?;
        // Прерывания (фронт): событие и глобальная ошибка. Нет линии — события разбирают по
        // требованию (`drain`), команды — всегда опрос.
        let mut irqs = 0;
        for (intid, bit, handler) in [
            (desc.eventq, IRQ_EVTQ, on_eventq as fn(u32)),
            (desc.gerror, IRQ_GERROR, on_gerror as fn(u32)),
        ] {
            if !polled
                && intid != 0
                && handlers
                    .register_spi(intid, true, handler, IRQ_PRIORITY)
                    .is_ok()
            {
                irqs |= bit;
            }
        }
        s.regs.write32(IRQ_CTRL, irqs);
        let regs = s.regs;
        if !wait(|| regs.read32(IRQ_CTRLACK) == irqs) {
            return Err("SMMU не подтвердила IRQ_CTRL");
        }
        if polled {
            kprintln!(
                "@aid:smmu-poll eventq={} gerror={} enabled={irqs}",
                desc.eventq,
                desc.gerror
            );
        }
        write_cr0(&s.regs, CR0_CMDQEN | CR0_EVTQEN | CR0_SMMUEN)?;
        #[cfg(debug_assertions)]
        if crate::bootargs::cmdline()
            .split_ascii_whitespace()
            .any(|a| a == "aid.smmu_test=init-hold")
        {
            return Err("контрольный отказ после включения SMMU");
        }
        Ok(())
    };
    if let Err(why) = begin() {
        let regs = s.regs;
        let settled = regs.read32(CR0ACK) == regs.read32(CR0);
        regs.write32(IRQ_CTRL, 0);
        let masked = wait(|| regs.read32(IRQ_CTRLACK) == 0);
        let stopped = write_cr0(&regs, 0).is_ok();
        let injection = cfg!(debug_assertions)
            && crate::bootargs::cmdline()
                .split_ascii_whitespace()
                .any(|a| a == "aid.smmu_test=init-hold");
        let retained = !settled || !masked || !stopped || injection;
        handlers.rollback(mark, retained);
        let blocks = (s.cmdq.mem.bytes() + s.evtq.mem.bytes() + s.strtab.base.bytes()) as u64
            / mm::state().granule.size();
        if retained {
            SMMU.lock()[unit].held = Some(s);
        } else {
            arch::dsb_sy();
            drop(s);
        }
        let cost = free_before
            .checked_sub(frames::free_frames())
            .unwrap_or(u64::MAX);
        let exact = blocks != 0 && cost == if retained { blocks } else { 0 };
        kprintln!(
            "@aid:smmu-init held={} frames={cost} allocated={blocks} exact={}",
            u8::from(retained),
            u8::from(exact)
        );
        return Err(why);
    }
    let info = Info {
        unit,
        ready: 1,
        base: desc.base,
        sid_bits,
        two_level,
        granule,
        oas_bits,
        stage2: idr0 & 1 != 0,
    };
    SMMU.lock()[unit].state = Some(s);
    Ok(info)
}

/// Сбой SMMU — в журнал; вызывающему — `INTERNAL`.
fn hw(e: &'static str) -> Error {
    kprintln!("SMMU: {e}");
    Error::Internal
}

/// Заказанные отказы подач команд (отладочное ядро, проверки путей отказа): пропустить
/// `FAIL_SKIP` подач, затем отказать `FAIL_LEFT` подачам подряд. Отказ — до записи в
/// очередь: команды не поданы, подтверждения нет (`CMD_SYNC` — тоже подача).
#[cfg(debug_assertions)]
static FAIL_SKIP: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
static FAIL_LEFT: AtomicU32 = AtomicU32::new(0);

/// Заказать отказы подач: после `skip` удачных — `count` отказов (0 — снять заказ).
#[cfg(debug_assertions)]
pub fn inject_failures(skip: u32, count: u32) {
    FAIL_SKIP.store(skip, Ordering::Relaxed);
    FAIL_LEFT.store(count, Ordering::Relaxed);
}

/// Эта подача — заказанный отказ (зовётся под блокировкой SMMU).
#[cfg(debug_assertions)]
fn injected() -> bool {
    if FAIL_LEFT.load(Ordering::Relaxed) == 0 {
        return false;
    }
    if FAIL_SKIP.load(Ordering::Relaxed) > 0 {
        FAIL_SKIP.fetch_sub(1, Ordering::Relaxed);
        return false;
    }
    FAIL_LEFT.fetch_sub(1, Ordering::Relaxed);
    true
}

impl State {
    /// Подать команды (по 16 байт); ждать места, если очередь полна.
    fn submit(&mut self, cmds: &[[u64; 2]]) -> Result<(), &'static str> {
        #[cfg(debug_assertions)]
        if injected() {
            return Err("заказанный отказ подачи");
        }
        for c in cmds {
            let full = |q: &Queue, regs: &Window| q.full(q.pos, regs.read32(CMDQ_CONS));
            if full(&self.cmdq, &self.regs) && !wait(|| !full(&self.cmdq, &self.regs)) {
                return Err("очередь команд SMMU не освобождается");
            }
            let i = self.cmdq.index(self.cmdq.pos);
            self.cmdq.mem.write(2 * i, c[0]);
            self.cmdq.mem.write(2 * i + 1, c[1]);
            self.cmdq.pos = self.cmdq.next(self.cmdq.pos);
        }
        arch::dma_wmb();
        self.regs.write32(CMDQ_PROD, self.cmdq.pos);
        Ok(())
    }

    /// Дождаться исполнения всего поданного: CMD_SYNC без сигнала и опрос CMDQ_CONS.
    fn sync(&mut self) -> Result<(), &'static str> {
        self.submit(&[[CMD_SYNC, 0]])?;
        let (target, mask) = (self.cmdq.pos, self.cmdq.mask());
        let regs = self.regs;
        let done = wait(|| {
            regs.read32(CMDQ_CONS) & mask == target
                || (regs.read32(GERROR) ^ regs.read32(GERRORN)) & GERROR_CMDQ_ERR != 0
        });
        let err = (regs.read32(GERROR) ^ regs.read32(GERRORN)) & GERROR_CMDQ_ERR != 0;
        if err {
            let cons = regs.read32(CMDQ_CONS);
            kprintln!(
                "SMMU: ошибка команды {:#x} (CMDQ_CONS {cons:#x})",
                (cons >> 24) & 0x7f
            );
            // Подтвердить ошибку; ошибочная команда так и стоит — очередь встала.
            regs.write32(GERRORN, regs.read32(GERROR));
            return Err("ошибка в очереди команд SMMU");
        }
        if done {
            Ok(())
        } else {
            Err("SMMU не исполнила CMD_SYNC")
        }
    }

    /// Блок и номер первого слова STE потока `sid`; таблица второго уровня заводится здесь.
    fn ste<'a>(&'a mut self, tables: &'a mut L2Tables, sid: u32) -> Result<(&'a mut Block, usize), Error> {
        if sid >> self.sid_bits != 0 {
            return Err(Error::OutOfRange);
        }
        let t = &mut self.strtab;
        if !t.two_level {
            return Ok((&mut t.base, sid as usize * STE_WORDS));
        }
        let j = (sid >> SPLIT) as usize;
        let slot = tables.get_mut(j).ok_or(Error::OutOfRange)?;
        if slot.is_none() {
            let l2 = Block::for_bytes((1 << SPLIT) * STE_WORDS * 8).ok_or(Error::NoMemory)?;
            // Таблица нулевая — все её STE недействительны (поток отвергается).
            t.base
                .write(j, (l2.pa() & STE_S1CTXPTR) | u64::from(SPLIT + 1));
            *slot = Some(l2);
            arch::dma_wmb();
        }
        match slot {
            Some(l2) => Ok((l2, (sid as usize & ((1 << SPLIT) - 1)) * STE_WORDS)),
            None => Err(Error::Internal),
        }
    }

    /// Range = 0 сбрасывает STE, промежуточные записи и CD для пары
    /// StreamID. У соседа меняется только состояние кэша. До нумерации
    /// портов QEMU может найти по номеру шины 0 другой мост и пропустить
    /// адресный CFGI_STE. Диапазон проверяется по самим записям (ADR 076).
    fn invalidate_stream(&mut self, sid: u32) -> Result<(), Error> {
        let pair = u64::from(sid & !1) << 32;
        self.submit(&[[CMD_CFGI_STE_RANGE | pair, 0]]).map_err(hw)?;
        self.sync().map_err(hw)
    }

    /// Записать STE потока `sid`: сперва снять (V = 0) и сбросить кэш, затем слова 1–7 и
    /// последним — слово 0. После — сброс кэшей конфигурации и ожидание.
    fn write_ste(&mut self, tables: &mut L2Tables, sid: u32, words: [u64; STE_WORDS]) -> Result<(), Error> {
        let (b, at) = self.ste(tables, sid)?;
        if b.read(at) & STE_V != 0 {
            b.write(at, 0);
            arch::dma_wmb();
            self.invalidate_stream(sid)?;
        }
        let (b, at) = self.ste(tables, sid)?;
        for (i, &w) in words.iter().enumerate().skip(1) {
            b.write(at + i, w);
        }
        arch::dma_wmb();
        b.write(at, words[0]);
        arch::dma_wmb();
        self.invalidate_stream(sid)
    }

    fn invalidate_asid(&mut self, asid: u16) -> Result<(), Error> {
        self.submit(&[[CMD_TLBI_NH_ASID | (u64::from(asid) << 48), 0]])
            .map_err(hw)?;
        self.sync().map_err(hw)
    }
}

fn with<R>(owner: u32, f: impl FnOnce(&mut State) -> Result<R, Error>) -> Result<R, Error> {
    let mut g = SMMU.lock();
    let s = g
        .iter_mut()
        .filter_map(|c| c.state.as_mut())
        .find(|s| s.phandle == owner)
        .ok_or(Error::NotSupported)?;
    f(s)
}

fn write_ste(owner: u32, sid: u32, words: [u64; STE_WORDS]) -> Result<(), Error> {
    let mut guard = SMMU.lock();
    for Controller { state, l2, .. } in guard.iter_mut() {
        if let Some(s) = state.as_mut().filter(|s| s.phandle == owner) {
            return s.write_ste(l2, sid, words);
        }
    }
    Err(Error::NotSupported)
}

pub fn supports(owner: u32, sid: u32) -> bool {
    with(owner, |s| Ok(sid >> s.sid_bits == 0)).unwrap_or(false)
}

pub fn polled(owner: u32) -> bool {
    with(owner, |s| Ok(s.polled)).unwrap_or(false)
}

pub fn poll_errors() {
    drain();
    on_gerror(0);
}

#[cfg(debug_assertions)]
pub fn asid_used(owner: u32, asid: u16) -> bool {
    with(owner, |s| {
        Ok(s.asids[asid as usize / 64] & (1 << (asid % 64)) != 0)
    })
    .unwrap_or(false)
}

#[cfg(debug_assertions)]
pub fn asids_in_use() -> usize {
    SMMU.lock()
        .iter()
        .filter_map(|c| c.state.as_ref())
        .flat_map(|s| s.asids.iter())
        .map(|w| w.count_ones() as usize)
        .sum()
}

pub fn overflows() -> u32 {
    SMMU.lock()
        .iter()
        .filter_map(|c| c.state.as_ref())
        .fold(0u32, |n, s| n.saturating_add(s.overflows))
}

/// Домен трансляции: своё пространство IOVA (таблицы страниц этапа 1) и ASID. Кадры,
/// отображённые в домен, ему не принадлежат: их держит объект памяти.
pub struct Domain {
    owner: u32,
    asid: u16,
    mapper: Mapper,
    cd: Block,
    /// Привязанных потоков: разбирать домен можно только без них.
    attached: u32,
    /// Таблиц страниц домена (кадров ядра), включая вынутые и ещё не возвращённые.
    pub tables: usize,
    /// Таблицы, вынутые снятием отображений (ADR 056): в пул — только после подтверждённого
    /// сброса TLB домена (`TLBI_NH_ASID` и `CMD_SYNC`), до него SMMU могла ходить по ним.
    retired: Retired,
}

impl Domain {
    pub fn new(owner: u32) -> Result<Domain, Error> {
        let (granule, ips, asid) = with(owner, |s| {
            let i = (1..ASIDS)
                .find(|&i| s.asids[i / 64] & (1 << (i % 64)) == 0)
                .ok_or(Error::NoResources)?;
            s.asids[i / 64] |= 1 << (i % 64);
            Ok((s.granule, s.ips, i as u16))
        })?;
        let release_asid = || {
            let _ = with(owner, |s| {
                s.asids[asid as usize / 64] &= !(1 << (asid % 64));
                Ok(())
            });
        };
        let mut store = FrameStore::new(granule, mm::state().linear_offset);
        let Ok(mapper) = Mapper::new(&mut store, granule, IOVA_BITS) else {
            release_asid();
            return Err(Error::NoMemory);
        };
        let Some(mut cd) = Block::for_bytes(64) else {
            let _ = frames::free(mapper.root, 0, frames::get().kernel_pool);
            release_asid();
            return Err(Error::NoMemory);
        };
        let tg0 = match granule {
            Granule::K4 => 0b00,
            Granule::K16 => 0b10,
        };
        let w0 = u64::from(64 - IOVA_BITS)
            | (tg0 << 6)
            | (1 << 8)
            | (1 << 10)
            | (3 << 12)
            | CD_EPD1
            | CD_V
            | (ips << 32)
            | CD_AA64
            | CD_R
            | CD_A
            | CD_ASET
            | (u64::from(asid) << 48);
        cd.write(1, mapper.root & CD_TTB0);
        cd.write(3, pte::MAIR);
        arch::dma_wmb();
        cd.write(0, w0);
        arch::dma_wmb();
        Ok(Domain {
            owner,
            asid,
            mapper,
            cd,
            attached: 0,
            tables: store.count,
            retired: Retired::new(),
        })
    }

    pub const fn owner(&self) -> u32 {
        self.owner
    }

    pub const fn asid(&self) -> u16 {
        self.asid
    }

    /// Страница домена (гранула его таблиц), байт.
    pub const fn page(&self) -> u64 {
        self.mapper.granule.size()
    }

    /// Отобразить `[iova, iova + len)` на кадры с `pa`: устройство читает, а при `write` —
    /// и пишет. Новые записи видны обходу таблиц SMMU до возврата.
    pub fn map(&mut self, iova: u64, pa: u64, len: u64, write: bool) -> Result<(), Error> {
        let attrs = if write {
            Attrs::USER_DATA
        } else {
            Attrs::USER_RODATA
        };
        self.map_attrs(iova, pa, len, attrs)
    }

    /// Отобразить регистры устройства (звонок MSI): Device-nGnRE, запись разрешена.
    pub fn map_device(&mut self, iova: u64, pa: u64, len: u64) -> Result<(), Error> {
        let attrs = Attrs {
            user: true,
            ..Attrs::DEVICE
        };
        self.map_attrs(iova, pa, len, attrs)
    }

    fn map_attrs(&mut self, iova: u64, pa: u64, len: u64, attrs: Attrs) -> Result<(), Error> {
        if iova.checked_add(len).is_none_or(|end| end > 1 << IOVA_BITS) {
            return Err(Error::OutOfRange);
        }
        let mut store = FrameStore::new(self.mapper.granule, mm::state().linear_offset);
        let r = self.mapper.map(&mut store, iova, pa, len, attrs);
        self.tables += store.count;
        arch::dma_wmb();
        r.map_err(|e| match e {
            aid_mm::MapError::Overlap => Error::AlreadyExists,
            aid_mm::MapError::NoTables => Error::NoMemory,
            _ => Error::InvalidArgs,
        })
    }

    /// Снять отображение `[iova, iova + len)` и сбросить TLB домена: после возврата
    /// устройство страниц не видит. Сколько страниц снято. Опустевшие таблицы уходят в пул
    /// только после подтверждённого сброса (`TLBI_NH_ASID` снимает и записи кэша обхода,
    /// `CMD_SYNC` ждёт исполнения); не подтвердился — остаются за доменом до его разбора.
    pub fn unmap(&mut self, iova: u64, len: u64) -> Result<usize, Error> {
        let mut store = FrameStore::new(self.mapper.granule, mm::state().linear_offset);
        let r = self.mapper.unmap(&mut store, iova, len, &mut self.retired);
        // Обнулённые записи видны SMMU раньше команды сброса.
        arch::dma_wmb();
        let asid = self.asid;
        with(self.owner, |s| s.invalidate_asid(asid))?;
        self.free_retired(&mut store);
        r.map_err(|_| Error::InvalidArgs)
    }

    /// Вернуть пулу вынутые таблицы; звать только после подтверждённого сброса TLB домена.
    fn free_retired(&mut self, store: &mut FrameStore) {
        let pool = frames::get().kernel_pool;
        while let Some(table) = self.retired.pop(store) {
            if frames::free(table, 0, pool).is_ok() {
                self.tables -= 1;
            }
        }
    }

    /// Привязанных потоков — и тех, чья привязка могла остаться в SMMU после отказа.
    #[cfg(debug_assertions)]
    pub const fn attached(&self) -> u32 {
        self.attached
    }

    /// Разобрать домен (без привязанных потоков): TLB домена сброшен, таблицы — в пул,
    /// ASID свободен. Привязанный или сброс TLB не подтверждён — `Err` с ним же: SMMU ещё
    /// может ходить по его таблицам и держать записи с его ASID, и ни таблицы, ни ASID
    /// отдавать нельзя (вызывающий удерживает домен навсегда).
    pub fn destroy(mut self) -> Result<(), Domain> {
        if self.attached != 0 {
            return Err(self);
        }
        let asid = self.asid;
        let flushed = with(self.owner, |s| {
            s.invalidate_asid(asid)?;
            s.asids[asid as usize / 64] &= !(1 << (asid % 64));
            Ok(())
        });
        if flushed.is_err() {
            return Err(self);
        }
        // Сброс подтверждён: и вынутые таблицы, и дерево SMMU больше не обходит.
        let mut store = FrameStore::new(self.mapper.granule, mm::state().linear_offset);
        self.free_retired(&mut store);
        let pool = frames::get().kernel_pool;
        // Кадры страниц принадлежат объектам памяти — освобождаются только таблицы.
        self.mapper.destroy(
            &store,
            |_, _| {},
            |table| {
                let _ = frames::free(table, 0, pool);
            },
        );
        Ok(())
    }
}

/// Привязать поток `sid` к домену: его транзакции идут через таблицы домена. Привязка
/// учитывается с первой записи STE: отказ после неё не доказывает, что SMMU её не видела.
/// При отказе поток возвращается в «abort»; не подтвердилось и это — домен остаётся
/// привязанным (`attached`), и разобрать его нельзя.
pub fn attach(sid: u32, d: &mut Domain) -> Result<(), Error> {
    if !with(d.owner, |s| Ok(sid >> s.sid_bits == 0))? {
        return Err(Error::OutOfRange);
    }
    let words = [
        STE_V | STE_CFG_S1 | (d.cd.pa() & STE_S1CTXPTR),
        STE1_S1_WB_ISH,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    d.attached += 1;
    let Err(e) = write_ste(d.owner, sid, words) else {
        return Ok(());
    };
    if write_ste(d.owner, sid, ABORT).is_ok() {
        d.attached -= 1;
    } else {
        kprintln!("SMMU: поток {sid} не вернулся в abort — домен удержан");
    }
    Err(e)
}

/// STE потока, транзакции которого отвергаются.
const ABORT: [u64; STE_WORDS] = [STE_V | STE_CFG_ABORT, 0, 0, 0, 0, 0, 0, 0];

/// Отвязать поток `sid` от домена `d`: дальше его транзакции отвергаются.
pub fn detach(sid: u32, d: &mut Domain) -> Result<(), Error> {
    write_ste(d.owner, sid, ABORT)?;
    d.attached = d.attached.saturating_sub(1);
    Ok(())
}

/// Событие SMMU (запись очереди событий).
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub owner: u32,
    /// Тип: 0x10 — отказ трансляции, 0x13 — нарушение прав, 0x04 — недействительный STE…
    pub kind: u8,
    pub sid: u32,
    /// Входной адрес (IOVA) транзакции.
    pub addr: u64,
    pub flags: u64,
}

pub const EVT_BAD_STE: u8 = 0x04;
pub const EVT_TRANSLATION: u8 = 0x10;
pub const EVT_ADDR_SIZE: u8 = 0x11;
pub const EVT_ACCESS: u8 = 0x12;
pub const EVT_PERMISSION: u8 = 0x13;

/// Имя события для журнала.
pub const fn event_name(kind: u8) -> &'static str {
    match kind {
        EVT_BAD_STE => "C_BAD_STE",
        EVT_TRANSLATION => "F_TRANSLATION",
        EVT_PERMISSION => "F_PERMISSION",
        EVT_ADDR_SIZE => "F_ADDR_SIZE",
        EVT_ACCESS => "F_ACCESS",
        0x02 => "C_BAD_STREAMID",
        0x06 => "F_STREAM_DISABLED",
        0x0a => "C_BAD_CD",
        0x0b => "F_WALK_EABT",
        _ => "?",
    }
}

/// Событий в журнале — не больше `LOG_MAX` за загрузку: QEMU пишет событие на каждое слово.
static LOGGED: AtomicU32 = AtomicU32::new(0);
const LOG_MAX: u32 = 8;

/// (отказов с загрузки, поток и IOVA последнего).
pub fn faults(owner: u32) -> (u64, u32, u64) {
    with(owner, |s| Ok(s.faults)).unwrap_or_default()
}

/// Извлечь число отказов и адрес из одного состояния очереди.
/// Единственный писатель активного домена — callback take_events
/// под этой же блокировкой. Владелец capability удерживает домен.
pub fn fault_pair(count: &AtomicU64, last: &AtomicU64) -> (u64, u64) {
    let _guard = SMMU.lock();
    (count.load(Ordering::Relaxed), last.load(Ordering::Relaxed))
}

/// Разобрать очередь событий: отказы — доменам и в сводку, первые — в журнал; затем —
/// сигналы привязанным уведомлениям (уже без блокировки SMMU). Сколько событий разобрано.
pub fn drain() -> usize {
    let n = take_events(|s, e| {
        if matches!(
            e.kind,
            EVT_TRANSLATION | EVT_ADDR_SIZE | EVT_ACCESS | EVT_PERMISSION
        ) {
            s.faults = (s.faults.0.saturating_add(1), e.sid, e.addr);
            crate::dma::on_fault(&e);
        }
        if LOGGED.fetch_add(1, Ordering::Relaxed) < LOG_MAX {
            kprintln!(
                "SMMU {:#x}: событие {} ({:#x}) StreamID {} IOVA {:#x}, признаки {:#x}",
                e.owner,
                event_name(e.kind),
                e.kind,
                e.sid,
                e.addr,
                e.flags
            );
        }
    });
    if n != 0 {
        crate::dma::deliver_faults();
    }
    n
}

fn on_eventq(_: u32) {
    drain();
}

fn on_gerror(_: u32) {
    let mut g = SMMU.lock();
    for s in g.iter_mut().filter_map(|c| c.state.as_mut()) {
        let active = s.regs.read32(GERROR) ^ s.regs.read32(GERRORN);
        if active != 0 {
            kprintln!("SMMU {:#x}: глобальная ошибка {active:#x}", s.phandle);
            // Ошибку очереди команд подтверждает `sync`, остальные — здесь.
            let ack = s.regs.read32(GERRORN) ^ (active & !GERROR_CMDQ_ERR);
            s.regs.write32(GERRORN, ack);
        }
    }
}

/// События считываются под той же блокировкой, что и пара счётчик/IOVA.
fn take_events(mut f: impl FnMut(&mut State, Event)) -> usize {
    let mut g = SMMU.lock();
    let mut count = 0;
    for s in g.iter_mut().filter_map(|c| c.state.as_mut()) {
        count += take_from(s, &mut f);
    }
    count
}

fn take_from(s: &mut State, f: &mut impl FnMut(&mut State, Event)) -> usize {
    let prod = s.regs.read32(EVTQ_PROD);
    arch::dma_rmb();
    let mask = s.evtq.mask();
    let mut n = 0;
    while s.evtq.pos != prod & mask {
        let i = s.evtq.index(s.evtq.pos) * 4;
        let w0 = s.evtq.mem.read(i);
        let event = Event {
            owner: s.phandle,
            kind: w0 as u8,
            sid: (w0 >> 32) as u32,
            flags: s.evtq.mem.read(i + 1),
            addr: s.evtq.mem.read(i + 2),
        };
        f(s, event);
        s.evtq.pos = s.evtq.next(s.evtq.pos);
        n += 1;
    }
    if (prod ^ s.regs.read32(EVTQ_CONS)) & EVTQ_OVFLG != 0 {
        s.overflows += 1;
    }
    // Подтвердить переполнение: бит круга CONS = бит PROD.
    s.regs.write32(EVTQ_CONS, s.evtq.pos | (prod & EVTQ_OVFLG));
    n
}
