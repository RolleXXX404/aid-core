//! Прерывания (разделы 12.1–12.3, веха M1.3): GICv3 или GICv2 за общим фасадом,
//! диспетчер IRQ из вектора исключений, обработчики ядра по INTID. Прерывания
//! драйверов пространства пользователя (сигнал уведомления, деактивация по
//! `irq_ack`) появятся вместе с объектами ядра.

mod gicv2;
mod gicv3;
pub mod its;

use aid_abi::Error;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::mmio::Mmio;
use crate::platform::Platform;
use crate::racy::RacyCell;
use crate::{kprintln, mm};

const MAX_HANDLERS: usize = 16;
/// INTID ≥ 1020 — служебные (1023 — «ложное» прерывание).
const SPECIAL: u32 = 1020;

// Перечисление живёт в единственном экземпляре в статике — разница размеров
// вариантов (массив редистрибьюторов GICv3 на MAX_CORES) не стоит косвенности.
#[allow(clippy::large_enum_variant)]
enum Driver {
    V2(gicv2::GicV2),
    V3(gicv3::GicV3),
}

struct Irq {
    driver: Driver,
    version: u8,
    handlers: [(u32, fn(u32)); MAX_HANDLERS],
    priorities: [u8; MAX_HANDLERS],
    count: usize,
}

static IRQ: RacyCell<Option<Irq>> = RacyCell::new(None);
static HANDLED: AtomicU64 = AtomicU64::new(0);
static SPURIOUS: AtomicU64 = AtomicU64::new(0);

fn irq() -> Option<&'static Irq> {
    // SAFETY: IRQ пишут init и register только на загрузочном ЦП-ядре до запуска
    // остальных и до разрешения прерываний; дальше все только читают.
    unsafe { (*IRQ.get()).as_ref() }
}

fn irq_mut() -> Option<&'static mut Irq> {
    // SAFETY: см. irq(): зовётся только в однопоточной фазе загрузки.
    unsafe { (*IRQ.get()).as_mut() }
}

fn map(pa: u64, size: u64) -> Result<Mmio, &'static str> {
    let va = mm::ioremap(pa, size).ok_or("GIC: нет места в окне MMIO")?;
    // SAFETY: ioremap отобразил окно целиком, оно живёт до конца работы ядра.
    Ok(unsafe { Mmio::new(va) })
}

/// Найти и настроить GIC загрузочного ЦП-ядра; версия GIC.
pub fn init(p: &Platform) -> Result<u8, &'static str> {
    let gic = p.gic.ok_or("в DT нет GIC")?;
    let dist = map(gic.dist, gic.dist_size.max(0x1_0000))?;
    let driver = match gic.version {
        3 => {
            let size = gic.cpu_or_redist_size;
            let redist = map(gic.cpu_or_redist, size)?;
            Driver::V3(gicv3::GicV3::new(
                dist,
                redist,
                gic.cpu_or_redist,
                size as usize,
                gic.redist_stride as usize,
            )?)
        }
        2 => {
            let cpu = map(gic.cpu_or_redist, gic.cpu_or_redist_size.max(0x2000))?;
            Driver::V2(gicv2::GicV2::new(dist, cpu)?)
        }
        _ => return Err("неизвестная версия GIC"),
    };
    let irq = Irq {
        driver,
        version: gic.version,
        handlers: [(0, |_| {}); MAX_HANDLERS],
        priorities: [0; MAX_HANDLERS],
        count: 0,
    };
    // SAFETY: единственная запись, прерывания ещё запрещены.
    unsafe { *IRQ.get() = Some(irq) };
    Ok(gic.version)
}

/// Назначить обработчик ядра и разрешить прерывание. SGI и PPI (INTID < 32) —
/// свои у каждого ЦП-ядра: на остальных их включит `init_cpu`. Звать до запуска
/// вторичных ЦП-ядер.
pub fn register(intid: u32, handler: fn(u32), priority: u8) -> Result<(), &'static str> {
    let irq = irq_mut().ok_or("GIC не настроен")?;
    let slot = irq
        .handlers
        .get_mut(irq.count)
        .ok_or("таблица обработчиков заполнена")?;
    *slot = (intid, handler);
    irq.priorities[irq.count] = priority;
    irq.count += 1;
    match &irq.driver {
        Driver::V2(g) => g.enable(intid, priority),
        Driver::V3(g) => g.enable(intid, priority),
    }
    Ok(())
}

/// Как `register`, для SPI с типом срабатывания из DT (фронт или уровень).
pub fn register_spi(
    intid: u32,
    edge: bool,
    handler: fn(u32),
    priority: u8,
) -> Result<(), &'static str> {
    if !(32..SPECIAL).contains(&intid) {
        return Err("не SPI");
    }
    // Линия, уже отданная драйверу, ядру не достаётся (AUD2-01).
    if USER.lock().iter().flatten().any(|u| u.intid == intid) {
        return Err("линия привязана драйвером");
    }
    {
        let _config = CONFIG.lock();
        match &irq().ok_or("GIC не настроен")?.driver {
            Driver::V2(g) => g.set_edge(intid, edge),
            Driver::V3(g) => g.set_edge(intid, edge),
        }
    }
    register(intid, handler, priority)
}

/// Смена типа линии (MDI-11): `GICD_ICFGR` — 16 линий на регистр, чтение-изменение-запись
/// двух ЦП-ядер иначе теряет чужую правку; а тип включённой линии архитектура менять не
/// велит — сначала выключить.
static CONFIG: crate::lock::SpinLock<()> = crate::lock::SpinLock::new(());

/// Прерывания драйверов EL0 (12.1): линия → цель событий (уведомление или порт). Ссылку на
/// цель держит взятие устройства (`dev`), таблица — копию.
const USER_MAX: usize = 32;

#[derive(Clone, Copy)]
struct UserIrq {
    intid: u32,
    target: crate::port::Target,
    /// Чья привязка: номер устройства (`dev`). Снимать и деактивировать линию — только ему.
    owner: u32,
}

static USER: crate::lock::SpinLock<[Option<UserIrq>; USER_MAX]> =
    crate::lock::SpinLock::new([None; USER_MAX]);
static USER_FIRED: AtomicU64 = AtomicU64::new(0);

/// Линии ядра (обработчики `register`/`register_spi`) — в `out`; сколько (AUD2-01).
pub fn kernel_lines(out: &mut [u32]) -> usize {
    let Some(irq) = irq() else {
        return 0;
    };
    let n = irq.count.min(out.len());
    for (o, &(intid, _)) in out.iter_mut().zip(&irq.handlers[..n]) {
        *o = intid;
    }
    n
}

/// Линия у ядра: её прерывания разбирает обработчик ядра.
fn kernel_line(irq: &Irq, intid: u32) -> bool {
    irq.handlers[..irq.count].iter().any(|&(id, _)| id == intid)
}

/// Привязать SPI устройства `owner` к цели: срабатывание шлёт ей событие, а деактивирует
/// линию драйвер (`user_ack`). Можно звать в любой момент: SPI — общие для всех ЦП-ядер.
/// Линия ядра или чужая привязка — `BUSY` (AUD2-01: не замена — иначе драйвер забрал бы
/// прерывания ядра или другого устройства); своя — новая цель.
pub fn user_bind(
    intid: u32,
    edge: bool,
    target: crate::port::Target,
    owner: u32,
) -> Result<(), Error> {
    let irq = irq().ok_or(Error::NotSupported)?;
    if !(32..SPECIAL).contains(&intid) {
        return Err(Error::NotSupported);
    }
    if kernel_line(irq, intid) {
        return Err(Error::Busy);
    }
    {
        let mut t = USER.lock();
        let new = Some(UserIrq { intid, target, owner });
        match t.iter_mut().find(|e| e.is_some_and(|u| u.intid == intid)) {
            Some(e) if e.is_some_and(|u| u.owner == owner) => *e = new,
            Some(_) => return Err(Error::Busy),
            None => {
                let e = t.iter_mut().find(|e| e.is_none()).ok_or(Error::NoResources)?;
                *e = new;
            }
        }
    }
    let _config = CONFIG.lock();
    match &irq.driver {
        Driver::V2(g) => {
            g.disable(intid);
            g.set_edge(intid, edge);
            g.enable(intid, DRIVER_PRIORITY);
        }
        Driver::V3(g) => {
            g.disable(intid);
            g.set_edge(intid, edge);
            g.enable(intid, DRIVER_PRIORITY);
        }
    }
    Ok(())
}

/// Снять привязку устройства `owner`: линия выключена и деактивирована. Чужую (или ничью)
/// привязку не трогает — линия может быть у другого устройства или у ядра (AUD2-01).
pub fn user_unbind(intid: u32, owner: u32) {
    let Some(irq) = irq() else {
        return;
    };
    let mut t = USER.lock();
    let Some(e) = t
        .iter_mut()
        .find(|e| e.is_some_and(|u| u.intid == intid && u.owner == owner))
    else {
        return;
    };
    *e = None;
    match &irq.driver {
        Driver::V2(g) => {
            g.disable(intid);
            g.deactivate(intid);
        }
        Driver::V3(g) => {
            g.disable(intid);
            g.deactivate(intid);
        }
    }
}

/// Драйвер устройства `owner` обслужил его — линия снова может сработать. Только своя
/// привязка: деактивировать чужую активную линию нельзя (AUD2-01).
pub fn user_ack(intid: u32, owner: u32) {
    let bound = USER
        .lock()
        .iter()
        .flatten()
        .any(|u| u.intid == intid && u.owner == owner);
    if !bound {
        return;
    }
    if let Some(irq) = irq() {
        match &irq.driver {
            Driver::V2(g) => g.deactivate(intid),
            Driver::V3(g) => g.deactivate(intid),
        }
    }
}

/// Первый номер LPI (GICv3): MSI устройств через ITS.
pub const LPI_BASE: u32 = 8192;
/// LPI драйверов: LPI → уведомление и биты.
const LPI_MAX: usize = 32;
static LPIS: crate::lock::SpinLock<[Option<UserIrq>; LPI_MAX]> =
    crate::lock::SpinLock::new([None; LPI_MAX]);

/// LPI: у них нет активного состояния — сигнал привязанному уведомлению и сброс приоритета.
/// Сигнал — под блокировкой таблицы, как у SPI драйверов.
fn handle_lpi(irq: &Irq, raw: u32, intid: u32) {
    {
        let table = LPIS.lock();
        match table.iter().flatten().find(|u| u.intid == intid) {
            Some(u) => {
                USER_FIRED.fetch_add(1, Ordering::Relaxed);
                u.target.fire(aid_abi::port::IRQ, 0);
            }
            None => {
                SPURIOUS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    if let Driver::V3(g) = &irq.driver {
        g.eoi_lpi(raw);
    }
    HANDLED.fetch_add(1, Ordering::Relaxed);
}

/// Привязать LPI к цели (её ссылку держит взятие устройства).
pub fn lpi_bind(lpi: u32, target: crate::port::Target) -> Result<(), &'static str> {
    if lpi < LPI_BASE {
        return Err("не LPI");
    }
    let mut t = LPIS.lock();
    if let Some(e) = t.iter_mut().flatten().find(|u| u.intid == lpi) {
        e.target = target;
        return Ok(());
    }
    let e = t
        .iter_mut()
        .find(|e| e.is_none())
        .ok_or("таблица LPI драйверов заполнена")?;
    // Вектор LPI — свой у каждого взятия (ITS), владелец не сверяется.
    *e = Some(UserIrq { intid: lpi, target, owner: u32::MAX });
    Ok(())
}

/// Снять привязку LPI.
pub fn lpi_unbind(lpi: u32) {
    let mut t = LPIS.lock();
    if let Some(e) = t.iter_mut().find(|e| e.is_some_and(|u| u.intid == lpi)) {
        *e = None;
    }
}

/// Бит номера прерывания минус 1, если GIC поддерживает LPI.
pub fn lpi_idbits() -> Option<u32> {
    match &irq()?.driver {
        Driver::V3(g) => g.lpi_idbits(),
        Driver::V2(_) => None,
    }
}

/// Включить LPI на текущем ЦП-ядре (`gicv3::GicV3::enable_lpis`).
pub fn enable_lpis(prop: u64, pend: u64, idbits: u32) -> Result<(u64, u64), &'static str> {
    match &irq().ok_or("GIC не настроен")?.driver {
        Driver::V3(g) => g.enable_lpis(prop, pend, idbits),
        Driver::V2(_) => Err("LPI — только у GICv3"),
    }
}

/// Срабатываний прерываний драйверов с загрузки.
pub fn user_fired() -> u64 {
    USER_FIRED.load(Ordering::Relaxed)
}

/// Приоритет прерываний драйверов: ниже таймера и звонков ядра.
const DRIVER_PRIORITY: u8 = 0xa0;

/// Из вектора IRQ: подтвердить, вызвать обработчик, завершить (по одному за вход).
pub fn handle() {
    let Some(irq) = irq() else { return };
    let (raw, intid) = match &irq.driver {
        Driver::V2(g) => g.ack(),
        Driver::V3(g) => g.ack(),
    };
    if !(SPECIAL..LPI_BASE).contains(&intid) {
        crate::trace::trace!(irq::enter { intid });
    }
    if intid >= LPI_BASE {
        handle_lpi(irq, raw, intid);
        return;
    }
    if intid >= SPECIAL {
        SPURIOUS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    {
        let table = USER.lock();
        if let Some(u) = table.iter().flatten().find(|u| u.intid == intid) {
            // Только сброс приоритета: линия активна, пока драйвер не скажет IRQ_ACK.
            match &irq.driver {
                Driver::V2(g) => g.drop_priority(raw),
                Driver::V3(g) => g.drop_priority(raw),
            }
            USER_FIRED.fetch_add(1, Ordering::Relaxed);
            HANDLED.fetch_add(1, Ordering::Relaxed);
            // Событие — под блокировкой таблицы: снятие привязки (и с ним освобождение
            // цели) не проскочит между поиском и событием.
            u.target.fire(aid_abi::port::IRQ, 0);
            return;
        }
    }
    match irq.handlers[..irq.count]
        .iter()
        .find(|(id, _)| *id == intid)
    {
        Some((_, handler)) => handler(intid),
        None => kprintln!("Предупреждение: прерывание {intid} без обработчика"),
    }
    match &irq.driver {
        Driver::V2(g) => g.eoi(raw),
        Driver::V3(g) => g.eoi(raw),
    }
    HANDLED.fetch_add(1, Ordering::Relaxed);
}

/// GIC текущего (вторичного) ЦП-ядра: редистрибьютор или банк GICv2, интерфейс,
/// и включение уже зарегистрированных SGI и PPI.
pub fn init_cpu() -> Result<(), &'static str> {
    let irq = irq().ok_or("GIC не настроен")?;
    match &irq.driver {
        Driver::V2(g) => g.init_cpu(),
        Driver::V3(g) => g.init_cpu()?,
    }
    for (&(intid, _), &priority) in irq.handlers[..irq.count].iter().zip(&irq.priorities) {
        if intid < 32 {
            match &irq.driver {
                Driver::V2(g) => g.enable(intid, priority),
                Driver::V3(g) => g.enable(intid, priority),
            }
        }
    }
    Ok(())
}

/// Послать SGI `intid` ЦП-ядру с номером `index`.
pub fn send_sgi(index: usize, intid: u32) {
    let Some(irq) = irq() else { return };
    match &irq.driver {
        Driver::V2(g) => g.send_sgi(index, intid),
        Driver::V3(g) => {
            if let Some(cpu) = crate::smp::table().cpus().get(index) {
                g.send_sgi(cpu.mpidr.0, intid);
            }
        }
    }
}

pub fn version() -> u8 {
    irq().map_or(0, |i| i.version)
}

/// Число линий SPI+PPI+SGI, которые поддерживает дистрибьютор.
pub fn lines() -> u32 {
    match irq().map(|i| &i.driver) {
        Some(Driver::V2(g)) => g.lines,
        Some(Driver::V3(g)) => g.lines,
        None => 0,
    }
}

pub fn handled() -> u64 {
    HANDLED.load(Ordering::Relaxed)
}

pub fn spurious() -> u64 {
    SPURIOUS.load(Ordering::Relaxed)
}
