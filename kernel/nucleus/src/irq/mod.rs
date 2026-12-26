// SPDX-License-Identifier: Apache-2.0
//! Прерывания (разделы 12.1–12.3, веха M1.3): GICv3 или GICv2 за общим фасадом,
//! диспетчер IRQ из вектора исключений, обработчики ядра по INTID. Прерывания
//! драйверов пространства пользователя доставляются в уведомления и порты.
//! До IRQ_ACK драйвера SPI остаётся активной или замаскированной
//! (фронт GICv3). У LPI достаточно EOIR.

#![forbid(unsafe_code)]

mod gicv2;
mod gicv3;
pub mod its;
pub mod v2m;

use aid_abi::Error;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::kprintln;
use crate::mmio::Window;
use crate::platform::Platform;
use crate::racy::InitCell;

pub const MAX_HANDLERS: usize = 16;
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
    handlers: InitCell<Setup>,
}
static IRQ: InitCell<Irq> = InitCell::new();
static HANDLED: AtomicU64 = AtomicU64::new(0);
static SPURIOUS: AtomicU64 = AtomicU64::new(0);
/// Срабатываний линий SPI у обработчиков ядра (по слоту `handlers`): у SGI и PPI ядра — свои
/// счётчики ЦП-ядер (`PerCore::timer_irqs`, `ipis`), RMW на них не тратится.
static KERNEL_FIRED: [AtomicU64; MAX_HANDLERS] = [const { AtomicU64::new(0) }; MAX_HANDLERS];

fn irq() -> Option<&'static Irq> {
    IRQ.get()
}

fn map(pa: u64, size: u64) -> Result<Window, &'static str> {
    if !pa.is_multiple_of(8) || pa == 0 || size == 0 {
        return Err("GIC: неверный адрес окна");
    }
    Window::map(pa, size).ok_or("GIC: нет места в окне MMIO")
}

pub fn init(p: &Platform) -> Result<Setup, &'static str> {
    if irq().is_some() {
        return Err("повторная инициализация GIC");
    }
    let gic = p.gic.ok_or("в DT нет GIC")?;
    let min_dist = if gic.version == 2 { 0x1000 } else { 0x1_0000 };
    if gic.dist_size < min_dist {
        return Err("сокращённое окно GICD");
    }
    let dist = map(gic.dist, gic.dist_size)?;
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
            if gic.cpu_or_redist_size < 0x1004 {
                return Err("окно GICC не содержит DIR");
            }
            let cpu = map(gic.cpu_or_redist, gic.cpu_or_redist_size)?;
            Driver::V2(gicv2::GicV2::new(dist, cpu)?)
        }
        _ => return Err("неизвестная версия GIC"),
    };
    let irq = Irq {
        driver,
        version: gic.version,
        handlers: InitCell::new(),
    };
    IRQ.set(irq).map_err(|_| "повторная публикация GIC")?;
    Ok(Setup {
        table: [Handler {
            intid: 0,
            call: |_| {},
            priority: 0,
            edge: false,
            enabled: false,
        }; MAX_HANDLERS],
        len: 0,
    })
}

#[derive(Clone, Copy)]
struct Handler {
    intid: u32,
    call: fn(u32),
    priority: u8,
    edge: bool,
    enabled: bool,
}

/// Список обработчиков строится только загрузочным ЦП-ядром. Публикация
/// потребляет владельца до разрешения линий и до запуска вторичных.
pub struct Setup {
    table: [Handler; MAX_HANDLERS],
    len: usize,
}

impl Setup {
    fn entries(&self) -> &[Handler] {
        &self.table[..self.len]
    }
    pub fn checkpoint(&self) -> usize {
        self.len
    }
    /// Линия, для которой остановка не подтверждена, остаётся
    /// занятой и замаскированной. В остальных случаях слот возвращается.
    pub fn rollback(&mut self, mark: usize, hold: bool) {
        assert!(mark <= self.len);
        if hold {
            for h in &mut self.table[mark..self.len] {
                h.enabled = false;
            }
        } else {
            self.len = mark;
        }
    }

    fn add(
        &mut self,
        intid: u32,
        call: fn(u32),
        priority: u8,
        edge: bool,
    ) -> Result<(), &'static str> {
        if intid >= lines() || self.entries().iter().any(|h| h.intid == intid) {
            return Err("нет отдельной линии прерывания");
        }
        let slot = self
            .table
            .get_mut(self.len)
            .ok_or("таблица обработчиков заполнена")?;
        *slot = Handler {
            intid,
            call,
            priority,
            edge,
            enabled: true,
        };
        self.len += 1;
        Ok(())
    }

    pub fn register(
        &mut self,
        intid: u32,
        handler: fn(u32),
        priority: u8,
    ) -> Result<(), &'static str> {
        if intid >= 32 {
            return Err("ожидается SGI или PPI");
        }
        self.add(intid, handler, priority, false)
    }

    pub fn register_spi(
        &mut self,
        intid: u32,
        edge: bool,
        handler: fn(u32),
        priority: u8,
    ) -> Result<(), &'static str> {
        if !(32..SPECIAL).contains(&intid) {
            return Err("не SPI");
        }
        if USER.lock().iter().flatten().any(|u| u.intid == intid) {
            return Err("линия привязана драйвером");
        }
        self.add(intid, handler, priority, edge)
    }

    pub fn publish(self) -> Result<(), &'static str> {
        let irq = irq().ok_or("GIC не настроен")?;
        irq.handlers
            .set(self)
            .map_err(|_| "обработчики уже опубликованы")?;
        let entries = irq
            .handlers
            .get()
            .ok_or("обработчики не опубликованы")?
            .entries();
        let mut active = 0;
        for h in entries.iter().filter(|h| h.enabled) {
            match &irq.driver {
                Driver::V2(g) => {
                    if h.intid >= 32 {
                        g.set_edge(h.intid, h.edge);
                    }
                    g.enable(h.intid, h.priority);
                }
                Driver::V3(g) => {
                    if h.intid >= 32 {
                        g.set_edge(h.intid, h.edge);
                    }
                    g.enable(h.intid, h.priority);
                }
            }
            active += 1;
        }
        kprintln!(
            "@aid:irq-lines active={active} held={}",
            entries.len() - active
        );
        Ok(())
    }
}

/// Смена типа линии (MDI-11): `GICD_ICFGR` — 16 линий на регистр, чтение-изменение-запись
/// двух ЦП-ядер иначе теряет чужую правку; а тип включённой линии архитектура менять не
/// велит — сначала выключить.
static CONFIG: crate::lock::SpinLock<()> = crate::lock::SpinLock::new(());

/// Прерывания драйверов EL0 (12.1): линия → цель событий (уведомление или порт). Ссылку на
/// цель SPI держит взятие устройства (`dev`). У LPI ссылка в самой таблице.
pub const USER_MAX: usize = 32;

/// Чем защищена SPI до подтверждения драйвера. У LPI и GICv2m
/// это поле не используется.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ack {
    /// GICv2 или уровень GICv3: деактивация через дистрибьютор.
    Deactivate,
    /// Фронт GICv3 разрешён. Повторный IRQ_ACK ничего не делает.
    Enabled,
    /// Маска подтверждена, EOIR и DIR выполнены получателем.
    Masked,
    /// Маска ещё не подтверждена. До IRQ_ACK оставляем SPI активной.
    Masking,
}

#[derive(Clone, Copy)]
struct UserIrq {
    intid: u32,
    target: crate::port::Target,
    /// Чья привязка: номер устройства (`dev`). Снимать и деактивировать линию — только ему.
    owner: u32,
    /// Срабатываний с привязки (под блокировкой таблицы, которую разбор и так держит).
    fired: u64,
    /// У LPI — номер последнего принявшего ЦП-ядра плюс один.
    last_cpu: usize,
    ack: Ack,
    rearmed: u64,
}

/// Линия драйвера для снимка (ADR 060): INTID, устройство, срабатываний.
#[derive(Clone, Copy, Debug)]
pub struct Line {
    pub intid: u32,
    pub device: u32,
    pub fired: u64,
}

impl From<&UserIrq> for Line {
    fn from(u: &UserIrq) -> Line {
        Line {
            intid: u.intid,
            device: u.owner,
            fired: u.fired,
        }
    }
}

/// Привязка SPI `i` таблицы драйверов (снимок); на аварийном пути таблица не ждётся.
pub fn user_line(i: usize, crash: bool) -> Result<Option<Line>, crate::lock::Busy> {
    USER.peek(crash, |t| {
        t.get(i).copied().flatten().as_ref().map(Line::from)
    })
}

/// Привязка LPI `i` (снимок).
pub fn lpi_line(i: usize, crash: bool) -> Result<Option<Line>, crate::lock::Busy> {
    LPIS.peek(crash, |t| {
        t.get(i).copied().flatten().as_ref().map(Line::from)
    })
}

/// Привязанных линий SPI и LPI драйверов (снимок).
pub fn user_lines(crash: bool) -> Result<(usize, usize), crate::lock::Busy> {
    let spi = USER.peek(crash, |t| t.iter().flatten().count())?;
    let lpi = LPIS.peek(crash, |t| t.iter().flatten().count())?;
    Ok((spi, lpi))
}

/// Линия обработчика ядра `k` (по порядку регистрации): INTID и срабатываний (у SPI; у SGI и
/// PPI — 0, их считают ЦП-ядра).
pub fn kernel_handler(k: usize) -> Option<(u32, u64)> {
    let irq = irq()?;
    let intid = irq.handlers.get()?.entries().get(k)?.intid;
    Some((intid, KERNEL_FIRED[k].load(Ordering::Relaxed)))
}

static USER: crate::lock::SpinLock<[Option<UserIrq>; USER_MAX]> =
    crate::lock::SpinLock::new([None; USER_MAX]);
static USER_FIRED: AtomicU64 = AtomicU64::new(0);
// Сумма по уже снятым привязкам. Частый путь работает под USER
// с полями привязки, без дополнительного атомарного сложения.
static EDGES: AtomicU64 = AtomicU64::new(0);
static REARMED: AtomicU64 = AtomicU64::new(0);
static MASKING: AtomicU64 = AtomicU64::new(0);

pub fn edge_counts() -> (u64, u64, u64) {
    let table = USER.lock();
    let mut edges = EDGES.load(Ordering::Relaxed);
    let mut rearmed = REARMED.load(Ordering::Relaxed);
    for u in table.iter().flatten().filter(|u| u.ack != Ack::Deactivate) {
        edges += u.fired;
        rearmed += u.rearmed;
    }
    (edges, rearmed, MASKING.load(Ordering::Relaxed))
}

/// Линии ядра (обработчики `register`/`register_spi`) — в `out`; сколько (AUD2-01).
pub fn kernel_lines(out: &mut [u32]) -> usize {
    let Some(irq) = irq() else {
        return 0;
    };
    let Some(setup) = irq.handlers.get() else {
        return 0;
    };
    let n = setup.len.min(out.len());
    for (o, h) in out.iter_mut().zip(setup.entries()) {
        *o = h.intid;
    }
    n
}

fn kernel_line(irq: &Irq, intid: u32) -> bool {
    irq.handlers
        .get()
        .is_none_or(|s| s.entries().iter().any(|h| h.intid == intid))
}

/// Привязать SPI устройства `owner` к цели: срабатывание шлёт ей событие.
/// Новый приём разрешает драйвер (`user_ack`). SPI общие для всех ЦП-ядер.
/// Линия ядра или чужая привязка — `BUSY` (AUD2-01: не замена — иначе драйвер забрал бы
/// прерывания ядра или другого устройства); своя — новая цель.
pub fn user_bind(
    intid: u32,
    edge: bool,
    target: crate::port::Target,
    owner: u32,
) -> Result<(), Error> {
    let irq = irq().ok_or(Error::NotSupported)?;
    if !(32..SPECIAL).contains(&intid) || intid >= lines() {
        return Err(Error::NotSupported);
    }
    if kernel_line(irq, intid) || v2m::contains(intid) {
        return Err(Error::Busy);
    }
    {
        let mut t = USER.lock();
        match t.iter_mut().find(|e| e.is_some_and(|u| u.intid == intid)) {
            // Своя привязка — новая цель; счёт срабатываний линии остаётся.
            Some(Some(u)) if u.owner == owner => {
                // Тип и маршрут заданы устройством. Смена цели не
                // должна снять маску до подтверждения прежнего IRQ.
                u.target = target;
                return Ok(());
            }
            Some(_) => return Err(Error::Busy),
            None => {
                let e = t
                    .iter_mut()
                    .find(|e| e.is_none())
                    .ok_or(Error::NoResources)?;
                *e = Some(UserIrq {
                    intid,
                    target,
                    owner,
                    fired: 0,
                    last_cpu: 0,
                    ack: if edge && irq.version == 3 { Ack::Enabled } else { Ack::Deactivate },
                    rearmed: 0,
                });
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
    if let Some(u) = e.take().filter(|u| u.ack != Ack::Deactivate) {
        EDGES.fetch_add(u.fired, Ordering::Relaxed);
        REARMED.fetch_add(u.rearmed, Ordering::Relaxed);
    }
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
pub fn user_ack(intid: u32, owner: u32) -> Result<(), Error> {
    let mut table = USER.lock();
    let Some(u) = table
        .iter_mut()
        .flatten()
        .find(|u| u.intid == intid && u.owner == owner)
    else {
        return Ok(());
    };
    if let Some(irq) = irq() {
        crate::arch::dsb_sy();
        match &irq.driver {
            Driver::V2(g) => g.deactivate(intid),
            Driver::V3(_) if u.ack == Ack::Enabled => {}
            Driver::V3(g) if u.ack != Ack::Deactivate => {
                if u.ack == Ack::Masking {
                    if !g.wait_masked(intid) {
                        return Err(Error::BadState);
                    }
                    g.deactivate(intid);
                }
                g.unmask_edge(intid);
                u.ack = Ack::Enabled;
                u.rearmed += 1;
            }
            Driver::V3(g) => g.deactivate(intid),
        }
    }
    Ok(())
}

/// Первый номер LPI (GICv3): MSI устройств через ITS.
pub const LPI_BASE: u32 = 8192;
/// LPI драйверов: LPI → уведомление и биты.
pub const LPI_MAX: usize = 64;
static LPIS: crate::lock::SpinLock<[Option<UserIrq>; LPI_MAX]> =
    crate::lock::SpinLock::new([None; LPI_MAX]);

// На GICv2 вместо LPI используются выделенные фронтовые SPI из окна
// v2m. Смешивания двух пространств нет. В снимке виден настоящий INTID.
fn message_slot(intid: u32) -> Option<usize> {
    if intid >= LPI_BASE {
        Some((intid - LPI_BASE) as usize)
    } else {
        v2m::slot(intid)
    }
}

/// Сигнал — под блокировкой таблицы, как у SPI драйверов.
fn handle_message(irq: &Irq, raw: u32, intid: u32) {
    #[cfg(debug_assertions)]
    let probing = intid >= LPI_BASE && crate::selftest::on_lpi(intid);
    #[cfg(not(debug_assertions))]
    let probing = false;
    if !probing {
        let mut table = LPIS.lock();
        match message_slot(intid)
            .and_then(|i| table.get_mut(i))
            .and_then(Option::as_mut)
            .filter(|u| u.intid == intid)
        {
            Some(u) => {
                USER_FIRED.fetch_add(1, Ordering::Relaxed);
                u.fired += 1;
                u.last_cpu = crate::percore::current_index().map_or(0, |cpu| cpu + 1);
                u.target.fire(aid_abi::port::IRQ, 0);
            }
            None => {
                SPURIOUS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    match &irq.driver {
        Driver::V3(g) => g.eoi_lpi(raw),
        Driver::V2(g) => g.eoi(raw),
    }
    HANDLED.fetch_add(1, Ordering::Relaxed);
}

/// У каждого вектора своё место. Привязка владеет ссылкой на цель до
/// замены или снятия. Прежняя ссылка возвращается для освобождения.
pub fn message_bind(
    intid: u32,
    target: crate::port::Target,
    owner: u32,
) -> Result<Option<crate::port::Target>, Error> {
    let i = message_slot(intid).ok_or(Error::OutOfRange)?;
    let mut t = LPIS.lock();
    let entry = t.get_mut(i).ok_or(Error::OutOfRange)?;
    if let Some(u) = entry {
        if u.owner != owner || u.intid != intid {
            return Err(Error::Busy);
        }
        let old = core::mem::replace(&mut u.target, target);
        u.last_cpu = 0;
        return Ok(Some(old));
    }
    *entry = Some(UserIrq {
        intid,
        target,
        owner,
        fired: 0,
        last_cpu: 0,
        ack: Ack::Deactivate,
        rearmed: 0,
    });
    Ok(None)
}

pub fn message_stats(intid: u32, owner: u32) -> Option<(usize, u64)> {
    let i = message_slot(intid)?;
    let table = LPIS.lock();
    let u = table.get(i)?.as_ref()?;
    (u.owner == owner && u.intid == intid).then_some((u.last_cpu, u.fired))
}

pub fn message_unbind(intid: u32, owner: u32) -> Option<crate::port::Target> {
    let i = message_slot(intid)?;
    let mut t = LPIS.lock();
    let slot = t.get_mut(i)?;
    if slot.as_ref()?.owner != owner || slot.as_ref()?.intid != intid {
        return None;
    }
    slot.take().map(|u| u.target)
}

/// Бит номера прерывания минус 1, если GIC поддерживает LPI.
pub fn lpi_idbits() -> Option<u32> {
    match &irq()?.driver {
        Driver::V3(g) => g.lpi_idbits(),
        Driver::V2(_) => None,
    }
}

/// Подготовить LPI на текущем ЦП-ядре.
fn prepare_lpis(prop: u64, pend: u64, idbits: u32) -> Result<gicv3::LpiTarget, &'static str> {
    match &irq().ok_or("GIC не настроен")?.driver {
        Driver::V3(g) => g.prepare_lpis(prop, pend, idbits),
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
    crate::sched::metrics::irq(dispatch);
}

fn dispatch() {
    let Some(irq) = irq() else { return };
    let (raw, intid) = match &irq.driver {
        Driver::V2(g) => g.ack(),
        Driver::V3(g) => g.ack(),
    };
    if !(SPECIAL..LPI_BASE).contains(&intid) {
        crate::trace::trace!(irq::enter { intid });
    }
    if intid >= LPI_BASE || (intid >= 32 && irq.version == 2 && v2m::contains(intid)) {
        handle_message(irq, raw, intid);
        return;
    }
    if intid >= SPECIAL {
        SPURIOUS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // SGI и PPI драйверам не отдаются (`user_bind` — только SPI): к обработчикам ядра без
    // таблицы драйверов — «стоп» паники не ждёт её блокировку (ADR 060).
    if intid >= 32 {
        let mut table = USER.lock();
        if let Some(u) = table.iter_mut().flatten().find(|u| u.intid == intid) {
            // У фронта GICv3 закрываем линию до IRQ_ACK. DIR на том
            // ЦП, который читал IAR, — только после подтверждения
            // маски. Никогда не сбрасываем ожидающий следующий фронт.
            match &irq.driver {
                Driver::V2(g) => g.drop_priority(raw),
                Driver::V3(g) if u.ack != Ack::Deactivate => {
                    let confirmed = g.mask_edge(intid);
                    #[cfg(debug_assertions)]
                    let confirmed = confirmed && !crate::bootargs::take_edge_late();
                    if confirmed {
                        g.eoi(raw);
                        u.ack = Ack::Masked;
                    } else {
                        g.drop_priority(raw);
                        u.ack = Ack::Masking;
                        MASKING.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Driver::V3(g) => g.drop_priority(raw),
            }
            USER_FIRED.fetch_add(1, Ordering::Relaxed);
            HANDLED.fetch_add(1, Ordering::Relaxed);
            u.fired += 1;
            // Событие — под блокировкой таблицы: снятие привязки (и с ним освобождение
            // цели) не проскочит между поиском и событием.
            u.target.fire(aid_abi::port::IRQ, 0);
            return;
        }
    }
    match irq.handlers.get().and_then(|s| {
        s.entries()
            .iter()
            .enumerate()
            .find(|(_, h)| h.intid == intid && h.enabled)
    }) {
        Some((k, h)) => {
            if intid >= 32 {
                KERNEL_FIRED[k].fetch_add(1, Ordering::Relaxed);
            }
            (h.call)(intid)
        }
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
    let setup = irq
        .handlers
        .get()
        .ok_or("ядро запущено до публикации линий GIC")?;
    for &Handler {
        intid,
        priority,
        enabled,
        ..
    } in setup.entries()
    {
        if intid < 32 && enabled {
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

pub fn distributor_control() -> Option<u32> {
    match &irq()?.driver {
        Driver::V3(g) => Some(g.control()),
        Driver::V2(_) => None,
    }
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
