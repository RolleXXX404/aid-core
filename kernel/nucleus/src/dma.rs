// SPDX-License-Identifier: Apache-2.0
//! Домены DMA (раздел 12.5, ADR 033): пространство IOVA устройства за SMMU.
//!
//! Домен создаётся вместе со взятием устройства (`DEVICE_CLAIM`, x3) и живёт по ссылкам.
//! Драйвер отображает в него объекты памяти (`DMA_MAP`) — устройство видит только их.
//! Отображение держит объект памяти: кадры не уйдут, пока устройство может их видеть.
//! Последняя ссылка: поток устройства отвязывается («abort»), отображения снимаются (TLB
//! SMMU сброшен), объекты памяти отпускаются, и только тогда устройство можно взять снова.
//!
//! Отказы трансляции считаются по домену без блокировок (`on_fault` зовёт разбор очереди
//! событий SMMU, и из прерывания тоже): поток → домен по атомарному `Slot::stream`.
//! Цели владельца (MANAGE) и драйвера (WAIT) независимы. Обе получают отказ
//! уже после разбора, вне блокировки SMMU, под защитой ссылок (ADR 081).
//!
//! Домен, который нельзя разобрать (SMMU не подтвердила отказ потока от него, снятие
//! отображений или сброс TLB), не забывается: он удерживается вместе с неотпущенными объектами
//! памяти (`HELD`), его таблицы и ASID не отдаются другим. Повторное взятие того же потока
//! сначала доводит разбор до конца; не вышло — `BAD_STATE`, и ничего нового не выделено:
//! повторные отказы не копят домены (ADR 041).
//!
//! Порядок блокировок: домен → объект памяти → кадры; домен → SMMU (лист); `HELD` — лист
//! (под ним SMMU не берётся).
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use aid_abi::Error;

use crate::lock::SpinLock;
use crate::port::Target;
use crate::{dev, kprintln, smmu, vm};
mod poll;

pub const MAX_DOMAINS: usize = 16;
/// Удержанных доменов: не больше одного на поток (`create` сначала доводит разбор удержанного
/// — `recover` — и при неудаче отказывает), потоков — не больше устройств. Слоты доменов
/// освобождаются сразу после удержания, поэтому предел по числу доменов был бы мал (N7).
const MAX_HELD: usize = dev::MAX;
/// Отображений в домене.
const MAX_MAPS: usize = 32;
const FREE: u32 = 0;
const LIVE: u32 = 1;
/// Нет потока (домен свободен или разбирается).
const NO_STREAM: u64 = u64::MAX;

/// Запись и сопоставление одним атомарным словом. Два одинаковых SID
/// из разных пространств SMMU обозначают разные источники ошибок.
const fn stream(owner: u32, sid: u32) -> u64 {
    ((owner as u64) << 32) | sid as u64
}

#[derive(Clone, Copy)]
struct Map {
    iova: u64,
    len: u64,
    obj: u32,
}

struct Inner {
    domain: smmu::Domain,
    _watch: Option<poll::Watch>,
    dev: u32,
    sid: u32,
    maps: [Option<Map>; MAX_MAPS],
    /// Физическая страница звонка, отображённая по `dma::MSI_IOVA`.
    msi: Option<u64>,
    /// SMMU не подтвердила снятие (откат `DMA_MAP`): новые отображения не принимаются, а
    /// снятое не доказано — запись о нём с объектом памяти остаётся до разбора домена.
    broken: bool,
}

/// Раздельные права и ссылки у супервизора (MANAGE) и драйвера
/// (WAIT). Любой из них может ждать свой порт или уведомление.
#[derive(Clone, Copy)]
pub enum Recipient {
    Owner,
    Driver,
}

struct Slot {
    state: AtomicU32,
    refs: AtomicU32,
    /// StreamID устройства — для учёта отказов без блокировки.
    stream: AtomicU64,
    faults: AtomicU64,
    last_fault: AtomicU64,
    /// Был отказ, о котором уведомление ещё не знает.
    pending: AtomicBool,
    /// Цели одного поколения. Под блокировкой проходит и доставка, и снятие.
    bind: SpinLock<[Option<Target>; 2]>,
    inner: SpinLock<Option<Inner>>,
}

impl Slot {
    const fn new() -> Slot {
        Slot {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            stream: AtomicU64::new(NO_STREAM),
            faults: AtomicU64::new(0),
            last_fault: AtomicU64::new(0),
            pending: AtomicBool::new(false),
            bind: SpinLock::new([None; 2]),
            inner: SpinLock::ranked(crate::lock::rank::DOMAIN, None),
        }
    }
}

static DOMAINS: [Slot; MAX_DOMAINS] = [const { Slot::new() }; MAX_DOMAINS];

/// Удержанный домен: поток, сам домен и отображения, чьи объекты памяти не отпущены.
struct Held {
    sid: u32,
    domain: smmu::Domain,
    maps: [Option<Map>; MAX_MAPS],
}

static HELD: SpinLock<[Option<Held>; MAX_HELD]> = SpinLock::new([const { None }; MAX_HELD]);
/// Удержанных сверх таблицы — забытых навсегда (не должно случаться: учёт для отчёта).
static LOST: AtomicU32 = AtomicU32::new(0);

fn hold(h: Held) {
    kprintln!(
        "DMA: домен потока {} удержан — SMMU не подтвердила разбор",
        h.sid
    );
    let mut t = HELD.lock();
    match t.iter_mut().find(|x| x.is_none()) {
        Some(slot) => *slot = Some(h),
        None => {
            LOST.fetch_add(1, Ordering::Relaxed);
            core::mem::forget(h);
        }
    }
}

/// Удержанный домен потока `sid` — довести разбор до конца: «abort» с подтверждением,
/// снятие отображений (объекты отпускаются после подтверждённого), домен. Не вышло —
/// домен снова удержан (с тем, что не отпущено), `BAD_STATE`.
fn recover(owner: u32, sid: u32) -> Result<(), Error> {
    let found = HELD
        .lock()
        .iter_mut()
        .find(|x| {
            x.as_ref()
                .is_some_and(|h| h.domain.owner() == owner && h.sid == sid)
        })
        .and_then(Option::take);
    let Some(mut h) = found else {
        return Ok(());
    };
    let mut safe = smmu::detach(sid, &mut h.domain).is_ok();
    for slot in h.maps.iter_mut() {
        let Some(m) = *slot else {
            continue;
        };
        safe = safe && h.domain.unmap(m.iova, m.len).is_ok();
        if !safe {
            break;
        }
        vm::release(m.obj);
        *slot = None;
    }
    if !safe {
        hold(h);
        return Err(Error::BadState);
    }
    match h.domain.destroy() {
        Ok(()) => {
            kprintln!("DMA: удержанный домен потока {sid} разобран");
            Ok(())
        }
        Err(domain) => {
            hold(Held { domain, ..h });
            Err(Error::BadState)
        }
    }
}

/// Удержанных доменов (и забытых сверх таблицы).
pub fn held() -> (usize, u32) {
    let n = HELD.lock().iter().filter(|x| x.is_some()).count();
    (n, LOST.load(Ordering::Relaxed))
}

fn slot(id: u32) -> Result<&'static Slot, Error> {
    DOMAINS.get(id as usize).ok_or(Error::Internal)
}

/// Домен для устройства `dev` с потоком `sid`: поток привязан, отображений нет. Одна ссылка
/// — у capability.
pub fn create(dev: u32, owner: u32, sid: u32) -> Result<u32, Error> {
    // Поток с удержанным доменом — сначала довести его разбор: не вышло — ничего не выделять.
    recover(owner, sid)?;
    let watch = poll::Watch::acquire(owner)?;
    let (id, s) = DOMAINS
        .iter()
        .enumerate()
        .find(|(_, s)| {
            s.state
                .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
        .ok_or(Error::NoResources)?;
    let mut domain = match smmu::Domain::new(owner) {
        Ok(d) => d,
        Err(e) => {
            s.state.store(FREE, Ordering::Release);
            return Err(e);
        }
    };
    if let Err(e) = smmu::attach(sid, &mut domain) {
        // Поток мог остаться на домене (abort не подтвердился) — его таблицы, CD и ASID
        // удерживаются, пока разбор не подтвердится.
        if let Err(domain) = domain.destroy() {
            hold(Held {
                sid,
                domain,
                maps: [None; MAX_MAPS],
            });
        }
        s.state.store(FREE, Ordering::Release);
        return Err(e);
    }
    *s.inner.lock() = Some(Inner {
        domain,
        _watch: watch,
        dev,
        sid,
        maps: [None; MAX_MAPS],
        msi: None,
        broken: false,
    });
    s.faults.store(0, Ordering::Relaxed);
    s.last_fault.store(0, Ordering::Relaxed);
    // Отказ прежнего домена, не доставленный до его разбора, — не новому владельцу слота (N5).
    s.pending.store(false, Ordering::Relaxed);
    s.stream.store(stream(owner, sid), Ordering::Release);
    s.refs.store(1, Ordering::Release);
    Ok(id as u32)
}

pub fn retain(id: u32) {
    if let Ok(s) = slot(id) {
        s.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: поток отвязан, отображения сняты, объекты памяти отпущены, домен
/// разобран, устройство свободно от него.
pub fn release(id: u32) {
    let Ok(s) = slot(id) else {
        return;
    };
    if s.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    // Последняя ссылка уходит и под блокировками CSpace и таблицы объектов: разбор (команды
    // SMMU с ожиданием) — в отложенной работе (MDI-12). Слот до него — `LIVE`, устройство —
    // взято (`release_dma` — в конце разбора).
    DYING.fetch_or(1 << id, Ordering::AcqRel);
    crate::cap::note_teardown();
}

/// Домены, ждущие разбора (`release` → `teardown`).
static DYING: AtomicU64 = AtomicU64::new(0);
const _: () = assert!(MAX_DOMAINS <= 64);

/// Разобрать домены, чья последняя ссылка ушла; звать без блокировок.
pub fn teardown() {
    let mut bits = DYING.swap(0, Ordering::AcqRel);
    while bits != 0 {
        let id = bits.trailing_zeros();
        bits &= bits - 1;
        if let Ok(s) = slot(id) {
            teardown_one(id, s);
        }
    }
}

fn teardown_one(id: u32, s: &Slot) {
    let old = {
        let mut routes = s.bind.lock();
        s.stream.store(NO_STREAM, Ordering::Release);
        s.pending.store(false, Ordering::Release);
        core::mem::take(&mut *routes)
    };
    for target in old.into_iter().flatten() {
        target.release();
    }
    let inner = s.inner.lock().take();
    if let Some(mut inner) = inner {
        // Сначала поток: устройство больше ничего не видит, — потом память. Не вышло (SMMU
        // не исполнила команду) — память и таблицы не отдавать: лучше утечка, чем DMA в
        // кадры, отданные другим.
        let mut safe = smmu::detach(inner.sid, &mut inner.domain).is_ok();
        for slot in inner.maps.iter_mut() {
            let Some(m) = *slot else {
                continue;
            };
            safe = safe && inner.domain.unmap(m.iova, m.len).is_ok();
            if !safe {
                break;
            }
            vm::release(m.obj);
            *slot = None;
        }
        if !safe {
            kprintln!("домен DMA {id}: SMMU не подтвердила снятие — память домена удержана");
            hold(Held {
                sid: inner.sid,
                domain: inner.domain,
                maps: inner.maps,
            });
        } else if let Err(domain) = inner.domain.destroy() {
            safe = false;
            hold(Held {
                sid: inner.sid,
                domain,
                maps: [None; MAX_MAPS],
            });
        }
        // После CFGI/SYNC дочитать записи прежнего потока до того,
        // как устройство снова станет доступно. Реестр привязок,
        // домен и блокировка SMMU здесь уже освобождены.
        smmu::drain();
        dev::release_dma(inner.dev, safe);
    }
    s.state.store(FREE, Ordering::Release);
}

/// Отобразить `[offset, offset + len)` объекта памяти `obj` в домен с `iova`; `write` —
/// устройство и пишет. Страницы выделяются сразу; отображение держит объект. `fault` —
/// заказанный отказ (`aid_abi::dma_fault`, только отладочное ядро).
pub fn map(
    id: u32,
    obj: u32,
    iova: u64,
    offset: u64,
    len: u64,
    write: bool,
    fault: u64,
) -> Result<(), Error> {
    let align = aid_abi::vm::ALIGN;
    if len == 0 || !iova.is_multiple_of(align) || !offset.is_multiple_of(align) {
        return Err(Error::InvalidArgs);
    }
    if !len.is_multiple_of(align) {
        return Err(Error::InvalidArgs);
    }
    let (size, _, _) = vm::info(obj)?;
    if offset.checked_add(len).is_none_or(|end| end > size) {
        return Err(Error::OutOfRange);
    }
    if iova
        .checked_add(len)
        .is_none_or(|end| end > 1 << aid_abi::dma::IOVA_BITS)
    {
        return Err(Error::OutOfRange);
    }
    // Окно MSI — ядра.
    let (msi, msi_end) = (
        aid_abi::dma::MSI_IOVA,
        aid_abi::dma::MSI_IOVA + aid_abi::dma::MSI_SIZE,
    );
    if iova < msi_end && msi < iova + len {
        return Err(Error::AlreadyExists);
    }
    let s = slot(id)?;
    let mut g = s.inner.lock();
    let inner = g.as_mut().ok_or(Error::BadState)?;
    if inner.broken {
        return Err(Error::BadState);
    }
    let overlap = inner
        .maps
        .iter()
        .flatten()
        .any(|m| iova < m.iova + m.len && m.iova < iova + len);
    if overlap {
        return Err(Error::AlreadyExists);
    }
    let free = inner
        .maps
        .iter()
        .position(Option::is_none)
        .ok_or(Error::NoResources)?;
    vm::retain(obj);
    let page = vm::page_size();
    let mut done = 0;
    let mut result = Ok(());
    while done < len {
        result = vm::dma_addr(obj, offset + done)
            .and_then(|pa| inner.domain.map(iova + done, pa, page, write));
        // Заказ: отказ на второй странице, и откат не подтверждается.
        if fault == aid_abi::dma_fault::ROLLBACK && done == page {
            result = Err(Error::Internal);
            #[cfg(debug_assertions)]
            smmu::inject_failures(0, 1);
        }
        if result.is_err() {
            break;
        }
        done += page;
    }
    if let Err(e) = result {
        // Объект отпускается только после подтверждённого снятия: иначе SMMU могла бы
        // ещё переводить IOVA в кадры, отданные другим. Не подтвердилось — запись о снятом
        // остаётся с объектом (её снимет разбор домена), домен больше не отображает.
        if done > 0 && inner.domain.unmap(iova, done).is_err() {
            inner.maps[free] = Some(Map {
                iova,
                len: done,
                obj,
            });
            inner.broken = true;
            kprintln!("домен DMA {id}: SMMU не подтвердила откат отображения — память удержана");
            return Err(e);
        }
        drop(g);
        vm::release(obj);
        return Err(e);
    }
    inner.maps[free] = Some(Map { iova, len, obj });
    Ok(())
}

/// Для ITS источник известен по DeviceID. Для GICv2m вызывающий
/// держит исключительное право на всю страницу до разбора домена.
pub fn msi_doorbell(id: u32, doorbell: u64, window: u64) -> Result<u64, Error> {
    let s = slot(id)?;
    let mut g = s.inner.lock();
    let inner = g.as_mut().ok_or(Error::BadState)?;
    let page = inner.domain.page();
    let base = doorbell & !(page - 1);
    if !window.is_power_of_two() || page > window {
        return Err(Error::NotSupported);
    }
    if inner.broken || inner.msi.is_some_and(|old| old != base) {
        return Err(Error::BadState);
    }
    if inner.msi.is_none() {
        inner
            .domain
            .map_device(aid_abi::dma::MSI_IOVA, base, page)?;
        inner.msi = Some(base);
    }
    Ok(aid_abi::dma::MSI_IOVA + (doorbell - base))
}

/// Снять отображение `[iova, iova + len)` целиком: после возврата устройство его не видит,
/// объект памяти отпущен.
pub fn unmap(id: u32, iova: u64, len: u64) -> Result<(), Error> {
    let s = slot(id)?;
    let mut g = s.inner.lock();
    let inner = g.as_mut().ok_or(Error::BadState)?;
    let k = inner
        .maps
        .iter()
        .position(|m| m.is_some_and(|m| m.iova == iova && m.len == len))
        .ok_or(Error::NotFound)?;
    inner.domain.unmap(iova, len)?;
    let obj = inner.maps[k].take().map(|m| m.obj);
    drop(g);
    if let Some(obj) = obj {
        vm::release(obj);
    }
    Ok(())
}

/// (отказов трансляции, IOVA последнего, отображений). Очередь событий SMMU разбирается
/// здесь же: счёт не зависит от того, успело ли прерывание.
pub fn info(id: u32) -> Result<(u64, u64, u64), Error> {
    let s = slot(id)?;
    smmu::drain();
    let maps = s
        .inner
        .lock()
        .as_ref()
        .ok_or(Error::BadState)?
        .maps
        .iter()
        .flatten()
        .count() as u64;
    let (count, addr) = smmu::fault_pair(&s.faults, &s.last_fault);
    Ok((count, addr, maps))
}

/// Отказ из очереди событий SMMU — домену его потока (без блокировок: зовётся и из
/// прерывания, под блокировкой SMMU).
pub fn on_fault(e: &smmu::Event) {
    let key = stream(e.owner, e.sid);
    if key == NO_STREAM {
        return;
    }
    for s in &DOMAINS {
        if s.stream.load(Ordering::Acquire) == key {
            s.faults.fetch_add(1, Ordering::Relaxed);
            s.last_fault.store(e.addr, Ordering::Relaxed);
            s.pending.store(true, Ordering::Release);
        }
    }
}

/// Сообщить привязанным целям о новых отказах (после разбора очереди событий, вне
/// блокировки SMMU; значение — младшие биты IOVA последнего). Событие — под блокировкой
/// привязки: снятие привязки (и с ним освобождение цели) не проскочит между поиском и
/// событием.
pub fn deliver_faults() {
    for s in &DOMAINS {
        if !s.pending.load(Ordering::Acquire) {
            continue;
        }
        // Забираем признак только под защитой ссылок на обе цели.
        // Иначе между swap и lock можно разобрать домен, занять слот
        // заново и разбудить уже следующее поколение устройства.
        let routes = s.bind.lock();
        if s.pending.swap(false, Ordering::AcqRel) && s.stream.load(Ordering::Acquire) != NO_STREAM
        {
            let addr = s.last_fault.load(Ordering::Relaxed);
            for target in routes.iter().flatten() {
                target.fire(aid_abi::port::DMA_FAULT, addr);
            }
        }
    }
}

/// Привязка владеет отдельной ссылкой. Ссылка прежней цели той же
/// стороны возвращается вызывающему для освобождения вне блокировки.
pub fn bind(id: u32, who: Recipient, target: Option<Target>) -> Result<Option<Target>, Error> {
    let s = slot(id)?;
    let mut routes = s.bind.lock();
    if s.stream.load(Ordering::Acquire) == NO_STREAM {
        return Err(Error::BadState);
    }
    Ok(core::mem::replace(&mut routes[who as usize], target))
}

/// Самопроверка удержания (отладочное ядро, заказанные отказы SMMU): домен, чей поток не
/// вернулся в «abort», удержан; повторные взятия того же потока отказывают, не выделяя ни
/// доменов, ни ASID; команды снова исполняются — разбор доводится, и поток берётся.
#[cfg(debug_assertions)]
pub fn held_selftest(owner: u32, sid: u32) -> Result<(), &'static str> {
    const NO_DEV: u32 = u32::MAX;
    let base = (held().0, smmu::asids_in_use(), live());
    smmu::inject_failures(0, u32::MAX);
    let first = create(NO_DEV, owner, sid);
    let after_first = (held().0, smmu::asids_in_use());
    let mut refused = true;
    for _ in 0..3 {
        refused &= create(NO_DEV, owner, sid) == Err(Error::BadState);
    }
    let after_retries = (held().0, smmu::asids_in_use(), live());
    smmu::inject_failures(0, 0);
    if first.is_ok() || after_first.0 != base.0 + 1 || after_first.1 != base.1 + 1 {
        return Err("неподтверждённый отказ: домен не удержан");
    }
    if !refused || after_retries != (after_first.0, after_first.1, base.2) {
        return Err("повторные взятия потока с удержанным доменом выделяли домены или ASID");
    }
    let id = create(NO_DEV, owner, sid).map_err(|_| "после восстановления SMMU поток не взят")?;
    let recovered = held().0 == base.0;
    release(id);
    // Разбор последней ссылки отложен (MDI-12): самопроверка — вне вызова, доводит его сама
    // (и тот, что забрало ЦП-ядро в простое).
    crate::user::settle_teardowns();
    if !recovered || (held().0, smmu::asids_in_use(), live()) != base {
        return Err("удержанный домен не разобран после восстановления");
    }
    Ok(())
}

/// Живых доменов.
pub fn live() -> usize {
    DOMAINS
        .iter()
        .filter(|s| s.state.load(Ordering::Acquire) != FREE)
        .count()
}
