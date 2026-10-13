//! Устройства для драйверов EL0 (раздел 12, веха M3.3).
//!
//! Список устройств — из DT. Корневую capability `Devices` получает init, а с ней — право
//! брать устройства (`DEVICE_CLAIM`). Взятое устройство даёт две capability:
//! - `Mmio` — доступ ровно к его регистрам (`MMIO_READ`/`MMIO_WRITE`, Device-nGnRE). У
//!   virtio-mmio окна устройств по 0x200 байт делят страницу, и отображение страницы
//!   открыло бы драйверу чужие регистры — поэтому пока доступ через вызовы.
//! - `Interrupt` — прерывание, привязанное к уведомлению; деактивирует его драйвер
//!   (`IRQ_ACK`), ядро только сбрасывает приоритет (12.1).
//!
//! `Dma` даёт устройствам адреса страниц объектов памяти. SMMU пока нет: адреса
//! физические, и драйвер с этой capability входит в TCB («доверенный DMA», 12.5).

use core::sync::atomic::{AtomicUsize, Ordering};

use aid_abi::Error;

use crate::lock::SpinLock;
use crate::mmio::Mmio;
use crate::platform::{Device, MAX_DEVICES, Platform};
use crate::racy::RacyCell;
use crate::{irq, mm, notify};

/// Взятость устройства: capabilities на регистры и на прерывание, привязка прерывания.
/// Устройство свободно, только когда обе capability ушли и привязка снята, — всё под
/// одной блокировкой, так что новый владелец не застанет недоделанную уборку.
struct Claim {
    mmio_refs: u32,
    irq_refs: u32,
    /// Уведомление, к которому привязано прерывание.
    notif: Option<u32>,
}

struct State {
    claim: SpinLock<Claim>,
    /// Окно регистров в ядре (ioremap при загрузке), 0 — нет.
    va: AtomicUsize,
}

impl State {
    const fn new() -> State {
        State {
            claim: SpinLock::new(Claim {
                mmio_refs: 0,
                irq_refs: 0,
                notif: None,
            }),
            va: AtomicUsize::new(0),
        }
    }
}

static DEVICES: RacyCell<([Device; MAX_DEVICES], usize)> = RacyCell::new((
    [Device {
        kind: 0,
        base: 0,
        size: 0,
        intid: 0,
        edge: false,
    }; MAX_DEVICES],
    0,
));
static STATE: [State; MAX_DEVICES] = [const { State::new() }; MAX_DEVICES];

/// Записать устройства и отобразить их регистры в ядро — до запуска init, на одном
/// ЦП-ядре (ioremap меняет таблицы ядра).
pub fn init(p: &Platform) -> usize {
    let n = p.device_count.min(MAX_DEVICES);
    // SAFETY: единственная запись, до запуска пространства пользователя.
    unsafe { *DEVICES.get() = (p.devices, n) };
    for (i, d) in p.devices[..n].iter().enumerate() {
        if let Some(va) = mm::ioremap(d.base, d.size) {
            STATE[i].va.store(va, Ordering::Release);
        }
    }
    n
}

fn devices() -> &'static ([Device; MAX_DEVICES], usize) {
    // SAFETY: DEVICES пишет только init до запуска пространства пользователя.
    unsafe { &*DEVICES.get() }
}

pub fn info(i: u32) -> Option<Device> {
    let (list, n) = devices();
    list[..*n].get(i as usize).copied()
}

/// Взять устройство: обе capability (Mmio и Interrupt) — по ссылке.
pub fn claim(i: u32) -> Result<(), Error> {
    info(i).ok_or(Error::NotFound)?;
    let st = &STATE[i as usize];
    if st.va.load(Ordering::Acquire) == 0 {
        return Err(Error::NotSupported);
    }
    let mut c = st.claim.lock();
    if c.mmio_refs != 0 || c.irq_refs != 0 {
        return Err(Error::Busy);
    }
    c.mmio_refs = 1;
    c.irq_refs = 1;
    Ok(())
}

pub fn retain_mmio(i: u32) {
    if let Some(st) = STATE.get(i as usize) {
        st.claim.lock().mmio_refs += 1;
    }
}

pub fn release_mmio(i: u32) {
    if let Some(st) = STATE.get(i as usize) {
        let mut c = st.claim.lock();
        c.mmio_refs = c.mmio_refs.saturating_sub(1);
    }
}

pub fn retain_irq(i: u32) {
    if let Some(st) = STATE.get(i as usize) {
        st.claim.lock().irq_refs += 1;
    }
}

/// Последняя capability на прерывание: линия выключается, привязка снимается.
pub fn release_irq(i: u32) {
    let Some(st) = STATE.get(i as usize) else {
        return;
    };
    let notif = {
        let mut c = st.claim.lock();
        c.irq_refs = c.irq_refs.saturating_sub(1);
        if c.irq_refs != 0 {
            return;
        }
        if let Some(d) = info(i) {
            irq::user_unbind(d.intid);
        }
        c.notif.take()
    };
    // Ссылку привязки — уже после снятия: обработчик прерывания её больше не увидит.
    if let Some(n) = notif {
        notify::release(n);
    }
}

fn window(i: u32, off: u64, width: u64) -> Result<Mmio, Error> {
    let d = info(i).ok_or(Error::NotFound)?;
    if !matches!(width, 1 | 2 | 4 | 8) || !off.is_multiple_of(width) {
        return Err(Error::InvalidArgs);
    }
    if off.checked_add(width).is_none_or(|e| e > d.size) {
        return Err(Error::OutOfRange);
    }
    // ioremap вернул адрес самих регистров (со смещением внутри страницы).
    let va = STATE[i as usize].va.load(Ordering::Acquire);
    // SAFETY: va — окно ioremap всего диапазона устройства, отображённое на всё время
    // жизни ядра; смещение проверено по размеру устройства выше.
    Ok(unsafe { Mmio::new(va) })
}

pub fn mmio_read(i: u32, off: u64, width: u64) -> Result<u64, Error> {
    let m = window(i, off, width)?;
    let off = off as usize;
    Ok(match width {
        1 => u64::from(m.read8(off)),
        2 => u64::from(m.read16(off)),
        4 => u64::from(m.read32(off)),
        _ => m.read64(off),
    })
}

pub fn mmio_write(i: u32, off: u64, width: u64, value: u64) -> Result<(), Error> {
    let m = window(i, off, width)?;
    let off = off as usize;
    match width {
        1 => m.write8(off, value as u8),
        2 => m.write16(off, value as u16),
        4 => m.write32(off, value as u32),
        _ => m.write64(off, value),
    }
    Ok(())
}

/// Привязать прерывание устройства к уведомлению (ссылку на уведомление привязка уже
/// держит); прежнее уведомление — в ответе.
pub fn irq_bind(i: u32, notif: u32, bits: u64) -> Result<Option<u32>, Error> {
    let d = info(i).ok_or(Error::NotFound)?;
    let mut c = STATE[i as usize].claim.lock();
    // Тип линии — из DT. Для фронта драйвер обязан привязать прерывание до того, как
    // устройство сможет его поднять: фронт, пришедший до включения линии, не повторится.
    irq::user_bind(d.intid, d.edge, notif, bits).map_err(|_| Error::NoResources)?;
    Ok(c.notif.replace(notif))
}

pub fn irq_ack(i: u32) -> Result<(), Error> {
    let d = info(i).ok_or(Error::NotFound)?;
    irq::user_ack(d.intid);
    Ok(())
}

/// Взятых устройств.
pub fn claimed() -> usize {
    STATE
        .iter()
        .filter(|s| {
            let c = s.claim.lock();
            c.mmio_refs != 0 || c.irq_refs != 0
        })
        .count()
}
