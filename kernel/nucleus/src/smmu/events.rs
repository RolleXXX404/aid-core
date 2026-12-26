// SPDX-License-Identifier: Apache-2.0
//! Обработка очереди событий и доставка отказов DMA после освобождения блокировки.
#![forbid(unsafe_code)]

use super::{
    AtomicU32, AtomicU64, EVTQ_CONS, EVTQ_OVFLG, EVTQ_PROD, GERROR, GERROR_CMDQ_ERR, GERRORN,
    Ordering, SMMU, State, arch, kprintln, with,
};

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

/// `on_fault` вызывается под блокировкой SMMU и обновляет только атомики.
/// Сигналы подписчикам разрешены после возврата из `drain`.
pub fn drain(mut on_fault: impl FnMut(&Event)) -> usize {
    take_events(|s, e| {
        if matches!(
            e.kind,
            EVT_TRANSLATION | EVT_ADDR_SIZE | EVT_ACCESS | EVT_PERMISSION
        ) {
            s.faults = (s.faults.0.saturating_add(1), e.sid, e.addr);
            on_fault(&e);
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
    })
}

pub(super) fn on_gerror(_: u32) {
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
