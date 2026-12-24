// SPDX-License-Identifier: Apache-2.0
//! Расширенные сообщения IPC. Регистры и capabilities остаются в Msg.
//! Данные переносятся по фактической длине, без копий на стеке ядра.
#![forbid(unsafe_code)]

use super::Msg;
use crate::{cap, frames::PrivatePage, lock::SpinLock, mm, thread, user};
use aid_abi::{Error, ring, ucb};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

const BYTES: usize = 8 * ucb::IPC_WORDS;
/// Текущей операции нужен слот и при полностью занятой очереди.
const BUFFERS: usize = super::RING_SENDS + crate::smp::MAX_CORES;
const SLOTS: usize = thread::MAX_THREADS + BUFFERS;
const BANKS: usize = SLOTS.div_ceil(4096 / BYTES);
const _: () = assert!(BYTES == 2048);
static RING: [AtomicBool; BUFFERS] = [const { AtomicBool::new(false) }; BUFFERS];

/// Одна гранула на два или восемь независимых сообщений. Блокировка
/// защищает байты и смену кадра. Под SENDS разрешено лишь снять бит.
struct Bank {
    live: AtomicU32,
    page: SpinLock<Contents>,
}
struct Contents {
    frame: Option<PrivatePage>,
    words: [u16; 8],
}
static STORAGE: [Bank; BANKS] = [const {
    Bank {
        live: AtomicU32::new(0),
        page: SpinLock::new(Contents {
            frame: None,
            words: [0; 8],
        }),
    }
}; BANKS];
static PENDING: [AtomicU64; BANKS.div_ceil(64)] = [const { AtomicU64::new(0) }; BANKS.div_ceil(64)];
static PAGES: AtomicUsize = AtomicUsize::new(0);

/// Потоки и заявки используют непересекающиеся диапазоны. Номера
/// назначены ядром. Длина приходит из проверенного заголовка.
#[derive(Clone, Copy)]
struct Slot {
    bank: usize,
    index: usize,
}

impl Slot {
    fn new(pos: usize) -> Self {
        let n = mm::state().granule.size() as usize / BYTES;
        Self {
            bank: pos / n,
            index: pos % n,
        }
    }

    fn mask(self) -> u32 {
        1 << self.index
    }

    fn bytes(self, page: &mut PrivatePage, words: u16) -> Result<&mut [u8], Error> {
        let len = usize::from(words) * 8;
        if len == 0 || len > BYTES {
            return Err(Error::InvalidArgs);
        }
        let start = BYTES * self.index;
        page.data()
            .get_mut(start..start + len)
            .ok_or(Error::Internal)
    }

    fn save(self, words: u16, pid: u32, va: u64) -> Result<(), Error> {
        let entry = &STORAGE[self.bank];
        let mut guard = entry.page.lock();
        if guard.frame.is_none() {
            guard.frame = Some(PrivatePage::new().ok_or(Error::NoMemory)?);
            PAGES.fetch_add(1, Ordering::Relaxed);
        }
        guard.words[self.index] = 0;
        let page = guard.frame.as_mut().ok_or(Error::Internal)?;
        let result = self
            .bytes(page, words)
            .and_then(|bytes| user::read_user(pid, va, bytes));
        if result.is_ok() {
            guard.words[self.index] = words;
            entry.live.fetch_or(self.mask(), Ordering::Release);
        } else if entry.live.load(Ordering::Acquire) == 0 {
            // Отказ копирования до публикации пустого кадра.
            guard.frame = None;
            PAGES.fetch_sub(1, Ordering::Relaxed);
        }
        result
    }

    fn send(self, pid: u32, va: u64, words: u16) -> Result<(), Error> {
        let entry = &STORAGE[self.bank];
        let mut guard = entry.page.lock();
        if entry.live.load(Ordering::Acquire) & self.mask() == 0 || guard.words[self.index] != words
        {
            return Err(Error::BadState);
        }
        let page = guard.frame.as_mut().ok_or(Error::BadState)?;
        user::write_user(pid, va, self.bytes(page, words)?)
    }

    fn release(self) {
        let mask = self.mask();
        if STORAGE[self.bank].live.fetch_and(!mask, Ordering::AcqRel) == mask {
            PENDING[self.bank / 64].fetch_or(1 << (self.bank % 64), Ordering::Release);
            cap::note_pending();
        }
    }
}

/// После окончательной доставки, отказа или закрытия точки входа.
/// При снятии потока вызывается также перед возвратом TCB после всех Claims.
pub fn release_thread(tid: u32) {
    if (tid as usize) < thread::MAX_THREADS {
        Slot::new(tid as usize).release();
    }
}

/// Под SENDS нельзя возвращать кадры. Последний владелец ставит
/// отметку. При повторном занятии новый владелец публикует бит под
/// той же блокировкой, под которой мы проверяем его перед возвратом.
pub fn reap_payloads() {
    for (i, p) in PENDING.iter().enumerate() {
        if p.load(Ordering::Acquire) == 0 {
            continue;
        }
        let mut bits = p.swap(0, Ordering::AcqRel);
        while bits != 0 {
            let at = i * 64 + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let bank = &STORAGE[at];
            let mut guard = bank.page.lock();
            if bank.live.load(Ordering::Acquire) == 0 && guard.frame.take().is_some() {
                PAGES.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

pub fn leased() -> usize {
    RING.iter().filter(|e| e.load(Ordering::Acquire)).count()
}
pub fn pages() -> usize {
    PAGES.load(Ordering::Acquire)
}

/// Не копируется. Читатель держит заём до конца передачи. При
/// отмене под SENDS освобождение не требует блокировок.
struct Lease(usize);
impl Lease {
    fn new() -> Result<Self, Error> {
        RING.iter()
            .position(|e| {
                e.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            })
            .map(Self)
            .ok_or(Error::NoResources)
    }
    fn slot(&self) -> Slot {
        Slot::new(thread::MAX_THREADS + self.0)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.slot().release();
        RING[self.0].store(false, Ordering::Release);
    }
}

fn address(tid: u32) -> Result<(u32, u64), Error> {
    let t = thread::get(tid).ok_or(Error::BadState)?;
    let va = t.ucb_va.load(Ordering::Acquire);
    if va == 0 {
        return Err(Error::BufferTooSmall);
    }
    Ok((
        t.process.load(Ordering::Relaxed),
        va + ucb::IPC_OFFSET as u64,
    ))
}

/// Читаем ровно один раз до постановки в очередь. Заголовок UCB
/// в памяти процесса не влияет на длину и адрес копии.
pub(super) fn save_thread(tid: u32, words: u16) -> Result<(), Error> {
    let (pid, va) = address(tid).map_err(|_| Error::BadState)?;
    Slot::new(tid as usize).save(words, pid, va)
}

pub struct RingMsg {
    pub(super) head: Msg,
    body: Option<Lease>,
}

impl RingMsg {
    pub(super) const EMPTY: Self = Self {
        head: Msg::EMPTY,
        body: None,
    };
    pub fn capture(pid: u32, va: u64, head: Msg) -> Result<Self, Error> {
        let body = if head.extra == 0 {
            None
        } else {
            let at = va.checked_add(ring::MSG_BYTES).ok_or(Error::OutOfRange)?;
            let slot = Lease::new()?;
            slot.slot().save(head.extra, pid, at)?;
            Some(slot)
        };
        Ok(Self { head, body })
    }

    pub(super) fn source(&self) -> Source<'_> {
        Source::Ring(self)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    Thread(u32),
    Ring(&'a RingMsg),
}

impl Source<'_> {
    /// Вызывается после снятия блокировки очереди. Порядок всегда
    /// один — буфер снимка, регионы адресата, страницы.
    pub(super) fn write(self, pid: u32, va: u64, words: u16) -> Result<(), Error> {
        if words == 0 {
            return Ok(());
        }
        let src = match self {
            Self::Thread(tid) if (tid as usize) < thread::MAX_THREADS => Slot::new(tid as usize),
            Self::Thread(_) => return Err(Error::BadState),
            Self::Ring(packet) => packet.body.as_ref().ok_or(Error::BadState)?.slot(),
        };
        src.send(pid, va, words)
    }

    pub(super) fn receive(self, tid: u32, words: u16) -> Result<(), Error> {
        if words == 0 {
            return Ok(());
        }
        let (pid, va) = address(tid)?;
        self.write(pid, va, words)
    }
}
