//! Кольца AID Rings (раздел 11.4, вехи M3.7–M3.8): очередь заявок (SQ) и очередь
//! завершений (CQ) в общем объекте памяти.
//!
//! Программа пишет заявки и входит в ядро `RING_ENTER`. Ядро копирует каждую заявку один
//! раз и исполняет её тем же кодом проверки, что и системный вызов (`user::ring_op`).
//! Операция либо завершается сразу, либо ждёт — уведомление (`NOTIFY_WAIT`), конец канала
//! (многократное `CHANNEL_READ`) или срок (`CLOCK_SLEEP`); тогда её завершение кладёт в CQ
//! тот, кто её разбудил, — сигнал, писатель или таймер. Рабочих потоков ядра, исполняющих
//! операции от имени программы, нет.
//!
//! Срок — таймер ЦП-ядра, где заявку подали; его запись снимают отмена и разбор кольца —
//! на своём ЦП-ядре сразу, на чужом просьбой подмести очередь (`ipi::Work::RingSweep`).
//!
//! `DRAIN` — барьер: заявка берётся, только когда однократных ждущих, поданных раньше, нет,
//! а пока ждёт она сама, следующие не берутся. Подача на барьере просто кончается — заявка
//! остаётся в SQ до следующего входа, ядро не подаёт её само.
//!
//! Ждущие заявки — в таблице кольца: у каждой номер (`Origin::req`), место ожидания и
//! зарезервированное место в CQ. По таблице их отменяют (`RING_CANCEL`). Многократная
//! заявка (`MULTISHOT`) после каждого завершения с флагом `MORE` снова встаёт ждать;
//! последнее её завершение — без `MORE`: по ошибке, отмене или когда в CQ нет места под
//! следующее. Многократное чтение канала кладёт сообщения в буферы группы, заведённой в
//! кольце (`RING_BUFFERS`); буфер у программы, пока она его не вернёт.
//!
//! Память кольца закреплена при создании: страницы объекта выделены, объект удержан
//! кольцом. Ядро обращается к ней через линейное отображение и не верит ни одному её
//! байту: свои индексы (голова SQ, хвост CQ) держит у себя и только публикует, индексы
//! программы (хвост SQ, голова CQ) проверяет, заявку копирует до разбора.
//!
//! Подаёт заявки один поток за раз (второй получает `BUSY`): так цепочка `LINK`
//! исполняется по порядку, даже растянутая на несколько входов. Ждать завершений могут
//! сразу несколько потоков.
//!
//! Зарегистрированные дескрипторы (`RING_REGISTER`) — слоты кольца с копиями capabilities:
//! у копии своя ссылка на объект, свои права, бэдж и цепочка отзыва. Операция подачи берёт
//! её по `FIXED | слот` без поиска в CSpace и без удержания объекта: подача держит кольцо, а
//! слоты, пока она идёт, не меняются (`RING_REGISTER` — `BUSY`). Отзыв действует: цепочку
//! сверяют при каждом обращении, отозванная копия уходит из слота.
//!
//! Порядок блокировок: CSpace → OBJECTS → кольцо. Блокировки кольца, уведомления и канала
//! не вкладываются друг в друга; операции исполняются без блокировки кольца.

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::Error;
use aid_abi::ring::{self as abi, Cqe, Sqe};
use aid_cap::{Cap, CapError, Granted, ObjKind, ObjRef, Objects, Rights};
use aid_time::TimerId;

use crate::channel::MAX_CHANNELS;
use crate::ipc::Flow;
use crate::ipi::{self, Work};
use crate::lock::SpinLock;
use crate::notify::MAX_NOTIFICATIONS;
use crate::smp::MAX_CORES;
use crate::wait::{self, WaitList};
use crate::{cap, channel, mm, nest, notify, percore, sched, thread, timer, vm};

pub const MAX_RINGS: usize = 32;
/// Страниц кольца не больше: `abi::bytes(ENTRIES_MAX)` при гранулах 4 КиБ — 9.
const PAGES_MAX: usize = 16;
/// Ждущих заявок одного кольца не больше.
const PENDING_MAX: usize = 64;
/// Слотов зарегистрированных дескрипторов в кольце.
const FIXED_MAX: usize = abi::FIXED_MAX as usize;
/// Ссылок, которые разбор колец может отложить разом (`cap::defer_release`): все слоты.
pub const DEFERRABLE: usize = MAX_RINGS * FIXED_MAX;
const NOTIF_WORDS: usize = MAX_NOTIFICATIONS.div_ceil(64);
const END_WORDS: usize = (2 * MAX_CHANNELS).div_ceil(64);
const GROUPS: usize = abi::GROUPS as usize;

const FREE: u32 = 0;
const LIVE: u32 = 1;
/// Слот занят, кольцо ещё не готово.
const INIT: u32 = 2;

/// Ждущая заявка, как её видят объекты: кольцо с поколением (заявка разобранного кольца
/// не нужна), номер заявки в кольце и метка программы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    pub ring: u32,
    pub version: u32,
    pub req: u32,
    pub user_data: u64,
}

impl Origin {
    pub const NONE: Origin = Origin {
        ring: 0,
        version: 0,
        req: 0,
        user_data: 0,
    };
}

/// Чем кончилась доставка завершения ждущей заявке.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Завершение положено, многократная заявка жива: встать ждать снова.
    Rearm,
    /// Завершение положено, заявка кончилась.
    Done,
    /// Заявки уже нет (отменена, кольцо разобрано): завершение не нужно.
    Gone,
}

/// Буфер группы, забранный для доставки.
#[derive(Clone, Copy, Debug)]
pub struct Buffer {
    pub slot: u32,
    pub va: u64,
    pub size: u64,
    /// Процесс, в памяти которого буферы.
    pub pid: u32,
}

/// Почему буфер не дан.
#[derive(Clone, Copy, Debug)]
pub enum NoBuffer {
    /// Заявки уже нет.
    Gone,
    /// Заявка жива, но доставлять некуда (группы нет, свободных буферов нет).
    Fail(Error),
}

/// Где ждёт заявка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Уведомление `on`.
    Notify,
    /// Конец канала `on`.
    Channel,
    /// Срок (`CLOCK_SLEEP`): таймер ЦП-ядра, где заявку подали.
    Sleep,
}

#[derive(Clone, Copy)]
struct Pending {
    /// Номер заявки; 0 — запись свободна.
    req: u32,
    user_data: u64,
    multishot: bool,
    wait: Wait,
    on: u32,
    /// Запись таймера срока — ЦП-ядро и номер в его очереди, пока она там.
    timer: Option<(u16, TimerId)>,
    /// Группа буферов (многократное чтение канала).
    group: u8,
    /// Идёт доставка в буфер: отмена откладывается до её конца.
    busy: bool,
    /// Отмену попросили во время доставки.
    cancelled: bool,
}

impl Pending {
    const FREE: Pending = Pending {
        req: 0,
        user_data: 0,
        multishot: false,
        wait: Wait::Notify,
        on: 0,
        timer: None,
        group: 0,
        busy: false,
        cancelled: false,
    };
}

/// Слот зарегистрированного дескриптора: копия capability (её ссылку на объект учёл
/// `RING_REGISTER`) и процесс, который её положил, — брать её могут только его операции.
#[derive(Clone, Copy)]
struct Fixed {
    cap: Cap,
    pid: u32,
}

impl Fixed {
    const EMPTY: Fixed = Fixed {
        cap: Cap::NULL,
        pid: 0,
    };
}

/// Группа буферов: `count` буферов по `size` байт с адреса `base` в памяти процесса `pid`;
/// `free` — свободные (бит — номер буфера).
#[derive(Clone, Copy)]
struct Group {
    pid: u32,
    base: u64,
    size: u64,
    count: u32,
    free: u64,
}

impl Group {
    const NONE: Group = Group {
        pid: 0,
        base: 0,
        size: 0,
        count: 0,
        free: 0,
    };

    /// Все буферы группы.
    fn all(&self) -> u64 {
        match self.count {
            0 => 0,
            64.. => u64::MAX,
            n => (1u64 << n) - 1,
        }
    }
}

struct Inner {
    memobj: u32,
    /// Заявок в SQ; 0 — кольца нет (память не трогать).
    entries: u32,
    /// log2 размера страницы.
    shift: u32,
    /// Страницы кольца в линейном отображении ядра.
    pages: [usize; PAGES_MAX],
    /// Индексы ядра: общая память их только показывает.
    sq_head: u32,
    cq_tail: u32,
    overflow: u32,
    /// Ждущие заявки; каждой зарезервировано место в CQ под следующее завершение.
    pending: [Pending; PENDING_MAX],
    npending: u32,
    next_req: u32,
    groups: [Group; GROUPS],
    /// Зарегистрированные дескрипторы.
    fixed: [Fixed; FIXED_MAX],
    /// Идёт подача (одним потоком).
    submitting: bool,
    /// Предыдущая заявка несла `LINK` и не удалась: следующая — `CANCELLED`.
    cancel_next: bool,
    /// Ждущая заявка с `DRAIN` (номер; 0 — нет): пока она ждёт, следующие не берутся.
    barrier: u32,
    /// Потоки в `RING_ENTER`, ждущие завершений.
    waiters: WaitList,
    /// Уведомления и концы каналов, где могли ждать заявки кольца, — подмести при разборе.
    notifs: [u64; NOTIF_WORDS],
    ends: [u64; END_WORDS],
}

impl Inner {
    const fn new() -> Inner {
        Inner {
            memobj: 0,
            entries: 0,
            shift: 0,
            pages: [0; PAGES_MAX],
            sq_head: 0,
            cq_tail: 0,
            overflow: 0,
            pending: [Pending::FREE; PENDING_MAX],
            npending: 0,
            next_req: 0,
            groups: [Group::NONE; GROUPS],
            fixed: [Fixed::EMPTY; FIXED_MAX],
            submitting: false,
            cancel_next: false,
            barrier: 0,
            waiters: WaitList::new(),
            notifs: [0; NOTIF_WORDS],
            ends: [0; END_WORDS],
        }
    }

    /// Адрес байта кольца в ядре. Звать только для живого кольца (`entries ≠ 0`):
    /// смещения берутся из индексов, приведённых по маске.
    fn ptr(&self, offset: usize) -> *mut u8 {
        let mask = (1usize << self.shift) - 1;
        (self.pages[offset >> self.shift] + (offset & mask)) as *mut u8
    }

    /// Слово заголовка.
    fn word(&self, offset: usize) -> &AtomicU32 {
        // SAFETY: заголовок — в первой странице кольца, слова выровнены на 4. Страница
        // закреплена, пока кольцо живо, а живо оно, пока держим его блокировку и
        // `entries ≠ 0`. Программа пишет эту память одновременно — доступ только атомарный.
        unsafe { AtomicU32::from_ptr(self.ptr(offset).cast()) }
    }

    fn cq_cap(&self) -> u32 {
        2 * self.entries
    }

    /// Завершений в CQ (по голове программы; испорченная голова — «полна»).
    fn cq_used(&self) -> u32 {
        if self.entries == 0 {
            return 0;
        }
        let head = self.word(abi::CQ_HEAD).load(Ordering::Acquire);
        self.cq_tail.wrapping_sub(head).min(self.cq_cap())
    }

    /// Есть место в CQ ещё под одно завершение сверх зарезервированных ждущим заявкам.
    fn cq_room(&self) -> bool {
        self.cq_used() + self.npending < self.cq_cap()
    }

    /// Копия следующей заявки; голова SQ не сдвигается (`advance`). `Ok(None)` — заявок
    /// нет; хвост дальше, чем заявок в SQ, — `BAD_STATE`. Дальше разбирается только эта
    /// копия: программа может переписать заявку, пока ядро её разбирает.
    fn peek(&self) -> Result<Option<[u64; abi::SQE_WORDS]>, Error> {
        let tail = self.word(abi::SQ_TAIL).load(Ordering::Acquire);
        let pending = tail.wrapping_sub(self.sq_head);
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.entries {
            return Err(Error::BadState);
        }
        let p = self
            .ptr(abi::sq_offset(self.sq_head & (self.entries - 1)))
            .cast::<u64>();
        let mut words = [0u64; abi::SQE_WORDS];
        for (i, w) in words.iter_mut().enumerate() {
            // SAFETY: заявка (64 байта, выровнена на 64) целиком в одной закреплённой
            // странице кольца. Программа может писать её одновременно — читаем по словам
            // и дальше разбираем только копию.
            *w = unsafe { p.add(i).read_volatile() };
        }
        Ok(Some(words))
    }

    /// Заявка, прочитанная `peek`, взята: голова SQ сдвигается.
    fn advance(&mut self) {
        self.sq_head = self.sq_head.wrapping_add(1);
        self.word(abi::SQ_HEAD)
            .store(self.sq_head, Ordering::Release);
    }

    /// Ждущих однократных заявок (многократные барьер не держат: они не кончаются сами).
    fn oneshot_pending(&self) -> usize {
        self.pending
            .iter()
            .filter(|p| p.req != 0 && !p.multishot)
            .count()
    }

    /// Можно ли брать заявку с флагами `flags`: барьер `DRAIN` ждёт свою заявку, а заявка
    /// с `DRAIN` — все однократные, поданные раньше.
    fn may_take(&self, flags: u16) -> bool {
        self.barrier == 0 && (flags & abi::DRAIN == 0 || self.oneshot_pending() == 0)
    }

    /// Положить завершение; CQ полна — завершение теряется и учитывается в `OVERFLOW`.
    fn post(&mut self, cqe: &Cqe) {
        if self.entries == 0 {
            return;
        }
        if self.cq_used() >= self.cq_cap() {
            self.overflow = self.overflow.saturating_add(1);
            self.word(abi::OVERFLOW)
                .store(self.overflow, Ordering::Release);
            return;
        }
        let at = abi::cq_offset(self.entries, self.cq_tail & (self.cq_cap() - 1));
        let p = self.ptr(at).cast::<u64>();
        for (i, w) in cqe.to_words().into_iter().enumerate() {
            // SAFETY: завершение (32 байта, выровнено на 32) целиком в одной закреплённой
            // странице кольца.
            unsafe { p.add(i).write_volatile(w) };
        }
        self.cq_tail = self.cq_tail.wrapping_add(1);
        self.word(abi::CQ_TAIL)
            .store(self.cq_tail, Ordering::Release);
    }

    /// Итог исполненной заявки: в CQ (если не ждёт), и судьба следующей в цепочке. Ждущая
    /// заявка с `DRAIN` становится барьером, если ещё ждёт: её завершение могло прийти сразу
    /// (биты уведомления уже стояли). Заявку заводит только подача, по одной на операцию, —
    /// поэтому она последняя заведённая (`next_req`).
    fn finish(&mut self, d: Done) {
        let failed = d.outcome.is_some_and(|(status, _)| status < 0);
        self.cancel_next = d.link && failed;
        if d.drain && d.outcome.is_none() && self.find(self.next_req).is_some() {
            self.barrier = self.next_req;
        }
        if let Some((status, values)) = d.outcome {
            self.post(&Cqe {
                user_data: d.user_data,
                status,
                flags: 0,
                values,
            });
        }
    }

    fn find(&self, req: u32) -> Option<usize> {
        if req == 0 {
            return None;
        }
        self.pending.iter().position(|p| p.req == req)
    }

    fn remove(&mut self, i: usize) {
        if self.pending[i].req == self.barrier {
            self.barrier = 0;
        }
        self.pending[i] = Pending::FREE;
        self.npending -= 1;
    }

    /// Пометить объект, где ждёт заявка, — для уборки при разборе кольца.
    fn mark(&mut self, wait: Wait, on: u32) {
        let set: &mut [u64] = match wait {
            Wait::Channel => &mut self.ends,
            Wait::Notify => &mut self.notifs,
            // Срок — не объект: его запись таймера снимается по таблице заявок.
            Wait::Sleep => return,
        };
        if let Some(w) = set.get_mut(on as usize / 64) {
            *w |= 1 << (on % 64);
        }
    }
}

/// Исполненная заявка, ещё не учтённая в кольце.
struct Done {
    user_data: u64,
    link: bool,
    /// Заявка несла `DRAIN`.
    drain: bool,
    /// `None` — операция ждёт объект (её завершения положит доставка).
    outcome: Option<(i32, [u64; 2])>,
}

pub struct Ring {
    state: AtomicU32,
    refs: AtomicU32,
    /// Поколение: растёт при разборе — старые `Origin` больше не подходят.
    version: AtomicU32,
    inner: SpinLock<Inner>,
}

impl Ring {
    const fn new() -> Ring {
        Ring {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            version: AtomicU32::new(0),
            inner: SpinLock::new(Inner::new()),
        }
    }
}

static TABLE: [Ring; MAX_RINGS] = [const { Ring::new() }; MAX_RINGS];

/// Кольцо, чью подачу ведёт это ЦП-ядро (номер + 1; 0 — нет): по нему операции подачи
/// находят слоты `FIXED`. Подача не уходит с ЦП-ядра — ядро не вытесняется.
static SUBMITTING: [AtomicU32; MAX_CORES] = [const { AtomicU32::new(0) }; MAX_CORES];

fn granule() -> usize {
    mm::state().granule.size() as usize
}

fn get(id: u32) -> Option<&'static Ring> {
    TABLE
        .get(id as usize)
        .filter(|r| r.state.load(Ordering::Acquire) == LIVE)
}

/// Кольцо на `entries` заявок в объекте памяти `memobj` с одной ссылкой. Ссылку на объект
/// кольцо забирает у вызывающего; при ошибке она отпускается.
pub fn create(memobj: u32, entries: u32) -> Result<u32, Error> {
    let result = setup(memobj, entries);
    if result.is_err() {
        vm::release(memobj);
    }
    result
}

fn setup(memobj: u32, entries: u32) -> Result<u32, Error> {
    if entries == 0 || entries > abi::ENTRIES_MAX || !entries.is_power_of_two() {
        return Err(Error::InvalidArgs);
    }
    let mut pages = [0usize; PAGES_MAX];
    vm::commit(memobj, abi::bytes(entries) as u64, &mut pages)?;
    let (id, r) = TABLE
        .iter()
        .enumerate()
        .find(|(_, r)| {
            r.state
                .compare_exchange(FREE, INIT, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
        .ok_or(Error::NoResources)?;
    {
        let mut g = r.inner.lock();
        *g = Inner::new();
        g.memobj = memobj;
        g.entries = entries;
        g.shift = granule().trailing_zeros();
        g.pages = pages;
        for off in [
            abi::SQ_HEAD,
            abi::SQ_TAIL,
            abi::CQ_HEAD,
            abi::CQ_TAIL,
            abi::OVERFLOW,
        ] {
            g.word(off).store(0, Ordering::Relaxed);
        }
        g.word(abi::ENTRIES).store(entries, Ordering::Release);
    }
    r.refs.store(1, Ordering::Release);
    r.state.store(LIVE, Ordering::Release);
    Ok(id as u32)
}

pub fn retain(id: u32) {
    if let Some(r) = get(id) {
        r.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: ждущим в `RING_ENTER` — `PEER_CLOSED`, ждущие заявки снимаются с
/// уведомлений и каналов, объект памяти отпускается.
pub fn release(id: u32) {
    let Some(r) = get(id) else {
        return;
    };
    if r.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    let (version, memobj, notifs, ends, timers, fixed) = {
        let mut g = r.inner.lock();
        // Доставки, начатые до этого, теперь устарели (`Gone`), и сработавший позже срок —
        // тоже.
        let v = r.version.fetch_add(1, Ordering::AcqRel);
        let timers = g.pending.map(|p| p.timer.filter(|_| p.req != 0));
        (
            v,
            g.memobj,
            core::mem::take(&mut g.notifs),
            core::mem::take(&mut g.ends),
            timers,
            core::mem::replace(&mut g.fixed, [Fixed::EMPTY; FIXED_MAX]),
        )
    };
    // Копии слотов — отложенно: разбор кольца бывает под блокировками CSpace и таблицы
    // объектов.
    for f in fixed.iter().filter(|f| !f.cap.is_null()) {
        cap::defer_release(f.cap.obj);
    }
    for t in timers.into_iter().flatten() {
        drop_timer(id, t);
    }
    loop {
        let t = r
            .inner
            .lock()
            .waiters
            .take_first(|t| wait::claim(t, wait::RING));
        let Some(t) = t else {
            break;
        };
        wait::set_result(t, Error::PeerClosed.status(), &[]);
        wait::finish(t);
    }
    for (set, channel) in [(&notifs[..], false), (&ends[..], true)] {
        for (w, word) in set.iter().enumerate() {
            let mut bits = *word;
            while bits != 0 {
                let on = w as u32 * 64 + bits.trailing_zeros();
                bits &= bits - 1;
                if channel {
                    channel::cancel_ring(on, id, version);
                } else {
                    notify::cancel_ring(on, id, version);
                }
            }
        }
    }
    // Страницы больше не видны ни одному пути (entries = 0) — теперь можно отпустить.
    *r.inner.lock() = Inner::new();
    vm::release(memobj);
    r.state.store(FREE, Ordering::Release);
}

/// `RING_ENTER` потоком `tid` процесса `pid`: подать до `to_submit` заявок и ждать, пока
/// в CQ не станет `min_complete` завершений (`timeout_ns` — 0 без таймаута). Вызывающий
/// держит ссылку на кольцо.
pub fn enter(
    id: u32,
    tid: u32,
    pid: u32,
    to_submit: u64,
    min_complete: u64,
    timeout_ns: u64,
) -> Result<Flow, Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let cap = r.inner.lock().cq_cap();
    let need = u32::try_from(min_complete)
        .ok()
        .filter(|&n| n <= cap)
        .ok_or(Error::InvalidArgs)?;
    let submitted = if to_submit == 0 {
        0
    } else {
        submit(r, id, pid, to_submit)?
    };
    let mut g = r.inner.lock();
    let avail = g.cq_used();
    {
        // SAFETY: tid — текущий поток этого ЦП-ядра, он в ядре; кадр его, пока поток не
        // встал в очередь ждущих.
        let f = unsafe { thread::frame_mut(tid) };
        f.x[1] = u64::from(submitted);
        f.x[2] = u64::from(avail);
        if avail >= need {
            f.x[0] = 0;
            return Ok(Flow::Written);
        }
    }
    if let Some(t) = thread::get(tid) {
        t.wait_key.store(u64::from(need), Ordering::Relaxed);
    }
    let seq = wait::prepare(tid, wait::RING, id);
    if timeout_ns > 0 && !wait::arm_timeout(tid, seq, timeout_ns, on_timeout) {
        // Срок не взвести — не ждать вовсе (x1 и x2 уже записаны).
        wait::ready(tid);
        return Err(Error::NoResources);
    }
    g.waiters.push_back(tid);
    drop(g);
    sched::block_current(tid);
    Ok(Flow::Blocked)
}

/// Подать заявки: каждая — копия, разбор, та же операция, что системный вызов, и
/// завершение в CQ (у ждущей — позже). Подача останавливается, когда заявок нет, в CQ не
/// осталось места под новое завершение или на барьере `DRAIN`. Итог заявки кладётся в CQ
/// под той же блокировкой, под которой берётся следующая.
fn submit(r: &Ring, id: u32, pid: u32, to_submit: u64) -> Result<u32, Error> {
    let version = {
        let mut g = r.inner.lock();
        if g.submitting {
            return Err(Error::Busy);
        }
        g.submitting = true;
        r.version.load(Ordering::Relaxed)
    };
    let core = percore::current_index();
    if let Some(c) = core {
        SUBMITTING[c].store(id + 1, Ordering::Relaxed);
    }
    let mut submitted = 0u32;
    let mut done: Option<Done> = None;
    let mut failure = None;
    let mut wake;
    loop {
        let next = {
            let mut g = r.inner.lock();
            if let Some(d) = done.take() {
                g.finish(d);
            }
            wake = !g.waiters.is_empty();
            let next = if u64::from(submitted) >= to_submit || !g.cq_room() {
                None
            } else {
                match g.peek() {
                    // Барьер: заявка остаётся в SQ, подача кончается на ней.
                    Ok(Some(words)) if !g.may_take((words[0] >> 16) as u16) => None,
                    Ok(Some(words)) => {
                        g.advance();
                        Some((words, core::mem::take(&mut g.cancel_next)))
                    }
                    Ok(None) => None,
                    Err(e) => {
                        failure = Some(e);
                        None
                    }
                }
            };
            if next.is_none() {
                g.submitting = false;
            }
            next
        };
        let Some((words, cancelled)) = next else {
            break;
        };
        submitted += 1;
        done = Some(execute(id, version, pid, &words, cancelled));
        // Отложенная работа операции — сразу, как после системного вызова.
        crate::user::deferred_work();
    }
    if let Some(c) = core {
        SUBMITTING[c].store(0, Ordering::Relaxed);
    }
    if wake {
        wake_waiters(r);
    }
    match failure {
        Some(e) if submitted == 0 => Err(e),
        _ => Ok(submitted),
    }
}

/// Исполнить заявку (без блокировки кольца).
fn execute(
    id: u32,
    version: u32,
    pid: u32,
    words: &[u64; abi::SQE_WORDS],
    cancelled: bool,
) -> Done {
    let flags = (words[0] >> 16) as u16;
    let link = flags & abi::LINK != 0;
    let drain = flags & abi::DRAIN != 0;
    // Многократная заявка не кончается сама — барьер на ней ждал бы вечно.
    let conflict = drain && flags & abi::MULTISHOT != 0;
    let user_data = words[1];
    let origin = Origin {
        ring: id,
        version,
        req: 0,
        user_data,
    };
    let outcome = match Sqe::from_words(words) {
        _ if cancelled => Some((Error::Cancelled.status() as i32, [0, 0])),
        Some(sqe) if flags & !abi::FLAGS == 0 && !conflict => {
            crate::user::ring_op(pid, origin, &sqe)
        }
        _ => Some((Error::InvalidArgs.status() as i32, [0, 0])),
    };
    Done {
        user_data,
        link,
        drain,
        outcome,
    }
}

/// Сколько завершений ждёт поток.
fn need_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_key.load(Ordering::Relaxed) as u32)
}

/// Разбудить потоки, дождавшиеся своего числа завершений.
fn wake_waiters(r: &Ring) {
    loop {
        let woken = {
            let mut g = r.inner.lock();
            let avail = g.cq_used();
            g.waiters
                .take_first(|t| need_of(t) <= avail && wait::claim(t, wait::RING))
                .map(|t| (t, avail))
        };
        let Some((t, avail)) = woken else {
            return;
        };
        // SAFETY: поток забран (claim) — его кадром владеем мы.
        let f = unsafe { thread::frame_mut(t) };
        f.x[0] = 0;
        f.x[2] = u64::from(avail);
        wait::finish(t);
    }
}

fn on_timeout(timer: TimerId, arg: u64) {
    let (tid, seq) = (arg as u32, (arg >> 32) as u32);
    wait::timeout_fired(tid, timer);
    let Some(t) = thread::get(tid) else {
        return;
    };
    if !wait::claim_link(wait::Link::new(tid, seq), wait::RING) {
        return;
    }
    let avail = TABLE
        .get(t.blocked_on.load(Ordering::Relaxed) as usize)
        .map_or(0, |r| {
            let mut g = r.inner.lock();
            g.waiters.remove(tid);
            g.cq_used()
        });
    // SAFETY: поток забран (claim) — его кадром владеем мы.
    let f = unsafe { thread::frame_mut(tid) };
    f.x[0] = Error::TimedOut.status() as u64;
    f.x[2] = u64::from(avail);
    wait::finish(tid);
}

/// Завести ждущую заявку из подаваемой `base`: номер — в ответе. Место в CQ под её
/// завершение уже проверено подачей.
fn add(base: Origin, wait: Wait, on: u32, group: u8, multishot: bool) -> Result<Origin, Error> {
    let r = get(base.ring).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    if r.version.load(Ordering::Relaxed) != base.version {
        return Err(Error::BadState);
    }
    let i = g
        .pending
        .iter()
        .position(|p| p.req == 0)
        .ok_or(Error::NoResources)?;
    let mut req = g.next_req.wrapping_add(1).max(1);
    while g.find(req).is_some() {
        req = req.wrapping_add(1).max(1);
    }
    g.next_req = req;
    g.pending[i] = Pending {
        req,
        user_data: base.user_data,
        multishot,
        wait,
        on,
        timer: None,
        group,
        busy: false,
        cancelled: false,
    };
    g.npending += 1;
    g.mark(wait, on);
    Ok(Origin { req, ..base })
}

/// Убрать заявку, так и не вставшую ждать (объект отказал): завершения она не даёт —
/// ошибку получит подача.
fn discard(o: Origin) {
    if let Some(r) = get(o.ring) {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Relaxed) == o.version
            && let Some(i) = g.find(o.req)
        {
            g.remove(i);
        }
    }
}

/// `RING_REGISTER`: положить в слот `slot` копию capability `cap` процесса `pid` (её ссылку
/// на объект вызывающий уже учёл) или очистить слот (`None`). Прежняя копия отпускается
/// отложенно — под блокировкой кольца объекты не освобождают. Пока идёт подача — `BUSY`:
/// операции подачи берут объекты слотов, не удерживая их. При ошибке ссылку `cap`
/// отпускает вызывающий.
pub fn register(id: u32, pid: u32, slot: usize, cap: Option<Cap>) -> Result<(), Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    if g.entries == 0 {
        return Err(Error::BadState);
    }
    if g.submitting {
        return Err(Error::Busy);
    }
    let f = g.fixed.get_mut(slot).ok_or(Error::InvalidArgs)?;
    let old = core::mem::replace(f, cap.map_or(Fixed::EMPTY, |cap| Fixed { cap, pid }));
    if !old.cap.is_null() {
        cap::defer_release(old.cap.obj);
    }
    Ok(())
}

/// Контейнеры (концы каналов; колец в слотах не бывает) в слотах кольца `id` — каждый в
/// `f` (под блокировкой кольца: `f` блокировок не берёт).
pub fn nested(id: u32, mut f: impl FnMut(ObjRef)) {
    if let Some(r) = get(id) {
        let g = r.inner.lock();
        for s in g
            .fixed
            .iter()
            .filter(|s| nest::is_container(s.cap.obj.kind))
        {
            f(s.cap.obj);
        }
    }
}

/// Копия capability из слота `slot` кольца, чью подачу ведёт это ЦП-ядро, для операции
/// процесса `pid`: тип, права и цепочка отзыва сверяются, как у поиска в CSpace (отозванная
/// копия уходит из слота). Объект не удерживается — см. описание модуля. Вне подачи, пустой
/// слот, чужой процесс — `INVALID_HANDLE`.
pub fn fixed(pid: u32, slot: u64, kind: ObjKind, need: Rights) -> Result<Granted, Error> {
    let invalid = || cap::to_abi(CapError::InvalidHandle);
    let id = percore::current_index()
        .and_then(|c| SUBMITTING[c].load(Ordering::Relaxed).checked_sub(1))
        .ok_or_else(invalid)?;
    let slot = usize::try_from(slot)
        .ok()
        .filter(|&s| s < FIXED_MAX)
        .ok_or_else(invalid)?;
    let r = get(id).ok_or_else(invalid)?;
    {
        let g = r.inner.lock();
        let f = &g.fixed[slot];
        if f.cap.is_null() || f.pid != pid {
            return Err(invalid());
        }
        if f.cap.chain.is_empty() {
            return granted(&f.cap, kind, need);
        }
    }
    // Цепочка отзыва: эпохи отзывателей — в таблице объектов (порядок: она, затем кольцо).
    let objs = cap::OBJECTS.lock();
    let mut g = r.inner.lock();
    let f = g.fixed[slot];
    if f.cap.is_null() || f.pid != pid {
        return Err(invalid());
    }
    let alive = f
        .cap
        .chain
        .links()
        .iter()
        .all(|l| objs.revoker_epoch(l.revoker) == Some(l.epoch));
    if !alive {
        g.fixed[slot] = Fixed::EMPTY;
        cap::defer_release(f.cap.obj);
        return Err(cap::to_abi(CapError::Revoked));
    }
    granted(&f.cap, kind, need)
}

/// Тип и права копии — в порядке поиска в CSpace (`CSpace::lookup`).
fn granted(cap: &Cap, kind: ObjKind, need: Rights) -> Result<Granted, Error> {
    if cap.obj.kind != kind {
        return Err(cap::to_abi(CapError::WrongType));
    }
    if !cap.rights.contains(need) {
        return Err(cap::to_abi(CapError::AccessDenied));
    }
    Ok(cap.granted())
}

/// `NOTIFY_WAIT` из кольца: заявка встаёт ждать уведомление `n` (биты, уже ждущие там, —
/// сразу завершением). `Ok` — заявка принята, её завершения положит доставка.
pub fn arm_notify(base: Origin, n: u32, multishot: bool) -> Result<(), Error> {
    let o = add(base, Wait::Notify, n, 0, multishot)?;
    let r = notify::arm_ring(n, o);
    if r.is_err() {
        discard(o);
    }
    r
}

/// `CLOCK_SLEEP` из кольца: заявка ждёт `ns` наносекунд; срок — таймер этого ЦП-ядра, по
/// нему — завершение 0. Квота таймеров ЦП-ядра исчерпана — `NO_RESOURCES`.
pub fn arm_sleep(base: Origin, ns: u64) -> Result<(), Error> {
    let core = percore::current_index().ok_or(Error::Internal)?;
    let o = add(base, Wait::Sleep, 0, 0, false)?;
    let Some(tm) = timer::add_class(timer::Class::User, ns, ns / 64, 0, on_sleep, sleep_arg(o))
    else {
        discard(o);
        return Err(Error::NoResources);
    };
    SLEEP_TIMERS.fetch_add(1, Ordering::Relaxed);
    // Запомнить запись, чтобы отмена и разбор кольца её сняли. Сработать раньше она не
    // может: IRQ этого ЦП-ядра замаскированы до выхода из вызова. Заявку успели отменить —
    // запись снимается сразу (своё ЦП-ядро).
    let recorded = get(o.ring).is_some_and(|r| {
        let mut g = r.inner.lock();
        match g.find(o.req) {
            Some(i) if r.version.load(Ordering::Relaxed) == o.version => {
                g.pending[i].timer = Some((core as u16, tm));
                true
            }
            _ => false,
        }
    });
    if !recorded && timer::cancel(tm) {
        SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    }
    Ok(())
}

/// Записей сроков во всех очередях таймеров — для сверки при выключении: отменённые и
/// разобранные сроки не должны оставаться в очередях.
static SLEEP_TIMERS: AtomicU32 = AtomicU32::new(0);

pub fn sleep_timers() -> u32 {
    SLEEP_TIMERS.load(Ordering::Relaxed)
}

/// Аргумент таймера срока: кольцо (6 бит), младшие 26 бит поколения, номер заявки.
const VERSION_BITS: u32 = (1 << 26) - 1;
const _: () = assert!(MAX_RINGS <= 64);

fn sleep_arg(o: Origin) -> u64 {
    (u64::from(o.ring) << 58) | (u64::from(o.version & VERSION_BITS) << 32) | u64::from(o.req)
}

/// Кольцо, младшие биты поколения и номер заявки из аргумента таймера.
fn sleep_of(arg: u64) -> (u32, u32, u32) {
    (
        (arg >> 58) as u32,
        (arg >> 32) as u32 & VERSION_BITS,
        arg as u32,
    )
}

/// Срок заявки вышел: завершение 0, если это всё ещё та заявка.
fn on_sleep(_: TimerId, arg: u64) {
    // Запись вынута из очереди, чья бы заявка это ни была.
    SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    let (ring, version, req) = sleep_of(arg);
    let Some(r) = get(ring) else {
        return;
    };
    let wake = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) & VERSION_BITS != version {
            return;
        }
        let Some(i) = g.find(req).filter(|&i| g.pending[i].wait == Wait::Sleep) else {
            return;
        };
        let user_data = g.pending[i].user_data;
        g.post(&Cqe {
            user_data,
            status: 0,
            flags: 0,
            values: [0, 0],
        });
        g.remove(i);
        !g.waiters.is_empty()
    };
    if wake {
        wake_waiters(r);
    }
}

/// Снять запись таймера срока: на своём ЦП-ядре — сразу, на чужом — просьбой подмести его
/// очередь. Без этого отменённые долгие сроки копились бы в очереди таймеров и съели квоту
/// программ на этом ЦП-ядре.
fn drop_timer(ring: u32, (core, tm): (u16, TimerId)) {
    if percore::current_index() == Some(usize::from(core)) {
        if timer::cancel(tm) {
            SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
        }
    } else {
        ipi::post(usize::from(core), Work::RingSweep, ring);
    }
}

/// Просьба с другого ЦП-ядра: убрать из очереди этого ЦП-ядра записи сроков кольца `id`,
/// чьих заявок больше нет (отменены, кольцо разобрано).
pub fn sweep_timers(id: u32) {
    let n = timer::cancel_where(|&(callback, arg)| {
        core::ptr::fn_addr_eq(callback, on_sleep as timer::Callback)
            && sleep_of(arg).0 == id
            && !sleep_alive(arg)
    });
    SLEEP_TIMERS.fetch_sub(n as u32, Ordering::Relaxed);
}

/// Заявка срока из аргумента таймера всё ещё ждёт.
fn sleep_alive(arg: u64) -> bool {
    let (ring, version, req) = sleep_of(arg);
    get(ring).is_some_and(|r| {
        let g = r.inner.lock();
        r.version.load(Ordering::Acquire) & VERSION_BITS == version
            && g.find(req)
                .is_some_and(|i| g.pending[i].wait == Wait::Sleep)
    })
}

/// Многократное `CHANNEL_READ` из кольца: сообщения конца `end` — в буферы группы
/// `group` процесса `pid`.
pub fn arm_channel(base: Origin, end: u32, group: u64, pid: u32) -> Result<(), Error> {
    let group = u8::try_from(group)
        .ok()
        .filter(|&g| usize::from(g) < GROUPS)
        .ok_or(Error::InvalidArgs)?;
    {
        let r = get(base.ring).ok_or(Error::BadState)?;
        let g = r.inner.lock();
        let grp = g.groups[usize::from(group)];
        // Буферы — в памяти того, кто читает: туда же уйдут и capabilities сообщений.
        if grp.count == 0 || grp.pid != pid {
            return Err(Error::BadState);
        }
    }
    let o = add(base, Wait::Channel, end, group, true)?;
    let r = channel::arm_ring(end, o);
    if r.is_err() {
        discard(o);
    }
    r
}

/// Завершение ждущей заявке `o`. Многократной — с флагом `MORE`, если она жива, статус не
/// ошибка и в CQ есть место и под это завершение, и под следующее; иначе это завершение —
/// последнее.
pub fn deliver(o: Origin, status: i32, flags: u32, values: [u64; 2]) -> Outcome {
    let Some(r) = get(o.ring) else {
        return Outcome::Gone;
    };
    let (outcome, wake) = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return Outcome::Gone;
        }
        let Some(i) = g.find(o.req) else {
            return Outcome::Gone;
        };
        let p = g.pending[i];
        // Место под следующее завершение — уже за вычетом этого (оно займёт резерв).
        let more = p.multishot && status >= 0 && !p.cancelled && g.cq_room();
        g.pending[i].busy = false;
        let flags = if more {
            flags | abi::MORE
        } else {
            flags & !abi::MORE
        };
        g.post(&Cqe {
            user_data: p.user_data,
            status,
            flags,
            values,
        });
        if !more {
            g.remove(i);
        }
        let outcome = if more { Outcome::Rearm } else { Outcome::Done };
        (outcome, !g.waiters.is_empty())
    };
    if wake {
        wake_waiters(r);
    }
    outcome
}

/// Заявка `o` кончается ошибкой `e` (объект закрыт, ожидание не поставить).
pub fn end(o: Origin, e: Error) -> Outcome {
    deliver(o, e.status() as i32, 0, [0, 0])
}

/// Свободный буфер группы заявки `o`, забранный для доставки. На время доставки заявка
/// помечена: отмена её не снимет, а отложит до `deliver`.
pub fn take_buffer(o: Origin) -> Result<Buffer, NoBuffer> {
    let r = get(o.ring).ok_or(NoBuffer::Gone)?;
    let mut g = r.inner.lock();
    if r.version.load(Ordering::Acquire) != o.version {
        return Err(NoBuffer::Gone);
    }
    let i = g.find(o.req).ok_or(NoBuffer::Gone)?;
    let group = usize::from(g.pending[i].group);
    let grp = &mut g.groups[group];
    if grp.count == 0 {
        return Err(NoBuffer::Fail(Error::BadState));
    }
    if grp.free == 0 {
        return Err(NoBuffer::Fail(Error::NoResources));
    }
    let slot = grp.free.trailing_zeros();
    grp.free &= !(1u64 << slot);
    let buffer = Buffer {
        slot,
        va: grp.base + u64::from(slot) * grp.size,
        size: grp.size,
        pid: grp.pid,
    };
    g.pending[i].busy = true;
    Ok(buffer)
}

/// Доставка в буфер не удалась, пока данные ещё не видны программе: буфер — обратно в
/// группу, заявка кончается завершением `e` (с `values`), а отменённая во время доставки
/// — `CANCELLED`.
pub fn fail_buffer(o: Origin, slot: u32, e: Error, values: [u64; 2]) {
    let Some(r) = get(o.ring) else {
        return;
    };
    let cancelled = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return;
        }
        let Some(i) = g.find(o.req) else {
            return;
        };
        let p = g.pending[i];
        let grp = &mut g.groups[usize::from(p.group)];
        if slot < grp.count {
            grp.free |= 1u64 << slot;
        }
        g.pending[i].busy = false;
        p.cancelled
    };
    if cancelled {
        deliver(o, Error::Cancelled.status() as i32, 0, [0, 0]);
    } else {
        deliver(o, e.status() as i32, 0, values);
    }
}

/// `RING_CANCEL`: отменить ждущие заявки кольца `id` с меткой `user_data`. Каждая получает
/// последнее завершение `CANCELLED`; доставляемая сейчас — своё завершение, без `MORE`.
pub fn cancel(id: u32, user_data: u64) -> Result<u64, Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let mut gone = [(Wait::Notify, 0u32, Origin::NONE, None); PENDING_MAX];
    let mut n = 0;
    let mut count = 0u64;
    let wake = {
        let mut g = r.inner.lock();
        let version = r.version.load(Ordering::Relaxed);
        for i in 0..PENDING_MAX {
            let p = g.pending[i];
            if p.req == 0 || p.user_data != user_data {
                continue;
            }
            count += 1;
            if p.busy {
                g.pending[i].cancelled = true;
                continue;
            }
            g.post(&Cqe {
                user_data,
                status: Error::Cancelled.status() as i32,
                flags: 0,
                values: [0, 0],
            });
            g.remove(i);
            gone[n] = (
                p.wait,
                p.on,
                Origin {
                    ring: id,
                    version,
                    req: p.req,
                    user_data,
                },
                p.timer,
            );
            n += 1;
        }
        !g.waiters.is_empty()
    };
    if wake {
        wake_waiters(r);
    }
    // Снять с объектов и из очередей таймеров уже без блокировки кольца (их блокировки с
    // ней не вкладываются).
    for &(wait, on, o, timer) in &gone[..n] {
        match wait {
            Wait::Channel => channel::cancel_req(on, o),
            Wait::Notify => notify::cancel_req(on, o),
            Wait::Sleep => {
                if let Some(t) = timer {
                    drop_timer(id, t);
                }
            }
        }
    }
    Ok(count)
}

/// `RING_BUFFERS`: группа `group` из `count` буферов по `size` байт с адреса `base` в
/// памяти процесса `pid` (`count` = 0 — снять группу).
pub fn set_buffers(
    id: u32,
    pid: u32,
    group: u64,
    base: u64,
    size: u64,
    count: u64,
) -> Result<(), Error> {
    let group = usize::try_from(group)
        .ok()
        .filter(|&g| g < GROUPS)
        .ok_or(Error::InvalidArgs)?;
    if count > abi::GROUP_SLOTS {
        return Err(Error::InvalidArgs);
    }
    if count > 0 {
        let top = 1u64 << mm::state().va_bits;
        let fits = size
            .checked_mul(count)
            .and_then(|len| base.checked_add(len))
            .is_some_and(|end| end <= top);
        if size < abi::BUF_DATA || !size.is_multiple_of(8) || !base.is_multiple_of(8) || !fits {
            return Err(Error::InvalidArgs);
        }
    }
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let grp = &mut g.groups[group];
    if grp.free != grp.all() {
        return Err(Error::Busy);
    }
    *grp = Group {
        pid,
        base,
        size,
        count: count as u32,
        free: 0,
    };
    grp.free = grp.all();
    Ok(())
}

/// `RING_BUF_RETURN`: буферы группы `group` с маской `mask` снова свободны.
pub fn return_buffers(id: u32, group: u64, mask: u64) -> Result<(), Error> {
    let group = usize::try_from(group)
        .ok()
        .filter(|&g| g < GROUPS)
        .ok_or(Error::InvalidArgs)?;
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let grp = &mut g.groups[group];
    if grp.count == 0 {
        return Err(Error::BadState);
    }
    grp.free |= mask & grp.all();
    Ok(())
}

/// Снятие потока: убрать из ждущих кольца.
pub fn remove(id: u32, tid: u32) {
    if let Some(r) = TABLE.get(id as usize) {
        r.inner.lock().waiters.remove(tid);
    }
}

/// Живых колец.
pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|r| r.state.load(Ordering::Acquire) != FREE)
        .count()
}
