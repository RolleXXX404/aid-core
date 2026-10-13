//! Ожидания потоков (веха M2.4). Ждущий поток заблокирован (`thread::State::Blocked`)
//! и снят с очереди планировщика; вид ожидания — в `Tcb::block`.
//!
//! Разбудить ждущий поток вправе ровно один: тот, кто первым сменит вид ожидания на
//! `CLAIMED` (CAS), — отправитель, сервер с ответом, таймаут или снятие потока. Победитель
//! держит ссылку на поток и владеет его кадром (кладёт туда результат вызова), пока не
//! вернёт поток домашнему ЦП-ядру (`finish`). Поток, снятый тем временем (`Dead`),
//! не будится.
//!
//! Слово `Tcb::block` — `номер ожидания << 32 | вид`. Номер растёт с каждым ожиданием
//! слота и не сбрасывается при его повторном занятии, поэтому ссылка на ожидание извне
//! (`Link`: право ответа сервера, одолженный контекст, таймаут) забирает поток, только
//! если это всё ещё то самое ожидание, — а не новое ожидание потока, занявшего слот.

use core::sync::atomic::Ordering;

use aid_time::TimerId;

use crate::{sched, thread, timer};

pub const NONE: u32 = 0;
/// В очереди отправителей точки входа: `send`.
pub const SEND: u32 = 1;
/// В очереди отправителей точки входа: `call`.
pub const CALL: u32 = 2;
/// В очереди получателей точки входа.
pub const RECV: u32 = 3;
/// Ждёт ответа сервера (право ответа — у сервера, `Tcb::reply_to`).
pub const REPLY: u32 = 4;
pub const NOTIFY: u32 = 5;
pub const ADDR: u32 = 6;
/// В очереди читателей конца канала.
pub const CHANNEL: u32 = 7;
/// Ждёт завершений кольца (`RING_ENTER`); сколько — в `Tcb::wait_key`.
pub const RING: u32 = 8;
/// Спит до срока (`CLOCK_SLEEP`): очереди объекта нет, будит таймаут ожидания.
pub const SLEEP: u32 = 9;
pub const CLAIMED: u32 = 0xff;

const KIND: u64 = 0xffff_ffff;

/// Ссылка на ожидание потока: `номер ожидания << 32 | поток`; `Link::NONE` — нет.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link(pub u64);

impl Link {
    pub const NONE: Link = Link(u64::MAX);

    pub const fn new(tid: u32, seq: u32) -> Link {
        Link(((seq as u64) << 32) | tid as u64)
    }

    pub const fn tid(self) -> u32 {
        self.0 as u32
    }

    pub const fn seq(self) -> u32 {
        (self.0 >> 32) as u32
    }

    pub const fn is_none(self) -> bool {
        self.0 == u64::MAX
    }
}

/// Текущий поток встаёт в ожидание вида `kind` на объекте `on`; номер ожидания — в
/// ответе. Звать под блокировкой объекта, до постановки в его очередь; с очереди
/// планировщика поток снимет `sched::block_current` — уже после блокировки объекта.
#[inline(always)]
pub fn prepare(id: u32, kind: u32, on: u32) -> u32 {
    let Some(t) = thread::get(id) else {
        return 0;
    };
    t.blocked_on.store(on, Ordering::Relaxed);
    let seq = ((t.block.load(Ordering::Relaxed) >> 32) as u32).wrapping_add(1);
    t.block
        .store((u64::from(seq) << 32) | u64::from(kind), Ordering::Release);
    thread::set_blocked(id);
    seq
}

/// Номер текущего (или последнего) ожидания потока.
pub fn seq_of(id: u32) -> u32 {
    thread::get(id).map_or(0, |t| (t.block.load(Ordering::Acquire) >> 32) as u32)
}

/// Сменить вид ожидания в слове, сохранив номер; `want` — какой вид должен стоять.
#[inline(always)]
fn swap_kind(t: &thread::Tcb, want: impl Fn(u32) -> bool, to: u32) -> Option<u32> {
    let mut v = t.block.load(Ordering::Acquire);
    loop {
        let kind = v as u32;
        if !want(kind) {
            return None;
        }
        match t.block.compare_exchange_weak(
            v,
            (v & !KIND) | u64::from(to),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(kind),
            Err(cur) => v = cur,
        }
    }
}

/// Забрать поток, ждущий вида `kind`; успех — со ссылкой на поток.
pub fn claim(id: u32, kind: u32) -> bool {
    let Some(t) = thread::get(id) else {
        return false;
    };
    let won = swap_kind(t, |k| k == kind, CLAIMED).is_some();
    if won {
        thread::retain(id);
    }
    won
}

/// Забрать поток, только если он всё в том же ожидании `link` вида `kind`.
pub fn claim_link(link: Link, kind: u32) -> bool {
    if link.is_none() {
        return false;
    }
    let Some(t) = thread::get(link.tid()) else {
        return false;
    };
    let seq = u64::from(link.seq()) << 32;
    let won = t
        .block
        .compare_exchange(
            seq | u64::from(kind),
            seq | u64::from(CLAIMED),
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .is_ok();
    if won {
        thread::retain(link.tid());
    }
    won
}

/// Забрать поток, ждущий вида `kind`, не беря ссылку на него: только поток, чьё
/// домашнее ЦП-ядро — это, пока вызывающий в ядре на нём. Снять такой поток может лишь
/// само это ЦП-ядро (просьбы разбираются вне вызова), так что слот потока не уйдёт.
/// Отпускать (`thread::release`) нечего.
#[inline(always)]
pub fn claim_local(id: u32, kind: u32) -> bool {
    thread::get(id).is_some_and(|t| swap_kind(t, |k| k == kind, CLAIMED).is_some())
}

/// Как `claim_link`, без ссылки на поток (условия — как у `claim_local`).
#[inline(always)]
pub fn claim_link_local(link: Link, kind: u32) -> bool {
    if link.is_none() {
        return false;
    }
    let seq = u64::from(link.seq()) << 32;
    thread::get(link.tid()).is_some_and(|t| {
        t.block
            .compare_exchange(
                seq | u64::from(kind),
                seq | u64::from(CLAIMED),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
    })
}

/// Ожидание `link` вида `kind` всё ещё идёт или его как раз завершают (без захвата —
/// для учёта, не для пробуждения).
pub fn is_waiting(link: Link, kind: u32) -> bool {
    !link.is_none()
        && thread::get(link.tid()).is_some_and(|t| {
            let v = t.block.load(Ordering::Acquire);
            (v >> 32) as u32 == link.seq() && matches!(v as u32, k if k == kind || k == CLAIMED)
        })
}

/// Забрать поток при любом виде ожидания (снятие потока); вид — если забрали.
pub fn claim_any(id: u32) -> Option<u32> {
    let t = thread::get(id)?;
    let kind = swap_kind(t, |k| k != NONE && k != CLAIMED, CLAIMED)?;
    thread::retain(id);
    Some(kind)
}

/// Сменить вид ожидания забранного потока (вызов дождался получателя — теперь ждёт
/// ответа; номер ожидания тот же) и отпустить его.
pub fn rewait(id: u32, kind: u32) {
    if let Some(t) = thread::get(id) {
        let v = t.block.load(Ordering::Relaxed);
        t.block
            .store((v & !KIND) | u64::from(kind), Ordering::Release);
    }
    thread::release(id);
}

/// Забранный поток снова готов (результат уже в его кадре) — на его ЦП-ядро.
pub fn finish(id: u32) {
    if ready(id) {
        sched::wake(id);
    }
    thread::release(id);
}

/// Забранный поток готов, но в очередь его ставит вызывающий (быстрый путь IPC);
/// ссылку отпускает тоже он. `false` — поток тем временем снят.
#[inline(always)]
pub fn ready(id: u32) -> bool {
    if let Some(t) = thread::get(id) {
        let v = t.block.load(Ordering::Relaxed);
        t.block.store(v & !KIND, Ordering::Release);
    }
    thread::set_runnable(id)
}

/// Как `ready`, но поток забран своим домашним ЦП-ядром — этим (`claim_local`,
/// `claim_link_local`): снять его может только оно же, поток не может оказаться снятым.
#[inline(always)]
pub fn ready_local(id: u32) {
    if let Some(t) = thread::get(id) {
        let v = t.block.load(Ordering::Relaxed);
        t.block.store(v & !KIND, Ordering::Release);
        thread::set_runnable_local(id);
    }
}

/// Отпустить забранный поток, ничего с ним не делая (его снимают).
pub fn abandon(id: u32) {
    thread::release(id);
}

/// Таймаут ожидания `seq` текущего потока `me` — на этом (его домашнем) ЦП-ядре.
/// `false` — квота таймеров ЦП-ядра исчерпана: ждать без срока нельзя, вызывающий
/// отменяет ожидание (`ready`). Таймер снимается, когда поток вернётся в очередь.
pub fn arm_timeout(me: u32, seq: u32, timeout_ns: u64, on_timeout: timer::Callback) -> bool {
    let arg = (u64::from(seq) << 32) | u64::from(me);
    let Some(id) = timer::add_class(
        timer::Class::User,
        timeout_ns,
        timeout_ns / 64,
        0,
        on_timeout,
        arg,
    ) else {
        return false;
    };
    if let Some(t) = thread::get(me) {
        t.wait_timer.store(id.0, Ordering::Relaxed);
    }
    true
}

/// Таймаут `id` сработал: его записи в очереди больше нет — забыть номер (если поток
/// тем временем не взвёл новый).
pub fn timeout_fired(tid: u32, id: TimerId) {
    if let Some(t) = thread::get(tid) {
        let _ = t
            .wait_timer
            .compare_exchange(id.0, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// Снять таймаут ожидания потока — на его домашнем ЦП-ядре, когда поток вернулся в
/// очередь или снят: иначе запись висела бы в очереди таймеров до срока.
pub fn cancel_timeout(id: u32) {
    if let Some(t) = thread::get(id) {
        let tm = t.wait_timer.swap(0, Ordering::AcqRel);
        if tm != 0 {
            timer::cancel(TimerId(tm));
        }
    }
}

/// Записать результат вызова в кадр забранного потока: x0 и, если есть, x1…
pub fn set_result(id: u32, status: i64, values: &[u64]) {
    // SAFETY: поток забран вызывающим (claim) — кадром владеет он.
    let f = unsafe { thread::frame_mut(id) };
    f.x[0] = status as u64;
    for (r, v) in f.x[1..].iter_mut().zip(values) {
        *r = *v;
    }
}

/// Интрузивная очередь ждущих (связь — `Tcb::wait_next`, номер + 1); защищена
/// блокировкой объекта, которому принадлежит.
#[derive(Clone, Copy, Debug, Default)]
pub struct WaitList {
    head: u32,
    tail: u32,
}

#[inline(always)]
fn next_of(id: u32) -> u32 {
    thread::get(id).map_or(0, |t| t.wait_next.load(Ordering::Relaxed))
}

#[inline(always)]
fn set_next(id: u32, next: u32) {
    if let Some(t) = thread::get(id) {
        t.wait_next.store(next, Ordering::Relaxed);
    }
}

impl WaitList {
    pub const fn new() -> WaitList {
        WaitList { head: 0, tail: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.head == 0
    }

    /// Первый в очереди.
    pub fn first(&self) -> Option<u32> {
        self.head.checked_sub(1)
    }

    /// Убрать первый поток.
    #[inline(always)]
    pub fn pop_front(&mut self) -> Option<u32> {
        let id = self.head.checked_sub(1)?;
        self.head = next_of(id);
        if self.tail == id + 1 {
            self.tail = 0;
        }
        set_next(id, 0);
        Some(id)
    }

    pub fn push_back(&mut self, id: u32) {
        set_next(id, 0);
        match self.tail.checked_sub(1) {
            Some(t) => set_next(t, id + 1),
            None => self.head = id + 1,
        }
        self.tail = id + 1;
    }

    #[inline(always)]
    pub fn push_front(&mut self, id: u32) {
        set_next(id, self.head);
        if self.head == 0 {
            self.tail = id + 1;
        }
        self.head = id + 1;
    }

    /// Убрать первый поток, для которого `take` вернул `true` (например, удачный
    /// `claim`).
    pub fn take_first(&mut self, mut take: impl FnMut(u32) -> bool) -> Option<u32> {
        let mut prev = 0u32;
        let mut cur = self.head;
        while let Some(id) = cur.checked_sub(1) {
            let next = next_of(id);
            if take(id) {
                match prev.checked_sub(1) {
                    Some(p) => set_next(p, next),
                    None => self.head = next,
                }
                if self.tail == id + 1 {
                    self.tail = prev;
                }
                set_next(id, 0);
                return Some(id);
            }
            prev = cur;
            cur = next;
        }
        None
    }

    /// Убрать поток `id`, если он здесь.
    pub fn remove(&mut self, id: u32) -> bool {
        self.take_first(|t| t == id).is_some()
    }
}
