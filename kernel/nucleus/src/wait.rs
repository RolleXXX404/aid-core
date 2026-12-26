// SPDX-License-Identifier: Apache-2.0
//! Ожидания потоков (веха M2.4). Ждущий поток заблокирован (`thread::State::Blocked`)
//! и снят с очереди планировщика; вид ожидания — в `Tcb::block`.
//!
//! Разбудить ждущий поток вправе ровно один: тот, кто первым сменит вид ожидания на
//! `CLAIMED` (CAS), — отправитель, сервер с ответом, таймаут или снятие потока. Победитель
//! владеет его кадром (кладёт туда результат вызова), пока не
//! вернёт поток домашнему ЦП-ядру (`finish`). Поток, снятый тем временем (`Dead`),
//! не будится. Учёт участника начинается до CAS. Поток сохраняет собственную
//! ссылку и учёт в процессе до ухода последнего участника.
//!
//! Слово `Tcb::block` — `номер ожидания << 32 | вид`. Номер растёт с каждым ожиданием
//! слота и не сбрасывается при его повторном занятии, поэтому ссылка на ожидание извне
//! (`Link`: право ответа сервера, одолженный контекст, таймаут) забирает поток, только
//! если это всё ещё то самое ожидание, — а не новое ожидание потока, занявшего слот.

use core::sync::atomic::Ordering;

use aid_time::TimerId;

use crate::arch::TrapFrame;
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
/// Пакет порта (`PORT_WAIT`).
pub const PORT: u32 = 10;
/// Отказ страницы EL0. В blocked_on объект, в wait_key номер страницы.
pub const PAGER: u32 = 11;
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
    prepare_at(id, kind, on, crate::arch::counter_relaxed())
}

/// При прямом IPC `at` — момент передачи готового сообщения. Оба
/// участника на этом ЦП, та же граница у `ready_local` и события IPC.
#[inline(always)]
pub fn prepare_at(id: u32, kind: u32, on: u32, at: u64) -> u32 {
    let Some(t) = thread::get(id) else {
        return 0;
    };
    t.blocked_on.store(on, Ordering::Relaxed);
    t.wait_at.store(at, Ordering::Relaxed);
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

/// Поток, забранный из ожидания со ссылкой на него (`claim`, `claim_link`, `claim_any`):
/// кадром владеет держатель токена. Отдать — `finish` (готов и в очередь своего ЦП-ядра),
/// `ready` (готов; в очередь ставит держатель, затем `Readied::release`), `rewait` (новый
/// вид ожидания), `abandon` (поток снимают). Токен не копируется: у кадра один владелец.
/// Брошенный токен (поток навсегда остался бы забранным) ловит отладочная сборка.
#[must_use = "забранный поток надо отдать: finish, ready, rewait или abandon"]
pub struct Claimed(u32);

impl Claimed {
    pub fn tid(&self) -> u32 {
        self.0
    }

    /// Токен отдан функцией этого модуля.
    fn spend(self) -> u32 {
        let id = self.0;
        core::mem::forget(self);
        id
    }

    /// Кадр забранного потока.
    #[inline(always)]
    pub fn frame(&mut self) -> &mut TrapFrame {
        // SAFETY: поток забран этим токеном (победа в CAS вида ожидания) — кадром владеет
        // держатель, токен не копируется, а поток не исполняется, пока его не отдадут.
        unsafe { thread::frame_mut(self.0) }
    }

    /// Записать результат вызова: x0 и, если есть, x1…
    pub fn set_result(&mut self, status: i64, values: &[u64]) {
        write_result(self.frame(), status, values);
    }
}

impl Drop for Claimed {
    fn drop(&mut self) {
        debug_assert!(false, "забранный поток {} брошен", self.0);
    }
}

/// Результат вызова в кадр: x0 и, если есть, x1…
pub fn write_result(f: &mut TrapFrame, status: i64, values: &[u64]) {
    f.x[0] = status as u64;
    for (r, v) in f.x[1..].iter_mut().zip(values) {
        *r = *v;
    }
}

/// Забранный поток уже готов к исполнению: кадр больше не трогать. В очередь его ставит
/// держатель (`sched::wake`, `sched::handoff`), затем отпускает ссылку (`release`).
#[must_use = "ссылку на поток надо отпустить: release"]
pub struct Readied(u32);

impl Readied {
    pub fn tid(&self) -> u32 {
        self.0
    }

    pub fn release(self) {
        let id = self.0;
        core::mem::forget(self);
        release_claim(id);
    }
}

impl Drop for Readied {
    fn drop(&mut self) {
        debug_assert!(false, "ссылка на поток {} не отпущена", self.0);
    }
}

/// Поток своего ЦП-ядра, забранный без ссылки (`claim_local`, `claim_link_local`): снять
/// его может только это же ЦП-ядро, так что слот не уйдёт. Отдать — `ready_local`.
#[must_use = "забранный поток надо отдать: ready_local"]
pub struct LocalClaim(u32);

impl LocalClaim {
    #[inline(always)]
    pub fn frame(&mut self) -> &mut TrapFrame {
        // SAFETY: как у `Claimed::frame`; слот потока не уйдёт — снять поток может только
        // его домашнее ЦП-ядро, а вызывающий на нём в ядре.
        unsafe { thread::frame_mut(self.0) }
    }
}

impl Drop for LocalClaim {
    fn drop(&mut self) {
        debug_assert!(false, "забранный поток {} брошен", self.0);
    }
}

/// Сначала защитить срок жизни слота, потом менять вид ожидания.
/// Наоборот нельзя: между успешным CAS и взятием ссылки домашний ЦП
/// мог успеть завершить поток, освободить слот и отдать его другому.
#[inline]
fn take(id: u32, action: impl FnOnce(&thread::Tcb) -> Option<u32>) -> Option<(Claimed, u32)> {
    let t = thread::get(id)?;
    if !t.claims.enter() {
        return None;
    }
    if let Some(kind) = action(t) {
        return Some((Claimed(id), kind));
    }
    release_claim(id);
    None
}

#[inline]
fn release_claim(id: u32) {
    let t = thread::get(id).expect("неверный номер забранного потока");
    if t.claims.leave() {
        // Участник может находиться под блокировкой объекта. Разбор
        // оставляем домашнему ЦП. До обработки Finish слот занят.
        let home = t.home().expect("у забранного потока нет домашнего ЦП");
        crate::ipi::post(home, crate::ipi::Work::Finish, id);
    }
}

/// Забрать поток, ждущий вида `kind`.
pub fn claim(id: u32, kind: u32) -> Option<Claimed> {
    take(id, |t| swap_kind(t, |k| k == kind, CLAIMED)).map(|(claim, _)| claim)
}

/// Забрать поток, только если он всё в том же ожидании `link` вида `kind`.
pub fn claim_link(link: Link, kind: u32) -> Option<Claimed> {
    if link.is_none() {
        return None;
    }
    let seq = u64::from(link.seq()) << 32;
    take(link.tid(), |t| {
        t.block
            .compare_exchange(
                seq | u64::from(kind),
                seq | u64::from(CLAIMED),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .ok()
            .map(|_| kind)
    })
    .map(|(claim, _)| claim)
}

/// Забрать поток, ждущий вида `kind`, не беря ссылку на него: только поток, чьё
/// домашнее ЦП-ядро — это, пока вызывающий в ядре на нём. Снять такой поток может лишь
/// само это ЦП-ядро (просьбы разбираются вне вызова), так что слот потока не уйдёт.
#[inline(always)]
pub fn claim_local(id: u32, kind: u32) -> Option<LocalClaim> {
    let t = thread::get(id)?;
    swap_kind(t, |k| k == kind, CLAIMED)?;
    Some(LocalClaim(id))
}

/// Как `claim_link`, без ссылки на поток (условия — как у `claim_local`).
#[inline(always)]
pub fn claim_link_local(link: Link, kind: u32) -> Option<LocalClaim> {
    if link.is_none() {
        return None;
    }
    let seq = u64::from(link.seq()) << 32;
    let t = thread::get(link.tid())?;
    t.block
        .compare_exchange(
            seq | u64::from(kind),
            seq | u64::from(CLAIMED),
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .ok()?;
    Some(LocalClaim(link.tid()))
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
pub fn claim_any(id: u32) -> Option<(Claimed, u32)> {
    take(id, |t| swap_kind(t, |k| k != NONE && k != CLAIMED, CLAIMED))
}

/// Сменить вид ожидания забранного потока (вызов дождался получателя — теперь ждёт
/// ответа; номер ожидания тот же) и отпустить его.
pub fn rewait(c: Claimed, kind: u32) {
    let id = c.spend();
    if let Some(t) = thread::get(id) {
        let v = t.block.load(Ordering::Relaxed);
        t.block
            .store((v & !KIND) | u64::from(kind), Ordering::Release);
    }
    release_claim(id);
}

/// Забранный поток снова готов (результат уже в его кадре) — на его ЦП-ядро.
pub fn finish(c: Claimed) {
    match ready(c) {
        Ok(r) => {
            sched::wake(r.tid());
            r.release();
        }
        Err(c) => abandon(c),
    }
}

/// Забранный поток готов, но в очередь его ставит вызывающий (быстрый путь IPC) и он же
/// отпускает ссылку. Поток тем временем снят — токен возвращается.
#[inline(always)]
pub fn ready(c: Claimed) -> Result<Readied, Claimed> {
    if mark_ready(c.0) {
        Ok(Readied(c.spend()))
    } else {
        Err(c)
    }
}

#[inline(always)]
fn mark_ready(id: u32) -> bool {
    if let Some(t) = thread::get(id) {
        // Метка принадлежит тому же ожиданию. После публикации Runnable
        // домашнее ЦП уже может начать исполнение и следующее ожидание.
        if t.wait_at.load(Ordering::Relaxed) != 0 {
            t.ready_at.store(crate::arch::counter_relaxed(), Ordering::Relaxed);
        }
        let v = t.block.load(Ordering::Relaxed);
        t.block.store(v & !KIND, Ordering::Release);
    }
    thread::set_runnable(id)
}

/// Как `ready`, но поток забран своим домашним ЦП-ядром — этим (`claim_local`,
/// `claim_link_local`): снять его может только оно же, поток не может оказаться снятым.
/// `at` — отметка той же передачи, что у `prepare_at`. Ответ — номер
/// потока для постановки в очередь.
#[inline(always)]
pub fn ready_local(c: LocalClaim, at: u64) -> u32 {
    let id = c.0;
    core::mem::forget(c);
    if let Some(t) = thread::get(id) {
        t.ready_at.store(at, Ordering::Relaxed);
        let v = t.block.load(Ordering::Relaxed);
        t.block.store(v & !KIND, Ordering::Release);
        thread::set_runnable_local(id);
    }
    id
}

/// Отпустить забранный поток, ничего с ним не делая (его снимают).
pub fn abandon(c: Claimed) {
    release_claim(c.spend());
}

/// Отменить ожидание, подготовленное текущим потоком `me` (`prepare`), — оно не
/// состоялось (срок не взвести). `false` — поток тем временем снят.
pub fn cancel(me: u32) -> bool {
    if let Some(t) = thread::get(me) {
        t.wait_at.store(0, Ordering::Relaxed);
    }
    mark_ready(me)
}

/// Таймаут ожидания `seq` текущего потока `me` — на этом (его домашнем) ЦП-ядре.
/// `false` — квота таймеров ЦП-ядра исчерпана: ждать без срока нельзя, вызывающий
/// отменяет ожидание (`cancel`). Таймер снимается, когда поток вернётся в очередь.
pub fn arm_timeout(me: u32, seq: u32, timeout_ns: u64, on_timeout: timer::Callback) -> bool {
    let arg = (u64::from(seq) << 32) | u64::from(me);
    let pid = thread::get(me).map_or(u32::MAX, |t| t.process.load(Ordering::Relaxed));
    let Some(id) = timer::add_user(
        pid,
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

    /// Отцепить поток `id`, стоящий за `prev` (номер + 1; 0 — `id` первый), со следующим `next`.
    #[inline(always)]
    fn unlink(&mut self, prev: u32, id: u32, next: u32) {
        match prev.checked_sub(1) {
            Some(p) => set_next(p, next),
            None => self.head = next,
        }
        if self.tail == id + 1 {
            self.tail = prev;
        }
        set_next(id, 0);
    }

    /// Забрать первый поток, для которого `claim` вернёт токен (`wait::claim` и пр.), и
    /// убрать его из очереди.
    pub fn take_claim<C>(&mut self, mut claim: impl FnMut(u32) -> Option<C>) -> Option<C> {
        let mut prev = 0u32;
        let mut cur = self.head;
        while let Some(id) = cur.checked_sub(1) {
            let next = next_of(id);
            if let Some(token) = claim(id) {
                self.unlink(prev, id, next);
                return Some(token);
            }
            prev = cur;
            cur = next;
        }
        None
    }

    /// Убрать первый поток, для которого `take` вернул `true`.
    pub fn take_first(&mut self, mut take: impl FnMut(u32) -> bool) -> Option<u32> {
        let mut prev = 0u32;
        let mut cur = self.head;
        while let Some(id) = cur.checked_sub(1) {
            let next = next_of(id);
            if take(id) {
                self.unlink(prev, id, next);
                return Some(id);
            }
            prev = cur;
            cur = next;
        }
        None
    }

    /// Первый поток, для которого `pred` — истина (из очереди не убирается).
    pub fn find(&self, mut pred: impl FnMut(u32) -> bool) -> Option<u32> {
        let mut cur = self.head;
        while let Some(id) = cur.checked_sub(1) {
            if pred(id) {
                return Some(id);
            }
            cur = next_of(id);
        }
        None
    }

    /// Как `find`, но найденного можно убрать из очереди без второго прохода (`Found::unlink`):
    /// пока `Found` жив, очередь занята заёмом и не меняется (быстрый путь IPC, AID Labs H13).
    #[inline(always)]
    pub fn find_mut(&mut self, mut pred: impl FnMut(u32) -> bool) -> Option<Found<'_>> {
        let mut prev = 0u32;
        let mut cur = self.head;
        while let Some(id) = cur.checked_sub(1) {
            if pred(id) {
                return Some(Found {
                    list: self,
                    prev,
                    id,
                });
            }
            prev = cur;
            cur = next_of(id);
        }
        None
    }

    /// Убрать поток `id`, если он здесь.
    pub fn remove(&mut self, id: u32) -> bool {
        self.take_first(|t| t == id).is_some()
    }
}

/// Поток, найденный в очереди (`WaitList::find_mut`), и его предшественник. Очередь занята
/// заёмом, пока жив `Found`, — предшественник не устареет.
pub struct Found<'a> {
    list: &'a mut WaitList,
    /// Предшественник: номер + 1, 0 — найденный первый.
    prev: u32,
    id: u32,
}

impl Found<'_> {
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Убрать найденный поток из очереди.
    #[inline(always)]
    pub fn unlink(self) {
        let next = next_of(self.id);
        self.list.unlink(self.prev, self.id, next);
    }
}
