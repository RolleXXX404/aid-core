// SPDX-License-Identifier: Apache-2.0
//! Каналы (раздел 11.2, веха M3.1): пара концов и ограниченные очереди сообщений в обе
//! стороны; сообщение — данные и capabilities, которые *перемещаются* вместе с ним.
//!
//! Хранилище канала — блок кадров: для каждого конца очередь описателей сообщений и
//! кольцо данных того, что этому концу предстоит прочесть. Ждущему читателю сообщение
//! доставляет сам писатель (кладёт данные в его буфер и capabilities в его CSpace), как в
//! IPC: операция завершается сразу или ждёт объект.
//!
//! Конец читают и заявки колец (11.4): многократная кладёт сообщение в буфер группы кольца,
//! однократная — туда же, куда вызов (буфер и дескрипторы программы); завершение — в CQ.
//! Заявки ждут только на пустой очереди: доставка («насос», `pump`) идёт, пока есть и
//! сообщения, и заявки.
//!
//! Порядок блокировок: канал — внутренняя (под ней не трогаются CSpace, кольца и
//! планировщик).

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::Error;
use aid_abi::channel::{CAPS_MAX, DATA_MAX, QUEUE};
use aid_abi::ring::BUF_DATA;
use aid_cap::{Cap, ObjRef};

use crate::cap;
use crate::lock::SpinLock;
use crate::port::Target;
use crate::process::Ident;
use crate::ring::{self, NoBuffer, Origin, Outcome};
use crate::wait::{self, WaitList};
use crate::{frames, mm, nest, process, sched, thread};

pub const MAX_CHANNELS: usize = 64;
/// Ссылок, которые закрытие каналов может отложить разом (`cap::defer_release`): capabilities
/// всех сообщений в очередях обоих направлений и привязки обоих концов к уведомлениям.
pub const DEFERRABLE: usize = MAX_CHANNELS * (2 * QUEUE * CAPS_MAX + 2);
/// Заявок колец, ждущих на одном конце, не больше.
pub const RING_READERS: usize = 4;

/// Заявка кольца, читающая конец.
#[derive(Clone, Copy)]
struct RingRead {
    used: bool,
    origin: Origin,
    /// Однократная: куда положить сообщение (буфер и дескрипторы, как у вызова) и в чью
    /// память. `None` — многократная: в буферы группы кольца.
    once: Option<(ReadArgs, Ident)>,
}

impl RingRead {
    const EMPTY: RingRead = RingRead {
        used: false,
        origin: Origin::NONE,
        once: None,
    };
}

/// Цель событий конца: уведомление или наблюдатель порта (`port::Target`).
pub type Binding = Option<Target>;
/// Кольцо данных одного направления.
const RING: usize = 16 << 10;

const FREE: u32 = 0;
const LIVE: u32 = 1;

/// Описатель сообщения в очереди.
#[derive(Clone, Copy)]
struct Meta {
    len: u32,
    ncaps: u32,
    caps: [Cap; CAPS_MAX],
}

/// Очередь сообщений, которые прочтёт один конец.
struct Dir {
    msgs: [Meta; QUEUE],
    head: usize,
    count: usize,
    /// Контейнеров (`nest::is_container`) в сообщениях очереди.
    holds: u32,
    ring: [u8; RING],
    ring_head: usize,
    ring_used: usize,
    /// Вынуто, но ещё не доставлено (сообщений и байт; ADR 062): их место держится до исхода
    /// доставки — неудача возвращает сообщение в голову очереди, и занять его место писатель не
    /// может (иначе возврат не влез бы, и сообщение пропало бы — `requeue`).
    inflight: usize,
    inflight_bytes: usize,
    /// Писатель получил `WOULD_BLOCK`: когда место освободится, его концу — `WRITABLE`.
    blocked: bool,
}

impl Dir {
    /// Есть место хоть для какого-то сообщения (с учётом резерва вынутых).
    fn room(&self) -> bool {
        self.count + self.inflight < QUEUE && RING > self.ring_used + self.inflight_bytes
    }
}

/// Хранилище канала. Нулевые байты — пустое хранилище (`Cap::NULL` — тоже нули).
struct Store {
    dirs: [Dir; 2],
}

struct Ends {
    closed: [bool; 2],
    /// Читатели, ждущие на каждом конце.
    readers: [WaitList; 2],
    /// Многократные заявки колец, ждущие на каждом конце.
    rings: [[RingRead; RING_READERS]; 2],
    /// Уведомление и биты каждого конца: «есть что прочесть» и «другой конец закрыт».
    bind: [Binding; 2],
    /// Хранилище очередей; `None` — канал разобран.
    store: Option<StoreBox>,
}

impl Ends {
    /// Очередь, которую прочтёт конец `end`; канал разобран — `None`.
    fn dir(&mut self, end: usize) -> Option<&mut Dir> {
        self.store.as_mut().map(|s| &mut s.get().dirs[end])
    }

    fn dir_ref(&self, end: usize) -> Option<&Dir> {
        self.store.as_ref().map(|s| &s.get_ref().dirs[end])
    }

    /// Сообщений в очереди конца `end`.
    fn queued(&self, end: usize) -> usize {
        self.dir_ref(end).map_or(0, |d| d.count)
    }
}

/// Хранилище канала — блок кадров ядра в линейном отображении. Существует, пока блок
/// выделен: создаёт его `alloc`, забирает перед освобождением `free`; живёт в `Ends` под
/// блокировкой канала, так что `&mut Store` — только через `&mut Ends`.
struct StoreBox {
    pa: u64,
    order: usize,
}

impl StoreBox {
    /// Новое пустое хранилище; кадров нет — `None`.
    fn alloc() -> Option<StoreBox> {
        let order = frames::order_for(core::mem::size_of::<Store>());
        let pa = frames::alloc(order, frames::get().kernel_pool).ok()?;
        // SAFETY: блок только что выдан, отображён линейно (RW) и не меньше Store; нули —
        // валидное пустое хранилище (`Cap::NULL` — тоже нули).
        unsafe {
            core::ptr::write_bytes(
                mm::phys_to_virt(pa as usize) as *mut u8,
                0,
                core::mem::size_of::<Store>(),
            )
        };
        Some(StoreBox { pa, order })
    }

    fn get(&mut self) -> &mut Store {
        // SAFETY: блок выделен (`alloc`) и не освобождён (`free` забирает `self`); `&mut self`
        // — единственный путь к нему: `StoreBox` не копируется и живёт под блокировкой канала.
        unsafe { &mut *(mm::phys_to_virt(self.pa as usize) as *mut Store) }
    }

    fn get_ref(&self) -> &Store {
        // SAFETY: как в `get`; `&self` исключает одновременный `&mut`.
        unsafe { &*(mm::phys_to_virt(self.pa as usize) as *const Store) }
    }

    fn free(self) {
        let _ = frames::free(self.pa, self.order, frames::get().kernel_pool);
    }
}

pub struct Channel {
    state: AtomicU32,
    refs: [AtomicU32; 2],
    /// Концов, доделавших закрытие: второй освобождает хранилище и слот (до этого первый
    /// ещё мог будить своих читателей в этом канале).
    finished: AtomicU32,
    q: SpinLock<Ends>,
}

impl Channel {
    const fn new() -> Channel {
        Channel {
            state: AtomicU32::new(FREE),
            refs: [AtomicU32::new(0), AtomicU32::new(0)],
            finished: AtomicU32::new(0),
            q: SpinLock::ranked(crate::lock::rank::CHANNEL, Ends {
                closed: [false; 2],
                readers: [WaitList::new(), WaitList::new()],
                rings: [[RingRead::EMPTY; RING_READERS]; 2],
                bind: [None; 2],
                store: None,
            }),
        }
    }
}

static TABLE: [Channel; MAX_CHANNELS] = [const { Channel::new() }; MAX_CHANNELS];

/// Сообщение, вынутое из очереди: данные и capabilities.
pub struct Msg {
    len: usize,
    data: [u8; DATA_MAX],
    ncaps: usize,
    caps: [Cap; CAPS_MAX],
}

impl Msg {
    pub const fn empty() -> Msg {
        Msg {
            len: 0,
            data: [0; DATA_MAX],
            ncaps: 0,
            caps: [Cap::NULL; CAPS_MAX],
        }
    }
}

fn chan(id: u32) -> Result<&'static Channel, Error> {
    TABLE
        .get((id >> 1) as usize)
        .filter(|c| c.state.load(Ordering::Acquire) == LIVE)
        .ok_or(Error::PeerClosed)
}

/// Новый канал: номера концов (каждый — с одной ссылкой на свою capability).
pub fn create() -> Result<(u32, u32), Error> {
    let (i, c) = TABLE
        .iter()
        .enumerate()
        .find(|(_, c)| {
            c.state
                .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
        .ok_or(Error::NoResources)?;
    let Some(store) = StoreBox::alloc() else {
        c.state.store(FREE, Ordering::Release);
        return Err(Error::NoMemory);
    };
    c.finished.store(0, Ordering::Relaxed);
    {
        let mut q = c.q.lock();
        q.closed = [false; 2];
        q.readers = [WaitList::new(), WaitList::new()];
        q.rings = [[RingRead::EMPTY; RING_READERS]; 2];
        q.bind = [None; 2];
        q.store = Some(store);
    }
    c.refs[0].store(1, Ordering::Relaxed);
    c.refs[1].store(1, Ordering::Release);
    let base = (i as u32) << 1;
    Ok((base, base | 1))
}

pub fn retain(id: u32) {
    if let Ok(c) = chan(id) {
        c.refs[(id & 1) as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя capability на конец: сообщения для него уничтожаются, читатели на другом
/// конце (если им больше нечего читать) получают `PEER_CLOSED`; оба конца закрыты —
/// хранилище освобождается.
pub fn release(id: u32) {
    let Ok(c) = chan(id) else {
        return;
    };
    let end = (id & 1) as usize;
    if c.refs[end].fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    let peer = 1 - end;
    let (own_bind, peer_bind) = {
        let mut q = c.q.lock();
        q.closed[end] = true;
        let own = q.bind[end].take();
        if let Some(d) = q.dir(end) {
            while d.count > 0 {
                let m = d.msgs[d.head];
                // Здесь вызывающий держит CSpace и таблицу объектов — отпустим позже.
                for cap in &m.caps[..m.ncaps as usize] {
                    cap::defer_release(cap.obj);
                }
                d.head = (d.head + 1) % QUEUE;
                d.count -= 1;
            }
            d.ring_used = 0;
            d.holds = 0;
        }
        (own, q.bind[peer])
    };
    // Под блокировками вызывающего — ссылку на цель отпустим позже.
    if let Some(t) = own_bind {
        t.release_later();
    }
    if let Some(t) = peer_bind {
        t.fire(aid_abi::port::PEER_CLOSED, 0);
    }
    // Читателям другого конца, которым больше нечего ждать, — PEER_CLOSED.
    loop {
        let r = {
            let mut q = c.q.lock();
            if q.queued(peer) != 0 {
                None
            } else {
                q.readers[peer].take_claim(|t| wait::claim(t, wait::CHANNEL))
            }
        };
        let Some(mut r) = r else {
            break;
        };
        r.set_result(Error::PeerClosed.status(), &[]);
        wait::finish(r);
    }
    // Читатели самого закрытого конца ждали через дескриптор, которого больше нет.
    loop {
        let r = c.q.lock().readers[end].take_claim(|t| wait::claim(t, wait::CHANNEL));
        let Some(mut r) = r else {
            break;
        };
        r.set_result(Error::PeerClosed.status(), &[]);
        wait::finish(r);
    }
    // Заявки колец: на закрытом конце — все, на другом — если читать им больше нечего
    // (заявки ждут только на пустой очереди; доставку, идущую сейчас, доделает `pump`).
    let mut ended = [RingRead::EMPTY; 2 * RING_READERS];
    {
        let mut q = c.q.lock();
        let peer_empty = q.queued(peer) == 0;
        let (mine, theirs) = ended.split_at_mut(RING_READERS);
        for (out, r) in mine.iter_mut().zip(q.rings[end].iter_mut()) {
            *out = core::mem::replace(r, RingRead::EMPTY);
        }
        if peer_empty {
            for (out, r) in theirs.iter_mut().zip(q.rings[peer].iter_mut()) {
                *out = core::mem::replace(r, RingRead::EMPTY);
            }
        }
    }
    for r in ended.iter().filter(|r| r.used) {
        ring::end(r.origin, Error::PeerClosed);
    }
    // Второй из закрывшихся концов, доделав своё, освобождает хранилище и слот.
    if c.finished.fetch_add(1, Ordering::AcqRel) == 1 {
        let store = c.q.lock().store.take();
        if let Some(store) = store {
            store.free();
        }
        // Владелец — до того, как слот снова станет свободным, квота — после (ADR 057).
        let quota = crate::pool::unbind(crate::pool::Kind::Channel, id >> 1);
        c.state.store(FREE, Ordering::Release);
        quota.finish();
    }
}

/// Положить сообщение в очередь конца `to` (под блокировкой). Место вынутых, но ещё не
/// доставленных — занято (возврат в голову, `requeue`, сначала снимает свой резерв).
fn push(d: &mut Dir, data: &[u8], caps: &[Cap], front: bool) -> bool {
    if d.count + d.inflight >= QUEUE || RING - d.ring_used - d.inflight_bytes < data.len() {
        return false;
    }
    let slot = if front {
        d.head = (d.head + QUEUE - 1) % QUEUE;
        d.head
    } else {
        (d.head + d.count) % QUEUE
    };
    let mut m = Meta {
        len: data.len() as u32,
        ncaps: caps.len() as u32,
        caps: [Cap::NULL; CAPS_MAX],
    };
    m.caps[..caps.len()].copy_from_slice(caps);
    d.msgs[slot] = m;
    d.count += 1;
    d.holds += containers(caps);
    // Данные: в начало кольца (для возврата в голову) или в хвост.
    let start = if front {
        (d.ring_head + RING - data.len()) % RING
    } else {
        (d.ring_head + d.ring_used) % RING
    };
    // Кусок до конца кольца и остаток с его начала.
    let first = data.len().min(RING - start);
    d.ring[start..start + first].copy_from_slice(&data[..first]);
    d.ring[..data.len() - first].copy_from_slice(&data[first..]);
    if front {
        d.ring_head = start;
    }
    d.ring_used += data.len();
    true
}

/// Вынуть первое сообщение (под блокировкой).
fn pop(d: &mut Dir, out: &mut Msg) -> bool {
    if d.count == 0 {
        return false;
    }
    let m = d.msgs[d.head];
    d.head = (d.head + 1) % QUEUE;
    d.count -= 1;
    d.holds -= containers(&m.caps[..m.ncaps as usize]);
    out.len = m.len as usize;
    let first = out.len.min(RING - d.ring_head);
    out.data[..first].copy_from_slice(&d.ring[d.ring_head..d.ring_head + first]);
    out.data[first..out.len].copy_from_slice(&d.ring[..out.len - first]);
    d.ring_head = (d.ring_head + out.len) % RING;
    d.ring_used -= out.len;
    out.ncaps = m.ncaps as usize;
    out.caps = m.caps;
    // Место вынутого — за ним до исхода доставки (`commit` или `requeue`).
    d.inflight += 1;
    d.inflight_bytes += out.len;
    true
}

/// Вынутое `pop` сообщение длины `len` доставлено: снять резерв его места. Писатель, упиравшийся
/// в полную очередь (`blocked`) и привязавший конец, получает `WRITABLE` — цель в ответе, слать
/// без блокировок (`wake`); без привязки отметка остаётся до неё (`bind`).
fn commit(c: &Channel, end: usize, len: usize) -> Binding {
    let mut q = c.q.lock();
    let writer = q.bind[1 - end];
    let d = q.dir(end)?;
    d.inflight = d.inflight.saturating_sub(1);
    d.inflight_bytes = d.inflight_bytes.saturating_sub(len);
    if d.blocked && writer.is_some() && d.room() {
        d.blocked = false;
        writer
    } else {
        None
    }
}

/// Разбудить писателя (`commit`): событие `WRITABLE` его концу.
fn wake(writer: Binding) {
    if let Some(t) = writer {
        t.fire(aid_abi::port::WRITABLE, 0);
    }
}

/// Аргументы чтения читателя (из его регистров при вызове).
#[derive(Clone, Copy)]
pub struct ReadArgs {
    pub buf: u64,
    pub buf_len: u64,
    pub caps: u64,
    pub caps_len: u64,
}

/// Доставить сообщение читателю процесса `who`: данные — в его буфер, capabilities — в
/// его CSpace, дескрипторы — в его массив. При неудаче сообщение возвращается вызывающему
/// (чтобы вернуть его в очередь) вместе с ошибкой и нужными размерами.
///
/// Дескрипторы пишутся в память читателя под блокировкой его CSpace: не вышло —
/// вставленное забирается обратно, и capabilities возвращаются в очередь без копий.
fn deliver(who: Ident, a: ReadArgs, m: &Msg) -> Result<(), (Error, u64, u64)> {
    let need = (m.len as u64, m.ncaps as u64);
    if need.0 > a.buf_len || need.1 > a.caps_len {
        return Err((Error::BufferTooSmall, need.0, need.1));
    }
    // Читатель может быть в другом процессе, который сейчас снимают: его адресное
    // пространство не разберут, пока мы в нём пишем. Номер, ушедший другому процессу
    // (заявка кольца пережила своего), — тоже некуда.
    if !who.pin_aspace() {
        return Err((Error::BadState, 0, 0));
    }
    let result = deliver_pinned(who.pid, a, m);
    process::unpin_aspace(who.pid);
    result
}

fn deliver_pinned(pid: u32, a: ReadArgs, m: &Msg) -> Result<(), (Error, u64, u64)> {
    crate::user::write_user(pid, a.buf, &m.data[..m.len]).map_err(|e| (e, 0, 0))?;
    give_caps(pid, &m.caps[..m.ncaps], a.caps).map_err(|e| match e {
        Error::NoResources => (e, m.len as u64, m.ncaps as u64),
        e => (e, 0, 0),
    })
}

/// Положить capabilities сообщения в CSpace процесса `pid` (адресное пространство
/// закреплено вызывающим), их дескрипторы — по адресу `handles`. Дескрипторы пишутся под
/// блокировкой CSpace: не вышло — вставленное забирается обратно, и capabilities остаются
/// у сообщения без копий.
fn give_caps(pid: u32, caps: &[Cap], handles: u64) -> Result<(), Error> {
    if caps.is_empty() {
        return Ok(());
    }
    let p = process::get(pid).ok_or(Error::Internal)?;
    let mut cs = p.cspace.lock();
    if !p.accepts_caps() {
        // Процесс читателя разбирается: в его CSpace класть нельзя.
        return Err(Error::BadState);
    }
    if cs.capacity() - cs.count() < caps.len() {
        return Err(Error::NoResources);
    }
    let mut inserted = [aid_cap::Handle::INVALID; CAPS_MAX];
    let mut bytes = [0u8; 4 * CAPS_MAX];
    let undo = |cs: &mut crate::cap::KCSpace, inserted: &[aid_cap::Handle]| {
        for &h in inserted {
            // Только что вставлены под этой же блокировкой — изъятие не откажет.
            let _ = cs.remove(h);
        }
    };
    for (i, cap) in caps.iter().enumerate() {
        match cs.insert(*cap) {
            Ok(h) => {
                inserted[i] = h;
                bytes[4 * i..4 * i + 4].copy_from_slice(&h.0.to_le_bytes());
            }
            Err(e) => {
                undo(&mut cs, &inserted[..i]);
                return Err(cap::to_abi(e));
            }
        }
    }
    if let Err(e) = crate::user::write_user(pid, handles, &bytes[..4 * caps.len()]) {
        undo(&mut cs, &inserted[..caps.len()]);
        return Err(e);
    }
    Ok(())
}

/// Что делать писателю после постановки сообщения (уже без блокировок).
pub struct Pushed {
    /// Забранный ждущий читатель другого конца — ему сообщение доставит `complete_for`.
    pub reader: Option<wait::Claimed>,
    /// Привязка другого конца к уведомлению — выставить биты.
    pub bind: Binding,
    /// Другой конец читают заявки колец — запустить `pump`.
    pub pump: bool,
}

/// Положить сообщение в канал через конец `id`. Звать под блокировкой CSpace писателя:
/// capabilities изымаются из неё только после удачной постановки.
pub fn push_msg(id: u32, data: &[u8], caps: &[Cap]) -> Result<Pushed, Error> {
    let c = chan(id)?;
    let peer = 1 - (id & 1) as usize;
    let mut q = c.q.lock();
    if q.closed[peer] {
        return Err(Error::PeerClosed);
    }
    let Some(dir) = q.dir(peer) else {
        return Err(Error::PeerClosed);
    };
    if !push(dir, data, caps, false) {
        // Место освободится — `WRITABLE` этому концу (`commit`).
        dir.blocked = true;
        return Err(Error::WouldBlock);
    }
    let reader = q.readers[peer].take_claim(|t| wait::claim(t, wait::CHANNEL));
    let pump = reader.is_none() && q.rings[peer].iter().any(|r| r.used);
    Ok(Pushed {
        reader,
        bind: q.bind[peer],
        pump,
    })
}

/// Контейнеров среди capabilities сообщения.
fn containers(caps: &[Cap]) -> u32 {
    caps.iter()
        .filter(|c| nest::is_container(c.obj.kind))
        .count() as u32
}

/// Голова очереди несёт контейнеры: вынимать её — только под `nest::LOCK` (и держать его до
/// доставки или возврата в очередь), иначе обход вложений не увидел бы её на пути.
fn head_nests(d: &Dir) -> bool {
    d.count > 0 && {
        let m = &d.msgs[d.head];
        containers(&m.caps[..m.ncaps as usize]) != 0
    }
}

/// Контейнеры в сообщениях, которые прочтёт конец `id`, — каждый в `f` (под блокировкой
/// канала: `f` блокировок не берёт). Закрытый конец пуст.
pub fn nested(id: u32, mut f: impl FnMut(ObjRef)) {
    let Some(c) = TABLE.get((id >> 1) as usize) else {
        return;
    };
    let end = (id & 1) as usize;
    let q = c.q.lock();
    if c.state.load(Ordering::Acquire) != LIVE || q.closed[end] {
        return;
    }
    let Some(d) = q.dir_ref(end) else {
        return;
    };
    if d.holds == 0 {
        return;
    }
    for k in 0..d.count {
        let m = &d.msgs[(d.head + k) % QUEUE];
        for cap in &m.caps[..m.ncaps as usize] {
            if nest::is_container(cap.obj.kind) {
                f(cap.obj);
            }
        }
    }
}

/// Заявка кольца `o` встаёт читать конец `id` — многократная или однократная (`once`:
/// буфер программы и её процесс); накопленные сообщения — сразу ей.
pub fn arm_ring(id: u32, o: Origin, once: Option<(ReadArgs, Ident)>) -> Result<(), Error> {
    let c = chan(id)?;
    let end = (id & 1) as usize;
    {
        let mut q = c.q.lock();
        let slot = q.rings[end]
            .iter_mut()
            .find(|r| !r.used)
            .ok_or(Error::NoResources)?;
        *slot = RingRead {
            used: true,
            origin: o,
            once,
        };
    }
    ring::check_queued(o, || cancel_req(id, o));
    pump(id);
    Ok(())
}

/// Отдать сообщения конца `id` заявкам колец — по одному, пока есть и сообщения, и заявки.
/// Конец закрыт или сообщений больше не будет — заявкам `PEER_CLOSED`. Звать без
/// блокировок (доставка трогает память и CSpace читателя).
pub fn pump(id: u32) {
    let Ok(c) = chan(id) else {
        return;
    };
    let end = (id & 1) as usize;
    let mut msg = Msg::empty();
    // Заявка, только что получившая завершение с `MORE`: снова ждать.
    let mut back: Option<RingRead> = None;
    loop {
        // Заявки, которым больше нечего ждать, и та, которой негде ждать снова.
        let mut closed = [RingRead::EMPTY; RING_READERS];
        let mut homeless = RingRead::EMPTY;
        let rearmed = back.map(|rr| rr.origin);
        let mut nesting = None;
        let next = loop {
            let mut q = c.q.lock();
            if let Some(rr) = back.take() {
                match q.rings[end].iter_mut().find(|r| !r.used) {
                    Some(slot) => *slot = rr,
                    None => homeless = rr,
                }
            }
            if q.closed[end] || (q.queued(end) == 0 && q.closed[1 - end]) {
                // Сообщений этому концу больше не будет.
                for (out, r) in closed.iter_mut().zip(q.rings[end].iter_mut()) {
                    *out = core::mem::replace(r, RingRead::EMPTY);
                }
                break None;
            }
            let Some(i) = q.rings[end].iter().position(|r| r.used) else {
                break None;
            };
            let Some(dir) = q.dir(end) else {
                break None;
            };
            if nesting.is_none() && head_nests(dir) {
                drop(q);
                nesting = Some(nest::LOCK.lock());
                continue;
            }
            if !pop(dir, &mut msg) {
                break None;
            }
            break Some(core::mem::replace(&mut q.rings[end][i], RingRead::EMPTY));
        };
        if let Some(o) = rearmed {
            ring::check_queued(o, || cancel_req(id, o));
        }
        for r in closed.iter().filter(|r| r.used) {
            ring::end(r.origin, Error::PeerClosed);
        }
        if homeless.used {
            ring::end(homeless.origin, Error::NoResources);
        }
        let Some(rr) = next else {
            return;
        };
        let (outcome, writer) = match rr.once {
            None => deliver_buffer(c, end, rr, &msg),
            Some((args, who)) => deliver_once(c, end, rr.origin, args, who, &msg),
        };
        if outcome == Outcome::Rearm {
            back = Some(rr);
        }
        drop(nesting);
        wake(writer);
    }
}

/// Доставить сообщение `m` однократной заявке `o` — как вызову: данные в буфер, capabilities
/// в CSpace процесса `who`, размеры — в завершении; не вышло — сообщение возвращается в
/// голову очереди, а завершение несёт ошибку и нужные размеры.
fn deliver_once(c: &Channel, end: usize, o: Origin, a: ReadArgs, who: Ident, m: &Msg) -> (Outcome, Binding) {
    if !ring::begin(o) {
        requeue(c, end, m);
        return (Outcome::Gone, None);
    }
    let (status, v, writer) = deliver_or_requeue(c, end, who, a, m, false);
    (ring::deliver(o, status as i32, 0, v), writer)
}

/// Доставить сообщение `m` многократной заявке `rr` — в буфер её группы — и положить
/// завершение. Пока данные не видны программе, неудача возвращает сообщение в голову
/// очереди и буфер — в группу.
fn deliver_buffer(c: &Channel, end: usize, rr: RingRead, m: &Msg) -> (Outcome, Binding) {
    let o = rr.origin;
    let b = match ring::take_buffer(o) {
        Ok(b) => b,
        Err(NoBuffer::Gone) => {
            requeue(c, end, m);
            return (Outcome::Gone, None);
        }
        Err(NoBuffer::Fail(e)) => {
            requeue(c, end, m);
            return (ring::end(o, e), None);
        }
    };
    if BUF_DATA + m.len as u64 > b.size {
        requeue(c, end, m);
        ring::fail_buffer(
            o,
            b.slot,
            Error::BufferTooSmall,
            [m.len as u64, m.ncaps as u64],
        );
        return (Outcome::Done, None);
    }
    // Буферы — в памяти читателя (возможно, другого процесса): не разобрать её, пока пишем;
    // номер процесса группы ушёл другому — писать некуда.
    let written = if b.owner.pin_aspace() {
        let pid = b.owner.pid;
        let r = crate::user::write_user(pid, b.va + BUF_DATA, &m.data[..m.len])
            .and_then(|()| give_caps(pid, &m.caps[..m.ncaps], b.va));
        process::unpin_aspace(pid);
        r
    } else {
        Err(Error::BadState)
    };
    if let Err(e) = written {
        requeue(c, end, m);
        ring::fail_buffer(o, b.slot, e, [0, 0]);
        return (Outcome::Done, None);
    }
    let writer = commit(c, end, m.len);
    // Данные и capabilities уже у программы: завершение кладётся всегда (отменённой во
    // время доставки заявке — без `MORE`); разобранному кольцу оно уже не нужно.
    let outcome = ring::deliver(
        o,
        0,
        aid_abi::ring::BUFFER,
        [m.len as u64 | ((m.ncaps as u64) << 32), u64::from(b.slot)],
    );
    (outcome, writer)
}

/// Кольцо `ring` поколения `version` разобрано: снять его заявки с конца `id`.
pub fn cancel_ring(id: u32, ring: u32, version: u32) {
    if let Some(c) = TABLE.get((id >> 1) as usize) {
        for r in c.q.lock().rings[(id & 1) as usize].iter_mut() {
            if r.used && r.origin.ring == ring && r.origin.version == version {
                *r = RingRead::EMPTY;
            }
        }
    }
}

/// Отменённая заявка `o`: снять её с конца `id`.
pub fn cancel_req(id: u32, o: Origin) {
    if let Some(c) = TABLE.get((id >> 1) as usize) {
        for r in c.q.lock().rings[(id & 1) as usize].iter_mut() {
            if r.used && r.origin == o {
                *r = RingRead::EMPTY;
            }
        }
    }
}

/// Привязать конец `id` к цели (`None` — отвязать); прежняя привязка — в ответе (её
/// отпускает вызывающий), с ней — сигналы, которые уже верны (сообщения в очереди, другой
/// конец закрыт): их вызывающий шлёт новой цели сразу.
pub fn bind(id: u32, to: Binding) -> Result<(Binding, u16), Error> {
    let c = chan(id)?;
    let end = (id & 1) as usize;
    let mut q = c.q.lock();
    let old = core::mem::replace(&mut q.bind[end], to);
    let mut now = 0;
    if q.queued(end) > 0 {
        now |= aid_abi::port::READABLE;
    }
    if q.closed[1 - end] {
        now |= aid_abi::port::PEER_CLOSED;
    }
    // Конец упирался в полную очередь, а место уже есть (привязка — после `WOULD_BLOCK`).
    let bound = to.is_some();
    if let Some(d) = q.dir(1 - end)
        && bound
        && d.blocked
        && d.room()
    {
        d.blocked = false;
        now |= aid_abi::port::WRITABLE;
    }
    Ok((old, now))
}

/// Ждущий читатель `r` конца `end_id` забран: вынуть сообщение и доставить ему.
pub fn complete_for(end_id: u32, mut r: wait::Claimed) {
    let Ok(c) = chan(end_id) else {
        r.set_result(Error::PeerClosed.status(), &[]);
        wait::finish(r);
        return;
    };
    let end = (end_id & 1) as usize;
    let mut m = Msg::empty();
    let mut nesting = None;
    let got = loop {
        let mut q = c.q.lock();
        let Some(d) = q.dir(end) else {
            break false;
        };
        if nesting.is_none() && head_nests(d) {
            drop(q);
            nesting = Some(nest::LOCK.lock());
            continue;
        }
        break pop(d, &mut m);
    };
    if !got {
        drop(nesting);
        // Сообщение перехватил другой читатель — пусть этот попробует снова.
        r.set_result(Error::WouldBlock.status(), &[]);
        wait::finish(r);
        return;
    }
    let who =
        Ident::of(thread::get(r.tid()).map_or(u32::MAX, |t| t.process.load(Ordering::Relaxed)));
    // Аргументы — регистры читателя при вызове.
    let f = r.frame();
    let a = ReadArgs {
        buf: f.x[1],
        buf_len: f.x[2],
        caps: f.x[3],
        caps_len: f.x[4],
    };
    let (status, v, writer) = deliver_or_requeue(c, end, who, a, &m, false);
    drop(nesting);
    wake(writer);
    r.set_result(status, &v);
    wait::finish(r);
}

/// Доставить вынутое сообщение; не вышло — вернуть его в голову очереди. Статус и
/// значения — как x0–x2 у `CHANNEL_READ`.
fn deliver_or_requeue(
    c: &Channel,
    end: usize,
    who: Ident,
    a: ReadArgs,
    m: &Msg,
    pause: bool,
) -> (i64, [u64; 2], Binding) {
    match deliver(who, a, m) {
        Ok(()) => (0, [m.len as u64, m.ncaps as u64], commit(c, end, m.len)),
        Err((e, need_len, need_caps)) => {
            if pause {
                fault_pause();
            }
            requeue(c, end, m);
            (e.status(), [need_len, need_caps], None)
        }
    }
}

/// Заказанная пауза между неудачной доставкой и возвратом в голову очереди (отладочное ядро,
/// `channel_fault::REQUEUE_PAUSE`): писатель на другом ЦП-ядре успевает попробовать занять место
/// вынутого — проверка резерва (ADR 062).
fn fault_pause() {
    crate::sched::metrics::test_pause();
    let until = crate::timer::now_ns()
        .saturating_add(aid_abi::channel_fault::PAUSE_MS * 1_000_000);
    while crate::timer::now_ns() < until {
        core::hint::spin_loop();
    }
}

/// Вернуть недоставленное сообщение в голову очереди: его место держал резерв (`pop`) —
/// снять резерв и положить сообщение туда же; писатель это место занять не мог.
fn requeue(c: &Channel, end: usize, m: &Msg) {
    let mut q = c.q.lock();
    if let Some(d) = q.dir(end) {
        d.inflight = d.inflight.saturating_sub(1);
        d.inflight_bytes = d.inflight_bytes.saturating_sub(m.len);
    }
    // Конец закрыли, пока сообщение доставлялось: его очередь разобрана, и положенное в
    // неё не забрал бы никто.
    let back = !q.closed[end]
        && q.dir(end)
            .is_some_and(|d| push(d, &m.data[..m.len], &m.caps[..m.ncaps], true));
    if !back {
        // Закрыт (места по резерву хватает всегда) — ссылки не теряем молча.
        for cap in &m.caps[..m.ncaps] {
            cap::defer_release(cap.obj);
        }
    }
}

/// Прочитать сообщение текущим потоком `me` (процесс `pid`).
pub fn read(
    id: u32,
    pid: u32,
    me: u32,
    a: ReadArgs,
    wait_flag: bool,
    pause: bool,
) -> Result<crate::ipc::Flow, Error> {
    let c = chan(id)?;
    let end = (id & 1) as usize;
    let mut m = Msg::empty();
    let mut nesting = None;
    loop {
        let mut q = c.q.lock();
        if let Some(d) = q.dir(end) {
            if nesting.is_none() && head_nests(d) {
                drop(q);
                nesting = Some(nest::LOCK.lock());
                continue;
            }
            if pop(d, &mut m) {
                break;
            }
        }
        if q.closed[1 - end] {
            return Err(Error::PeerClosed);
        }
        if !wait_flag {
            return Err(Error::WouldBlock);
        }
        wait::prepare(me, wait::CHANNEL, id);
        q.readers[end].push_back(me);
        drop(q);
        drop(nesting);
        sched::block_current(me);
        return Ok(crate::ipc::Flow::Blocked);
    }
    let (status, v, writer) = deliver_or_requeue(c, end, Ident::of(pid), a, &m, pause);
    drop(nesting);
    wake(writer);
    Ok(crate::ipc::Flow::done(status, v, 2))
}

/// Чтение без ожидания (операция кольца): статус и значения — как x0–x2.
pub fn try_read(id: u32, pid: u32, a: ReadArgs) -> Result<(i64, [u64; 2]), Error> {
    let c = chan(id)?;
    let end = (id & 1) as usize;
    let mut m = Msg::empty();
    let mut nesting = None;
    loop {
        let mut q = c.q.lock();
        if let Some(d) = q.dir(end) {
            if nesting.is_none() && head_nests(d) {
                drop(q);
                nesting = Some(nest::LOCK.lock());
                continue;
            }
            if pop(d, &mut m) {
                break;
            }
        }
        return Err(if q.closed[1 - end] {
            Error::PeerClosed
        } else {
            Error::WouldBlock
        });
    }
    let (status, v, writer) = deliver_or_requeue(c, end, Ident::of(pid), a, &m, false);
    drop(nesting);
    wake(writer);
    Ok((status, v))
}

/// Снятие потока: убрать из очереди читателей.
pub fn remove(id: u32, tid: u32) {
    if let Some(c) = TABLE.get((id >> 1) as usize) {
        c.q.lock().readers[(id & 1) as usize].remove(tid);
    }
}

/// Живых каналов.
pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|c| c.state.load(Ordering::Acquire) == LIVE)
        .count()
}
