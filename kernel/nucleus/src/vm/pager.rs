// SPDX-License-Identifier: Apache-2.0
//! Пейджер EL0 (ADR 068). Запись ожидающего и состояние страницы
//! публикуются под одной блокировкой индекса. После блокировки отправляем
//! сигнал порту или отдаём поток планировщику. Кадр EL0 не переписываем.

#![forbid(unsafe_code)]

use super::{
    AtomicBool, DYING_BIT, Error, GONE, Index, MemObj, Nodes, OBJS, Ordering, exclusive, frame_of,
    granule, obj, pool, process, unmap_everywhere, with_tree,
};
use crate::{
    port::{self, Watch},
    sched, thread, wait,
};
use aid_abi::pager::Request;
use aid_mm::pager::{FAILED, Fault, Job, MAX_PAGES, PENDING, Poll, Queue};

const _: () = assert!(MAX_PAGES == aid_abi::pager::MAX_PAGES);
const _: () = assert!((GONE | DYING_BIT) & aid_mm::pager::FLAGS == 0);

pub(super) struct Pager {
    owner: process::Ident,
    watch: Option<Watch>,
    queue: Queue,
}

impl Pager {
    fn target(&self) -> Result<Watch, Error> {
        self.watch.ok_or(Error::PeerClosed)
    }

    pub(super) fn detach(&mut self) {
        if let Some(w) = self.watch.take() {
            port::detach(w);
        }
    }
}

pub fn create(pid: u32, owner: u16, size: u64, port: u32, key: u64) -> Result<u32, Error> {
    let watch = port::attach(port, key)?;
    // Наблюдатель слабый, как при давлении пула. Вызов держит Held
    // на порт, а объект памяти не препятствует его закрытию.
    port::release(port);
    let p = Pager {
        owner: process::Ident::of(pid),
        watch: Some(watch),
        queue: Queue::default(),
    };
    let result = super::create_object(owner, size, Some(p));
    if result.is_err() {
        port::detach(watch);
    }
    result
}

fn signal(w: Watch) {
    port::post(w, aid_abi::port::PAGER, 0);
}

/// Владелец и поколение наблюдателя сверяются заново под индексом.
/// Между двумя взятиями слот объекта мог перейти другому процессу.
/// Закрытие порта может идти под блокировками CSpace и OBJECTS.
static RECHECK: AtomicBool = AtomicBool::new(false);

pub fn port_closed() {
    RECHECK.store(true, Ordering::SeqCst);
    crate::cap::note_pending();
}

pub(super) fn reap() {
    if RECHECK.swap(false, Ordering::SeqCst) {
        disconnect_orphans();
    }
}

pub(super) fn disconnect_orphans() {
    for (id, o) in OBJS.iter().enumerate() {
        if !o.paged.load(Ordering::Acquire) {
            continue;
        }
        let Some((owner, w)) = ({
            let guard = o.tree.lock();
            guard
                .as_ref()
                .and_then(|i| i.pager.as_ref())
                .and_then(|p| Some((p.owner, p.watch?)))
        }) else {
            continue;
        };
        if owner.current() && port::observed(w) {
            continue;
        }
        let mut guard = o.tree.lock();
        if let Some(p) = guard.as_mut().and_then(|i| i.pager.as_mut())
            && (p.owner, p.watch) == (owner, Some(w))
        {
            p.watch = None;
            drop(guard);
            port::detach(w);
            wake(id as u32, 0, u64::MAX, None);
        }
    }
}

/// Отмена не требует удаления из очереди. Номер ожидания проверяется
/// при получении токена. Новое ожидание в том же слоте не затрагивается.
fn wake(id: u32, start: u64, end: u64, pid: Option<u32>) {
    for tid in 0..thread::MAX_THREADS as u32 {
        let Some(t) = thread::get(tid) else { continue };
        let block = t.block.load(Ordering::Acquire);
        if block as u32 != wait::PAGER
            || t.blocked_on.load(Ordering::Relaxed) != id
            || pid.is_some_and(|p| p != t.process.load(Ordering::Relaxed))
            || !(start..end).contains(&t.wait_key.load(Ordering::Relaxed))
        {
            continue;
        }
        let link = wait::Link::new(tid, (block >> 32) as u32);
        if let Some(c) = wait::claim_link(link, wait::PAGER) {
            wait::finish(c);
        }
    }
}

pub(super) fn changed(pid: u32, id: u32, off: u64, len: u64) {
    if obj(id).is_ok_and(|o| o.paged.load(Ordering::Relaxed)) {
        wake(id, off / granule(), (off + len) / granule(), Some(pid));
    }
}

pub fn detach(id: u32) -> Result<(), Error> {
    let o = obj(id)?;
    exclusive(o, || {
        let w = {
            let mut guard = o.tree.lock();
            let p = guard
                .as_mut()
                .and_then(|i| i.pager.as_mut())
                .ok_or(Error::BadState)?;
            p.watch.take().ok_or(Error::PeerClosed)?
        };
        port::detach(w);
        wake(id, 0, u64::MAX, None);
        Ok(())
    })
}

pub(super) struct Access {
    pub frame: Option<u64>,
    notify: Option<Watch>,
}

impl Access {
    pub(super) fn complete(self, tid: u32) {
        if self.frame.is_none() {
            sched::block_current(tid);
        }
        if let Some(w) = self.notify {
            signal(w);
        }
    }
}

/// Вызывающий держит блокировку регионов. При снятии отображения
/// спящие в нём проснутся и проверят адрес заново.
pub(super) fn access(
    id: u32,
    o: &MemObj,
    tid: u32,
    index: u64,
    write: bool,
) -> Result<Access, Error> {
    let mut guard = o.tree.lock();
    let Index { tree, pager, .. } = guard.as_mut().ok_or(Error::BadState)?;
    let p = pager.as_mut().ok_or(Error::BadState)?;
    let mut nodes = Nodes::of(o);
    let old = tree.get(&nodes, index).ok_or(Error::OutOfRange)?;
    // При потере сервиса остаются только уже переданные кадры.
    if p.watch.is_none() {
        let pa = frame_of(old);
        if pa == 0 {
            return Err(Error::PeerClosed);
        }
        return Ok(Access {
            frame: Some(pa),
            notify: None,
        });
    }
    let mut entry = old;
    let action = p.queue.access(index, &mut entry, write);
    let mut notify = None;
    if entry != old {
        tree.set(&mut nodes, index, entry);
        if p.queue.ready() {
            notify = p.watch;
        }
    }
    let frame = match action {
        Fault::Wait => {
            let t = thread::get(tid).ok_or(Error::BadState)?;
            t.wait_key.store(index, Ordering::Relaxed);
            wait::prepare(tid, wait::PAGER, id);
            None
        }
        Fault::Map(pa) => Some(pa),
        Fault::Error => return Err(Error::BadState),
    };
    Ok(Access { frame, notify })
}

fn next(o: &MemObj, again: &mut Option<Watch>) -> Result<Job, Error> {
    let mut guard = o.tree.lock();
    let Index { tree, pager, .. } = guard.as_mut().ok_or(Error::BadState)?;
    let p = pager.as_mut().ok_or(Error::BadState)?;
    p.target()?;
    let mut nodes = Nodes::of(o);
    match p
        .queue
        .poll(tree.pages(), |i| tree.get(&nodes, i).unwrap_or(0))
    {
        Poll::Empty => Err(Error::WouldBlock),
        Poll::Busy => Err(Error::Busy),
        Poll::More => {
            // Далёкие отказы не должны заставлять процесс
            // проходить весь объект за один системный вызов.
            *again = Some(p.target()?);
            Err(Error::WouldBlock)
        }
        Poll::Exhausted => Err(Error::NoResources),
        Poll::Request(job) => {
            if job.dirty {
                // Сначала снять отметки, затем убрать старые PTE до
                // выдачи диапазона. Новые записи снова ставят PENDING.
                tree.update(&mut nodes, job.start, job.start + job.pages, |_, e| {
                    e & !PENDING
                });
            }
            Ok(job)
        }
    }
}

pub fn request(id: u32) -> Result<[u64; 4], Error> {
    let o = obj(id)?;
    let mut again = None;
    let result = exclusive(o, || {
        let job = next(o, &mut again)?;
        let offset = job.start * granule();
        let len = job.pages * granule();
        if job.dirty {
            unmap_everywhere(id, offset, len, false);
        }
        let [a, b] = Request {
            offset,
            len,
            ticket: job.ticket,
            dirty: job.dirty,
            write: job.write,
            ahead: job.ahead,
        }
        .words();
        Ok([a, b, 0, 0])
    });
    if let Some(w) = again {
        signal(w);
    }
    result
}

/// Индекс и число страниц. У пейджера единица работы — гранула машины,
/// а не 64 КиБ выравнивания региона. Проверка размера под индексом.
fn range(pages: u64, off: u64, len: u64) -> Result<(u64, u64), Error> {
    let g = granule();
    if len == 0 || !off.is_multiple_of(g) || !len.is_multiple_of(g) {
        return Err(Error::InvalidArgs);
    }
    let (start, count) = (off / g, len / g);
    if count > MAX_PAGES || start >= pages || count > pages - start {
        return Err(Error::OutOfRange);
    }
    Ok((start, count))
}

fn check(
    job: Option<Job>,
    ticket: u64,
    first: u64,
    count: u64,
    supply: bool,
) -> Result<Job, Error> {
    job.filter(|j| j.accepts(ticket, first, count, supply))
        .ok_or(Error::BadState)
}

/// Сброс чистых страниц без изменения обязательства пула (ADR 118).
/// Владелец держит ссылку на Paged. Пока занят busy, поставка и выдача
/// билета невозможны. Пришедшее чтение ставится в обычную очередь.
pub fn evict(id: u32, off: u64, len: u64) -> Result<[u64; 4], Error> {
    let o = obj(id)?;
    if !o.paged.load(Ordering::Acquire) || o.pool() == pool::NONE {
        return Err(Error::BadState);
    }
    let result = exclusive(o, || {
        let mut frames = [0; MAX_PAGES as usize];
        let mut used = 0usize;
        let mut errors = 0;
        {
            let mut guard = o.tree.lock();
            let Index { tree, pager, .. } = guard.as_mut().ok_or(Error::BadState)?;
            let p = pager.as_ref().ok_or(Error::BadState)?;
            p.target()?;
            let (start, count) = range(tree.pages(), off, len)?;
            if p.queue.issued().is_some() {
                return Err(Error::Busy);
            }
            let mut nodes = Nodes::of(o);
            // Сначала проверяем весь диапазон. У грязной страницы
            // либо PENDING, либо незавершённый билет записи.
            for i in start..start + count {
                let e = tree.get(&nodes, i).ok_or(Error::OutOfRange)?;
                if e & (GONE | DYING_BIT) != 0 || (frame_of(e) != 0 && e & PENDING != 0) {
                    return Err(Error::Busy);
                }
            }
            tree.update(&mut nodes, start, start + count, |_, e| {
                let pa = frame_of(e);
                if pa != 0 {
                    frames[used] = pa;
                    used += 1;
                    0
                } else if e & FAILED != 0 {
                    errors += 1;
                    0
                } else {
                    // Запрос без кадра уже мог поставить поток в ожидание.
                    e
                }
            });
            let was = o.present.fetch_sub(used as u64, Ordering::Relaxed);
            assert!(was >= used as u64);
        }
        if used != 0 {
            // В индексе уже нет старых адресов. Установка PTE,
            // успевшая прочесть адрес, держит блокировку региона.
            // После её возврата снятие видит и эту PTE. Только после
            // сброса TLB всех клиентов кадры вновь доступны аллокатору.
            unmap_everywhere(id, off, len, false);
            assert_eq!(crate::frames::free_paid_batch(&frames[..used]), used);
        }
        Ok([used as u64 * granule(), errors, 0, 0])
    });
    if result.is_ok() {
        // Если чтение пришло между снятием и возвратом busy, другой
        // исполнитель уже мог забрать пакет и получить BUSY.
        let notify = {
            let guard = o.tree.lock();
            guard
                .as_ref()
                .and_then(|i| i.pager.as_ref())
                .and_then(|p| p.watch.filter(|_| p.queue.ready()))
        };
        if let Some(w) = notify {
            signal(w);
        }
    }
    result
}

/// До снятия хотя бы одного отображения проверяются все страницы донора.
/// Пока они помечены DYING, новые отображения и закрепления их не получат.
fn take_frames(
    id: u32,
    off: u64,
    len: u64,
    out: &mut [u64; MAX_PAGES as usize],
) -> Result<(), Error> {
    with_tree(id, |o, t| {
        if o.pool() == pool::NONE
            || o.paged.load(Ordering::Relaxed)
            || o.pinned.load(Ordering::Relaxed)
        {
            return Err(Error::BadState);
        }
        let (start, count) = range(t.pages(), off, len)?;
        let mut nodes = Nodes::of(o);
        for i in 0..count {
            let e = t.get(&nodes, start + i).ok_or(Error::OutOfRange)?;
            if e == 0 || e & (GONE | DYING_BIT) != 0 {
                return Err(Error::BadState);
            }
            out[i as usize] = e;
        }
        t.update(&mut nodes, start, start + count, |_, e| e | DYING_BIT);
        Ok(())
    })?;
    unmap_everywhere(id, off, len, false);
    // Вызов держит ссылку на донора и исключил разбор диапазона, а
    // значит индекс на месте. Страницы остаются оплаченными, но нулевыми.
    let start = off / granule();
    let count = len / granule();
    with_tree(id, |o, t| {
        t.update(&mut Nodes::of(o), start, start + count, |i, e| {
            debug_assert_eq!(e, out[(i - start) as usize] | DYING_BIT);
            0
        });
        o.present.fetch_sub(count, Ordering::Relaxed);
        Ok(())
    })
}

/// Объект назначения уже оплатил кадры. Деньги донора не перемещаются.
/// Захват busy неблокирующий, блокировки индексов не вложены. До начала
/// переноса сверяем весь ответ. После него отказов уже быть не может.
pub fn supply(id: u32, off: u64, src: u32, at: u64, len: u64, ticket: u64) -> Result<(), Error> {
    if id == src {
        return Err(Error::InvalidArgs);
    }
    let o = obj(id)?;
    let donor = obj(src)?;
    let (first, count, notify) = exclusive(o, || {
        exclusive(donor, || {
            let (first, count) = {
                let guard = o.tree.lock();
                let index = guard.as_ref().ok_or(Error::BadState)?;
                let p = index.pager.as_ref().ok_or(Error::BadState)?;
                p.target()?;
                let (first, count) = range(index.tree.pages(), off, len)?;
                check(p.queue.issued(), ticket, first, count, true)?;
                let nodes = Nodes::of(o);
                for i in first..first + count {
                    let v = index.tree.get(&nodes, i).ok_or(Error::OutOfRange)?;
                    if frame_of(v) != 0 || v & FAILED != 0 {
                        return Err(Error::BadState);
                    }
                }
                (first, count)
            };
            let mut frames = [0; MAX_PAGES as usize];
            take_frames(src, at, len, &mut frames)?;
            // Два удерживаемых объекта не могут исчезнуть. Отключение
            // пейджера во время операции не освобождает индекс и кадры.
            let mut guard = o.tree.lock();
            let Index { tree, pager, .. } = guard.as_mut().expect("удержан объект пейджера");
            let p = pager.as_mut().expect("неизменный вид объекта");
            tree.update(&mut Nodes::of(o), first, first + count, |i, e| {
                debug_assert_eq!(frame_of(e), 0);
                frames[(i - first) as usize]
            });
            o.present.fetch_add(count, Ordering::Relaxed);
            p.queue.finish();
            Ok((first, count, p.watch.filter(|_| p.queue.ready())))
        })
    })?;
    wake(id, first, first + count, None);
    if let Some(w) = notify {
        signal(w);
    }
    Ok(())
}

/// Ошибка поставки делает чтение исключением. Ошибка записи возвращает
/// диапазон в очередь. Успешная запись не сбрасывает PENDING, поставленный
/// новым отказом записи с момента выдачи запроса.
pub fn complete(id: u32, off: u64, len: u64, ticket: u64, failed: bool) -> Result<(), Error> {
    let o = obj(id)?;
    let (job, notify) = exclusive(o, || {
        let mut guard = o.tree.lock();
        let Index { tree, pager, .. } = guard.as_mut().ok_or(Error::BadState)?;
        let p = pager.as_mut().ok_or(Error::BadState)?;
        p.target()?;
        let (start, count) = range(tree.pages(), off, len)?;
        let job = check(p.queue.issued(), ticket, start, count, false)?;
        if failed {
            tree.update(&mut Nodes::of(o), start, start + count, |i, mut e| {
                if !job.dirty {
                    return FAILED;
                }
                p.queue.retry(i, &mut e);
                e
            });
        } else if !job.dirty {
            return Err(Error::BadState);
        }
        p.queue.finish();
        Ok((job, p.watch.filter(|_| p.queue.ready())))
    })?;
    if !job.dirty {
        wake(id, job.start, job.start + job.pages, None);
    }
    if let Some(w) = notify {
        signal(w);
    }
    Ok(())
}
