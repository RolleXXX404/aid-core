// SPDX-License-Identifier: Apache-2.0
//! Исполнитель для событий выделенного кольца. Единственный потребитель
//! завершений ждёт порт прерываний и каналов, а также уведомление рабочих
//! потоков. Источник пробуждений — только CQ данного кольца.
use aid_abi::{
    Error,
    ring::{self, Cqe, Sqe},
    sys,
};
use core::cell::{Cell, RefCell};
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll, Waker};

const PORT: u64 = 1;
const SIGNAL: u64 = 2;

pub trait Queue {
    fn push(&mut self, entry: Sqe) -> bool;
    fn enter(&mut self, submit: u32, wait: u32, idle_ns: u64) -> Result<u32, Error>;
    fn pop(&mut self) -> Option<Cqe>;
    fn overflow(&self) -> u32;
    fn cancel(&mut self, token: u64);
}

#[cfg(target_os = "none")]
impl Queue for aid_sys::Ring {
    fn push(&mut self, entry: Sqe) -> bool {
        aid_sys::Ring::push(self, &entry)
    }
    fn enter(&mut self, submit: u32, wait: u32, idle_ns: u64) -> Result<u32, Error> {
        let [status, n, _, _] = aid_sys::Ring::enter(self, submit, wait, idle_ns);
        if status != 0 {
            return Err(Error::from_status(status as i64).unwrap_or(Error::Internal));
        }
        n.try_into().map_err(|_| Error::Internal)
    }
    fn pop(&mut self) -> Option<Cqe> {
        aid_sys::Ring::pop(self)
    }
    fn overflow(&self) -> u32 {
        aid_sys::Ring::overflow(self)
    }
    fn cancel(&mut self, token: u64) {
        aid_sys::Ring::cancel(self, token);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Port { key: u64, info: u64 },
    Signal(u64),
}

fn event(entry: Cqe, notify: bool) -> Result<Event, Error> {
    if entry.status != 0 {
        return Err(Error::from_status(i64::from(entry.status)).unwrap_or(Error::Internal));
    }
    if entry.flags != ring::MORE {
        return Err(Error::BadState);
    }
    match (entry.user_data, entry.values) {
        (PORT, [key, info]) => Ok(Event::Port { key, info }),
        (SIGNAL, [bits, 0]) if notify && bits != 0 => Ok(Event::Signal(bits)),
        _ => Err(Error::BadState),
    }
}

pub struct Reactor<Q: Queue> {
    queue: RefCell<Q>,
    notify: bool,
    submitted: bool,
    running: Cell<bool>,
    waiting: Cell<bool>,
    failed: Cell<Option<Error>>,
}

impl<Q: Queue> Reactor<Q> {
    /// Нужна отдельная, пустая пара SQ и CQ. Новый владелец подписывается
    /// один раз, последующие события используют те же ожидающие заявки.
    pub fn new(queue: Q, port: u64, notify: Option<u64>) -> Result<Self, Error> {
        if port == 0 || notify == Some(0) {
            return Err(Error::InvalidHandle);
        }
        let mut this = Self {
            queue: RefCell::new(queue),
            notify: notify.is_some(),
            submitted: false,
            running: Cell::new(false),
            waiting: Cell::new(false),
            failed: Cell::new(None),
        };
        let q = this.queue.get_mut();
        let subscribe = |op: u64, user_data, h| Sqe {
            op: op as u16,
            flags: ring::MULTISHOT,
            deadline_us: 0,
            user_data,
            args: [h, 0, 0, 0, 0, 0],
        };
        if q.overflow() != 0 || q.pop().is_some() {
            return Err(Error::BadState);
        }
        if !q.push(subscribe(sys::PORT_WAIT, PORT, port))
            || notify.is_some_and(|h| !q.push(subscribe(sys::NOTIFY_WAIT, SIGNAL, h)))
        {
            return Err(Error::NoResources);
        }
        let n = 1 + u32::from(this.notify);
        // С первой попытки ENTER возможна частичная постановка.
        // До неё снимать чужие заявки по совпадению метки нельзя.
        this.submitted = true;
        if q.enter(n, 0, 0)? != n {
            return Err(Error::BadState);
        }
        Ok(this)
    }

    /// Переполнение или потеря подписки останавливают обработку.
    /// Пропущенное событие не позволяет объявить буфер свободным.
    fn ready_event(&self) -> Result<Option<Event>, Error> {
        if let Some(e) = self.failed.get() {
            return Err(e);
        }
        let mut q = self.queue.borrow_mut();
        let result = if q.overflow() != 0 {
            Err(Error::NoResources)
        } else if let Some(c) = q.pop() {
            event(c, self.notify).map(Some)
        } else {
            Ok(None)
        };
        if let Err(e) = result {
            self.failed.set(Some(e));
        }
        result
    }

    /// Забрать уже доставленное событие, не входя в RING_ENTER. Пока
    /// работает drive, только оно может забирать события своей подписки.
    pub fn try_next(&self) -> Result<Option<Event>, Error> {
        if self.running.get() {
            return Err(Error::BadState);
        }
        self.ready_event()
    }

    fn poll(&self) -> Poll<Result<Event, Error>> {
        if !self.running.get() {
            return Poll::Ready(Err(Error::BadState));
        }
        match self.ready_event() {
            Ok(None) => {
                self.waiting.set(true);
                Poll::Pending
            }
            Ok(Some(e)) => Poll::Ready(Ok(e)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    /// Будущее текущего исполнителя. Повторный опрос делает drive
    /// после пробуждения от кольца. Потоки сообщают о работе через SIGNAL.
    pub async fn next(&self) -> Result<Event, Error> {
        poll_fn(|_| self.poll()).await
    }

    /// Запускает автомат, который отдаёт управление только через next().
    /// idle_ns ограничивает одно ожидание без событий. Ноль означает без срока.
    pub fn drive<T>(
        &self,
        idle_ns: u64,
        future: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        if self.running.replace(true) {
            return Err(Error::BadState);
        }
        let mut f = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        let result = loop {
            self.waiting.set(false);
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                break r;
            }
            if !self.waiting.get() {
                break Err(Error::BadState);
            }
            if let Err(e) = self.queue.borrow_mut().enter(0, 1, idle_ns) {
                break Err(e);
            }
        };
        self.running.set(false);
        result
    }

    pub fn wait(&self, idle_ns: u64) -> Result<Event, Error> {
        self.drive(idle_ns, self.next())
    }
}

impl<Q: Queue> Drop for Reactor<Q> {
    fn drop(&mut self) {
        if !self.submitted {
            return;
        }
        let q = self.queue.get_mut();
        q.cancel(PORT);
        if self.notify {
            q.cancel(SIGNAL);
        }
    }
}

#[cfg(test)]
mod tests;
