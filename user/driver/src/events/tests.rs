// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Default)]
struct Model {
    armed: Vec<Sqe>,
    pending: VecDeque<Cqe>,
    ready: VecDeque<Cqe>,
    lost: u32,
    partial: bool,
    cancelled: Rc<Cell<usize>>,
}
impl Queue for Model {
    fn push(&mut self, e: Sqe) -> bool {
        self.armed.push(e);
        true
    }
    fn enter(&mut self, n: u32, k: u32, _: u64) -> Result<u32, Error> {
        if n > 0 {
            assert_eq!(self.armed.len(), n as usize);
        }
        if k > 0 {
            self.ready
                .push_back(self.pending.pop_front().ok_or(Error::TimedOut)?);
        }
        Ok(n.saturating_sub(u32::from(self.partial)))
    }
    fn pop(&mut self) -> Option<Cqe> {
        self.ready.pop_front()
    }
    fn overflow(&self) -> u32 {
        self.lost
    }
    fn cancel(&mut self, _tag: u64) {
        self.cancelled.set(self.cancelled.get() + 1);
    }
}

fn cqe(user_data: u64, values: [u64; 2]) -> Cqe {
    Cqe {
        user_data,
        status: 0,
        flags: ring::MORE,
        values,
    }
}
#[test]
fn failed_start_only_cancels_after_submission() {
    let m = Model {
        lost: 1,
        ..Default::default()
    };
    let count = m.cancelled.clone();
    assert!(matches!(Reactor::new(m, 5, None), Err(Error::BadState)));
    assert_eq!(count.get(), 0);
    let m = Model {
        partial: true,
        ..Default::default()
    };
    let count = m.cancelled.clone();
    assert!(matches!(Reactor::new(m, 5, Some(12)), Err(Error::BadState)));
    assert_eq!(count.get(), 2);
}

#[test]
fn pending_events_rearm_without_resubmitting() {
    let mut m = Model::default();
    let closed = m.cancelled.clone();
    m.pending
        .extend([cqe(PORT, [4, 42]), cqe(SIGNAL, [9, 0]), cqe(PORT, [4, 43])]);
    let e = Reactor::new(m, 7, Some(12)).unwrap();
    let result = e.drive(1_000_000, async {
        assert_eq!(e.next().await?, Event::Port { key: 4, info: 42 });
        assert_eq!(e.next().await?, Event::Signal(9));
        e.next().await
    });
    assert_eq!(result, Ok(Event::Port { key: 4, info: 43 }));
    assert_eq!(e.wait(100), Err(Error::TimedOut));
    let q = e.queue.borrow();
    assert_eq!(q.armed.len(), 2);
    for (s, op, handle) in [
        (&q.armed[0], sys::PORT_WAIT, 7),
        (&q.armed[1], sys::NOTIFY_WAIT, 12),
    ] {
        assert_eq!(s.flags, ring::MULTISHOT);
        assert_eq!(u64::from(s.op), op);
        assert_eq!(s.args, [handle, 0, 0, 0, 0, 0]);
    }
    drop(q);
    e.queue.borrow_mut().pending.push_back(cqe(SIGNAL, [7, 0]));
    assert_eq!(e.wait(100), Ok(Event::Signal(7)));
    drop(e);
    assert_eq!(closed.get(), 2);
}
#[test]
fn polling_a_busy_device_drains_without_wait_or_resubmission() {
    let e = Reactor::new(Model::default(), 1, None).unwrap();
    e.queue.borrow_mut().pending.push_back(cqe(PORT, [9, 1]));
    for key in 0..128 {
        assert_eq!(e.try_next(), Ok(None), "нет системного ожидания");
        e.queue.borrow_mut().ready.push_back(cqe(PORT, [key, 2]));
        assert_eq!(e.try_next(), Ok(Some(Event::Port { key, info: 2 })));
    }
    assert_eq!(e.queue.borrow().armed.len(), 1);
    assert_eq!(e.drive(0, async { e.try_next() }), Err(Error::BadState));
    assert_eq!(e.wait(1), Ok(Event::Port { key: 9, info: 1 }));
    let mut last = cqe(PORT, [8, 2]);
    last.flags = 0;
    e.queue.borrow_mut().ready.push_back(last);
    assert_eq!(e.try_next(), Err(Error::BadState));
    assert_eq!(e.wait(1), Err(Error::BadState));
}

#[test]
fn terminal_errors_do_not_accept_a_later_packet() {
    let e = Reactor::new(Model::default(), 1, None).unwrap();
    e.queue
        .borrow_mut()
        .ready
        .extend([cqe(SIGNAL, [9, 0]), cqe(PORT, [0, 0])]);
    assert_eq!(e.wait(1), Err(Error::BadState));
    assert_eq!(e.wait(1), Err(Error::BadState));
    let e = Reactor::new(Model::default(), 1, Some(3)).unwrap();
    e.queue.borrow_mut().lost = 1;
    assert_eq!(e.wait(1), Err(Error::NoResources));
    assert_eq!(
        e.drive(1, core::future::pending::<Result<(), Error>>()),
        Err(Error::BadState)
    );
    let e = Reactor::new(Model::default(), 1, None).unwrap();
    assert_eq!(e.drive(1, async { e.wait(1) }), Err(Error::BadState));
    assert_eq!(e.wait(1), Err(Error::TimedOut));
}

#[test]
fn malformed_completion_never_invents_an_event() {
    let seeds = [cqe(PORT, [3, 4]), cqe(SIGNAL, [5, 0])]
        .map(|c| c.to_words().iter().flat_map(|x| x.to_le_bytes()).collect());
    aid_mutfuzz::run("driver-event", &seeds, 2000, aid_mutfuzz::as_is, |b| {
        if b.len() != ring::CQE_WORDS * 8 {
            return;
        }
        let mut words = [0; ring::CQE_WORDS];
        for (dst, src) in words.iter_mut().zip(b.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*src);
        }
        let raw = Cqe::from_words(&words);
        if let Ok(e) = event(raw, true) {
            assert_eq!(raw.status, 0);
            assert_eq!(raw.flags, ring::MORE);
            match e {
                Event::Port { key, info } => {
                    assert_eq!(raw.user_data, PORT);
                    assert_eq!(raw.values, [key, info]);
                }
                Event::Signal(bits) => {
                    assert_ne!(bits, 0);
                    assert_eq!(raw.user_data, SIGNAL);
                    assert_eq!(raw.values, [bits, 0]);
                }
            }
        }
    });
}
