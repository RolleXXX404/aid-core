// SPDX-License-Identifier: Apache-2.0
//! Тот же код хранения IPC, что в ядре, с моделью кадров и адресных
//! пространств. Два размера страницы проверяются последовательно.
#![forbid(unsafe_code)]
use aid_abi::{Error, ucb};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

const RING_SENDS: usize = 64;
struct Msg {
    extra: u16,
}
impl Msg {
    const EMPTY: Self = Self { extra: 0 };
}
#[path = "../../../kernel/nucleus/src/ipc/payload.rs"]
mod payload;

mod lock {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
mod smp {
    pub const MAX_CORES: usize = 128;
}
mod cap {
    use super::*;
    pub static DIRTY: AtomicBool = AtomicBool::new(false);
    pub fn note_pending() {
        DIRTY.store(true, Ordering::Release);
    }
}
mod mm {
    use super::*;
    pub static SIZE: AtomicUsize = AtomicUsize::new(0);
    pub struct Granule;
    pub struct State {
        pub granule: Granule,
    }
    pub fn state() -> State {
        State { granule: Granule }
    }
    impl Granule {
        pub fn size(&self) -> u64 {
            SIZE.load(Ordering::Acquire) as u64
        }
    }
}
mod frames {
    use super::*;
    pub static LIVE: AtomicUsize = AtomicUsize::new(0);
    pub static FAIL: AtomicBool = AtomicBool::new(false);
    pub struct PrivatePage(Vec<u8>);
    impl PrivatePage {
        pub fn new() -> Option<Self> {
            if FAIL.swap(false, Ordering::AcqRel) {
                return None;
            }
            LIVE.fetch_add(1, Ordering::Relaxed);
            Some(Self(vec![0; mm::SIZE.load(Ordering::Acquire)]))
        }
        pub fn data(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }
    impl Drop for PrivatePage {
        fn drop(&mut self) {
            LIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
mod thread {
    use super::*;
    pub const MAX_THREADS: usize = 256;
    pub struct Tcb {
        pub process: AtomicU32,
        pub ucb_va: AtomicU64,
    }
    static TABLE: [Tcb; MAX_THREADS] = [const {
        Tcb {
            process: AtomicU32::new(0),
            ucb_va: AtomicU64::new(0),
        }
    }; MAX_THREADS];
    pub fn get(tid: u32) -> Option<&'static Tcb> {
        TABLE.get(tid as usize)
    }
}

mod user {
    use super::*;
    fn byte(pid: u32, i: usize) -> u8 {
        (pid as u8).wrapping_add((i as u8).wrapping_mul(17))
    }
    pub fn read_user(pid: u32, _: u64, dst: &mut [u8]) -> Result<(), Error> {
        for (i, d) in dst.iter_mut().enumerate() {
            if pid == u32::MAX && i == 4 {
                return Err(Error::WouldFault);
            }
            *d = byte(pid, i);
        }
        Ok(())
    }
    pub fn write_user(pid: u32, _: u64, src: &[u8]) -> Result<(), Error> {
        for (i, &v) in src.iter().enumerate() {
            assert_eq!(v, byte(pid, i));
        }
        Ok(())
    }
}

fn balanced() {
    payload::reap_payloads();
    assert_eq!(payload::leased(), 0);
    assert_eq!(payload::pages(), 0);
    assert_eq!(frames::LIVE.load(Ordering::Acquire), 0);
}

#[test]
fn the_last_lease_returns_the_page_after_reuse_and_cancellation() {
    use payload::{RingMsg, Source};
    for granule in [4096, 16384] {
        mm::SIZE.store(granule, Ordering::Release);
        let empty = RingMsg::EMPTY;
        assert_eq!(empty.head.extra, 0);
        empty.source().write(0, 0, 0).unwrap();
        let capture = |pid, n| RingMsg::capture(pid, 0x10000, Msg { extra: n });
        let full = ucb::IPC_WORDS as u16;
        frames::FAIL.store(true, Ordering::Release);
        assert!(matches!(capture(6, 1), Err(Error::NoMemory)));
        assert!(matches!(capture(6, full + 1), Err(Error::InvalidArgs)));
        assert!(matches!(capture(u32::MAX, full), Err(Error::WouldFault)));
        assert!(matches!(
            RingMsg::capture(1, u64::MAX, Msg { extra: 1 }),
            Err(Error::OutOfRange)
        ));
        balanced();

        // Слоты одной страницы должны сохранять независимые данные.
        let chunk = granule / (ucb::IPC_WORDS * 8);
        let mut packets: Vec<_> = (0..chunk)
            .map(|i| capture(i as u32, full).unwrap())
            .collect();
        assert_eq!(payload::pages(), 1);
        let last = packets.pop().unwrap();
        drop(packets);
        payload::reap_payloads();
        last.source().write((chunk - 1) as u32, 0, full).unwrap();
        assert_eq!(payload::pages(), 1);
        cap::DIRTY.store(false, Ordering::Release);
        drop(last);
        assert!(cap::DIRTY.load(Ordering::Acquire));
        let next = capture(91, 1).unwrap();
        payload::reap_payloads();
        assert_eq!(payload::pages(), 1);
        assert_eq!(next.source().write(91, 0, full), Err(Error::BadState));
        next.source().write(91, 0, 1).unwrap();
        drop(next);
        balanced();

        let cap = RING_SENDS + smp::MAX_CORES;
        let queue = (0..cap)
            .map(|i| capture(i as u32, full).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(payload::leased(), cap);
        assert_eq!(payload::pages(), cap.div_ceil(chunk));
        assert!(matches!(capture(8, 3), Err(Error::NoResources)));
        drop(queue);
        balanced();

        let owner = thread::get(255).unwrap();
        owner.ucb_va.store(0, Ordering::Release);
        assert_eq!(payload::save_thread(255, 1), Err(Error::BadState));
        assert_eq!(
            Source::Thread(255).receive(255, 1),
            Err(Error::BufferTooSmall)
        );
        owner.process.store(12, Ordering::Relaxed);
        owner.ucb_va.store(ucb::BASE, Ordering::Release);
        payload::save_thread(255, full).unwrap();
        Source::Thread(255).receive(255, full).unwrap();
        payload::release_thread(255);
        assert_eq!(Source::Thread(255).receive(255, full), Err(Error::BadState));
        balanced();

        let barrier = std::sync::Barrier::new(5);
        std::thread::scope(|s| {
            for id in 0..4 {
                let b = &barrier;
                s.spawn(move || {
                    b.wait();
                    for i in 0..512 {
                        let n = 1 + (i % full);
                        let pid = id * 61 + u32::from(i);
                        let loan = capture(pid, n).unwrap();
                        if i % 7 == 0 {
                            std::thread::yield_now();
                        }
                        loan.source().write(pid, 0, n).unwrap();
                    }
                });
            }
            barrier.wait();
            for _ in 0..4096 {
                payload::reap_payloads();
                std::thread::yield_now();
            }
        });
        balanced();
    }
}
