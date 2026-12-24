// SPDX-License-Identifier: Apache-2.0
//! Та же реализация, что исполняется рабочими init в EL0.

#[path = "../../../user/init/src/worker_barrier.rs"]
mod worker_barrier;
use worker_barrier::{Barrier, TIMEOUT_NS};

#[test]
fn arrival_during_clock_read_wins_over_a_stale_observation() {
    let b = Barrier::new();
    b.started(100);
    assert!(b.wait(
        2,
        || {
            assert!(b.wait(
                2,
                || panic!("открытому барьеру часы не нужны"),
                || panic!("ранний отказ")
            ));
            100 + TIMEOUT_NS + 1
        },
        || panic!("ранний отказ")
    ));
    assert_eq!(b.count(), 2);
    assert_eq!(b.missed_at(), 0);
}

#[test]
fn an_expired_barrier_cannot_be_reopened_by_a_late_worker() {
    let b = Barrier::new();
    b.started(100);
    let elapsed = std::cell::Cell::new(TIMEOUT_NS);
    assert!(!b.wait(
        2,
        || {
            let t = elapsed.get();
            elapsed.set(t + 1);
            100 + t
        },
        || panic!("первый участник уже на барьере")
    ));
    assert_eq!(elapsed.get(), TIMEOUT_NS + 2);
    assert_eq!(b.missed_at(), 1);
    let late = std::cell::Cell::new(false);
    assert!(!b.wait(
        2,
        || panic!("повторный опрос после отказа"),
        || late.set(true)
    ));
    assert!(late.get());
    assert_eq!(b.count(), 2);
    assert_eq!(b.missed_at(), 1);
}

#[test]
fn workers_can_complete_before_init_publishes_the_start_time() {
    let b = Barrier::new();
    std::thread::scope(|s| {
        let other = s.spawn(|| {
            b.wait(
                2,
                || panic!("запуск ещё не закончен"),
                || panic!("ранний отказ"),
            )
        });
        assert!(b.wait(
            2,
            || panic!("запуск ещё не закончен"),
            || panic!("ранний отказ")
        ));
        assert!(other.join().unwrap());
    });
    assert_eq!(b.count(), 2);
    assert_eq!(b.missed_at(), 0);
}
