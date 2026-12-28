// SPDX-License-Identifier: Apache-2.0
//! Та же реализация, что исполняется рабочими init в EL0.

#[path = "../../../user/init/src/worker_barrier.rs"]
mod worker_barrier;
use worker_barrier::{Barrier, TIMEOUT_NS, start_workers};

#[test]
fn preparation_is_bounded_and_last_batch_is_on_the_barrier_clock() {
    for count in [3, 4, 5, 8, 66, 68] {
        let handles = (1..=count).collect::<Vec<u64>>();
        let mut launched = Vec::new();
        let parked = std::cell::Cell::new(0);
        let started = start_workers(
            &handles,
            |h| {
                assert!(launched.len() - parked.get() < 4);
                launched.push(h);
                true
            },
            |h| {
                assert_eq!(h, handles[parked.get()]);
                parked.set(parked.get() + 1);
                true
            },
        );
        assert_eq!(started, handles.len());
        assert_eq!(launched, handles);
        assert_eq!(parked.get(), (handles.len() - 1) / 4 * 4);
    }
}

#[test]
fn startup_failure_cannot_be_counted_as_a_full_launch() {
    let handles = [1, 2, 3, 4, 5];
    let started = start_workers(&handles, |h| h != 3, |_| panic!("неполная группа"));
    assert_eq!(started, 2);
    let started = start_workers(
        &handles,
        |h| {
            assert!(h < 5);
            true
        },
        |h| h != 4,
    );
    assert_eq!(started, 4);
}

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
