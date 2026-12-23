// SPDX-License-Identifier: Apache-2.0
//! На хосте собираем ту же ячейку, что публикует BootState после релокации.
//! Ранний RacyCell здесь не используется.
#[allow(dead_code)]
#[path = "../../../kernel/nucleus/src/racy.rs"]
mod racy;

use racy::InitCell;
use std::sync::Barrier;
use std::thread;

#[test]
fn secondary_readers_share_one_complete_immutable_snapshot() {
    const READERS: usize = 8;
    let ready = Barrier::new(READERS + 1);
    let cell = InitCell::<Box<[usize; 512]>>::new();
    thread::scope(|scope| {
        let mut readers = Vec::new();
        for _ in 0..READERS {
            readers.push(scope.spawn(|| {
                assert!(cell.get().is_none());
                ready.wait();
                for _ in 0..100_000 {
                    if let Some(state) = cell.get() {
                        assert!(state.iter().enumerate().all(|(i, &v)| v == (i ^ 0xa1d)));
                        return state.as_ptr() as usize;
                    }
                    thread::yield_now();
                }
                panic!("вторичное ЦП-ядро не увидело публикацию");
            }));
        }
        ready.wait();
        let data = Box::new(std::array::from_fn(|i| i ^ 0xa1d));
        let address = data.as_ptr() as usize;
        assert!(cell.set(data).is_ok());
        assert!(cell.set(Box::new([0; 512])).is_err());
        for reader in readers {
            assert_eq!(reader.join().unwrap(), address);
        }
    });
}
