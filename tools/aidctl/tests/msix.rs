// SPDX-License-Identifier: Apache-2.0
//! Проверка кода наблюдения init на всех положениях повтора EITR.
#![forbid(unsafe_code)]

#[path = "../../../user/init/src/msix/observation.rs"]
mod observation;

use observation::{MARK, Sample, pending, transfer};
use std::cell::Cell;

const fn snapshot(assigned: u64, last: u64, count: u64) -> Sample {
    Sample {
        assigned,
        last,
        count,
    }
}

const OLD: Sample = snapshot(1, 1, 7);
const MOVED: Sample = snapshot(2, 1, 7);

fn replay(samples: &[Sample], bits: &[u64], route: bool) -> Result<Sample, &'static str> {
    let mut reads = samples.iter().copied();
    let mut masks = bits.iter().copied();
    let routed = Cell::new(false);
    let result = transfer(
        1,
        2,
        || {
            let s = reads.next().ok_or("info")?;
            if !routed.get() && s.assigned != 1 {
                return Err("early");
            }
            Ok(s)
        },
        || pending(masks.next().ok_or("missing")?, 4),
        || {
            routed.set(true);
            route
        },
    );
    if result.is_ok() {
        assert!(routed.get());
        assert_eq!(reads.next(), None);
        assert_eq!(masks.next(), None);
    }
    result
}

#[test]
fn marker_is_distinct_from_the_interrupt_and_watchdog() {
    assert_eq!(pending(MARK, 4), Ok(false));
    assert_eq!(pending(MARK | 4, 4), Ok(true));
    for bad in [0, 4, MARK | 2, MARK | 6, MARK | 4 | (1 << 63)] {
        assert_eq!(pending(bad, 4), Err("mask"));
    }
}

#[test]
fn no_delivery_preserves_last_cpu_and_counter_exactly() {
    for prior in [MARK, MARK | 4] {
        assert_eq!(replay(&[OLD, OLD, MOVED], &[prior], true), Ok(MOVED));
        for assigned in 0..=3 {
            for last in 0..=3 {
                for count in [0, 6, 7, 8, 9] {
                    let sample = snapshot(assigned, last, count);
                    // Свежего бита нет, старый уже изъят.
                    if sample != MOVED {
                        let bad = [OLD, OLD, sample, sample];
                        assert!(replay(&bad, &[prior, MARK], true).is_err());
                    }
                }
            }
        }
    }
    assert_eq!(replay(&[OLD, OLD], &[MARK], false), Err("route"));
    assert!(replay(&[snapshot(1, 1, 0)], &[], true).is_err());
}

#[test]
fn a_single_pending_delivery_can_cross_movi_on_either_cpu() {
    for last in [1, 2] {
        let late = snapshot(2, last, 8);
        let samples = [OLD, OLD, late, late];
        assert_eq!(replay(&samples, &[MARK, MARK | 4], true), Ok(late));
        assert_eq!(replay(&samples, &[MARK | 4, MARK], true), Err("repeat"));
        assert!(replay(&samples, &[MARK, MARK | 1], true).is_err());
        assert!(replay(&samples[..3], &[MARK, MARK | 4], true).is_err());
        let unstable = [OLD, OLD, late, snapshot(2, last, 9)];
        assert!(replay(&unstable, &[MARK, MARK | 4], true).is_err());
    }
    for bad in [
        snapshot(1, 1, 8),
        snapshot(2, 0, 8),
        snapshot(2, 3, 8),
        snapshot(2, 1, 6),
        snapshot(2, 2, 9),
    ] {
        assert!(replay(&[OLD, OLD, bad, bad], &[MARK, MARK | 4], true).is_err());
    }
    let full = snapshot(1, 1, u64::MAX);
    let wrapped = snapshot(2, 1, 0);
    assert!(replay(&[full, full, wrapped, wrapped], &[MARK, MARK | 4], true).is_err());
}

#[test]
fn repeat_during_drain_is_charged_once() {
    let next = snapshot(1, 1, 8);
    let after = snapshot(2, 1, 8);
    for masks in [[MARK, MARK | 4], [MARK | 4, MARK], [MARK | 4, MARK | 4]] {
        assert_eq!(replay(&[OLD, next, next, after], &masks, true), Ok(after));
    }
    assert!(replay(&[OLD, next, next, after], &[MARK, MARK], true).is_err());
    let extra = snapshot(2, 2, 9);
    assert!(replay(&[OLD, next, next, extra, extra], &[MARK | 4; 3], true).is_err());
    for bad in [snapshot(1, 2, 8), snapshot(1, 1, 9), snapshot(1, 1, 6)] {
        assert!(replay(&[OLD, bad, bad, after], &[MARK | 4; 2], true).is_err());
    }
}
