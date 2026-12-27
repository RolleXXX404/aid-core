// SPDX-License-Identifier: Apache-2.0
//! Тот же автомат GICv3, что у привязки драйвера. В модели вход
//! при активном прерывании или при закрытой линии невозможен.
#![forbid(unsafe_code)]

#[path = "../../../kernel/nucleus/src/irq/spi.rs"]
mod spi;

use aid_abi::Error;
use gicv3::GicV3;
use spi::{Delivery, Totals};
use std::cell::Cell;

const UART: u32 = 33;

mod gicv3 {
    use super::{Cell, UART};

    #[derive(Default)]
    pub struct GicV3 {
        pub active: Cell<bool>,
        pub masked: Cell<bool>,
        pub pending: Cell<bool>,
        pub late: Cell<bool>,
        pub stuck: Cell<bool>,
        pub local: Cell<u32>,
        pub remote: Cell<u32>,
        pub drops: Cell<u32>,
        pub enables: Cell<u32>,
    }

    impl GicV3 {
        pub fn take(&self) -> bool {
            if self.masked.get() || self.active.get() || !self.pending.replace(false) {
                return false;
            }
            self.active.set(true);
            true
        }

        pub fn mask_spi(&self, id: u32) -> bool {
            assert_eq!(id, UART);
            assert!(self.active.get());
            self.masked.set(true);
            !self.late.get()
        }

        pub fn drop_priority(&self, id: u32) {
            assert_eq!(id, UART);
            assert!(self.active.get() && self.masked.get());
            self.drops.set(self.drops.get() + 1);
        }

        pub fn eoi(&self, id: u32) {
            self.drop_priority(id);
            assert!(!self.late.get());
            self.active.set(false);
            self.local.set(self.local.get() + 1);
        }

        pub fn deactivate_masked(&self, id: u32) -> bool {
            assert_eq!(id, UART);
            assert!(self.masked.get());
            if self.late.get() {
                return false;
            }
            self.remote.set(self.remote.get() + 1);
            if self.stuck.get() {
                return false;
            }
            self.active.set(false);
            true
        }

        pub fn unmask_spi(&self, id: u32) {
            assert_eq!(id, UART);
            assert!(!self.active.get());
            assert!(self.masked.replace(false));
            self.enables.set(self.enables.get() + 1);
        }
    }
}

fn accept(line: &mut Delivery, g: &GicV3, totals: &mut Totals) {
    g.pending.set(true);
    assert!(g.take());
    line.receive(g, UART, false, totals);
}

#[test]
fn both_kinds_use_local_dir_and_keep_the_next_request() {
    let mut totals = Totals::ZERO;
    for edge in [false, true] {
        let g = GicV3::default();
        let mut line = Delivery::new(edge);
        line.ack(&g, UART, &mut totals).unwrap();
        accept(&mut line, &g, &mut totals);
        assert_eq!(g.local.get(), 1);
        assert!(g.masked.get() && !g.active.get());
        // Пока драйвер занят, снова выставлен уровень или пришёл фронт.
        g.pending.set(true);
        assert!(!g.take());
        line.ack(&g, UART, &mut totals).unwrap();
        line.ack(&g, UART, &mut totals).unwrap();
        assert_eq!(g.enables.get(), 1);
        assert_eq!(g.remote.get(), 0);
        assert!(g.take());
        line.receive(&g, UART, false, &mut totals);
        assert_eq!((g.local.get(), g.drops.get()), (2, 2));
    }
    for count in [totals.edge, totals.level] {
        assert_eq!((count.received, count.rearmed), (2, 1));
        assert_eq!((count.failed, count.delayed), (0, 0));
    }
}

#[test]
fn neither_an_unconfirmed_mask_nor_an_active_line_can_be_enabled() {
    let g = GicV3::default();
    let mut line = Delivery::new(false);
    let mut totals = Totals::ZERO;
    g.late.set(true);
    accept(&mut line, &g, &mut totals);
    g.pending.set(true);
    assert_eq!(line.ack(&g, UART, &mut totals), Err(Error::BadState));
    assert_eq!(g.remote.get(), 0);
    g.late.set(false);
    g.stuck.set(true);
    assert_eq!(line.ack(&g, UART, &mut totals), Err(Error::BadState));
    assert!(g.masked.get() && g.active.get());
    assert!(!g.take());
    assert_eq!((totals.level.failed, totals.level.rearmed), (2, 0));
    g.stuck.set(false);
    line.ack(&g, UART, &mut totals).unwrap();
    assert!(g.take());
    assert_eq!((g.local.get(), g.remote.get()), (0, 2));
    assert_eq!((totals.level.delayed, totals.level.rearmed), (1, 1));
    assert_eq!(totals.edge.received, 0);
}

#[test]
fn the_debug_delay_applies_to_one_delivery_only() {
    let g = GicV3::default();
    let mut line = Delivery::new(true);
    let mut totals = Totals::ZERO;
    g.pending.set(true);
    assert!(g.take());
    line.receive(&g, UART, true, &mut totals);
    assert!(g.masked.get() && g.active.get());
    line.ack(&g, UART, &mut totals).unwrap();
    accept(&mut line, &g, &mut totals);
    line.ack(&g, UART, &mut totals).unwrap();
    assert_eq!((g.local.get(), g.remote.get()), (1, 1));
    assert_eq!((totals.edge.received, totals.edge.rearmed), (2, 2));
    assert_eq!((totals.edge.failed, totals.edge.delayed), (0, 1));
    assert_eq!(totals.level.received, 0);
}
