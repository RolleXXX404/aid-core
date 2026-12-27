// SPDX-License-Identifier: Apache-2.0
//! SPI драйверов GICv3. Состояние и счётчики защищены USER.
#![forbid(unsafe_code)]

use super::gicv3::GicV3;
use aid_abi::Error;

#[derive(Clone, Copy)]
pub(super) struct Counts {
    pub received: u64,
    pub rearmed: u64,
    pub delayed: u64,
    pub failed: u64,
}

impl Counts {
    const ZERO: Self = Self {
        received: 0,
        rearmed: 0,
        delayed: 0,
        failed: 0,
    };
}

#[derive(Clone, Copy)]
pub(super) struct Totals {
    pub edge: Counts,
    pub level: Counts,
}

impl Totals {
    pub const ZERO: Self = Self {
        edge: Counts::ZERO,
        level: Counts::ZERO,
    };

    fn for_line(&mut self, edge: bool) -> &mut Counts {
        if edge {
            &mut self.edge
        } else {
            &mut self.level
        }
    }
}

#[derive(Clone, Copy)]
enum State {
    Enabled,
    /// Маска подтверждена, получатель уже выполнил EOIR и DIR.
    Masked,
    /// Отдан только приоритет. До попытки деактивации надо подтвердить маску.
    Masking,
}

#[derive(Clone, Copy)]
pub(super) struct Delivery {
    pub edge: bool,
    state: State,
}

impl Delivery {
    pub fn new(edge: bool) -> Self {
        Self {
            edge,
            state: State::Enabled,
        }
    }

    /// IAR прочитан на этом ЦП. Ни ожидания маски, ни сброса PENDING
    /// в обработчике нет. Тип сигнала из DT остаётся неизменным.
    pub fn receive(&mut self, g: &GicV3, id: u32, late: bool, totals: &mut Totals) {
        let counts = totals.for_line(self.edge);
        counts.received += 1;
        if g.mask_spi(id) && !late {
            g.eoi(id);
            self.state = State::Masked;
        } else {
            g.drop_priority(id);
            self.state = State::Masking;
            counts.delayed += 1;
        }
    }

    /// Владелец уже обслужил устройство. После запоздалой маски
    /// открываем линию лишь при подтверждённом снятии ACTIVE.
    pub fn ack(&mut self, g: &GicV3, id: u32, totals: &mut Totals) -> Result<(), Error> {
        let counts = totals.for_line(self.edge);
        match self.state {
            State::Enabled => return Ok(()),
            State::Masking if !g.deactivate_masked(id) => {
                counts.failed += 1;
                return Err(Error::BadState);
            }
            State::Masking | State::Masked => {}
        }
        g.unmask_spi(id);
        self.state = State::Enabled;
        counts.rearmed += 1;
        Ok(())
    }
}
