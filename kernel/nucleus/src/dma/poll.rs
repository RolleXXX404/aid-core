// SPDX-License-Identifier: Apache-2.0
//! Резервный опрос для SMMU с замаскированными IRQ при совпадении
//! линий с GICv2m. Проверяется очередь событий, а не бит в GIC.
#![forbid(unsafe_code)]

use crate::{lock::SpinLock, percore, smmu, timer};
use aid_abi::Error;
use aid_time::TimerId;

const PERIOD_NS: u64 = 1_000_000;
struct State {
    users: usize,
    timer: Option<(usize, TimerId)>,
}

static STATE: SpinLock<State> = SpinLock::new(State {
    users: 0,
    timer: None,
});

/// Один таймер на все такие домены, только пока они существуют.
/// Обработчик периодического таймера вызывается с освобождённой очередью.
fn tick(id: TimerId, _: u64) {
    {
        let mut s = STATE.lock();
        if s.users == 0 {
            timer::cancel(id);
            s.timer = None;
            return;
        }
    }
    super::drain();
    smmu::poll_global_errors();
}

pub(super) struct Watch;

impl Watch {
    pub(super) fn acquire(owner: u32) -> Result<Option<Self>, Error> {
        if !smmu::polled(owner) {
            return Ok(None);
        }
        let mut s = STATE.lock();
        if s.timer.is_none() {
            let cpu = percore::current_index().ok_or(Error::BadState)?;
            let id = timer::add(PERIOD_NS, 0, PERIOD_NS, tick).ok_or(Error::NoResources)?;
            s.timer = Some((cpu, id));
        }
        s.users += 1;
        Ok(Some(Self))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut s = STATE.lock();
        s.users -= 1;
        // На другом ЦП снятие выполнит сам ближайший callback. Если
        // до него придёт новый домен, таймер продолжит обслуживать его.
        if s.users == 0
            && let Some((cpu, id)) = s.timer
            && percore::current_index() == Some(cpu)
        {
            timer::cancel(id);
            s.timer = None;
        }
    }
}
