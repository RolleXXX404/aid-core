// SPDX-License-Identifier: Apache-2.0
//! Проверка переноса при остановленном MAC. Один повтор EITR уже
//! мог попасть в GIC. Счётчик и последний ЦП читаются одним вызовом.
#![forbid(unsafe_code)]

pub(super) const MARK: u64 = 1 << 62;

pub(super) fn pending(got: u64, bits: u64) -> Result<bool, &'static str> {
    match got {
        MARK => Ok(false),
        value if value == MARK | bits => Ok(true),
        _ => Err("mask"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Sample {
    pub assigned: u64,
    pub last: u64,
    pub count: u64,
}

/// Пустое уведомление на границе гарантирует, что один старый бит
/// не подтвердит фиктивный прирост счётчика во время переноса.
/// `handle_message` меняет статистику и выставляет бит под одной
/// блокировкой LPIS. Чтение INFO_COUNT берёт ту же блокировку.
pub(super) fn transfer(
    prev: u64,
    next: u64,
    mut read: impl FnMut() -> Result<Sample, &'static str>,
    mut take: impl FnMut() -> Result<bool, &'static str>,
    route: impl FnOnce() -> bool,
) -> Result<Sample, &'static str> {
    let first = read()?;
    if first.assigned != prev || first.last != prev || first.count == 0 {
        return Err("initial");
    }
    let pending = take()?;
    let before = read()?;
    if before != first {
        // Повтор пришёл до или после изъятия накопленных битов.
        // Во втором случае он ещё в уведомлении. Изъять в обоих.
        let more = take()?;
        if first.count.checked_add(1) != Some(before.count)
            || before.assigned != prev
            || before.last != prev
            || !(pending || more)
            || read()? != before
        {
            return Err("drain");
        }
    }
    if !route() {
        return Err("route");
    }
    let after = read()?;
    if after.assigned != next {
        return Err("destination");
    }
    if after.count == before.count {
        if after.last != prev {
            return Err("previous");
        }
    } else {
        // До новой записи ICS возможна ровно одна дополнительная
        // доставка. Уже принятый LPI завершится на старом ЦП, а
        // ожидающий MOVI может перенести вместе с маршрутом.
        if before != first
            || before.count.checked_add(1) != Some(after.count)
            || (after.last != prev && after.last != next)
            || !take()?
            || read()? != after
        {
            return Err("repeat");
        }
    }
    Ok(after)
}
