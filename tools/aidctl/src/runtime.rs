// SPDX-License-Identifier: Apache-2.0
//! Проверка счётчиков одного запуска. Повторный вход после reboot —
//! самостоятельное наблюдение даже при совпадении номеров ЦП.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::{json::Json, qemu::Event};

fn number(e: &Event, name: &str) -> Result<u64, String> {
    let mut values = e.fields.iter().filter(|(k, _)| k == name);
    let value = values.next().and_then(|(_, s)| s.parse::<u64>().ok());
    value
        .filter(|_| values.next().is_none())
        .ok_or_else(|| format!("{}.{}: требуется одно целое число", e.name, name))
}

fn by_core<'a>(events: &'a [Event], name: &str) -> Result<BTreeMap<u64, &'a Event>, String> {
    let mut table = BTreeMap::new();
    for e in events.iter().filter(|e| e.name == name) {
        let id = number(e, "core")?;
        if id >= aid_trace::MAX_CORES as u64 || table.insert(id, e).is_some() {
            return Err(format!("{name}: неверный или повторный номер ЦП {id}"));
        }
    }
    Ok(table)
}

fn one<'a>(events: &'a [Event], name: &str) -> Result<&'a Event, String> {
    let mut iter = events.iter().filter(|e| e.name == name);
    iter.next()
        .filter(|_| iter.next().is_none())
        .ok_or_else(|| format!("ожидалась ровно одна запись {name}"))
}

fn check(events: &[Event]) -> Result<(), String> {
    let online = number(one(events, "smp")?, "online")?;
    let times = by_core(events, "runtime")?;
    let delays = by_core(events, "latency")?;
    if online == 0 || times.len() as u64 != online || !times.keys().eq(delays.keys()) {
        return Err(format!(
            "в сети {online} ЦП, записей runtime {}, latency {}",
            times.len(),
            delays.len()
        ));
    }
    let mut switches = 0u128;
    let mut direct = 0u128;
    for (core, t) in times {
        if t.get("status") != Some("ok") {
            return Err(format!("ЦП {core}: снимок недоступен"));
        }
        let total = u128::from(number(t, "elapsed_ns")?);
        let mut sum = 0u128;
        for field in ["user_ns", "kernel_ns", "irq_ns", "poll_ns", "wfi_ns"] {
            sum += u128::from(number(t, field)?);
        }
        // Каждая из пяти частей независимо округляется вниз из тиков.
        if total == 0 || sum > total || total - sum > 4 {
            return Err(format!(
                "ЦП {core}: сумма интервалов {sum} нс, измерено {total} нс"
            ));
        }
        let busy = u128::from(number(t, "busy_permille")?);
        let idle = u128::from(number(t, "wfi_ns")?);
        let changed = number(t, "switches")?;
        let ipc = number(t, "direct")?;
        if busy > 1000 || busy.abs_diff((total - idle) * 1000 / total) > 1 || ipc > changed {
            return Err(format!(
                "ЦП {core}: неверная занятость или число переключений"
            ));
        }
        switches += u128::from(changed);
        direct += u128::from(ipc);
        let l = delays[&core];
        if number(l, "runnable")? > number(l, "runnable_peak")?
            || u128::from(number(l, "runnable_milli")?)
                > 1000 * u128::from(number(l, "runnable_peak")?)
            || number(l, "wake_max_ns")? > number(l, "wake_ns")?
            || number(l, "masked_over_10us")? > number(l, "masked")?
        {
            return Err(format!(
                "ЦП {core}: непоследовательные счётчики очереди или задержек"
            ));
        }
    }
    let timers = one(events, "timer-capacity")?;
    if number(timers, "budget_peak")? > number(timers, "budgets")?
        || number(timers, "slice_refused")? != 0
        || number(timers, "console_refused")? != 0
    {
        return Err("нарушен резерв таймеров ЦП".into());
    }
    if events
        .iter()
        .any(|e| e.name == "init" && e.get("exit") == Some("0"))
        && (u128::from(number(one(events, "sched")?, "switches")?) != switches
            || u128::from(number(one(events, "ipc")?, "fast")?) != direct)
    {
        return Err("итоги переключений и IPC расходятся со счётчиками ЦП".into());
    }
    Ok(())
}

pub fn sessions(events: &[Event]) -> Result<Json, String> {
    let mut sessions = Vec::new();
    for boot in events.split_inclusive(|e| e.name == "done") {
        if !boot
            .last()
            .is_some_and(|e| e.name == "done" && e.get("status") == Some("ok"))
        {
            continue;
        }
        check(boot)?;
        let mut session = Json::obj();
        for name in [
            "runtime",
            "latency",
            "policy",
            "timer-capacity",
            "timer-empty",
            "poll-boundary",
            "trace-stats",
            "trace-window",
            "sched",
            "ipc",
            "time",
            "vm-work",
            "vm-reap",
            "stage",
        ] {
            let rows = boot
                .iter()
                .filter(|e| e.name == name)
                .map(crate::run::event_json)
                .collect::<Vec<_>>();
            if !rows.is_empty() {
                session.set(name, rows);
            }
        }
        sessions.push(session);
    }
    Ok(Json::Arr(sessions))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "\
@aid:smp online=1
@aid:runtime core=2 status=ok elapsed_ns=1000 user_ns=123 kernel_ns=34 irq_ns=41 poll_ns=2 wfi_ns=800 busy_permille=200 switches=9 direct=7
@aid:latency core=2 runnable=0 runnable_peak=3 runnable_milli=2345 wake_max_ns=1 wake_ns=2 masked_over_10us=3 masked=4
@aid:timer-capacity budget_peak=8 budgets=256 slice_refused=0 console_refused=0
@aid:ipc fast=7
@aid:sched switches=9
@aid:init exit=0
@aid:done status=ok\n";

    fn parse(s: &str) -> Result<Json, String> {
        sessions(&s.lines().flat_map(Event::parse_all).collect::<Vec<_>>())
    }

    #[test]
    fn each_reboot_must_balance_independently() {
        assert!(matches!(parse(&GOOD.repeat(2)), Ok(Json::Arr(a)) if a.len() == 2));
        for (old, new) in [
            ("online=1", "online=2"),
            ("core=2 status", "core=1 status"),
            ("wfi_ns=800", "wfi_ns=801"),
            ("irq_ns=41", "irq_ns=18446744073709551615"),
            ("poll_ns=2", "poll_ns=2 poll_ns=2"),
            ("busy_permille=200", "busy_permille=202"),
            ("direct=7", "direct=8"),
            ("sched switches=9", "sched switches=16"),
            ("runnable_peak=3", "runnable_peak=2"),
            ("wake_ns=2", "wake_ns=0"),
            ("slice_refused=0", "slice_refused=1"),
        ] {
            assert!(
                parse(&format!("{}{}", GOOD, GOOD.replace(old, new))).is_err(),
                "{old}"
            );
        }
    }
}
