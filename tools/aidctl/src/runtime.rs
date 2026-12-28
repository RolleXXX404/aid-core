// SPDX-License-Identifier: Apache-2.0
//! Проверка счётчиков одного запуска. Повторный вход после reboot —
//! самостоятельное наблюдение даже при совпадении номеров ЦП.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::{json::Json, qemu::Event, report::Report};

pub(crate) fn field<'a>(e: &'a Event, name: &str) -> Result<&'a str, String> {
    let mut values = e.fields.iter().filter(|(k, _)| k == name);
    values
        .next()
        .filter(|_| values.next().is_none())
        .map(|(_, s)| s.as_str())
        .ok_or_else(|| format!("{}.{}: требуется одно значение", e.name, name))
}

pub(crate) fn number(e: &Event, name: &str) -> Result<u64, String> {
    field(e, name)?
        .parse()
        .map_err(|_| format!("{}.{}: требуется целое число", e.name, name))
}

fn by_core<'a>(events: &'a [Event], name: &str) -> Result<BTreeMap<u64, &'a Event>, String> {
    let mut table = BTreeMap::new();
    for e in events.iter().filter(|e| e.name == name) {
        let id = number(e, "core")?;
        if id >= aid_hwgraph::topology::MAX_CORES as u64 || table.insert(id, e).is_some() {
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

/// PROCESS_CREATE допускает отказ от незапущенного процесса без
/// proc-exit. Для успешного PROCESS_SPAWN выход обязателен до нового
/// использования слота. POWER может застать работающие службы.
fn processes(events: &[Event]) -> Result<(), String> {
    let mut live = BTreeMap::new();
    for event in events {
        match event.name.as_str() {
            "proc-create" | "proc-spawn" => {
                let pid = number(event, "pid")?;
                let name = event.get("name").ok_or("нет имени при создании процесса")?;
                if let Some(Some(old)) =
                    live.insert(pid, (event.name == "proc-spawn").then_some(name))
                {
                    return Err(format!("pid {pid}: запуск {name} до завершения {old}"));
                }
            }
            "proc-exit" => {
                let pid = number(event, "pid")?;
                if live.remove(&pid).is_none() {
                    return Err(format!("pid {pid}: выход до запуска или повтор выхода"));
                }
                if event.get("code").is_none() || number(event, "leaked_pages")? != 0 {
                    return Err(format!(
                        "pid {pid}: нет кода выхода или не возвращены страницы"
                    ));
                }
            }
            "init" if event.get("exit") == Some("0") => {
                if let Some((pid, Some(name))) = live.iter().find(|(_, n)| n.is_some()) {
                    return Err(format!("pid {pid}: {name} не завершился к выходу init"));
                }
            }
            "done" => live.clear(),
            _ => {}
        }
    }
    Ok(())
}

/// Отладочная самопроверка IRQ намеренно удерживает один вектор
/// без подтверждения отката (AUD2-02). Ещё один уже означает ошибку.
fn held_vectors(boot: &[Event]) -> Result<&'static str, String> {
    let mut held = None;
    for e in boot.iter().filter(|e| e.name == "selftest") {
        if field(e, "name")? != "irq" {
            continue;
        }
        if held.is_some() || field(e, "result")? != "ok" {
            return Err("повтор или отказ самопроверки IRQ".into());
        }
        held = Some(match field(e, "its")? {
            "held" if boot.iter().any(|e| e.name == "its") => "1",
            "absent" | "release" => "0",
            _ => return Err("не подтверждён исход проверки ITS".into()),
        });
    }
    Ok(held.unwrap_or("0"))
}

fn count(e: &Event, key: &str, expected: &str) -> Result<(), String> {
    let actual = field(e, key)?;
    if actual != expected {
        return Err(format!("{}.{}={actual}, ожидалось {expected}", e.name, key));
    }
    Ok(())
}

/// При выходе init все программы уже разобраны. POWER в режиме службы
/// оставляет работающее дерево. У каждой загрузки свои итоговые строки.
fn resources(boot: &[Event]) -> Result<(), String> {
    let mut exits = boot
        .iter()
        .filter(|e| e.name == "init" && e.get("exit").is_some());
    let Some(exit) = exits.next() else {
        return Ok(());
    };
    field(exit, "exit")?;
    if exits.next().is_some() {
        return Err("повтор выхода init".into());
    }
    const EMPTY: &[(&str, &[&str])] = &[
        ("caps", &["revokers"]),
        ("sched", &["live_threads"]),
        ("proc", &["live", "leaked_pages"]),
        ("vm", &["memobjs"]),
        ("pools", &["root_used", "objs", "user_leaked"]),
        ("ipc", &["leased", "payload_pages"]),
        (
            "objs",
            &[
                "channels",
                "timers",
                "rings",
                "sleeps",
                "polls",
                "dma_domains",
                "dma_held",
                "ports",
            ],
        ),
    ];
    for &(name, keys) in EMPTY {
        let row = one(boot, name)?;
        for key in keys {
            count(row, key, "0")?;
        }
    }
    count(one(boot, "pools")?, "live", "1")?;
    count(one(boot, "vm")?, "wired", "1")?;
    count(one(boot, "objs")?, "its_held", held_vectors(boot)?)?;
    // В начале загрузки devices сообщает число устройств. Состояние
    // взятия есть только в итоговой строке с полем claimed.
    let mut rows = boot
        .iter()
        .filter(|e| e.name == "devices" && e.get("claimed").is_some());
    let row = rows
        .next()
        .filter(|_| rows.next().is_none())
        .ok_or("ожидалась одна итоговая запись devices.claimed")?;
    count(row, "claimed", "0")
}

pub fn lifetimes(events: &[Event], r: &mut Report) {
    if let Err(why) = processes(events) {
        r.error("AID-RUN-0016", why);
    }
    for (i, boot) in events.split_inclusive(|e| e.name == "done").enumerate() {
        if let Err(why) = resources(boot) {
            r.error("AID-RUN-0017", format!("загрузка {}: {why}", i + 1));
        }
    }
}

fn profile(events: &[Event], args: &str) -> Result<(), String> {
    // Как в bootargs::parse: параметр без значения равен 1,
    // при повторе действует последнее указание.
    let requested = args
        .split_ascii_whitespace()
        .map(|s| s.split_once('=').unwrap_or((s, "1")))
        .rfind(|(name, _)| *name == "aid.profile")
        .is_some_and(|(_, value)| value == "1");
    let reported = events
        .iter()
        .any(|e| matches!(e.name.as_str(), "hist" | "boot-output" | "lock-wait"));
    if reported != requested {
        return Err("набор измерений расходится с параметром aid.profile".into());
    }
    if !reported {
        return Ok(());
    }
    let boot = one(events, "boot-output")?;
    let elapsed = number(boot, "measured_ns")?;
    let output = ["uart_ns", "log_ns", "screen_ns"]
        .iter()
        .try_fold(0u128, |sum, key| {
            number(boot, key).map(|v| sum + u128::from(v))
        })?;
    if elapsed == 0 || output > u128::from(elapsed) || elapsed > number(boot, "init_ns")? {
        return Err("профиль: превышено время раннего вывода".into());
    }
    let mut rows = BTreeMap::new();
    for row in events.iter().filter(|e| e.name == "hist") {
        let name = field(row, "name")?;
        let n = number(row, "samples")?;
        let total = number(row, "total_ns")?;
        let peak = number(row, "max_ns")?;
        let late = number(row, "over_10us")?;
        let a = number(row, "p50_le_ns")?;
        let b = number(row, "p95_le_ns")?;
        let c = number(row, "p99_le_ns")?;
        if a > b
            || b > c
            || c > peak
            || peak > total
            || total > peak.saturating_mul(n)
            || late > n
            || (late != 0) != (peak > 10_000)
            || rows.insert(name, (n, total, peak, late)).is_some()
        {
            return Err(format!(
                "профиль: противоречивые значения или повтор {name}"
            ));
        }
    }
    for name in [
        "wake", "masked", "irq", "lock", "populate", "protect", "remove", "rollback", "reap",
    ] {
        if !rows.contains_key(name) {
            return Err(format!("профиль: нет {name}"));
        }
    }
    let (mut waits, mut sum, mut ranks) = (0u64, 0u64, 0u16);
    for row in events.iter().filter(|e| e.name == "lock-wait") {
        let rank = number(row, "rank")?;
        if rank >= 16 || ranks & (1 << rank) != 0 {
            return Err("профиль: неверный или повторный ранг".into());
        }
        ranks |= 1 << rank;
        waits = waits
            .checked_add(number(row, "waits")?)
            .ok_or("переполнение числа ожиданий")?;
        sum = sum.saturating_add(number(row, "total_ns")?);
    }
    let (count, total, ..) = rows["lock"];
    if (waits, sum) != (count, total) {
        return Err("профиль: счётчики по рангам расходятся с итогом".into());
    }
    if events
        .iter()
        .any(|e| e.name == "init" && e.get("exit").is_some())
    {
        for (aggregate, phases) in [
            (
                "vm-work",
                &["populate", "protect", "remove", "rollback"][..],
            ),
            ("vm-reap", &["reap"][..]),
        ] {
            let summary = one(events, aggregate)?;
            let (mut steps, mut over, mut max) = (0u128, 0u128, 0);
            for phase in phases {
                let (n, _, peak, late) = rows[phase];
                steps += u128::from(n);
                over += u128::from(late);
                max = max.max(peak);
            }
            if steps != u128::from(number(summary, "steps")?)
                || over != u128::from(number(summary, "over_10us")?)
                || max != number(summary, "peak_ns")?
            {
                return Err(format!("профиль: фазы расходятся с итогом {aggregate}"));
            }
        }
    }
    Ok(())
}

fn configuration(events: &[Event]) -> Result<(), String> {
    let args = field(one(events, "cmdline")?, "text")?;
    profile(events, args)?;
    let policy = one(events, "policy")?;
    if field(policy, "name")? != "baseline"
        || field(policy, "queue")? != "eevdf"
        || field(policy, "placement")? != "static"
        || number(policy, "migration")? != 0
    {
        return Err("ожидалась базовая политика EEVDF со статическим размещением".into());
    }
    let clock = number(one(events, "trace-clock")?, "self_sync")?;
    let features = field(one(events, "features")?, "list")?;
    let enabled = features.split_ascii_whitespace().any(|f| f == "ECV")
        && !args
            .split_ascii_whitespace()
            .any(|arg| arg == "aid.ecv=off");
    if clock != u64::from(enabled) {
        return Err("выбор счётчика трассы расходится с функциями ЦП и параметрами запуска".into());
    }
    let trace = one(events, "trace-stats")?;
    number(trace, "records")?;
    number(trace, "dropped")?;
    // Минимальные резервы ADR 123. Отказ общей очереди учитывается
    // отдельно от отказа таймера среза или консоли.
    let timers = one(events, "timer-capacity")?;
    let budgets = number(timers, "budgets")?;
    if number(timers, "general")? < 128
        || budgets < 256
        || number(timers, "budget_peak")? > budgets
        || number(timers, "slice_refused")? != 0
        || number(timers, "console_refused")? != 0
    {
        return Err("нарушен резерв таймеров ЦП".into());
    }
    number(timers, "user_refused")?;
    number(timers, "kernel_refused")?;
    let empty = one(events, "timer-empty")?;
    number(empty, "irqs")?;
    number(empty, "furthest_ticks")?;
    number(empty, "far_arms")?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Guest,
    SavedLog,
}

/// В старых выгрузках платы нет ни общего окна, ни смещений.
/// Наличие хотя бы одного из этих признаков требует полной сверки.
fn window(events: &[Event], times: &BTreeMap<u64, &Event>, source: Source) -> Result<(), String> {
    if source == Source::SavedLog
        && !events.iter().any(|e| {
            e.name == "runtime-window" || (e.name == "runtime" && e.get("offset_ns").is_some())
        })
    {
        return Ok(());
    }
    let window = one(events, "runtime-window")?;
    let span = number(window, "span_ns")?;
    if number(window, "cores")? != times.len() as u64 {
        return Err("runtime-window: число ЦП не совпадает с runtime".into());
    }
    let mut rows = events
        .iter()
        .filter(|e| matches!(e.name.as_str(), "runtime-window" | "runtime" | "latency"));
    if rows.next().is_none_or(|e| e.name != "runtime-window") {
        return Err("runtime-window: заголовок после начала данных".into());
    }
    let mut previous = 0;
    for (&core, row) in times {
        let at = number(row, "offset_ns")?;
        if at < previous || at > span {
            return Err(format!(
                "ЦП {core}: смещение {at} вне границ {previous}…{span} нс"
            ));
        }
        previous = at;
        for name in ["runtime", "latency"] {
            let e = rows.next().ok_or("runtime-window: неполный снимок")?;
            if e.name != name || number(e, "core")? != core {
                return Err(format!("ЦП {core}: нарушен порядок строк {name}"));
            }
        }
    }
    // После штатного выхода init потоков больше нет. В сводке
    // запрошены не обязательно все разделы. POWER завершает работающую
    // систему и такой неподвижности счётчиков не обещает.
    if events
        .iter()
        .any(|e| e.name == "init" && e.get("exit") == Some("0"))
    {
        for rec in events.iter().filter(|e| {
            e.name == "diag" && e.get("section") == Some("cpu") && e.get("state") == Some("online")
        }) {
            let core = number(rec, "n")?;
            let row = times.get(&core).ok_or("diag: нет данных ЦП в runtime")?;
            if number(rec, "switches")? != number(row, "switches")?
                || number(rec, "ipc_fast")? != number(row, "direct")?
            {
                return Err(format!(
                    "ЦП {core}: переключения в diag и runtime расходятся"
                ));
            }
        }
    }
    Ok(())
}

fn check(events: &[Event], source: Source) -> Result<(), String> {
    configuration(events)?;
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
    window(events, &times, source)?;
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
            || (l.get("masked_injected").is_some()
                && (number(l, "masked_injected")? > number(l, "masked")?
                    || number(l, "masked_other_max_ns")? > number(l, "masked_max_ns")?))
        {
            return Err(format!(
                "ЦП {core}: непоследовательные счётчики очереди или задержек"
            ));
        }
    }
    let current = source == Source::Guest
        || events
            .iter()
            .any(|e| e.name == "spi-level" || (e.name == "spi-edge" && e.get("failed").is_some()));
    for name in ["spi-edge", "spi-level"] {
        if !current && !events.iter().any(|e| e.name == name) {
            continue;
        }
        let spi = one(events, name)?;
        let received = number(spi, "received")?;
        if number(spi, "rearmed")? > received || number(spi, "delayed")? > received {
            return Err(format!("{name}: счётчики маски превышают число прерываний"));
        }
        if current && number(spi, "failed")? != 0 {
            return Err(format!("{name}: контроллер не подтвердил завершение SPI"));
        }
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

pub fn sessions(events: &[Event], source: Source) -> Result<Json, String> {
    let mut sessions = Vec::new();
    for boot in events.split_inclusive(|e| e.name == "done") {
        if !boot
            .last()
            .is_some_and(|e| e.name == "done" && e.get("status") == Some("ok"))
        {
            continue;
        }
        check(boot, source)?;
        let mut session = Json::obj();
        for name in [
            "runtime-window",
            "runtime",
            "latency",
            "boot-output",
            "hist",
            "lock-wait",
            "vm-tlbi",
            "policy",
            "timer-capacity",
            "timer-empty",
            "frame-zero",
            "trace-clock",
            "spi-edge",
            "spi-level",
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
@aid:trace-clock self_sync=0
@aid:features list=\"LSE VHE\"
@aid:cmdline text=\"aid.init=test\"
@aid:policy name=baseline queue=eevdf placement=static migration=0
@aid:trace-stats records=123 dropped=2
@aid:smp online=1
@aid:runtime-window cores=1 span_ns=400
@aid:runtime core=2 status=ok elapsed_ns=1000 user_ns=123 kernel_ns=34 irq_ns=41 poll_ns=2 wfi_ns=800 busy_permille=200 switches=9 direct=7 offset_ns=350
@aid:latency core=2 runnable=0 runnable_peak=3 runnable_milli=2345 wake_max_ns=1 wake_ns=2 masked_over_10us=3 masked=4
@aid:timer-capacity general=128 budget_peak=8 budgets=256 user_refused=1 kernel_refused=0 slice_refused=0 console_refused=0
@aid:timer-empty irqs=0 furthest_ticks=0 far_arms=2
@aid:spi-edge received=5 rearmed=4 delayed=1 failed=0
@aid:spi-level received=128 rearmed=128 delayed=0 failed=0
@aid:ipc fast=7
@aid:sched switches=9
@aid:init exit=0
@aid:done status=ok\n";

    fn parse(s: &str) -> Result<Json, String> {
        sessions(
            &s.lines().flat_map(Event::parse_all).collect::<Vec<_>>(),
            Source::Guest,
        )
    }

    #[test]
    fn separate_spi_totals_are_required_for_a_current_boot() {
        let edge = "@aid:spi-edge received=5 rearmed=4 delayed=1 failed=0\n";
        let level = "@aid:spi-level received=128 rearmed=128 delayed=0 failed=0\n";
        for bad in [
            GOOD.replace(edge, ""),
            GOOD.replace(level, ""),
            GOOD.replace(level, &level.repeat(2)),
            GOOD.replace("rearmed=128", "rearmed=129"),
            GOOD.replace("delayed=0", "delayed=129"),
            GOOD.replace("failed=0", "failed=1"),
            GOOD.replace("failed=0", ""),
        ] {
            assert!(parse(&bad).is_err());
        }
        let prior = GOOD.replace(level, "").replace(" failed=0", "");
        let events = prior.lines().flat_map(Event::parse_all).collect::<Vec<_>>();
        assert!(sessions(&events, Source::SavedLog).is_ok());
        assert!(sessions(&events, Source::Guest).is_err());
    }

    #[test]
    fn only_a_saved_log_can_predate_the_sampling_window() {
        let head = "@aid:runtime-window cores=1 span_ns=400\n";
        let offset = " offset_ns=350";
        let legacy = GOOD.replace(head, "").replace(offset, "");
        let saved = |s: &str| {
            sessions(
                &s.lines().flat_map(Event::parse_all).collect::<Vec<_>>(),
                Source::SavedLog,
            )
        };
        assert!(saved(&legacy).is_ok());
        assert!(parse(&legacy).is_err());
        assert!(saved(GOOD).is_ok());
        for bad in [
            GOOD.replace(head, ""),
            GOOD.replace(offset, ""),
            GOOD.replace(head, &head.repeat(2)),
            GOOD.replace("cores=1", "cores=2"),
            GOOD.replace("span_ns=400", "span_ns=349"),
            GOOD.replace("offset_ns=350", "offset_ns=351 offset_ns=350"),
            GOOD.replace(head, "")
                .replace("@aid:latency", &format!("{head}@aid:latency")),
        ] {
            assert!(parse(&bad).is_err());
            assert!(saved(&bad).is_err());
        }
    }

    #[test]
    fn samples_are_ordered_per_boot_even_with_offline_cpus() {
        let pair = GOOD
            .lines()
            .filter(|line| line.starts_with("@aid:runtime ") || line.starts_with("@aid:latency "))
            .collect::<Vec<_>>()
            .join("\n");
        let first = pair.replace("core=2", "core=0");
        let two = GOOD
            .replace("online=1", "online=2")
            .replace("cores=1", "cores=2")
            .replace("sched switches=9", "sched switches=18")
            .replace("fast=7", "fast=14");
        let sequence = |a: &str, b: &str| two.replace(&pair, &format!("{a}\n{b}"));
        let same_tick = sequence(&first, &pair);
        assert!(parse(&same_tick).is_ok());
        let late = pair.replace("offset_ns=350", "offset_ns=400");
        assert!(parse(&format!("{}{GOOD}", sequence(&first, &late))).is_ok());
        assert!(parse(&sequence(&pair, &first)).is_err());
        let early = pair.replace("offset_ns=350", "offset_ns=349");
        assert!(parse(&sequence(&first, &early)).is_err());
        let mispaired = same_tick
            .replace("latency core=0", "latency core=1")
            .replace("latency core=2", "latency core=0")
            .replace("latency core=1", "latency core=2");
        assert!(parse(&mispaired).is_err());
    }

    #[test]
    fn exit_summary_matches_both_switch_counts_on_each_online_cpu() {
        let line = "@aid:diag section=cpu n=2 state=online switches=9 ipc_fast=7";
        let text = GOOD.replace("@aid:done", &format!("{line}\n@aid:done"));
        assert!(parse(&text).is_ok());
        for bad in [
            "n=0 state=online switches=9 ipc_fast=7",
            "n=2 state=online switches=10 ipc_fast=7",
            "n=2 state=online switches=9 ipc_fast=8",
            "n=2 state=online switches=9",
        ] {
            let changed = text.replace(line, &format!("@aid:diag section=cpu {bad}"));
            assert!(parse(&changed).is_err());
        }
        assert!(parse(&text.replace(line, "@aid:diag section=cpu n=1 state=late")).is_ok());
    }

    #[test]
    fn mutate_runtime_window() {
        // Модель: предел и тройки (ЦП в runtime, смещение, ЦП в latency).
        let seeds = [
            vec![1, 0, 0, 0, 1, 1, 1],
            vec![255, 0, 0, 0, 4, 99, 4, 127, 255, 127],
            vec![0, 1, 0, 1, 3, 0, 3],
        ];
        aid_mutfuzz::run("runtime-window", &seeds, 2000, aid_mutfuzz::as_is, |data| {
            let Some((&span, rows)) = data.split_first() else {
                return;
            };
            let (rows, _) = rows.as_chunks::<3>();
            let rows = &rows[..rows.len().min(16)];
            let mut input = format!("@aid:runtime-window cores={} span_ns={span}\n", rows.len());
            let mut expected = true;
            let mut previous = None;
            for &[cpu, at, other] in rows {
                expected &= usize::from(cpu) < aid_hwgraph::topology::MAX_CORES
                    && at <= span
                    && cpu == other;
                if let Some((id, offset)) = previous {
                    expected &= cpu > id && at >= offset;
                }
                previous = Some((cpu, at));
                input.push_str(&format!(
                    "@aid:runtime core={cpu} offset_ns={at}\n@aid:latency core={other}\n"
                ));
            }
            let events = input.lines().flat_map(Event::parse_all).collect::<Vec<_>>();
            let actual = by_core(&events, "runtime")
                .and_then(|times| window(&events, &times, Source::Guest));
            assert_eq!(actual.is_ok(), expected, "{input}");
        });
    }

    const EXIT: &str = "\
@aid:devices count=34
@aid:its base=0x8080000
@aid:selftest name=irq result=ok its=held
@aid:init start elf_bytes=1
@aid:caps revokers=0
@aid:sched live_threads=0
@aid:proc live=0 leaked_pages=0
@aid:vm memobjs=0 wired=1
@aid:pools live=1 root_used=0 objs=0 user_leaked=0
@aid:ipc leased=0 payload_pages=0
@aid:objs channels=0 timers=0 rings=0 sleeps=0 polls=0 dma_domains=0 dma_held=0 ports=0 its_held=1
@aid:devices claimed=0 irqs=31
@aid:init exit=0
@aid:done status=ok\n";

    fn lifetime_report(text: &str) -> Report {
        let mut r = Report::new("run");
        let events: Vec<_> = text.lines().flat_map(Event::parse_all).collect();
        lifetimes(&events, &mut r);
        r
    }

    #[test]
    fn each_final_counter_is_required_once_per_boot() {
        assert!(!lifetime_report(EXIT).has_errors());
        let power = "@aid:init start\n@aid:power op=reboot pid=3\n@aid:done status=ok\n";
        assert!(!lifetime_report(&format!("{power}{EXIT}")).has_errors());
        for line in EXIT.lines().filter(|s| {
            s.starts_with("@aid:devices claimed=")
                || ["caps", "sched", "proc", "vm", "pools", "ipc", "objs"]
                    .iter()
                    .any(|k| s.starts_with(&format!("@aid:{k} ")))
        }) {
            let missing = EXIT.replace(line, "@aid:user name=init text=\"@objs channels=0\"");
            let duplicate = EXIT.replace(line, &format!("{line}\n{line}"));
            for bad in [missing, duplicate] {
                let r = lifetime_report(&format!("{EXIT}{bad}"));
                assert_eq!(r.findings.len(), 1, "{line}");
                assert_eq!(r.findings[0].code, "AID-RUN-0017");
                assert!(r.findings[0].message.starts_with("загрузка 2:"));
            }
            for token in line.split_whitespace().skip(1).filter(|s| *s != "irqs=31") {
                let (key, _) = token.split_once('=').unwrap();
                for bad in [
                    "missing=0".to_string(),
                    format!("{key}=2"),
                    format!("{token} {token}"),
                ] {
                    let changed = EXIT.replace(line, &line.replace(token, &bad));
                    assert!(lifetime_report(&changed).has_errors(), "{line} {bad}");
                }
            }
        }
        assert!(lifetime_report(&EXIT.replace("exit=0", "exit=0 exit=0")).has_errors());
        assert!(lifetime_report(&EXIT.replace("exit=0", "exit=0\n@aid:init exit=0")).has_errors());
    }

    #[test]
    fn held_vector_requires_the_its_fault_test_in_this_boot() {
        let free = EXIT.replace("its_held=1", "its_held=0");
        let irq = "@aid:selftest name=irq result=ok its=held";
        for mode in ["its=release", "its=absent"] {
            assert!(!lifetime_report(&free.replace("its=held", mode)).has_errors());
            assert!(lifetime_report(&EXIT.replace("its=held", mode)).has_errors());
        }
        assert!(!lifetime_report(&free.replace(irq, "")).has_errors());
        for bad in [
            free,
            EXIT.replace("its_held=1", "its_held=2"),
            EXIT.replace("its=held", "its=held its=release"),
            EXIT.replace("result=ok", "result=fail"),
            EXIT.replace("@aid:its ", "@aid:other "),
            EXIT.replace(irq, ""),
            EXIT.replace(irq, &format!("{irq}\n{irq}")),
        ] {
            let r = lifetime_report(&format!("{bad}{EXIT}"));
            assert!(r.has_errors(), "{bad}");
            assert!(r.findings[0].message.starts_with("загрузка 1:"));
        }
    }

    #[test]
    fn self_synchronizing_counter_requires_ecv_and_allows_an_explicit_disable() {
        let text = GOOD
            .replace("self_sync=0", "self_sync=1")
            .replace("LSE VHE", "LSE ECV VHE");
        assert!(parse(&text).is_ok());
        for no in [
            text.replace(" ECV ", " ECV2 "),
            text.replace("aid.init=test", "aid.init=test aid.ecv=off"),
        ] {
            assert!(parse(&no).is_err());
            assert!(parse(&no.replace("self_sync=1", "self_sync=0")).is_ok());
        }
        assert!(parse(&text.replace("self_sync=1", "self_sync=0")).is_err());
        assert!(parse(&text.replace("self_sync=1", "self_sync=1 self_sync=1")).is_err());
    }

    #[test]
    fn boot_requires_the_reported_policy_clocks_and_requested_profile() {
        assert!(parse(GOOD).is_ok());
        for event in [
            "cmdline",
            "policy",
            "trace-clock",
            "trace-stats",
            "timer-empty",
        ] {
            let partial = GOOD.replace(&format!("@aid:{event} "), "@aid:other ");
            assert!(parse(&partial).is_err(), "{event}");
        }
        for (old, new) in [
            ("name=baseline", "name=other"),
            ("queue=eevdf", "queue=other queue=eevdf"),
            ("placement=static", "placement=dynamic"),
            ("migration=0", "migration=0 migration=1"),
            ("general=128", "general=127"),
            ("budgets=256", "budgets=255"),
            ("budget_peak=8", "budget_peak=257"),
            ("user_refused=1", "user_refused=?"),
            ("kernel_refused=0", "kernel_refused=0 kernel_refused=0"),
            ("far_arms=2", "other=2"),
            ("dropped=2", "dropped=?"),
            ("aid.init=test", "aid.profile=1"),
            ("aid.init=test", "aid.profile=0 aid.profile"),
        ] {
            assert!(parse(&GOOD.replace(old, new)).is_err(), "{new}");
        }
        assert!(parse(&GOOD.replace("aid.init=test", "aid.profile aid.profile=0")).is_ok());
        assert!(parse(&GOOD.replace("aid.init=test", r"aid.test\u{9}aid.profile=1")).is_err());
        assert!(parse(&GOOD.replace("aid.init=test", r"aid.test\\u{9}aid.profile=1")).is_ok());
    }

    #[test]
    fn spawn_must_precede_exit_even_for_very_short_processes() {
        let parse = |s: &str| Event::parse(s).unwrap();
        let begin = parse("@aid:proc-spawn pid=2 name=wasm caps=4 pages=224 thread=122");
        let end = parse("@aid:proc-exit pid=2 code=125 closed=3 leaked_pages=0");
        let next = parse("@aid:proc-spawn pid=2 name=wasm caps=4 pages=224 thread=123");
        let init = parse("@aid:init exit=0");
        let new = parse("@aid:proc-create pid=2 name=unused");
        let log = [
            new.clone(),
            new,
            begin.clone(),
            end.clone(),
            next.clone(),
            end.clone(),
            init.clone(),
        ];
        assert!(processes(&log).is_ok());
        assert!(processes(&[end.clone(), begin.clone(), next.clone()]).is_err());
        assert!(processes(&[begin.clone(), next]).is_err());
        assert!(processes(&[begin.clone(), init]).is_err());
        assert!(processes(&[begin.clone(), end.clone(), end]).is_err());
        let leak = parse("@aid:proc-exit pid=2 code=125 leaked_pages=1");
        assert!(processes(&[begin.clone(), leak]).is_err());
        assert!(processes(&[begin.clone(), parse("@aid:done status=ok"), begin]).is_ok());
    }

    #[test]
    fn phase_totals_and_lock_ranks_must_agree() {
        let mut text = String::from(
            "\
@aid:boot-output init_ns=80 measured_ns=30 uart_ns=10 screen_ns=12 log_ns=5
@aid:lock-wait rank=1 waits=1 total_ns=9
@aid:vm-work steps=4 peak_ns=9 over_10us=0
@aid:vm-reap steps=1 peak_ns=9 over_10us=0\n",
        );
        for name in [
            "wake", "masked", "irq", "lock", "populate", "protect", "remove", "rollback", "reap",
        ] {
            text.push_str(&format!("@aid:hist name={name} samples=1 total_ns=9 max_ns=9 over_10us=0 p50_le_ns=9 p95_le_ns=9 p99_le_ns=9\n"));
        }
        text.push_str(&GOOD.replace("aid.init=test", "aid.profile=1"));
        assert!(parse(&text).is_ok());
        assert!(parse(&text.replace("aid.profile=1", "aid.profile=0")).is_err());
        assert!(parse(&text.replace("aid.profile=1", "aid.profile=0 aid.profile")).is_ok());
        for (old, new) in [
            ("uart_ns=10", "uart_ns=20"),
            ("rank=1", "rank=16"),
            ("waits=1", "waits=0"),
            ("steps=4", "steps=3"),
            ("peak_ns=9", "peak_ns=8"),
            ("name=wake", "name=irq"),
            ("p95_le_ns=9", "p95_le_ns=11"),
            ("samples=1", "samples=0"),
        ] {
            assert!(parse(&text.replace(old, new)).is_err(), "{old}");
        }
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
            ("rearmed=4", "rearmed=6"),
            ("delayed=1", "delayed=6"),
            ("received=5", "received=5 received=5"),
        ] {
            assert!(
                parse(&format!("{}{}", GOOD, GOOD.replace(old, new))).is_err(),
                "{old}"
            );
        }
    }
}
