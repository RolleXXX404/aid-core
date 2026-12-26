// SPDX-License-Identifier: Apache-2.0
//! Проверка перекрытия процессов по журналу ядра и дополнительных
//! измерений EL0 по сообщениям соответствующей программы.
#![forbid(unsafe_code)]

use crate::qemu::Event;

type Check<T = ()> = Result<T, &'static str>;

struct Life<'a> {
    pid: &'a str,
    start: usize,
    end: usize,
    code: &'a str,
}

/// Слот процесса может немедленно перейти следующей программе.
fn instances<'a>(events: &'a [Event], name: &str, caps: &str) -> Check<Vec<Life<'a>>> {
    let mut runs = Vec::new();
    for (start, spawn) in events.iter().enumerate() {
        if spawn.name != "proc-spawn" || spawn.get("name") != Some(name) {
            continue;
        }
        if spawn.get("caps") != Some(caps) {
            return Err("неожиданный набор полномочий программы нагрузки");
        }
        let pid = spawn.get("pid").ok_or("нет pid при запуске")?;
        let (end, exit) = events
            .iter()
            .enumerate()
            .skip(start + 1)
            .find(|(_, e)| {
                matches!(e.name.as_str(), "proc-exit" | "proc-spawn" | "proc-create")
                    && e.get("pid") == Some(pid)
            })
            .ok_or("программа нагрузки не завершилась")?;
        if exit.name != "proc-exit" || exit.get("leaked_pages") != Some("0") {
            return Err("повторное занятие слота без выхода или утечка страниц");
        }
        runs.push(Life {
            pid,
            start,
            end,
            code: exit.get("code").ok_or("нет кода выхода")?,
        });
    }
    Ok(runs)
}

fn message(events: &[Event], program: &str, label: &str) -> Check<usize> {
    let mut matches = events.iter().enumerate().filter(|(_, e)| {
        e.name == "user"
            && e.get("name") == Some(program)
            && e.get("text").is_some_and(|s| s.starts_with(label))
    });
    matches
        .next()
        .filter(|_| matches.next().is_none())
        .map(|(i, _)| i)
        .ok_or("нет единственного результата программы нагрузки")
}

fn integer(e: &Event, field: &str) -> Check<u64> {
    let mut values = e.fields.iter().filter(|(k, _)| k == field);
    values
        .next()
        .and_then(|(_, v)| v.parse().ok())
        .filter(|_| values.next().is_none())
        .ok_or("некорректное поле измерения нагрузки")
}

fn mixed(events: &[Event]) -> Check {
    let runs = instances(events, "load", "4")?;
    let [mem, cpu] = runs.as_slice() else {
        return Err("ожидались две нагрузки load");
    };
    if mem.code != "0" || cpu.code != "0" || cpu.start >= mem.end {
        return Err("нагрузки завершились с ошибкой или выполнялись последовательно");
    }
    let interval = |run: &Life<'_>, prefix, min| {
        let index = message(events, "load", prefix)?;
        let e = events
            .get(index + 1)
            .filter(|e| e.name == "@load")
            .ok_or("нет замера load")?;
        let start = integer(e, "start_ns")?;
        let duration = integer(e, "elapsed_ns")?;
        let peak = integer(e, "peak_ns")?;
        if index <= run.start
            || index >= run.end
            || duration < min
            || integer(e, "rounds")? == 0
            || peak == 0
            || peak > duration
        {
            return Err("нет работы внутри интервала load");
        }
        Ok((
            start,
            start
                .checked_add(duration)
                .ok_or("переполнение времени load")?,
        ))
    };
    let (a, b) = interval(mem, "@load mode=memory ", 5_000_000_000)?;
    let (c, d) = interval(cpu, "@load mode=cpu ", 250_000_000)?;
    if a.max(c) >= b.min(d) {
        return Err("интервалы работы ЦП и памяти не пересекаются");
    }
    Ok(())
}

fn disk(events: &[Event]) -> Check {
    // Вне проверки раздела есть и другие запуски fscheck (RAM-ФС).
    let marker = message(events, "init", "@file-synced writes=16 bytes=8192 ")?;
    let mount = message(events, "init", "@file-remount clients=2 verified=8192 ")?;
    let verified = message(events, "init", "@media format=")?;
    let layer = |name| -> Check<Life<'_>> {
        instances(events, name, "3")?
            .into_iter()
            .find(|r| r.start < marker && marker < r.end && r.code == "0")
            .ok_or("при записи не подтверждён весь путь fs → block → vblk")
    };
    let driver = layer("vblk")?;
    let block = layer("block")?;
    let server = layer("fs")?;
    // Drop канала будит vblk ещё до публикации proc-exit сервиса
    // block. На разных ЦП первыми могут завершиться оба. До отчёта
    // о снятии второго тома оба обязаны оставаться живыми.
    if !(driver.start < block.start
        && block.start < server.start
        && server.end < mount
        && verified < block.end.min(driver.end))
        || !instances(events, "fs", "3")?.iter().any(|r| {
            server.end < r.start
                && r.start < mount
                && mount < r.end
                && r.end < verified
                && r.code == "0"
        })
    {
        return Err("нет перезапуска файлового сервиса на том же разделе");
    }
    let clients = instances(&events[server.start..server.end], "fscheck", "3")?;
    let [left, right] = clients.as_slice() else {
        return Err("ожидались два клиента раздела");
    };
    let killed = events[marker + 1..server.end]
        .iter()
        .position(|e| {
            e.name == "proc-terminate"
                && e.get("pid") == Some(left.pid)
                && e.get("by") == Some("0")
                && e.get("code") == Some("137")
        })
        .ok_or("нет снятия первого клиента после SYNC")?
        + marker
        + 1;
    if !(server.start + right.start < marker
        && killed < server.start + left.end
        && left.end < right.end
        && left.code == "137"
        && right.code == "0")
    {
        return Err("не подтверждены совместная запись, отмена и нормальный выход");
    }
    Ok(())
}

fn rng(events: &[Event]) -> Check {
    let done = message(events, "init", "@rng-burst reads=64 bytes=64 ")?;
    let runs = instances(events, "vrng", "3")?;
    let current = runs
        .iter()
        .find(|r| r.start < done && done < r.end && r.code == "0")
        .ok_or("нет штатного завершения драйвера серии")?;
    message(
        &events[current.start..done],
        "vrng",
        "@driver-irq ring=1 ack=1",
    )?;
    let e = events
        .get(done + 1)
        .filter(|e| e.name == "@rng-burst")
        .ok_or("нет замера серии")?;
    let (median, tail, max) = (
        integer(e, "p50_ns")?,
        integer(e, "p95_ns")?,
        integer(e, "max_ns")?,
    );
    if median == 0 || median > tail || tail > max {
        return Err("непоследовательные задержки virtio-rng");
    }
    Ok(())
}

pub(super) fn check(name: &str, events: &[Event]) -> Check {
    match name {
        "service-mixed" | "kvm-mixed" => mixed(events),
        "fat32-write" | "exfat-write" => disk(events),
        "rng-burst" => rng(events),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Vec<Event> {
        text.lines().flat_map(Event::parse_all).collect()
    }

    #[test]
    fn workloads_require_time_overlap_and_kernel_exits() {
        let log = "\
@aid:proc-spawn name=load caps=4 pid=1
@aid:proc-spawn name=load caps=4 pid=2
@aid:user name=load text=\"@load mode=cpu start_ns=20 elapsed_ns=250000000 rounds=1 peak_ns=250000000\"
@aid:proc-exit pid=2 code=0 leaked_pages=0
@aid:user name=load text=\"@load mode=memory start_ns=10 elapsed_ns=5000000000 rounds=50 peak_ns=2\"
@aid:proc-exit pid=1 code=0 leaked_pages=0";
        assert_eq!(mixed(&parse(log)), Ok(()));
        for (old, new) in [
            ("start_ns=20", "start_ns=5000000010"),
            ("start_ns=20", "start_ns=18446744073709551615"),
            ("rounds=1", "rounds=0"),
            ("caps=4", "caps=5"),
            ("leaked_pages=0", "leaked_pages=1"),
            ("name=load text", "name=hog text"),
            ("pid=2", "pid=1"),
            ("code=0", "code=1"),
        ] {
            assert!(mixed(&parse(&log.replace(old, new))).is_err(), "{old}");
        }
    }

    #[test]
    fn irq_must_belong_to_the_same_driver_instance() {
        let log = "\
@aid:proc-spawn name=vrng pid=1 caps=3
@aid:user name=vrng text=\"@driver-irq ring=1 ack=1\"
@aid:user name=init text=\"@rng-burst reads=64 bytes=64 p50_ns=7 p95_ns=9 max_ns=10\"
@aid:proc-exit pid=1 code=0 leaked_pages=0";
        assert_eq!(rng(&parse(log)), Ok(()));
        for (old, new) in [
            ("p95_ns=9", "p95_ns=90"),
            ("name=vrng text", "name=vblk text"),
            ("ack=1", "ack=0"),
            (
                "@aid:user name=init",
                "@aid:proc-exit pid=1 code=0 leaked_pages=0\n@aid:proc-spawn name=vrng pid=1 caps=3\n@aid:user name=init",
            ),
        ] {
            assert!(rng(&parse(&log.replace(old, new))).is_err(), "{old}");
        }
    }

    #[test]
    fn remount_requires_both_clients_and_real_teardown() {
        let log = "\
@aid:proc-spawn name=vblk pid=1 caps=3
@aid:proc-spawn name=block pid=2 caps=3
@aid:proc-spawn name=fs pid=3 caps=3
@aid:proc-spawn name=fscheck pid=4 caps=3
@aid:proc-spawn name=fscheck pid=5 caps=3
@aid:user name=init text=\"@file-synced writes=16 bytes=8192 elapsed_ns=54\"
@aid:proc-terminate pid=4 by=0 code=137
@aid:proc-exit pid=4 code=137 leaked_pages=0
@aid:proc-exit pid=5 code=0 leaked_pages=0
@aid:proc-exit pid=3 code=0 leaked_pages=0
@aid:proc-spawn name=fs pid=3 caps=3
@aid:user name=init text=\"@file-remount clients=2 verified=8192 elapsed_ns=23\"
@aid:proc-exit pid=3 code=0 leaked_pages=0
@aid:user name=init text=\"@media format=exfat bytes=4613 remount=1\"
@aid:proc-exit pid=2 code=0 leaked_pages=0
@aid:proc-exit pid=1 code=0 leaked_pages=0";
        assert_eq!(disk(&parse(log)), Ok(()));
        let mut both = parse(log);
        let last = both.len() - 1;
        both.swap(last, last - 1);
        assert_eq!(disk(&both), Ok(()));
        both.swap(last - 1, last - 3);
        assert!(disk(&both).is_err());
        for (i, _) in log.lines().enumerate() {
            let incomplete = log
                .lines()
                .enumerate()
                .filter_map(|(j, s)| (i != j).then_some(s))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(disk(&parse(&incomplete)).is_err(), "{i}");
        }
        for (old, new) in [
            ("by=0", "by=1"),
            ("verified=8192", "verified=4096"),
            ("pid=5 code=0", "pid=5 code=137"),
            ("pid=4 code=137", "pid=4 code=0"),
        ] {
            assert!(disk(&parse(&log.replace(old, new))).is_err(), "{old}");
        }
    }
}
