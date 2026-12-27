// SPDX-License-Identifier: Apache-2.0
//! Проверка запрошенных и фактических параметров прогона `user/fuzz`.
#![forbid(unsafe_code)]

use std::ffi::OsString;

use crate::runtime::{field, number};
use crate::{json::Json, qemu::Event, report::Report};

const SEED: &str = "AID_FUZZ_SEED";
const BUDGET: &str = "AID_FUZZ_BUDGET_MS";
const ITERS: &str = "AID_FUZZ_ITERS";
const THREADS: &str = "AID_FUZZ_THREADS";
// WORKERS_MAX и EXIT_PROBES в user/fuzz. Главный поток не входит в workers.
const WORKERS: u64 = 4;
const PROBES: u64 = 400;
const MAX_MS: u64 = u64::MAX / 1_000_000;

pub struct Request {
    seed: Option<u64>,
    budget_ms: Option<u64>,
    iters: Option<u64>,
    workers: Option<u64>,
}

fn decimal(name: &str, raw: &str, min: u64, max: u64) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|n| raw.bytes().all(|b| b.is_ascii_digit()) && (min..=max).contains(n))
        .ok_or_else(|| format!("{name}: ожидается десятичное число от {min} до {max}"))
}

impl Request {
    pub fn parse(
        seed: Option<String>,
        seconds: Option<String>,
        iters: Option<String>,
        threads: Option<String>,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, String> {
        let value = |option, raw: Option<String>, var, min, max| {
            if let Some(s) = raw {
                return decimal(option, &s, min, max).map(Some);
            }
            env(var)
                .map(|s| decimal(var, s.to_str().ok_or("неверная кодировка числа")?, min, max))
                .transpose()
        };
        Ok(Self {
            seed: value("--seed", seed, SEED, 0, u64::MAX)?,
            budget_ms: match seconds {
                Some(s) => Some(decimal("--time", &s, 1, MAX_MS / 1000)? * 1000),
                None => value("--time", None, BUDGET, 1, MAX_MS)?,
            },
            iters: value("--iters", iters, ITERS, 1, u64::MAX)?,
            workers: value("--threads", threads, THREADS, 0, WORKERS)?,
        })
    }

    pub fn settings(&self) -> [(&'static str, Option<u64>); 4] {
        [
            (SEED, self.seed),
            (BUDGET, self.budget_ms),
            (ITERS, self.iters),
            (THREADS, self.workers),
        ]
    }

    pub fn seconds(&self) -> u64 {
        self.budget_ms.unwrap_or(2000).div_ceil(1000)
    }

    /// Метрики берём из сообщений фаззера. Завершение init и состояние
    /// ресурсов подтверждаются отдельно, по событиям ядра в `run`.
    fn summary(&self, log: &[Json]) -> Result<String, String> {
        let mut rows = Vec::new();
        let mut exited = false;
        for line in log {
            let Json::Str(line) = line else { continue };
            let mut events = Event::parse_all(line).into_iter();
            let Some(e) = events.next() else { continue };
            if e.name == "init" && e.get("exit") == Some("0") {
                exited = true;
            }
            if e.name == "user" && e.get("name") == Some("fuzz") {
                rows.extend(
                    events.filter(|e| {
                        matches!(e.name.as_str(), "@fuzz" | "@fuzz-start" | "@fuzz-race")
                    }),
                );
            }
        }
        let [start, done, rest @ ..] = rows.as_slice() else {
            return Err("нужны начало и итог фаззера".into());
        };
        if start.name != "@fuzz-start" || done.name != "@fuzz" {
            return Err("нарушен порядок начала и итога фаззера".into());
        }
        let seed = number(start, "seed")?;
        let workers = number(start, "workers")?;
        let budget = number(start, "budget_ms")?;
        let iters = number(start, "iters")?;
        // Младший бит зерна ставит сам гость до печати обеих строк.
        if seed & 1 == 0
            || self.seed.is_some_and(|s| s | 1 != seed)
            || number(done, "seed")? != seed
        {
            return Err("зерно не совпало с запросом или итогом".into());
        }
        if !(1..=MAX_MS).contains(&budget) || self.budget_ms.is_some_and(|n| n != budget) {
            return Err(format!("неверный бюджет: {budget} мс"));
        }
        if iters == 0 || self.iters.is_some_and(|n| n != iters) {
            return Err(format!("неверный предел итераций: {iters}"));
        }
        if workers > WORKERS
            || self.workers.is_some_and(|n| n != workers)
            || number(done, "threads")? != workers
        {
            return Err("число рабочих потоков не совпало с запросом или итогом".into());
        }
        let calls = number(done, "calls")?;
        if calls == 0 || field(done, "self")? != "1" {
            return Err("нет вызовов или права на собственный процесс".into());
        }
        if workers == 0 {
            let [race] = rest else {
                return Err("ожидался один итог зонда кода выхода (F11)".into());
            };
            if race.name != "@fuzz-race"
                || field(race, "kind")? != "exit-code"
                || number(race, "probes")? != PROBES
                || number(race, "mismatches")? != 0
            {
                return Err("не подтверждена проверка кода выхода потока (F11)".into());
            }
        } else if !rest.is_empty() {
            return Err("лишняя запись после итога многопоточного прогона".into());
        }
        if field(done, "odd")? != "0" || field(done, "bug")? != "0" || !exited {
            return Err(format!(
                "зерно {seed}: проверить odd, bug и код выхода init"
            ));
        }
        Ok(format!(
            "зерно {seed}, вызовов {calls}, рабочих потоков {workers}, бюджет {budget} мс"
        ))
    }

    pub fn check(&self, r: &mut Report) {
        let mut problems: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.code == "AID-RUN-0017")
            .map(|f| f.message.clone())
            .collect();
        let summary = match r.data.get("log") {
            Some(Json::Arr(lines)) => self.summary(lines),
            _ => Err("нет журнала".into()),
        };
        match summary {
            Ok(text) if problems.is_empty() => {
                r.ok(
                    "фаззер",
                    format!("{text}: нарушений нет, счётчики объектов чистые"),
                );
                return;
            }
            Ok(_) => {}
            Err(reason) => problems.push(reason),
        }
        r.error("AID-TST-0008", "не подтверждён результат фаззера")
            .details = problems;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(args: [&str; 4]) -> Result<Request, String> {
        let [seed, seconds, iters, threads] = args.map(|s| Some(s.to_string()));
        Request::parse(seed, seconds, iters, threads, |_| None)
    }

    #[test]
    fn bounds_match_guest_units_and_worker_slots() {
        assert!(request(["0", "1", "1", "0"]).is_ok());
        let max = u64::MAX.to_string();
        let secs = (MAX_MS / 1000).to_string();
        assert!(request([&max, &secs, &max, "4"]).is_ok());
        for bad in [
            ["18446744073709551616", "1", "1", "1"],
            ["+2", "1", "1", "1"],
            ["", "1", "1", "1"],
            ["1", "0", "1", "1"],
            ["1", "18446744074", "1", "1"],
            ["1", "1", "0", "1"],
            ["1", "1", "1", "5"],
            ["1", "1", "1", "-1"],
        ] {
            assert!(request(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn inherited_settings_are_checked_and_options_override_them() {
        let env = |key: &str| match key {
            THREADS => Some(OsString::from("12")),
            BUDGET => Some(OsString::from("1501")),
            _ => None,
        };
        assert!(Request::parse(None, None, None, None, env).is_err());
        let r = Request::parse(None, None, None, Some("2".into()), env).unwrap();
        assert_eq!(r.seconds(), 2);
        assert_eq!(r.budget_ms, Some(1501));
        assert_eq!(r.workers, Some(2));
    }

    const LOG: &str = "\
@aid:user name=fuzz text=\"@fuzz-start seed=93 iters=100 budget_ms=3000 workers=2\"
@aid:user name=fuzz text=\"@fuzz seed=93 calls=305 self=1 threads=2 odd=0 bug=0\"
@aid:init exit=0";

    fn log(s: &str) -> Vec<Json> {
        s.lines().map(Json::from).collect()
    }

    #[test]
    fn actual_run_must_match_request_and_start_record() {
        let r = request(["92", "3", "100", "2"]).unwrap();
        assert!(r.summary(&log(LOG)).is_ok());
        for (from, to) in [
            ("seed=93", "seed=95"),
            ("seed=93 calls", "seed=97 calls"),
            ("iters=100", "iters=200"),
            ("budget_ms=3000", "budget_ms=2999"),
            ("workers=2", "workers=1"),
            ("threads=2", "threads=1"),
            ("calls=305", "calls=0"),
            ("calls=305", "calls=305 calls=305"),
            ("calls=305", "calls=?"),
            ("calls=305", ""),
            ("self=1", "self=0"),
            ("odd=0", "odd=1"),
            ("bug=0", "bug=1"),
            ("name=fuzz", "name=other"),
            ("@aid:init exit=0", ""),
        ] {
            assert!(r.summary(&log(&LOG.replace(from, to))).is_err(), "{from}");
        }
        assert!(r.summary(&log(&format!("{LOG}\n{LOG}"))).is_err());
        let mut report = Report::new("run");
        report.data.set("log", log(LOG));
        report.error("AID-RUN-0017", "objs.ports=1");
        r.check(&mut report);
        assert_eq!(report.findings[1].code, "AID-TST-0008");
        assert_eq!(report.findings[1].details, ["objs.ports=1"]);
    }

    #[test]
    fn solo_run_includes_the_exit_code_probe() {
        let r = request(["93", "3", "100", "0"]).unwrap();
        let solo = LOG
            .replace("workers=2", "workers=0")
            .replace("threads=2", "threads=0");
        let race = "@aid:user name=fuzz text=\"@fuzz-race kind=exit-code probes=400 mismatches=0\"";
        let good = solo.replace("@aid:init", &format!("{race}\n@aid:init"));
        assert!(r.summary(&log(&good)).is_ok());
        assert!(r.summary(&log(&solo)).is_err());
        assert!(r.summary(&log(&good.replace("400", "399"))).is_err());
        assert!(
            r.summary(&log(&good.replace("mismatches=0", "mismatches=1")))
                .is_err()
        );
    }
}
