// SPDX-License-Identifier: Apache-2.0
//! `aidctl trace <журнал…> [--out файл]` — записи трассировки ядра из журнала (`@aid:trace`:
//! хвост самописца при панике, ADR 053) в формат трассы Chrome — его открывает Perfetto UI
//! (ui.perfetto.dev) и `chrome://tracing`. Дорожка — ЦП-ядро; события — мгновенные отметки с
//! полями, переключения потоков (`sched.switch`) — ещё и отрезки «поток N» до следующего
//! переключения. Вход — любой текст со строками ядра: отчёт aidctl (`last-report.json`),
//! `\AID\LOG.TXT`, журнал из QR (`LOG-QR.TXT`), вывод порта.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::json::Json;
use crate::qemu::Event;
use crate::report::Report;

/// Запись трассировки из строки журнала.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rec {
    pub core: u32,
    pub seq: u64,
    pub t_ns: u64,
    pub ev: String,
    /// Поля события (без `core`, `seq`, `t_ns`, `ev`) — как в строке.
    pub fields: Vec<(String, String)>,
}

/// Записи из текста: строка `@aid:trace …` где угодно в строке (в отчёте JSON она внутри
/// строки в кавычках — обрезается по кавычке). Повторы (одна запись в нескольких входах) —
/// один раз; порядок — по ЦП-ядру и номеру.
pub fn parse(text: &str) -> Vec<Rec> {
    let mut seen = BTreeMap::new();
    for line in text.lines() {
        let Some(at) = line.find("@aid:trace ") else {
            continue;
        };
        let tail = &line[at..];
        let tail = tail.split('"').next().unwrap_or(tail);
        let Some(e) = Event::parse(tail).filter(|e| e.name == "trace") else {
            continue;
        };
        let num = |k: &str| e.get(k).and_then(|v| v.parse::<u64>().ok());
        let (Some(core), Some(seq), Some(t_ns), Some(ev)) = (num("core"), num("seq"), num("t_ns"), e.get("ev")) else {
            continue;
        };
        let fields = e
            .fields
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "core" | "seq" | "t_ns" | "ev"))
            .cloned()
            .collect();
        let rec = Rec { core: core as u32, seq, t_ns, ev: ev.to_string(), fields };
        seen.insert((rec.core, rec.seq), rec);
    }
    seen.into_values().collect()
}

/// Трасса Chrome: метаданные дорожек, отметки событий и отрезки потоков.
pub fn to_chrome(recs: &[Rec]) -> Json {
    let mut events = Vec::new();
    let mut cores: Vec<u32> = recs.iter().map(|r| r.core).collect();
    cores.dedup();
    for &c in &cores {
        events.push(
            Json::obj()
                .with("name", "thread_name")
                .with("ph", "M")
                .with("pid", 1u32)
                .with("tid", c)
                .with("args", Json::obj().with("name", format!("ЦП-ядро {c}"))),
        );
    }
    for (i, r) in recs.iter().enumerate() {
        let mut args = Json::obj().with("seq", r.seq);
        for (k, v) in &r.fields {
            args.set(k, v.as_str());
        }
        events.push(
            Json::obj()
                .with("name", r.ev.as_str())
                .with("ph", "i")
                .with("s", "t")
                .with("pid", 1u32)
                .with("tid", r.core)
                .with("ts", Json::thousandths(r.t_ns))
                .with("args", args),
        );
        // Поток после переключения — до следующего переключения на этом ЦП-ядре (или до
        // последней записи ЦП-ядра).
        if r.ev == "sched.switch" {
            let after = &recs[i + 1..];
            let end = after
                .iter()
                .find(|n| n.core == r.core && n.ev == "sched.switch")
                .or_else(|| after.iter().rfind(|n| n.core == r.core))
                .map_or(r.t_ns, |n| n.t_ns);
            let next = r.fields.iter().find(|(k, _)| k == "next").map_or("?", |(_, v)| v.as_str());
            events.push(
                Json::obj()
                    .with("name", format!("поток {next}"))
                    .with("ph", "X")
                    .with("pid", 1u32)
                    .with("tid", r.core)
                    .with("ts", Json::thousandths(r.t_ns))
                    .with("dur", Json::thousandths(end.saturating_sub(r.t_ns))),
            );
        }
    }
    Json::obj().with("traceEvents", Json::Arr(events)).with("displayTimeUnit", "ns")
}

pub fn run(root: &Path, inputs: &[String], out: Option<&str>) -> Report {
    let mut r = Report::new("trace");
    let inputs: Vec<PathBuf> = if inputs.is_empty() {
        vec![root.join("target").join("aidctl").join("last-report.json")]
    } else {
        inputs.iter().map(PathBuf::from).collect()
    };
    let mut text = String::new();
    for p in &inputs {
        match std::fs::read(p) {
            Ok(b) => text.push_str(&String::from_utf8_lossy(&b)),
            Err(e) => {
                r.error("AID-TST-0013", format!("{}: {e}", p.display()));
                return r;
            }
        }
        text.push('\n');
    }
    let recs = parse(&text);
    if recs.is_empty() {
        r.error("AID-TST-0013", "в журнале нет строк @aid:trace");
        return r;
    }
    let out = out.map_or_else(|| root.join("target").join("aidctl").join("trace.json"), PathBuf::from);
    if let Err(e) = std::fs::write(&out, to_chrome(&recs).pretty()) {
        r.error("AID-TST-0013", format!("{}: {e}", out.display()));
        return r;
    }
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for rec in &recs {
        *kinds.entry(rec.ev.as_str()).or_default() += 1;
    }
    let summary: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
    r.ok(
        "трасса",
        format!("{} — записей {}: {}; открыть в ui.perfetto.dev", out.display(), recs.len(), summary.join(", ")),
    );
    r.data = Json::obj()
        .with("out", out.display().to_string())
        .with("records", recs.len())
        .with("cores", recs.iter().map(|x| x.core).max().map_or(0, |c| c as usize + 1));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
@aid:panic core=0x1 msg=\"x\"
@aid:trace core=1 seq=7 t_ns=2000 ev=sched.switch prev=0x0 next=0x12 reason=0x1
@aid:trace core=1 seq=8 t_ns=5000 ev=irq.enter intid=0x1b
  \"@aid:trace core=0 seq=3 t_ns=1500 ev=ipc.call client=0x5 endpoint=0x2 fast=0x1\",
@aid:trace core=1 seq=7 t_ns=2000 ev=sched.switch prev=0x0 next=0x12 reason=0x1
@aid:trace core=1 seq=x t_ns=1 ev=bad
";

    #[test]
    fn parses_lines_from_logs_and_json_reports() {
        let recs = parse(LOG);
        assert_eq!(recs.len(), 3, "повтор и испорченная строка отброшены");
        assert_eq!((recs[0].core, recs[0].seq, recs[0].ev.as_str()), (0, 3, "ipc.call"));
        assert_eq!(recs[0].fields.last(), Some(&("fast".to_string(), "0x1".to_string())));
        assert_eq!((recs[1].core, recs[1].seq, recs[1].t_ns), (1, 7, 2000));
        assert!(parse("@aid:traced core=1 seq=1 t_ns=1 ev=x").is_empty());
    }

    #[test]
    fn chrome_trace_has_tracks_marks_and_thread_slices() {
        let json = to_chrome(&parse(LOG)).pretty();
        assert!(json.contains("\"ЦП-ядро 1\""));
        assert!(json.contains("\"name\": \"irq.enter\""));
        assert!(json.contains("\"intid\": \"0x1b\""));
        // Поток 0x12 — с 2 мкс до последней записи ЦП-ядра 1 (5 мкс).
        assert!(json.contains("\"name\": \"поток 0x12\""));
        assert!(json.contains("\"dur\": 3.000"));
        assert!(json.contains("\"ts\": 1.500"));
    }
}
