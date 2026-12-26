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

#[derive(Default)]
struct Capture {
    records: Vec<Rec>,
    windows: BTreeMap<u32, Window>,
    malformed: usize,
    dropped: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Window {
    first: u64,
    head: u64,
    shown: u64,
    dropped: u64,
    lost_before: u64,
}

/// Строка порта, строка красивого вывода или элемент массива `log` в JSON.
/// Подстроки внутри `@aid:user text=...` не являются записями ядра.
fn parse(text: &str) -> Result<Capture, &'static str> {
    let mut seen = BTreeMap::new();
    let mut result = Capture::default();
    let mut boots = 0;
    for line in text.lines() {
        // Строки порта начинаются в столбце 0. Отступ допустим только
        // перед элементом массива JSON. Внутри text= события не ищем.
        let line = if let Some(s) = line.trim_start().strip_prefix('"') {
            let Some(item) = s.strip_suffix("\",").or_else(|| s.strip_suffix('"')) else {
                continue;
            };
            item
        } else {
            line.strip_prefix("│ ").unwrap_or(line)
        };
        if line.starts_with("@aid:boot ") {
            boots += 1;
            if boots > 1 {
                return Err("несколько загрузок: выберите журнал одного запуска");
            }
        }
        if !line.starts_with("@aid:trace") {
            continue;
        }
        let Some(e) = Event::parse(line) else {
            continue;
        };
        if e.fields.len() > aid_trace::FIELDS + 4 {
            return Err("слишком много полей трассы");
        }
        if e.fields
            .iter()
            .enumerate()
            .any(|(i, (key, _))| e.fields[..i].iter().any(|(prev, _)| prev == key))
        {
            return Err("повтор поля трассы");
        }
        let num = |k: &str| e.get(k).and_then(|v| v.parse::<u64>().ok());
        let core = num("core")
            .filter(|&v| v < aid_trace::MAX_CORES as u64)
            .map(|v| v as u32);
        if e.name == "trace-stats" {
            result.dropped = result
                .dropped
                .max(num("dropped").ok_or("нет счётчика потерь трассы")?);
            continue;
        }
        if e.name == "trace-window" {
            let core = core.ok_or("неверный номер ЦП окна трассы")?;
            let window = Window {
                first: num("first").ok_or("нет начала окна трассы")?,
                head: num("head").ok_or("нет конца окна трассы")?,
                shown: num("shown").ok_or("нет числа записей")?,
                dropped: num("dropped").ok_or("нет числа потерь")?,
                lost_before: num("lost_before").ok_or("нет границы потерь")?,
            };
            if window.head < window.first
                || window.shown > window.head - window.first
                || window.lost_before > window.head
                || window.dropped == 0 && window.lost_before != 0
                || window.head - window.first > u64::from(aid_trace::MAX_RECORDS)
                || result
                    .windows
                    .insert(core, window)
                    .is_some_and(|old| old != window)
            {
                return Err("несовместимые окна трассы одного ЦП");
            }
            continue;
        }
        if e.name != "trace" {
            continue;
        }
        let (Some(core), Some(seq), Some(t_ns), Some(ev)) =
            (core, num("seq"), num("t_ns"), e.get("ev"))
        else {
            result.malformed += 1;
            continue;
        };
        if ev == "sched.switch"
            && ["prev", "next", "reason"]
                .iter()
                .any(|key| e.get(key).is_none_or(|s| field_u32(s).is_none()))
        {
            result.malformed += 1;
            continue;
        }
        let fields = e
            .fields
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "core" | "seq" | "t_ns" | "ev"))
            .cloned()
            .collect();
        let rec = Rec {
            core,
            seq,
            t_ns,
            ev: ev.to_string(),
            fields,
        };
        if seen.get(&(core, seq)).is_some_and(|old| old != &rec) {
            return Err("разные записи с одинаковыми core и seq: проверьте происхождение журналов");
        }
        seen.insert((core, seq), rec);
    }
    result.records = seen.into_values().collect();
    if result.records.iter().any(|r| {
        result
            .windows
            .get(&r.core)
            .is_some_and(|w| !(w.first..w.head).contains(&r.seq))
    }) {
        return Err("запись вне заявленного окна трассы");
    }
    Ok(result)
}

fn field_u32(s: &str) -> Option<u32> {
    s.strip_prefix("0x")
        .map_or_else(|| s.parse().ok(), |v| u32::from_str_radix(v, 16).ok())
}

impl Rec {
    fn value(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

fn mark(core: u32, t_ns: u64, name: &str, args: Json) -> Json {
    Json::obj()
        .with("name", name)
        .with("ph", "i")
        .with("s", "t")
        .with("pid", 1u32)
        .with("tid", core)
        .with("ts", Json::thousandths(t_ns))
        .with("args", args)
}

/// Один проход: открытый отрезок закрываем у последней достоверной
/// отметки. Через пропуск, перевод часов назад или смену ЦП не склеиваем.
fn close(events: &mut Vec<Json>, start: Option<&Rec>, end: &Rec) {
    let Some(r) = start else { return };
    let Some(next) = r.value("next") else { return };
    if end.t_ns <= r.t_ns {
        return;
    }
    let tid = field_u32(next);
    let name = match tid {
        Some(aid_trace::IDLE) => "без потока".to_string(),
        Some(_) => format!("поток {next}"),
        None => return,
    };
    events.push(
        Json::obj()
            .with("name", name)
            .with("ph", "X")
            .with("pid", 1u32)
            .with("tid", r.core)
            .with("ts", Json::thousandths(r.t_ns))
            .with("dur", Json::thousandths(end.t_ns - r.t_ns)),
    );
}

/// Трасса Chrome: метаданные дорожек, отметки событий и отрезки потоков.
fn to_chrome(capture: &Capture) -> (Json, usize) {
    let mut events = Vec::new();
    let mut gaps = 0;
    let mut present = [false; aid_trace::MAX_CORES];
    for records in capture.records.chunk_by(|a, b| a.core == b.core) {
        let c = records[0].core;
        present[c as usize] = true;
        events.push(
            Json::obj()
                .with("name", "thread_name")
                .with("ph", "M")
                .with("pid", 1u32)
                .with("tid", c)
                .with("args", Json::obj().with("name", format!("ЦП-ядро {c}"))),
        );
        let window = capture.windows.get(&c);
        let dropped = window.map_or(capture.dropped, |w| w.dropped);
        let cut = if dropped == 0 {
            0
        } else {
            window.map_or(u64::MAX, |w| w.lost_before)
        };
        if dropped > 0 {
            events.push(mark(
                c,
                records[0].t_ns,
                "trace.loss",
                Json::obj()
                    .with("dropped", dropped)
                    .with("lost_before", cut),
            ));
        }
        if let Some(w) = window {
            let missing = (w.head - w.first).saturating_sub(records.len() as u64);
            if missing != 0 || records.len() as u64 != w.shown {
                gaps += 1;
                events.push(mark(
                    c,
                    records[0].t_ns,
                    "trace.incomplete",
                    Json::obj().with("missing", missing).with("shown", w.shown),
                ));
            }
        }
        let mut open: Option<&Rec> = None;
        let mut last: Option<&Rec> = None;
        for r in records {
            if let Some(prev) = last
                && (prev.seq.checked_add(1) != Some(r.seq)
                    || r.t_ns < prev.t_ns
                    || (r.ev == "sched.switch"
                        && open.is_some_and(|s| {
                            s.value("next").and_then(field_u32)
                                != r.value("prev").and_then(field_u32)
                        })))
            {
                close(&mut events, open.take(), prev);
                gaps += 1;
                events.push(mark(
                    c,
                    r.t_ns,
                    "trace.gap",
                    Json::obj().with("after", prev.seq).with("before", r.seq),
                ));
            }
            let mut args = Json::obj().with("seq", r.seq);
            for (k, v) in &r.fields {
                args.set(k, v.as_str());
            }
            events.push(mark(c, r.t_ns, &r.ev, args));
            if r.ev == "sched.switch" {
                close(&mut events, open.take(), r);
                // До последней потери в STREAM неизвестны места более
                // ранних пропусков: показываем там только сами точки.
                if r.seq >= cut {
                    open = Some(r);
                }
            }
            last = Some(r);
        }
        if let Some(end) = last {
            close(&mut events, open, end);
        }
    }
    // Окно могло исчезнуть целиком. Привязка к первому времени всей
    // выгрузки только для отметки потери: длительностей здесь нет.
    let first_ns = capture.records.iter().map(|r| r.t_ns).min().unwrap_or(0);
    for (&core, window) in &capture.windows {
        if !present[core as usize] && (window.head != window.first || window.dropped != 0) {
            gaps += 1;
            events.push(mark(
                core,
                first_ns,
                "trace.incomplete",
                Json::obj()
                    .with("missing", window.head - window.first)
                    .with("shown", window.shown)
                    .with("dropped", window.dropped),
            ));
        }
    }
    (
        Json::obj()
            .with("traceEvents", Json::Arr(events))
            .with("displayTimeUnit", "ns"),
        gaps,
    )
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
    let capture = match parse(&text) {
        Ok(c) => c,
        Err(e) => {
            r.error("AID-TST-0013", e);
            return r;
        }
    };
    let recs = &capture.records;
    if recs.is_empty() {
        r.error("AID-TST-0013", "в журнале нет строк @aid:trace");
        return r;
    }
    let out = out.map_or_else(
        || root.join("target").join("aidctl").join("trace.json"),
        PathBuf::from,
    );
    let (trace, gaps) = to_chrome(&capture);
    let dropped = capture
        .windows
        .values()
        .fold(0u64, |v, w| v.saturating_add(w.dropped))
        .max(capture.dropped);
    if gaps != 0 || dropped != 0 || capture.malformed != 0 {
        r.warn(
            "AID-TRC-0001",
            format!(
                "потерь STREAM {dropped}, разрывов или неполных окон {gaps}, повреждённых строк {}",
                capture.malformed,
            ),
        );
    }
    if let Err(e) = std::fs::write(&out, trace.pretty()) {
        r.error("AID-TST-0013", format!("{}: {e}", out.display()));
        return r;
    }
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for rec in recs {
        *kinds.entry(rec.ev.as_str()).or_default() += 1;
    }
    let summary: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
    r.ok(
        "трасса",
        format!(
            "{} — записей {}: {}; открыть в ui.perfetto.dev",
            out.display(),
            recs.len(),
            summary.join(", ")
        ),
    );
    r.data = Json::obj()
        .with("out", out.display().to_string())
        .with("records", recs.len())
        .with("dropped", dropped)
        .with("gaps", gaps)
        .with("malformed", capture.malformed)
        .with("cores", recs.chunk_by(|a, b| a.core == b.core).count());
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
        let capture = parse(LOG).unwrap();
        assert_eq!(capture.malformed, 1);
        let recs = capture.records;
        assert_eq!(recs.len(), 3, "повтор и испорченная строка отброшены");
        assert_eq!(
            (recs[0].core, recs[0].seq, recs[0].ev.as_str()),
            (0, 3, "ipc.call")
        );
        assert_eq!(
            recs[0].fields.last(),
            Some(&("fast".to_string(), "0x1".to_string()))
        );
        assert_eq!((recs[1].core, recs[1].seq, recs[1].t_ns), (1, 7, 2000));
        assert!(
            parse("@aid:traced core=1 seq=1 t_ns=1 ev=x")
                .unwrap()
                .records
                .is_empty()
        );
    }

    #[test]
    fn chrome_trace_has_tracks_marks_and_thread_slices() {
        let json = to_chrome(&parse(LOG).unwrap()).0.pretty();
        assert!(json.contains("\"ЦП-ядро 1\""));
        assert!(json.contains("\"name\": \"irq.enter\""));
        assert!(json.contains("\"intid\": \"0x1b\""));
        // Поток 0x12 — с 2 мкс до последней записи ЦП-ядра 1 (5 мкс).
        assert!(json.contains("\"name\": \"поток 0x12\""));
        assert!(json.contains("\"dur\": 3.000"));
        assert!(json.contains("\"ts\": 1.500"));
    }

    #[test]
    fn interrupted_intervals_zero_slot_and_idle() {
        let text = "\
@aid:trace core=4 seq=1 t_ns=1000 ev=sched.switch prev=0xffffffff next=0x0 reason=0x1
@aid:trace core=4 seq=2 t_ns=2000 ev=ipc.call client=0x0 endpoint=0x2 fast=0x1
@aid:trace core=4 seq=4 t_ns=8000 ev=sched.switch prev=0x2 next=0xffffffff reason=0x4
@aid:trace core=4 seq=5 t_ns=10000 ev=irq.enter intid=0x1b";
        let (trace, gaps) = to_chrome(&parse(text).unwrap());
        let json = trace.pretty();
        assert_eq!(gaps, 1);
        for word in [
            "trace.gap",
            "поток 0x0",
            "без потока",
            "\"dur\": 1.000",
            "\"dur\": 2.000",
        ] {
            assert!(json.contains(word), "{word}");
        }
        assert!(!json.contains("\"dur\": 7.000"));
    }

    #[test]
    fn stream_loss_without_sequence_gap_and_mixed_boots() {
        let text = format!(
            "{LOG}@aid:trace-window core=1 first=7 head=9 shown=2 dropped=3 lost_before=8\n"
        );
        let json = to_chrome(&parse(&text).unwrap()).0.pretty();
        assert!(json.contains("trace.loss"));
        assert!(!json.contains("поток 0x12"));
        assert!(parse(&format!("{LOG}@aid:trace core=1 seq=7 t_ns=2001 ev=x")).is_err());
        assert!(parse("@aid:boot ver=1\n@aid:boot ver=1").is_err());
        assert!(
            parse("@aid:user name=init text=\"@aid:trace core=1 seq=1 t_ns=1 ev=x\"")
                .unwrap()
                .records
                .is_empty()
        );
    }

    #[test]
    fn missing_cpu_and_damaged_switch_never_create_runtime() {
        let text = "@aid:trace core=0 seq=4 t_ns=700 ev=irq.enter intid=0x20\n\
                    @aid:trace-window core=1 first=4 head=6 shown=2 dropped=0 lost_before=0\n";
        let (trace, gaps) = to_chrome(&parse(text).unwrap());
        assert_eq!(gaps, 1);
        assert!(trace.pretty().contains("trace.incomplete"));
        assert!(parse(&text.replace("core=0", "core=0 core=1")).is_err());
        assert!(parse(&text.replace("core=1 first=4", "core=0 first=5")).is_err());
        assert!(parse(&text.replace("lost_before=0", "lost_before=7")).is_err());
        let bad = "@aid:trace core=0 seq=5 t_ns=1000 ev=sched.switch next=0xff\n";
        assert_eq!(parse(bad).unwrap().malformed, 1);
        assert!(parse(&format!("  {bad}")).unwrap().records.is_empty());
    }

    #[test]
    fn mutate_trace_log() {
        let seeds = [
            LOG.as_bytes().to_vec(),
            b"@aid:trace-window core=1 first=7 head=9 shown=2 dropped=3 lost_before=8\n".to_vec(),
        ];
        aid_mutfuzz::run("trace-log", &seeds, 1000, aid_mutfuzz::as_is, |bytes| {
            if let Ok(c) = parse(&String::from_utf8_lossy(bytes)) {
                assert!(
                    c.records
                        .windows(2)
                        .all(|r| (r[0].core, r[0].seq) < (r[1].core, r[1].seq))
                );
                let _ = to_chrome(&c);
            }
        });
    }
}
