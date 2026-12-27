// SPDX-License-Identifier: Apache-2.0
//! `aidctl diag [журнал…]` — аварийные сводки ядра (`@aid:diag`, ADR 060) таблицами для
//! человека: ядро печатает на панике, конце работы init и срабатывании сторожа только машинные
//! строки (объём журнала и QR), а читать их — здесь. Вход — любой текст со строками ядра: вывод
//! порта, `\AID\LOG.TXT`, журнал из QR (`LOG-QR.TXT`), отчёт aidctl (`last-report.json`, по
//! умолчанию). Строки разбирает `aid_diag::text` — тот же разбор, что у монитора: журнал с платы —
//! недоверенный ввод.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use aid_diag::text::{parse_line, table, tokens};
use aid_diag::{Rec, Section};

use crate::json::Json;
use crate::report::Report;

/// Сводка из журнала.
#[derive(Debug, Default)]
pub struct Summary {
    /// Причина (`event=begin reason=…`); пусто — записи без начала сводки.
    pub reason: String,
    pub records: Vec<(&'static Section, Rec)>,
    /// Разделы, чья блокировка была занята (`event=busy`).
    pub busy: Vec<String>,
    /// Паника посреди сводки (`event=abort`): её сообщение.
    pub aborted: Option<String>,
    /// Дошла до `event=end`.
    pub ended: bool,
    /// Строки `@aid:diag`, которые не разобрались.
    pub bad: Vec<String>,
}

/// Строка из JSON-строки отчёта: `\"` и прочие экранирования раскрыты, конец — у кавычки.
fn json_unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Some(c) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(c);
                    }
                }
                Some(c) => out.push(c),
                None => break,
            },
            c => out.push(c),
        }
    }
    out
}

/// Сводки текста по порядку: `event=begin` открывает новую, записи до первой — в сводку без
/// начала. `json` — строки внутри строк JSON (отчёт aidctl).
pub fn parse(text: &str, json: bool) -> Vec<Summary> {
    let mut out: Vec<Summary> = Vec::new();
    // В отчёте JSON строк может быть несколько в одной строке текста.
    let segments = text.lines().flat_map(|line| {
        line.match_indices("@aid:diag ").map(move |(at, _)| &line[at..])
    });
    for seg in segments {
        let tail = if json { json_unescape(seg) } else { seg.to_string() };
        let tail = tail.trim_end();
        let mut toks = tokens(tail);
        let first = toks.next();
        let current = |out: &mut Vec<Summary>| -> usize {
            if out.is_empty() {
                out.push(Summary::default());
            }
            out.len() - 1
        };
        match first {
            Some(Ok(t)) if t.key == "event" => {
                let field = |key: &str| {
                    tokens(tail).flatten().find(|t| t.key == key).map(|t| t.value.to_string())
                };
                match t.value {
                    "begin" => out.push(Summary {
                        reason: field("reason").unwrap_or_default(),
                        ..Summary::default()
                    }),
                    "end" => {
                        let i = current(&mut out);
                        out[i].ended = true;
                    }
                    "busy" => {
                        let i = current(&mut out);
                        out[i].busy.push(field("section").unwrap_or_default());
                    }
                    "abort" => {
                        let i = current(&mut out);
                        out[i].aborted = Some(field("msg").unwrap_or_default());
                    }
                    _ => {}
                }
            }
            Some(Ok(t)) if t.key == "section" => {
                let i = current(&mut out);
                match parse_line(tail) {
                    Ok(rec) => out[i].records.push(rec),
                    Err(e) => out[i].bad.push(format!("{e:?}: {tail}")),
                }
            }
            _ => {
                let i = current(&mut out);
                out[i].bad.push(tail.to_string());
            }
        }
    }
    out
}

/// Сводка таблицами разделов (по порядку кодов).
pub fn render(s: &Summary) -> String {
    let mut w = String::new();
    let reason = if s.reason.is_empty() { "без начала" } else { s.reason.as_str() };
    let state = match (&s.aborted, s.ended) {
        (Some(msg), _) => format!(", брошена паникой: {msg}"),
        (None, false) => ", без конца — журнал оборван?".to_string(),
        (None, true) => String::new(),
    };
    let _ = writeln!(w, "Сводка ядра ({reason}){state}");
    if !s.busy.is_empty() {
        let _ = writeln!(w, "  блокировка занята — разделы неполны: {}", s.busy.join(", "));
    }
    for sec in aid_diag::section::ALL {
        let recs: Vec<Rec> = s.records.iter().filter(|(x, _)| *x == sec).map(|(_, r)| *r).collect();
        if !recs.is_empty() {
            let _ = table(&mut w, sec, recs.iter().copied());
        }
    }
    if !s.bad.is_empty() {
        let _ = writeln!(w, "  строк @aid:diag не разобрано: {}", s.bad.len());
        for b in s.bad.iter().take(3) {
            let _ = writeln!(w, "    {b}");
        }
    }
    w
}

pub fn run(root: &Path, inputs: &[String], echo: bool) -> Report {
    let mut r = Report::new("diag");
    let inputs: Vec<PathBuf> = if inputs.is_empty() {
        vec![root.join("target").join("aidctl").join("last-report.json")]
    } else {
        inputs.iter().map(PathBuf::from).collect()
    };
    let mut summaries = Vec::new();
    for p in &inputs {
        match std::fs::read(p) {
            Ok(b) => {
                let text = String::from_utf8_lossy(&b);
                let json = p.extension().is_some_and(|e| e == "json");
                summaries.extend(parse(&text, json));
            }
            Err(e) => {
                r.error("AID-TST-0013", format!("{}: {e}", p.display()));
                return r;
            }
        }
    }
    if summaries.is_empty() {
        r.error("AID-TST-0013", "в журнале нет строк @aid:diag");
        return r;
    }
    // В режиме --json единственный писатель stdout — главный диспетчер.
    // В таблицах есть строки самого журнала, в том числе неразобранные.
    if echo {
        for s in &summaries {
            for line in render(s).split('\n') {
                println!("{}", crate::qemu::printable(line));
            }
        }
    }
    let records: usize = summaries.iter().map(|s| s.records.len()).sum();
    let bad: usize = summaries.iter().map(|s| s.bad.len()).sum();
    r.ok(
        "сводки",
        format!("{} — записей {records}, не разобрано строк {bad}", summaries.len()),
    );
    r.data = Json::obj().with("summaries", summaries.len()).with("records", records).with("bad", bad);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use aid_diag::Record;
    use aid_diag::section::{cpu, proc};

    const LOG: &str = "\
│ @aid:panic core=0x0 msg=\"x\"
│ @aid:diag event=begin reason=panic mask=0x1ff
│ @aid:diag section=cpu n=0 cluster=0 class=0 state=online mclass=- mpidr=0x0 midr=0x410fd034 current=3 switches=12
│ @aid:diag section=cpu n=1 cluster=0 class=0 state=running mclass=- mpidr=0x1 midr=0x410fd034 current=- switches=0
│ @aid:diag event=busy section=mem
│ @aid:diag section=proc pid=0 generation=1 state=alive threads=2 exit_code=0 pages=9 cpu_ns=1500000 pool=0 handles=13 name=\"init\"
│ @aid:diag section=cpu n=bad
│ @aid:diag event=end reason=panic sections=9 records=3 busy=1
│ @aid:done status=panic
";

    #[test]
    fn summary_is_parsed_from_journal_lines() {
        let s = parse(LOG, false);
        assert_eq!(s.len(), 1);
        let s = &s[0];
        assert_eq!((s.reason.as_str(), s.ended, s.aborted.as_deref()), ("panic", true, None));
        assert_eq!(s.busy, ["mem"]);
        assert_eq!(s.records.len(), 3);
        assert_eq!(s.bad.len(), 1, "строка с неверным значением");
        let (sec, r) = &s.records[1];
        assert_eq!((sec.name, r.get(&cpu::STATE)), ("cpu", cpu::RUNNING));
        assert_eq!(s.records[2].1.text(&proc::NAME), b"init");
    }

    #[test]
    fn render_shows_tables_and_problems() {
        let out = render(&parse(LOG, false)[0]);
        assert!(out.starts_with("Сводка ядра (panic)\n"), "{out}");
        assert!(out.contains("блокировка занята — разделы неполны: mem"), "{out}");
        assert!(out.contains("ЦП-ядра (2):") && out.contains("Процессы (1):"), "{out}");
        assert!(out.contains("1,5 мс") && out.contains("\"init\""), "{out}");
        assert!(out.contains("строк @aid:diag не разобрано: 1"), "{out}");
    }

    #[test]
    fn json_report_lines_are_unescaped() {
        let json = r#"  "lines": ["@aid:diag event=begin reason=exit", "@aid:diag section=proc pid=0 name=\"sh\\\"x\" state=dead", "@aid:diag event=abort msg=\"boom\""],"#;
        let s = parse(json, true);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].records[0].1.text(&proc::NAME), b"sh\"x");
        assert_eq!(s[0].aborted.as_deref(), Some("boom"));
        assert!(render(&s[0]).contains("брошена паникой: boom"));
    }

    #[test]
    fn records_without_begin_still_render() {
        let s = parse("@aid:diag section=mem frame_bytes=4096 ram=1048576\n", false);
        assert_eq!((s.len(), s[0].reason.as_str(), s[0].ended), (1, "", false));
        assert!(render(&s[0]).contains("(без начала), без конца"));
    }
}
