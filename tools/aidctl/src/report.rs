// SPDX-License-Identifier: Apache-2.0
//! Отчёт команды: проверки, находки, данные; вывод для человека и JSON.

use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::catalog;
use crate::json::Json;
use crate::qemu;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }

    fn mark(self) -> &'static str {
        match self {
            Severity::Error => "✗",
            Severity::Warning => "!",
            Severity::Info => "i",
        }
    }
}

pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
    /// Подробности: строки ошибок, бэктрейс.
    pub details: Vec<String>,
}

pub struct Check {
    pub name: String,
    pub detail: String,
}

pub struct Report {
    pub command: String,
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
    pub data: Json,
    started: Instant,
}

impl Report {
    pub fn new(command: &str) -> Report {
        Report {
            command: command.to_string(),
            checks: Vec::new(),
            findings: Vec::new(),
            data: Json::obj(),
            started: Instant::now(),
        }
    }

    /// Успешная проверка.
    pub fn ok(&mut self, name: &str, detail: impl Into<String>) {
        self.checks.push(Check {
            name: name.to_string(),
            detail: detail.into(),
        });
    }

    pub fn add(
        &mut self,
        code: &'static str,
        severity: Severity,
        message: impl Into<String>,
    ) -> &mut Finding {
        self.findings.push(Finding {
            code,
            severity,
            message: message.into(),
            details: Vec::new(),
        });
        self.findings.last_mut().expect("только что добавлено")
    }

    pub fn error(&mut self, code: &'static str, message: impl Into<String>) -> &mut Finding {
        self.add(code, Severity::Error, message)
    }

    pub fn warn(&mut self, code: &'static str, message: impl Into<String>) -> &mut Finding {
        self.add(code, Severity::Warning, message)
    }

    pub fn info(&mut self, code: &'static str, message: impl Into<String>) -> &mut Finding {
        self.add(code, Severity::Info, message)
    }

    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.count(Severity::Error) > 0
    }

    pub fn exit_code(&self) -> i32 {
        i32::from(self.has_errors())
    }

    /// Вложить отчёт подкоманды (для `run all`).
    pub fn absorb(&mut self, sub: Report) {
        let prefix = sub.command.clone();
        for c in sub.checks {
            self.checks.push(Check {
                name: format!("{prefix}: {}", c.name),
                detail: c.detail,
            });
        }
        self.findings.extend(sub.findings);
        self.data.set(&prefix, sub.data);
    }

    pub fn to_json(&self) -> Json {
        let checks = self
            .checks
            .iter()
            .map(|c| {
                Json::obj()
                    .with("name", &c.name)
                    .with("ok", true)
                    .with("detail", &c.detail)
            })
            .collect::<Vec<_>>();
        let findings = self
            .findings
            .iter()
            .map(|f| {
                let entry = catalog::lookup(f.code);
                Json::obj()
                    .with("code", f.code)
                    .with("severity", f.severity.name())
                    .with("title", entry.map(|e| e.title))
                    .with("message", &f.message)
                    .with(
                        "details",
                        f.details.iter().map(Json::from).collect::<Vec<_>>(),
                    )
                    .with("fix", entry.map(|e| e.fix))
            })
            .collect::<Vec<_>>();
        let status = if self.has_errors() { "fail" } else { "ok" };
        Json::obj()
            .with("tool", "aidctl")
            .with("version", env!("CARGO_PKG_VERSION"))
            .with("command", &self.command)
            .with("status", status)
            .with("exit_code", i64::from(self.exit_code()))
            .with("elapsed_ms", self.started.elapsed().as_millis() as u64)
            .with("checks", checks)
            .with("findings", findings)
            .with("data", self.data.clone())
    }

    pub fn print_pretty(&self) {
        print!("{}", self.pretty_text());
    }

    /// Отчёт для терминала. Сообщения и подробности несут вывод гостя (строки журнала, события
    /// программ): управляющие знаки — записью `\u{…}` (`qemu::printable`), гость терминалом
    /// разработчика не управляет (ADR 059).
    pub fn pretty_text(&self) -> String {
        use std::fmt::Write as _;
        let safe = |s: &str| s.split('\n').map(qemu::printable).collect::<Vec<_>>().join("\n");
        let mut out = String::new();
        let _ = writeln!(out, "aidctl {}", safe(&self.command));
        for c in &self.checks {
            let _ = writeln!(out, "  ✓ {} — {}", safe(&c.name), safe(&c.detail));
        }
        for f in &self.findings {
            let _ = writeln!(out, "  {} {} {}", f.severity.mark(), f.code, safe(&f.message));
            for d in &f.details {
                let _ = writeln!(out, "      {}", safe(d));
            }
            if f.severity != Severity::Info
                && let Some(entry) = catalog::lookup(f.code)
            {
                let _ = writeln!(out, "      как исправить: {}", entry.fix);
            }
        }
        let (e, w) = (self.count(Severity::Error), self.count(Severity::Warning));
        let _ = writeln!(
            out,
            "Итог: ошибок {e}, предупреждений {w} → код выхода {} (подробно: aidctl explain <код>)",
            self.exit_code()
        );
        out
    }

    /// Читатель видит целый старый или целый новый отчёт. Временный
    /// файл создаётся рядом с ним, в той же файловой системе.
    pub fn save(root: &Path, encoded: &str) -> std::io::Result<PathBuf> {
        use std::io::Write;
        let dir = root.join("target").join("aidctl");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("last-report.json");
        let tmp = dir.join(format!(".last-report.{}.tmp", std::process::id()));
        let mut file = std::fs::File::create_new(&tmp)?;
        let result = (|| {
            writeln!(file, "{encoded}")?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, &path)
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_report_is_the_exact_serialization_given_to_the_caller() {
        let root = std::env::temp_dir().join(format!(
            "aidctl-save-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        for name in ["check", "test integ"] {
            let encoded = Report::new(name).to_json().pretty();
            let saved = Report::save(&root, &encoded).unwrap();
            assert_eq!(std::fs::read_to_string(saved).unwrap(), format!("{encoded}\n"));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exit_code_follows_errors() {
        let mut r = Report::new("t");
        r.warn("AID-ENV-0004", "нет gdb");
        assert_eq!(r.exit_code(), 0);
        r.error("AID-ENV-0003", "нет qemu").details.push("x".into());
        assert_eq!(r.exit_code(), 1);
        let j = r.to_json();
        assert_eq!(j.get("status"), Some(&Json::Str("fail".into())));
        let Some(Json::Arr(findings)) = j.get("findings") else {
            panic!()
        };
        assert_eq!(findings.len(), 2);
        assert_eq!(
            findings[1].get("title"),
            Some(&Json::Str("не найден qemu-system-aarch64".into()))
        );
    }

    #[test]
    fn pretty_text_does_not_let_the_guest_control_the_terminal() {
        // Подробности несут вывод гостя (строки журнала кейса, события программ): ESC, OSC, C1 и
        // CR в терминал разработчика не идут — только записью `\u{…}`.
        let mut r = Report::new("t");
        r.ok("проверка", "a\u{1b}]0;заголовок\u{7}");
        r.error("AID-TST-0002", "кейс\u{9b}6n").details = vec!["лог: \u{1b}[2J\rx".into()];
        let text = r.pretty_text();
        assert!(
            text.chars().all(|c| c == '\n' || !c.is_control()),
            "{text:?}"
        );
        assert!(text.contains("лог: \\u{1b}[2J\\u{d}x"), "{text}");
    }

    #[test]
    fn absorb_prefixes_checks() {
        let mut all = Report::new("run all");
        let mut sub = Report::new("doctor");
        sub.ok("rustc", "1.98");
        sub.error("AID-ENV-0002", "нет цели");
        all.absorb(sub);
        assert_eq!(all.checks[0].name, "doctor: rustc");
        assert!(all.has_errors());
        assert!(all.data.get("doctor").is_some());
    }
}
