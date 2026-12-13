// SPDX-License-Identifier: Apache-2.0
//! `aidctl unsafe-audit`: бюджет unsafe и комментарии SAFETY (раздел 15.4).

use std::path::{Path, PathBuf};

use crate::json::Json;
use crate::report::Report;
use crate::util;

/// Крейты ядра; `false` — unsafe запрещён.
const CRATES: [(&str, bool); 18] = [
    ("kernel/nucleus", true),
    ("kernel/fdt", true),
    // Привязки UEFI и переход в ядро — весь unsafe загрузчика в его модуле `uefi`.
    ("boot/aid-boot", true),
    ("kernel/bootinfo", false),
    ("boot/aid-acpidt", false),
    ("kernel/fbcon", false),
    ("kernel/hwgraph", false),
    ("kernel/mm", false),
    ("kernel/time", false),
    ("kernel/sync", false),
    ("abi", false),
    ("kernel/elf", false),
    ("kernel/cap", false),
    ("kernel/sched", false),
    ("kernel/bootpkg", false),
    ("kernel/trace", false),
    ("kernel/diag", false),
    // Терминал EL0: разбор недоверенного ввода и вывода (ADR 047, 062).
    ("user/term", false),
];
/// Модули ядра, которым unsafe разрешён (раздел 15.4: arch, кадры и таблицы страниц,
/// переключение контекста, MMIO, ячейки и блокировки; остальное — пока не вынесено за
/// безопасные обёртки). Любой другой модуль `kernel/nucleus` обязан нести
/// `#![forbid(unsafe_code)]`: новый модуль по умолчанию безопасен, а расширение списка
/// видно в ревью.
const NUCLEUS_UNSAFE: [&str; 25] = [
    "arch/mod.rs",
    "arch/exception.rs",
    "arch/psci.rs",
    "mm/mod.rs",
    "mm/store.rs",
    "frames.rs",
    "mmio.rs",
    "console.rs",
    "dev.rs",
    "lock.rs",
    "racy.rs",
    "percore.rs",
    "thread.rs",
    "smp.rs",
    "main.rs",
    "handoff.rs",
    "panic.rs",
    "selftest.rs",
    "irq/mod.rs",
    "vm.rs",
    "channel.rs",
    "ring.rs",
    "user.rs",
    "sched.rs",
    "wait.rs",
];
/// Доля строк внутри unsafe-блоков (раздел 1.4).
const BUDGET_PERCENT: f64 = 5.0;
/// Крейты, где индекс дескриптора обязан пройти `IndexGuard::clamp` (раздел 6.9).
const NOSPEC_CRATES: [&str; 2] = ["kernel/cap", "abi"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[derive(Default)]
struct Stats {
    code_lines: usize,
    unsafe_lines: usize,
    blocks: usize,
    missing_safety: Vec<String>,
}

/// Строки кода, unsafe-блоки (по балансу скобок) и SAFETY-комментарии одного файла.
fn scan(root: &Path, path: &Path, text: &str, stats: &mut Stats) {
    let lines: Vec<&str> = text.lines().collect();
    let mut depth_left = 0i64;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        stats.code_lines += 1;
        if depth_left > 0 {
            stats.unsafe_lines += 1;
            depth_left += brace_delta(trimmed);
            continue;
        }
        let code = trimmed.split("//").next().unwrap_or(trimmed);
        let block = code.find("unsafe {");
        let is_impl = code.starts_with("unsafe impl");
        if block.is_none() && !is_impl {
            continue;
        }
        // SAFETY-комментарий — в той же строке или в сплошном блоке комментариев прямо над ней.
        // SAFETY-комментарий — в той же строке или в сплошном блоке комментариев прямо
        // над оператором; строки продолжения (`let x =` над `unsafe {` после rustfmt)
        // пропускаются.
        let mut documented = line.contains("SAFETY:");
        let mut j = i;
        while !documented && j > 0 {
            j -= 1;
            let prev = lines[j].trim();
            if prev.starts_with("//") || prev.starts_with("#[") {
                documented = prev.contains("SAFETY:");
            } else if !is_continuation(prev) {
                break;
            }
        }
        if !documented {
            stats
                .missing_safety
                .push(format!("{}:{}", util::rel(root, path), i + 1));
        }
        if let Some(pos) = block {
            stats.blocks += 1;
            stats.unsafe_lines += 1;
            depth_left = brace_delta(&code[pos..]);
        }
    }
}

/// Строки, где индекс дескриптора (`.slot_index(`) берётся в обход `clamp(` — до модуля
/// тестов: в тестах индексы не приходят от пользователя.
fn nospec_violations(root: &Path, path: &Path, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("#[cfg(test)]") {
            break;
        }
        let code = trimmed.split("//").next().unwrap_or(trimmed);
        if code.contains(".slot_index(") && !code.contains("clamp(") {
            out.push(format!("{}:{}", util::rel(root, path), i + 1));
        }
    }
    out
}

/// Строка не закончила оператор: следующая строка — его продолжение.
fn is_continuation(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or(line).trim_end();
    !code.is_empty()
        && ['=', '(', ',', '|', '&', '+', '-', '>']
            .iter()
            .any(|c| code.ends_with(*c))
}

fn brace_delta(s: &str) -> i64 {
    s.chars()
        .map(|c| match c {
            '{' => 1,
            '}' => -1,
            _ => 0,
        })
        .sum()
}

/// Модули `kernel/nucleus` вне `NUCLEUS_UNSAFE` без `#![forbid(unsafe_code)]`.
/// Строки ядра с `dsb ishst`/`dsb st`/`dsb oshst`/`dsb nshst` вне комментариев.
/// Ассемблер — все `*.S` каталога `arch` (AUD-10: `mem.S` подключён `global_asm!` и тоже код
/// ядра), а не перечень: новый файл проверяется сам.
fn store_only_barriers(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    rust_files(&root.join("kernel/nucleus/src"), &mut files);
    let arch = root.join("kernel/nucleus/src/arch");
    let mut asm: Vec<PathBuf> = std::fs::read_dir(&arch)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "S"))
                .collect()
        })
        .unwrap_or_default();
    asm.sort();
    files.extend(asm);
    let mut out = Vec::new();
    for path in &files {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("").to_ascii_lowercase();
            let code: String = code.split_whitespace().collect::<Vec<_>>().join(" ");
            if ["dsb ishst", "dsb st", "dsb oshst", "dsb nshst"].iter().any(|b| code.contains(b)) {
                let rel = path.strip_prefix(root).unwrap_or(path).display();
                out.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    out
}

fn unguarded_modules(root: &Path) -> Vec<String> {
    let src = root.join("kernel/nucleus/src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files
        .iter()
        .filter_map(|path| {
            let rel = path
                .strip_prefix(&src)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            if NUCLEUS_UNSAFE.contains(&rel.as_str()) {
                return None;
            }
            let text = std::fs::read_to_string(path).ok()?;
            (!text.contains("#![forbid(unsafe_code)]")).then(|| format!("kernel/nucleus/src/{rel}"))
        })
        .collect()
}

pub fn run(root: &Path) -> Report {
    let mut r = Report::new("unsafe-audit");
    let mut total = Stats::default();
    let mut per_crate = Vec::new();
    for (krate, allowed) in CRATES {
        let mut files = Vec::new();
        rust_files(&root.join(krate).join("src"), &mut files);
        let mut stats = Stats::default();
        for path in &files {
            if let Ok(text) = std::fs::read_to_string(path) {
                scan(root, path, &text, &mut stats);
            }
        }
        if !allowed && stats.blocks > 0 {
            r.error(
                "AID-UNS-0003",
                format!("{krate}: unsafe-блоков {} при запрете", stats.blocks),
            );
        }
        per_crate.push(
            Json::obj()
                .with("crate", krate)
                .with("code_lines", stats.code_lines)
                .with("unsafe_blocks", stats.blocks)
                .with("unsafe_lines", stats.unsafe_lines),
        );
        total.code_lines += stats.code_lines;
        total.unsafe_lines += stats.unsafe_lines;
        total.blocks += stats.blocks;
        total.missing_safety.extend(stats.missing_safety);
    }
    let unguarded = unguarded_modules(root);
    if unguarded.is_empty() {
        r.ok(
            "модули ядра",
            format!(
                "вне списка разрешённых ({}) — все под #![forbid(unsafe_code)]",
                NUCLEUS_UNSAFE.len()
            ),
        );
    } else {
        let count = unguarded.len();
        r.error(
            "AID-UNS-0005",
            format!("модули ядра без #![forbid(unsafe_code)] и вне списка разрешённых — {count}"),
        )
        .details = unguarded;
    }
    let share = if total.code_lines == 0 {
        0.0
    } else {
        100.0 * total.unsafe_lines as f64 / total.code_lines as f64
    };
    let summary = format!(
        "{} строк кода, unsafe-блоков {}, строк в них {} ({share:.1} %, бюджет {BUDGET_PERCENT} %)",
        total.code_lines, total.blocks, total.unsafe_lines
    );
    if share > BUDGET_PERCENT {
        r.warn("AID-UNS-0001", summary);
    } else {
        r.ok("бюджет unsafe", summary);
    }
    if total.missing_safety.is_empty() {
        r.ok(
            "SAFETY-комментарии",
            "есть у каждого unsafe-блока и unsafe impl",
        );
    } else {
        r.warn(
            "AID-UNS-0002",
            format!("unsafe без «// SAFETY:» — {}", total.missing_safety.len()),
        )
        .details = total.missing_safety.clone();
    }
    let mut nospec = Vec::new();
    for krate in NOSPEC_CRATES {
        let mut files = Vec::new();
        rust_files(&root.join(krate).join("src"), &mut files);
        for path in &files {
            if let Ok(text) = std::fs::read_to_string(path) {
                nospec.extend(nospec_violations(root, path, &text));
            }
        }
    }
    if nospec.is_empty() {
        r.ok(
            "nospec",
            "индексы дескрипторов в aid-cap и aid-abi маскируются через IndexGuard::clamp",
        );
    } else {
        // В присваивании правая часть вычисляется первой: сообщение — заранее.
        let msg = format!("индекс дескриптора без clamp — {}", nospec.len());
        r.error("AID-UNS-0004", msg).details = nospec;
    }
    // Структурный инвариант (как проверки архитектуры в ginux): барьер только для записей —
    // под запретом, эррата Cortex-A720 (CIX P1).
    let store_only = store_only_barriers(root);
    if store_only.is_empty() {
        r.ok("барьеры", "в ядре нет DSB ST: только полный DSB ISH (эррата Cortex-A720)");
    } else {
        let msg = format!("барьер только для записей — {}", store_only.len());
        r.error("AID-UNS-0006", msg).details = store_only;
    }
    let asm_lines: usize = [
        "kernel/nucleus/src/arch/boot.S",
        "kernel/nucleus/src/arch/vectors.S",
    ]
    .iter()
    .filter_map(|p| std::fs::read_to_string(root.join(p)).ok())
    .map(|t| {
        t.lines()
            .filter(|l| !l.trim().is_empty() && !l.trim().starts_with("//"))
            .count()
    })
    .sum();
    r.data = Json::obj()
        .with("crates", per_crate)
        .with("share_percent", format!("{share:.2}"))
        .with("asm_lines", asm_lines);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AUD-10: барьер только для записей в любом `*.S` каталога `arch` (не только в
    /// `boot.S`/`vectors.S`) — находка; в комментарии — нет.
    #[test]
    fn store_only_barrier_in_any_asm_file_is_found() {
        let root = std::env::temp_dir().join(format!("aidctl-aud10-{}", std::process::id()));
        let arch = root.join("kernel/nucleus/src/arch");
        std::fs::create_dir_all(&arch).unwrap();
        std::fs::write(arch.join("mem.S"), "    ldp x2, x3, [x1]\n    dsb ishst\n").unwrap();
        std::fs::write(arch.join("boot.S"), "    // dsb ishst — только в комментарии\n    dsb ish\n").unwrap();
        let found = store_only_barriers(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("mem.S:2"), "{found:?}");
    }

    #[test]
    fn scan_counts_blocks_and_safety() {
        let text = "fn a() {\n    // SAFETY: ок\n    unsafe {\n        x();\n    }\n    unsafe { y() };\n}\n";
        let mut s = Stats::default();
        scan(Path::new("/"), Path::new("/f.rs"), text, &mut s);
        assert_eq!(s.blocks, 2);
        assert_eq!(s.unsafe_lines, 4);
        assert_eq!(s.missing_safety, ["f.rs:6"]);
        // После rustfmt: комментарий над `let`, а `unsafe {` — на строке продолжения.
        let text = "fn b() {\n    // SAFETY: ок\n    let x =\n        unsafe { y() };\n}\n";
        let mut s = Stats::default();
        scan(Path::new("/"), Path::new("/g.rs"), text, &mut s);
        assert!(s.missing_safety.is_empty(), "{:?}", s.missing_safety);
    }

    #[test]
    fn nospec_requires_clamp_outside_tests() {
        let text = "fn index(&self, h: Handle) {\n    let i = G::clamp(h.slot_index(B), N);\n    let j = h.slot_index(B);\n    // h.slot_index(B) в комментарии не в счёт\n    let k = self.index(h);\n}\n#[cfg(test)]\nmod tests {\n    fn t() { h.slot_index(B); }\n}\n";
        let found = nospec_violations(Path::new("/"), Path::new("/c.rs"), text);
        assert_eq!(found, ["c.rs:3"]);
    }
}
