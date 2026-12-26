// SPDX-License-Identifier: Apache-2.0
//! `aidctl unsafe-audit`: бюджет unsafe и комментарии SAFETY (раздел 15.4).

use std::path::Path;

pub(crate) mod inputs;

use crate::json::Json;
use crate::report::Report;
use crate::util;

/// Крейты ядра, загрузчика и библиотек EL0. `false` — unsafe запрещён.
const CRATES: [(&str, bool); 23] = [
    ("kernel/nucleus", true),
    ("kernel/fdt", true),
    // Привязки UEFI и переход в ядро — весь unsafe загрузчика в его модуле `uefi`.
    ("boot/aid-boot", true),
    ("kernel/bootinfo", false),
    ("boot/aid-acpidt", false),
    ("kernel/fbcon", false),
    ("kernel/qr", false),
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
    // Эти библиотеки EL0 проверяются отдельно от бюджета ядра.
    ("user/term", false),
    ("user/driver", false),
    ("user/virtq", false),
    ("user/usb", false),
    ("user/storage", false),
];
/// Модули ядра, которым unsafe разрешён (раздел 15.4: arch, кадры и таблицы страниц,
/// переключение контекста, MMIO, ячейки и блокировки; остальное — пока не вынесено за
/// безопасные обёртки). Любой другой модуль `kernel/nucleus` обязан нести
/// `#![forbid(unsafe_code)]`: новый модуль по умолчанию безопасен, а расширение списка
/// видно в ревью.
const NUCLEUS_UNSAFE: [&str; 23] = [
    "arch/mod.rs",
    "arch/exception.rs",
    "arch/psci.rs",
    "mm/mod.rs",
    "mm/store.rs",
    "frames.rs",
    "mmio.rs",
    "console.rs",
    "lock.rs",
    "racy.rs",
    "percore.rs",
    "thread.rs",
    "smp.rs",
    "main.rs",
    "handoff.rs",
    "panic.rs",
    "selftest.rs",
    "vm.rs",
    "channel.rs",
    "ring.rs",
    "user.rs",
    "sched.rs",
    "wait.rs",
];
/// Доля строк внутри unsafe-блоков (раздел 1.4).
const BUDGET_PERCENT: f64 = 5.0;
/// ADR 122: повод пересмотреть границы доверенной части.
const REVIEW_LINES: usize = 70_000;

fn review_required(lines: usize) -> bool {
    lines > REVIEW_LINES
}
/// Крейты, где индекс дескриптора обязан пройти `IndexGuard::clamp` (раздел 6.9).
const NOSPEC_CRATES: [&str; 2] = ["kernel/cap", "abi"];

#[derive(Default)]
struct Stats {
    code_lines: usize,
    unsafe_lines: usize,
    blocks: usize,
    missing_safety: Vec<String>,
}

impl Stats {
    fn add(&mut self, other: &Self) {
        self.code_lines += other.code_lines;
        self.unsafe_lines += other.unsafe_lines;
        self.blocks += other.blocks;
        self.missing_safety.extend_from_slice(&other.missing_safety);
    }

    fn share(&self) -> f64 {
        100.0 * self.unsafe_lines as f64 / self.code_lines.max(1) as f64
    }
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

/// Барьер только для записей под запретом и в Rust, и в отдельных файлах *.S.
fn barriers(rel: &str, text: &str, out: &mut Vec<String>) {
    for (n, line) in text.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("").to_ascii_lowercase();
        let code: String = code.split_whitespace().collect::<Vec<_>>().join(" ");
        if ["dsb ishst", "dsb st", "dsb oshst", "dsb nshst"]
            .iter()
            .any(|b| code.contains(b))
        {
            out.push(format!("{rel}:{}: {}", n + 1, line.trim()));
        }
    }
}

fn guard_present(text: &str) -> bool {
    text.lines()
        .any(|line| line.split("//").next().unwrap_or("").trim() == "#![forbid(unsafe_code)]")
}

fn audit(root: &Path, r: &mut Report) -> Result<(), String> {
    inputs::inventory(root)?;
    let mut total = Stats::default();
    let mut kernel = Stats::default();
    let mut per_crate = Vec::new();
    let mut unguarded = Vec::new();
    let mut store_only = Vec::new();
    let mut nospec = Vec::new();
    let mut asm_lines = 0usize;
    let mut asm_files = 0usize;
    let mut generated = 0usize;
    let mut kernel_files = 0usize;
    for (krate, allowed) in CRATES {
        let mut stats = Stats::default();
        let mut budget = Stats::default();
        for path in inputs::files(root, krate)? {
            let rel = inputs::relative(root, &path)?;
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("не прочитан исходник {rel} ({e})"))?;
            if krate == "kernel/nucleus" {
                barriers(&rel, &text, &mut store_only);
            }
            if path.extension().is_some_and(|ext| ext == "S") {
                if inputs::kernel(krate) {
                    asm_files += 1;
                    asm_lines += text
                        .lines()
                        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with("//"))
                        .count();
                }
                continue;
            }
            if let Some(module) = rel.strip_prefix("kernel/nucleus/src/")
                && !NUCLEUS_UNSAFE.contains(&module)
                && !guard_present(&text)
            {
                unguarded.push(rel.clone());
            }
            if !allowed
                && (rel == format!("{krate}/src/lib.rs") || rel == format!("{krate}/src/main.rs"))
                && !guard_present(&text)
            {
                unguarded.push(rel.clone());
            }
            let mut file = Stats::default();
            scan(root, &path, &text, &mut file);
            stats.add(&file);
            if inputs::build_script(&rel) && !guard_present(&text) {
                unguarded.push(rel.clone());
            }
            if inputs::kernel(krate) && inputs::included(&rel) && !inputs::build_script(&rel) {
                kernel_files += 1;
                if inputs::generated(&rel) {
                    generated += file.code_lines;
                } else {
                    budget.add(&file);
                }
            }
            if NOSPEC_CRATES.contains(&krate) {
                nospec.extend(nospec_violations(root, &path, &text));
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
                .with("unsafe_lines", stats.unsafe_lines)
                .with("kernel_lines", budget.code_lines),
        );
        total.add(&stats);
        kernel.add(&budget);
    }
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
    let share = kernel.share();
    let size = format!(
        "файлов Rust {kernel_files}, строк {} (порог ревизии {REVIEW_LINES}), сгенерировано отдельно {generated}, файлов ассемблера {asm_files}, строк {asm_lines}",
        kernel.code_lines,
    );
    if review_required(kernel.code_lines) {
        r.warn("AID-UNS-0008", size);
    } else {
        r.ok("состав ядра", size);
    }
    let summary = format!(
        "в ядре unsafe-блоков {}, строк в них {} ({share:.2} %, бюджет {BUDGET_PERCENT} %)",
        kernel.blocks, kernel.unsafe_lines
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
    if store_only.is_empty() {
        r.ok("барьеры", "в ядре нет DSB ST: только полный DSB ISH (эррата Cortex-A720)");
    } else {
        let msg = format!("барьер только для записей — {}", store_only.len());
        r.error("AID-UNS-0006", msg).details = store_only;
    }
    r.data = Json::obj()
        .with("crates", per_crate)
        .with("share_percent", format!("{share:.2}"))
        .with("kernel_code_lines", kernel.code_lines)
        .with("kernel_review_lines", REVIEW_LINES)
        .with("kernel_review_required", review_required(kernel.code_lines))
        .with("kernel_unsafe_blocks", kernel.blocks)
        .with("kernel_unsafe_lines", kernel.unsafe_lines)
        .with("kernel_rust_files", kernel_files)
        .with("generated_lines", generated)
        .with("audited_share_percent", format!("{:.2}", total.share()))
        .with("asm_files", asm_files)
        .with("asm_lines", asm_lines);
    Ok(())
}

pub fn run(root: &Path) -> Report {
    let mut r = Report::new("unsafe-audit");
    if let Err(e) = audit(root, &mut r) {
        r.error("AID-UNS-0007", e);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_threshold_is_independent_of_unsafe_budget() {
        assert!(!review_required(70_000));
        assert!(review_required(70_001));
        assert_eq!(BUDGET_PERCENT, 5.0);
    }

    /// AUD-10: барьер только для записей в любом `*.S` каталога `arch` (не только в
    /// `boot.S`/`vectors.S`) — находка; в комментарии — нет.
    #[test]
    fn store_only_barrier_in_any_asm_file_is_found() {
        let root = std::env::temp_dir().join(format!("aidctl-aud10-{}", std::process::id()));
        let arch = root.join("kernel/nucleus/src/arch");
        std::fs::create_dir_all(&arch).unwrap();
        std::fs::write(arch.join("mem.S"), "    ldp x2, x3, [x1]\n    dsb ishst\n").unwrap();
        std::fs::write(arch.join("boot.S"), "    // dsb ishst — только в комментарии\n    dsb ish\n").unwrap();
        std::fs::write(arch.parent().unwrap().join("main.rs"), "// программа").unwrap();
        let mut found = Vec::new();
        for path in inputs::files(&root, "kernel/nucleus").unwrap() {
            let text = std::fs::read_to_string(&path).unwrap();
            barriers(&inputs::relative(&root, &path).unwrap(), &text, &mut found);
        }
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("mem.S:2"), "{found:?}");
    }

    #[test]
    fn a_comment_is_not_a_module_guard() {
        assert!(guard_present("#![forbid(unsafe_code)] // граница"));
        assert!(!guard_present("// #![forbid(unsafe_code)]"));
        assert!(!guard_present(
            "const EXAMPLE: &str = \"#![forbid(unsafe_code)]\";"
        ));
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
