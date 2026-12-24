// SPDX-License-Identifier: Apache-2.0
//! Состав ядра сверяется с зависимостями, которые записал Cargo
//! именно для полученного ELF. Отдельная проверка исходников доступна
//! и на машине, где ядро ещё не собирали.
#![forbid(unsafe_code)]
use super::CRATES;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// В этих модулях нет кода образа. Исключения подтверждает сборка.
/// Если один из них войдёт в ядро, сверка с dep-info это обнаружит.
const HOST_ONLY: &[&str] = &[
    "abi/src/pci/bridge/tests.rs",
    "abi/src/pci/msi/tests.rs",
    "abi/src/pci/tests.rs",
    "abi/src/pci/topology/tests.rs",
    "abi/src/term/tests.rs",
    "kernel/bootinfo/src/tests.rs",
    "kernel/diag/src/fuzz.rs",
    "kernel/diag/src/tests.rs",
    "kernel/fbcon/src/fuzz.rs",
    "kernel/fdt/src/builder.rs",
    "kernel/fdt/src/tests.rs",
    "kernel/mm/src/stack/tests.rs",
    "kernel/qr/src/tests.rs",
    "kernel/qr/src/vectors.rs",
    "kernel/trace/src/tests.rs",
];

pub(super) fn kernel(crate_dir: &str) -> bool {
    crate_dir == "abi" || crate_dir.starts_with("kernel/")
}

pub(super) fn included(rel: &str) -> bool {
    !HOST_ONLY.contains(&rel)
}

pub(super) fn generated(rel: &str) -> bool {
    rel == "kernel/fbcon/src/font.rs"
}

/// Сборочный скрипт входит в зависимости Cargo, выполняется на хосте.
pub(super) fn build_script(rel: &str) -> bool {
    rel.strip_suffix("/build.rs")
        .is_some_and(|dir| CRATES.iter().any(|(s, _)| *s == dir))
}

fn entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let bad = |e: std::io::Error| format!("не прочитан каталог {} ({e})", dir.display());
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(bad)? {
        let entry = entry.map_err(bad)?;
        paths.push(entry.path());
    }
    paths.sort_unstable();
    Ok(paths)
}

/// Собираем все файлы, в том числе ассемблер в новых подкаталогах.
/// Нечитаемый каталог или файл означает незавершённую проверку.
pub(super) fn files(root: &Path, krate: &str) -> Result<Vec<PathBuf>, String> {
    let src = root.join(krate).join("src");
    let mut todo = vec![src.clone()];
    let mut visited = BTreeSet::new();
    let mut files = Vec::new();
    while let Some(dir) = todo.pop() {
        let actual = dir
            .canonicalize()
            .map_err(|e| format!("недоступен {} ({e})", dir.display()))?;
        if !visited.insert(actual) {
            return Err(format!("повтор каталога исходников {}", dir.display()));
        }
        for p in entries(&dir)? {
            if p.is_dir() {
                todo.push(p);
            } else if matches!(p.extension().and_then(|s| s.to_str()), Some("rs" | "S")) {
                if !p.is_file() {
                    return Err(format!("ожидался файл {}", p.display()));
                }
                files.push(p);
            }
        }
    }
    if !files.contains(&src.join("lib.rs")) && !files.contains(&src.join("main.rs")) {
        return Err(format!("нет корня крейта {krate}"));
    }
    let build = root.join(krate).join("build.rs");
    if build.is_file() {
        files.push(build);
    }
    Ok(files)
}

pub(super) fn inventory(root: &Path) -> Result<(), String> {
    for base in ["kernel", "boot"] {
        for p in entries(&root.join(base))? {
            if p.join("Cargo.toml").is_file() && !CRATES.iter().any(|(s, _)| root.join(s) == p) {
                return Err(format!("крейта {} нет в списке проверки", p.display()));
            }
        }
    }
    for p in HOST_ONLY {
        if !root.join(p).is_file() {
            return Err(format!("устаревшее исключение из состава ядра {p}"));
        }
    }
    Ok(())
}

pub(super) fn relative(root: &Path, path: &Path) -> Result<String, String> {
    path.strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .map(|s| s.replace('\\', "/"))
        .ok_or_else(|| format!("не удалось получить имя исходника {}", path.display()))
}

fn expected(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut wanted = BTreeSet::new();
    for (krate, _) in CRATES {
        if kernel(krate) {
            for path in files(root, krate)? {
                let rel = relative(root, &path)?;
                if included(&rel) {
                    wanted.insert(rel);
                }
            }
        }
    }
    Ok(wanted)
}

/// Cargo экранирует пробелы в абсолютных путях. Из dep-info не открываем
/// ни одного файла. Сравниваем имена с перечнем независимо от порядка.
fn compare(root: &Path, deps: &str, wanted: &BTreeSet<String>) -> Result<usize, String> {
    let (_, inputs) = deps
        .lines()
        .next()
        .and_then(|l| l.split_once(": "))
        .ok_or("нет правила Cargo в dep-info")?;
    let mut got = BTreeSet::new();
    let mut word = String::new();
    for c in inputs.chars().chain([' ']) {
        if c != ' ' {
            word.push(c);
        } else if word.ends_with('\\') {
            word.pop();
            word.push(' ');
        } else if !word.is_empty() {
            let path = Path::new(&word);
            if matches!(path.extension().and_then(|s| s.to_str()), Some("rs" | "S")) {
                got.insert(relative(root, path)?);
            }
            word.clear();
        }
    }
    if got.is_empty() || got != *wanted {
        let extra: Vec<_> = got.difference(wanted).take(4).collect();
        let omitted: Vec<_> = wanted.difference(&got).take(4).collect();
        return Err(format!(
            "состав ядра расходится с Cargo, вне учёта {extra:?}, вне сборки {omitted:?}"
        ));
    }
    Ok(got.len())
}

pub(crate) fn verify(root: &Path, elf: &Path) -> Result<usize, String> {
    let dep_info = elf.with_extension("d");
    let text = fs::read_to_string(&dep_info)
        .map_err(|e| format!("не прочитан {} ({e})", dep_info.display()))?;
    compare(root, &text, &expected(root)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_tree_includes_qr_and_all_asm() {
        let root = crate::util::workspace_root();
        inventory(&root).unwrap();
        let set = expected(&root).unwrap();
        assert!(set.contains("kernel/nucleus/src/arch/mem.S"));
        assert!(set.contains("kernel/nucleus/build.rs"));
        assert!(build_script("kernel/nucleus/build.rs"));
        assert!(!build_script("kernel/nucleus/src/build.rs"));
        assert!(set.contains("kernel/qr/src/qr.rs"));
        assert!(set.contains("kernel/fbcon/src/font.rs"));
        assert!(!set.contains("kernel/qr/src/vectors.rs"));
        assert!(!set.contains("user/term/src/lib.rs"));
        assert!(!set.contains("boot/aid-boot/src/main.rs"));
    }

    #[test]
    fn dep_info_handles_spaces_and_requires_exact_sources() {
        let root = Path::new("/work/AID Core");
        let set = BTreeSet::from(["a.rs".into(), "c/d.S".into()]);
        let line = r"/work/AID\ Core/bin: /work/AID\ Core/c/d.S /work/AID\ Core/a.rs /work/AID\ Core/linker.ld";
        assert_eq!(compare(root, line, &set), Ok(2));
        for bad in [
            "",
            "elf: ",
            r"elf: /work/AID\ Core/c/d.S",
            r"elf: /other/a.rs /work/AID\ Core/c/d.S",
            &format!("{line} /work/AID\\ Core/new.rs"),
        ] {
            assert!(compare(root, bad, &set).is_err());
        }
    }

    #[test]
    fn missing_crate_is_an_error() {
        assert!(files(&crate::util::workspace_root(), "kernel/no-such-crate").is_err());
    }
}
