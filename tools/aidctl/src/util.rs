// SPDX-License-Identifier: Apache-2.0
//! Мелочи: корень workspace, запуск внешних программ, версии, память.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Корень workspace: каталог, где лежит kernel/nucleus.
pub fn workspace_root() -> PathBuf {
    let built_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if built_in.join("kernel/nucleus/Cargo.toml").is_file() {
        return built_in.canonicalize().unwrap_or(built_in);
    }
    let mut dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    loop {
        if dir.join("kernel/nucleus/Cargo.toml").is_file() {
            return dir;
        }
        if !dir.pop() {
            return PathBuf::from(".");
        }
    }
}

/// Путь к cargo: при запуске через `cargo aidctl` его передаёт сам cargo.
pub fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

/// Запустить программу и собрать вывод; `None` — не удалось запустить.
pub fn capture(cmd: &mut Command) -> Option<Output> {
    cmd.stdin(Stdio::null()).output().ok()
}

pub fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Первая строка вывода `program args…`, если программа есть и завершилась успешно.
pub fn tool_version(program: &str, args: &[&str]) -> Option<String> {
    let out = capture(Command::new(program).args(args))?;
    out.status.success().then(|| first_line(&out.stdout))
}

/// Первая подстрока вида N.N[.N].
pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find_map(|token| {
            let mut parts = token
                .split('.')
                .filter(|p| !p.is_empty())
                .map(|p| p.parse::<u32>().ok());
            let major = parts.next()??;
            let minor = parts.next()??;
            let patch = parts.next().flatten().unwrap_or(0);
            Some((major, minor, patch))
        })
}

/// MemAvailable из /proc/meminfo, МиБ.
pub fn mem_available_mib() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib / 1024)
}

/// Внутри proot (KVM недоступен).
pub fn in_proot() -> bool {
    std::fs::read_to_string("/proc/version").is_ok_and(|v| v.contains("PRoot"))
        || std::env::var_os("PROOT_TMP_DIR").is_some()
}

/// Параллелизм cargo с оглядкой на память телефона.
pub fn jobs() -> usize {
    match mem_available_mib() {
        Some(m) if m < 3072 => 2,
        _ => std::thread::available_parallelism().map_or(2, |n| n.get().min(8)),
    }
}

/// Строки с ошибками компилятора (для находки), не больше `limit`.
pub fn error_lines(stderr: &str, limit: usize) -> Vec<String> {
    let lines: Vec<&str> = stderr.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("error") {
            out.push(line.to_string());
            if let Some(next) = lines
                .get(i + 1)
                .filter(|l| l.trim_start().starts_with("-->"))
            {
                out.push(next.trim().to_string());
            }
        }
        if out.len() >= limit {
            break;
        }
    }
    if out.is_empty() {
        out.extend(lines.iter().rev().take(limit).rev().map(|l| l.to_string()));
    }
    out
}

/// Путь относительно корня — для коротких сообщений.
pub fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(
            parse_version("rustc 1.98.1 (48a229cea 2026-09-01)"),
            Some((1, 98, 1))
        );
        assert_eq!(
            parse_version("QEMU emulator version 7.2.15 (Debian 1:7.2+dfsg-7)"),
            Some((7, 2, 15))
        );
        assert_eq!(
            parse_version("GNU gdb (Debian 13.1-3) 13.1"),
            Some((13, 1, 0))
        );
        assert_eq!(parse_version("нет версии"), None);
    }

    #[test]
    fn error_lines_pick_errors() {
        let text =
            "warning: x\nerror[E0308]: mismatched\n  --> src/a.rs:1:1\nmore\nerror: aborting";
        assert_eq!(
            error_lines(text, 10),
            [
                "error[E0308]: mismatched",
                "--> src/a.rs:1:1",
                "error: aborting"
            ]
        );
    }
}
