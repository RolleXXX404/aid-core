// SPDX-License-Identifier: Apache-2.0
//! Символизация адресов ядра через addr2line (binutils) по ELF.

use std::path::Path;
use std::process::Command;

use crate::qemu::Outcome;
use crate::util;

pub struct Frame {
    pub n: usize,
    pub pc: u64,
    pub text: String,
}

pub fn available() -> bool {
    util::tool_version("addr2line", &["--version"]).is_some()
}

pub fn parse_hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

/// Функция и место для каждого адреса (смещения в образе). Встроенные функции
/// перечисляются через «←».
pub fn lookup(root: &Path, elf: &Path, addrs: &[u64]) -> Vec<String> {
    if addrs.is_empty() {
        return Vec::new();
    }
    let mut cmd = Command::new("addr2line");
    // Разбор опирается на «at» и «(inlined by)» — они переводятся локалью.
    cmd.env("LC_ALL", "C")
        .args(["-a", "-f", "-C", "-i", "-p", "-e"])
        .arg(elf);
    for a in addrs {
        cmd.arg(format!("{a:#x}"));
    }
    let Some(out) = util::capture(&mut cmd).filter(|o| o.status.success()) else {
        return vec!["?".to_string(); addrs.len()];
    };
    let mut result: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.starts_with("0x") {
            let body = line.split_once(": ").map_or(line, |(_, b)| b);
            result.push(shorten(root, body));
        } else if let Some(last) = result.last_mut() {
            last.push_str(" ← ");
            last.push_str(&shorten(
                root,
                line.trim().trim_start_matches("(inlined by) "),
            ));
        }
    }
    result.resize(addrs.len(), "?".to_string());
    // Адреса данных и кода без DWARF: ближайший символ из таблицы символов.
    if result.iter().any(|r| r.starts_with("??")) {
        let symbols = symbol_table(elf);
        for (text, addr) in result.iter_mut().zip(addrs) {
            if text.starts_with("??")
                && let Some(near) = nearest(&symbols, *addr)
            {
                *text = near;
            }
        }
    }
    result
}

/// Таблица символов `nm -n -C`: (адрес, имя), по возрастанию адреса.
fn symbol_table(elf: &Path) -> Vec<(u64, String)> {
    let mut cmd = Command::new("nm");
    cmd.env("LC_ALL", "C")
        .args(["-n", "-C", "--defined-only"])
        .arg(elf);
    let Some(out) = util::capture(&mut cmd).filter(|o| o.status.success()) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let addr = u64::from_str_radix(parts.next()?, 16).ok()?;
            let kind = parts.next()?;
            let name = parts.next()?;
            // Абсолютные (A) и отладочные символы не описывают места в образе.
            (!matches!(kind, "a" | "A" | "N" | "n")).then(|| (addr, name.to_string()))
        })
        .collect()
}

/// «имя+0xсмещение» для ближайшего символа не выше адреса (не дальше 1 МиБ).
fn nearest(symbols: &[(u64, String)], addr: u64) -> Option<String> {
    let i = symbols
        .partition_point(|(a, _)| *a <= addr)
        .checked_sub(1)?;
    let (base, name) = &symbols[i];
    let off = addr - base;
    (off < 1 << 20).then(|| format!("{name}+{off:#x} [символ]"))
}

/// Убрать корень workspace и /rustc/<хеш>/library/ из путей, а у кода без
/// строк DWARF (ассемблер) — бессмысленное «at <имя единицы компиляции>:?».
fn shorten(root: &Path, text: &str) -> String {
    let text = match text.rsplit_once(" at ") {
        Some((func, place)) if place.ends_with(":?") && !place.contains('/') => {
            format!("{func} [asm]")
        }
        _ => text.to_string(),
    };
    let mut s = text.replace(&format!("{}/", root.display()), "");
    while let Some(i) = s.find("/rustc/") {
        match s[i..].find("/library/") {
            Some(rel) => s.replace_range(i..i + rel + "/library/".len(), ""),
            None => break,
        }
    }
    s
}

/// Кадры бэктрейса из событий `@aid:bt`: адрес возврата − 4 = инструкция вызова.
pub fn backtrace(root: &Path, elf: &Path, outcome: &Outcome) -> Vec<Frame> {
    let pcs: Vec<u64> = outcome
        .events_named("bt")
        .filter_map(|e| parse_hex(e.get("pc")?))
        .collect();
    let addrs: Vec<u64> = pcs.iter().map(|pc| pc.saturating_sub(4)).collect();
    let texts = if available() {
        lookup(root, elf, &addrs)
    } else {
        vec!["(нет addr2line)".to_string(); addrs.len()]
    };
    pcs.iter()
        .zip(texts)
        .enumerate()
        .map(|(n, (pc, text))| Frame { n, pc: *pc, text })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_paths() {
        let root = Path::new("/w/AID Core");
        let s = shorten(
            root,
            "f at /w/AID Core/kernel/a.rs:3 ← g at /rustc/abc123/library/core/src/x.rs:9",
        );
        assert_eq!(s, "f at kernel/a.rs:3 ← g at core/src/x.rs:9");
        assert_eq!(
            shorten(root, "aid_el1_trampoline at 9knlqepm8s7o:?"),
            "aid_el1_trampoline [asm]"
        );
        assert_eq!(parse_hex("0x1f"), Some(31));
        let syms = vec![(0x100, "a".to_string()), (0x200, "b".to_string())];
        assert_eq!(nearest(&syms, 0x208).as_deref(), Some("b+0x8 [символ]"));
        assert_eq!(nearest(&syms, 0x80), None);
    }
}
