// SPDX-License-Identifier: Apache-2.0
//! Записи снимка строками.
//!
//! Машинная строка — `@aid:diag section=<раздел> <поле>=<значение> …`: так ядро печатает
//! аварийную сводку (журнал, порт, QR), aidctl разбирает её обратно ([`parse_line`]).
//! Значения: числа десятичные, `Hex*` — `0x…`, «нет» — `-`, имена — из таблицы раздела,
//! флаги — имена через запятую, массивы — числа через запятую, текст — в кавычках с
//! экранированием (`\"`, `\\`, `\n`, `\r`, `\u{…}` — как `console::Quoted` ядра).
//!
//! Строка разбирается как недоверенный ввод (журнал с платы): неизвестные поля пропускаются
//! (новый писатель), значение вне поля — ошибка, а не обрезка.

use core::fmt::{self, Write};

use crate::field::{Field, Kind, Rec, Record};
use crate::section::{self, Section};

/// Префикс машинной строки.
pub const PREFIX: &str = "@aid:diag";

/// Значение поля в машинной строке.
pub struct Value<'a, R: Record + ?Sized>(pub &'a R, pub &'a Field);

impl<R: Record + ?Sized> fmt::Display for Value<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (r, field) = (self.0, self.1);
        let v = r.get(field);
        match field.kind {
            Kind::U8 | Kind::U16 | Kind::U32 | Kind::U64 | Kind::Ns | Kind::Bytes => {
                write!(f, "{v}")
            }
            Kind::I64 => write!(f, "{}", v as i64),
            Kind::Hex32 | Kind::Hex64 => write!(f, "{v:#x}"),
            Kind::Opt8 | Kind::Opt16 | Kind::Opt32 => {
                if Some(v) == field.kind.none() {
                    f.write_char('-')
                } else {
                    write!(f, "{v}")
                }
            }
            Kind::Name(names) => match names.get(v as usize) {
                Some(name) => f.write_str(name),
                None => write!(f, "{v}"),
            },
            Kind::Flags(names) => flags(f, names, v),
            Kind::Text(_) => quoted(f, r.text(field)),
            Kind::List16(n) | Kind::List32(n) => {
                for i in 0..usize::from(n) {
                    if i > 0 {
                        f.write_char(',')?;
                    }
                    write!(f, "{}", r.item(field, i))?;
                }
                Ok(())
            }
        }
    }
}

fn flags(f: &mut fmt::Formatter<'_>, names: &[&str], v: u64) -> fmt::Result {
    if v == 0 {
        return f.write_char('-');
    }
    let mut first = true;
    let mut rest = v;
    for (i, name) in names.iter().enumerate().take(8) {
        if v & (1 << i) != 0 {
            if !first {
                f.write_char(',')?;
            }
            f.write_str(name)?;
            first = false;
            rest &= !(1 << i);
        }
    }
    if rest != 0 {
        if !first {
            f.write_char(',')?;
        }
        write!(f, "{rest:#x}")?;
    }
    Ok(())
}

/// Текст в кавычках с экранированием; неверный UTF-8 — `\u{fffd}`.
fn quoted(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    f.write_char('"')?;
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                '\n' => f.write_str("\\n")?,
                '\r' => f.write_str("\\r")?,
                c if c.is_control() => write!(f, "\\u{{{:x}}}", u32::from(c))?,
                c => f.write_char(c)?,
            }
        }
        if !chunk.invalid().is_empty() {
            f.write_str("\\u{fffd}")?;
        }
    }
    f.write_char('"')
}

/// Поля записи машинной строки без префикса: `section=<раздел> <поле>=<значение> …` (монитор
/// пишет их со своим префиксом `@mon`).
pub struct Fields<'a, R: Record + ?Sized>(pub &'a Section, pub &'a R);

impl<R: Record + ?Sized> fmt::Display for Fields<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (s, r) = (self.0, self.1);
        write!(f, "section={}", s.name)?;
        for field in s.fields {
            write!(f, " {}={}", field.name, Value(r, field))?;
        }
        Ok(())
    }
}

/// Машинная строка записи ядра (без перевода строки).
pub struct Line<'a, R: Record + ?Sized>(pub &'a Section, pub &'a R);

impl<R: Record + ?Sized> fmt::Display for Line<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX} {}", Fields(self.0, self.1))
    }
}

/// Почему строка не разобрана.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Не `@aid:diag section=…`.
    NotRecord,
    /// Раздел неизвестен этому читателю.
    Section,
    /// Токен без `=` или незакрытые кавычки.
    Syntax,
    /// Значение поля не разобрано (или не помещается в поле).
    Value(&'static str),
}

/// Токен строки: ключ и значение (у значения в кавычках — тело без кавычек, экранированное).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token<'a> {
    pub key: &'a str,
    pub value: &'a str,
    pub quoted: bool,
}

/// Токены `k=v` через пробелы; значение в кавычках может содержать пробелы и `\"`.
#[derive(Clone, Debug)]
pub struct Tokens<'a> {
    rest: &'a str,
    failed: bool,
}

/// Токены строки после префикса — первого слова на `@` (`@aid:diag` ядра, `@mon` монитора;
/// префикс необязателен).
pub fn tokens(line: &str) -> Tokens<'_> {
    let line = line.trim_end_matches(['\n', '\r']);
    let rest = match line.strip_prefix('@') {
        Some(after) => after.find(' ').map_or("", |i| &after[i..]),
        None => line,
    };
    Tokens {
        rest,
        failed: false,
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Result<Token<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let s = self.rest.trim_start_matches(' ');
        if s.is_empty() {
            self.rest = s;
            return None;
        }
        let fail = |t: &mut Tokens<'a>| {
            t.failed = true;
            Some(Err(Error::Syntax))
        };
        let Some(eq) = s.find('=') else {
            return fail(self);
        };
        let key = &s[..eq];
        if key.is_empty() || key.contains(' ') {
            return fail(self);
        }
        let after = &s[eq + 1..];
        if let Some(body) = after.strip_prefix('"') {
            // Конец — первая кавычка не после `\` (`\x` — пара знаков).
            let bytes = body.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i += 2,
                    b'"' => break,
                    _ => i += 1,
                }
            }
            if i >= bytes.len() {
                return fail(self);
            }
            let value = &body[..i];
            let tail = &body[i + 1..];
            if !(tail.is_empty() || tail.starts_with(' ')) {
                return fail(self);
            }
            self.rest = tail;
            Some(Ok(Token {
                key,
                value,
                quoted: true,
            }))
        } else {
            let end = after.find(' ').unwrap_or(after.len());
            self.rest = &after[end..];
            Some(Ok(Token {
                key,
                value: &after[..end],
                quoted: false,
            }))
        }
    }
}

/// Раскрыть экранирование тела в `out`; ответ — длина. Не помещается или неверное
/// экранирование — `None`.
pub fn unescape(body: &str, out: &mut [u8]) -> Option<usize> {
    let mut n = 0;
    let mut push = |c: char, n: &mut usize| -> Option<()> {
        let mut buf = [0u8; 4];
        let s = c.encode_utf8(&mut buf);
        let dst = out.get_mut(*n..*n + s.len())?;
        dst.copy_from_slice(s.as_bytes());
        *n += s.len();
        Some(())
    };
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            push(c, &mut n)?;
            continue;
        }
        let e = match chars.next()? {
            '"' => '"',
            '\\' => '\\',
            'n' => '\n',
            'r' => '\r',
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                let mut v: u32 = 0;
                let mut digits = 0;
                loop {
                    let d = chars.next()?;
                    if d == '}' {
                        break;
                    }
                    v = v.checked_mul(16)?.checked_add(d.to_digit(16)?)?;
                    digits += 1;
                    if digits > 6 {
                        return None;
                    }
                }
                if digits == 0 {
                    return None;
                }
                char::from_u32(v)?
            }
            _ => return None,
        };
        push(e, &mut n)?;
    }
    Some(n)
}

/// Число без знака: десятичное или `0x…`.
fn parse_u64(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(h) if !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            u64::from_str_radix(h, 16).ok()
        }
        Some(_) => None,
        None if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        None => None,
    }
}

/// Значение помещается в `size` байт.
fn fits(v: u64, size: usize) -> bool {
    size >= 8 || v >> (8 * size) == 0
}

/// Поле записи из значения токена.
fn set_value(r: &mut Rec, f: &'static Field, t: &Token<'_>) -> Result<(), Error> {
    let bad = Err(Error::Value(f.name));
    match f.kind {
        Kind::Text(n) => {
            if !t.quoted {
                return bad;
            }
            let mut buf = [0u8; 255];
            let Some(len) = unescape(t.value, &mut buf[..usize::from(n)]) else {
                return bad;
            };
            r.set_text(f, &buf[..len]);
            return Ok(());
        }
        _ if t.quoted => return bad,
        _ => {}
    }
    let v = t.value;
    let size = f.kind.scalar();
    let value = match f.kind {
        Kind::I64 => {
            let n = match v.strip_prefix('-') {
                Some(m) => parse_u64(m).filter(|&m| m <= 1 << 63).map(|m| (m as i64).wrapping_neg()),
                None => parse_u64(v).filter(|&m| m < 1 << 63).map(|m| m as i64),
            };
            match n {
                Some(n) if !v.starts_with("0x") && !v.starts_with("-0x") => n as u64,
                _ => return bad,
            }
        }
        Kind::Hex32 | Kind::Hex64 => match v.strip_prefix("0x") {
            Some(_) => match parse_u64(v) {
                Some(n) => n,
                None => return bad,
            },
            None => return bad,
        },
        Kind::Opt8 | Kind::Opt16 | Kind::Opt32 if v == "-" => f.kind.none().unwrap_or(0),
        Kind::Name(names) => match names.iter().position(|&n| n == v) {
            Some(i) => i as u64,
            None => match parse_u64(v).filter(|_| !v.starts_with("0x")) {
                Some(n) => n,
                None => return bad,
            },
        },
        Kind::Flags(names) => {
            if v == "-" {
                0
            } else {
                let mut bits = 0u64;
                for part in v.split(',') {
                    if let Some(i) = names.iter().take(8).position(|&n| n == part) {
                        bits |= 1 << i;
                    } else if part.starts_with("0x")
                        && let Some(n) = parse_u64(part)
                    {
                        bits |= n;
                    } else {
                        return bad;
                    }
                }
                bits
            }
        }
        Kind::List16(n) | Kind::List32(n) => {
            let mut parts = v.split(',');
            for i in 0..usize::from(n) {
                let Some(p) = parts.next() else {
                    return bad;
                };
                match parse_u64(p).filter(|&x| fits(x, size) && !p.starts_with("0x")) {
                    Some(x) => r.set_item(f, i, x),
                    None => return bad,
                }
            }
            if parts.next().is_some() {
                return bad;
            }
            return Ok(());
        }
        _ => match parse_u64(v).filter(|_| !v.starts_with("0x")) {
            Some(n) => n,
            None => return bad,
        },
    };
    if !fits(value, size) {
        return bad;
    }
    r.set(f, value);
    Ok(())
}

/// Разобрать машинную строку записи (`@aid:diag section=… …`): раздел и запись. Неизвестные
/// поля пропускаются, недостающие — нули.
pub fn parse_line(line: &str) -> Result<(&'static Section, Rec), Error> {
    let mut toks = tokens(line);
    let first = toks.next().ok_or(Error::NotRecord)??;
    if first.key != "section" || first.quoted {
        return Err(Error::NotRecord);
    }
    let s = section::by_name(first.value).ok_or(Error::Section)?;
    let mut r = Rec::new();
    for t in toks {
        let t = t?;
        if let Some(f) = s.field(t.key) {
            set_value(&mut r, f, &t)?;
        }
    }
    Ok((s, r))
}

/// Значение поля для человека: время и байты — в единицах, прочее — как в машинной строке.
pub struct Human<'a, R: Record + ?Sized>(pub &'a R, pub &'a Field);

impl<R: Record + ?Sized> fmt::Display for Human<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0.get(self.1);
        match self.1.kind {
            Kind::Ns => scaled(f, v, &[(1_000_000_000, "с"), (1_000_000, "мс"), (1_000, "мкс")], "нс"),
            Kind::Bytes => scaled(f, v, &[(1 << 40, "ТиБ"), (1 << 30, "ГиБ"), (1 << 20, "МиБ"), (1 << 10, "КиБ")], "Б"),
            _ => write!(f, "{}", Value(self.0, self.1)),
        }
    }
}

/// «12,5 мс»: наибольшая единица не больше значения, одна цифра после запятой.
fn scaled(f: &mut fmt::Formatter<'_>, v: u64, units: &[(u64, &str)], base: &str) -> fmt::Result {
    for &(unit, name) in units {
        if v >= unit {
            let whole = v / unit;
            let tenth = (v % unit) / (unit / 10);
            return if tenth == 0 {
                write!(f, "{whole} {name}")
            } else {
                write!(f, "{whole},{tenth} {name}")
            };
        }
    }
    write!(f, "{v} {base}")
}

/// Длина строки в знаках (для выравнивания столбцов).
struct Width(usize);

impl Write for Width {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.chars().count();
        Ok(())
    }
}

fn width(args: fmt::Arguments<'_>) -> usize {
    let mut w = Width(0);
    let _ = w.write_fmt(args);
    w.0
}

/// Наибольшее число столбцов таблицы (полей раздела).
const MAX_COLUMNS: usize = 32;

/// Таблица раздела для человека: заголовок раздела, строка имён полей, по строке на запись;
/// столбцы выровнены по самому широкому значению.
pub fn table<R: Record, I: Iterator<Item = R> + Clone>(
    w: &mut dyn Write,
    s: &Section,
    records: I,
) -> fmt::Result {
    let fields = &s.fields[..s.fields.len().min(MAX_COLUMNS)];
    let mut widths = [0usize; MAX_COLUMNS];
    for (i, f) in fields.iter().enumerate() {
        widths[i] = f.name.chars().count();
    }
    let mut count = 0;
    for r in records.clone() {
        count += 1;
        for (i, f) in fields.iter().enumerate() {
            widths[i] = widths[i].max(width(format_args!("{}", Human(&r, f))));
        }
    }
    writeln!(w, "{} ({count}):", s.title)?;
    let last = fields.len().saturating_sub(1);
    for (i, f) in fields.iter().enumerate() {
        cell(w, format_args!("{}", f.name), widths[i], i == last)?;
    }
    w.write_char('\n')?;
    for r in records {
        for (i, f) in fields.iter().enumerate() {
            cell(w, format_args!("{}", Human(&r, f)), widths[i], i == last)?;
        }
        w.write_char('\n')?;
    }
    Ok(())
}

/// Ячейка: два пробела, значение, дополнение до ширины столбца (у последнего — без хвоста).
fn cell(w: &mut dyn Write, value: fmt::Arguments<'_>, wide: usize, last: bool) -> fmt::Result {
    w.write_str("  ")?;
    w.write_fmt(value)?;
    if !last {
        for _ in width(value)..wide {
            w.write_char(' ')?;
        }
    }
    Ok(())
}
