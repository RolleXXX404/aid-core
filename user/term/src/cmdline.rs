// SPDX-License-Identifier: Apache-2.0
//! Строка команды оболочки (Э4, ADR 063): слова и звенья конвейера, без кучи.
//!
//! Слова делит пробел; `|` вне кавычек делит звенья. `'…'` — буквально, `"…"` — буквально, кроме
//! `\"` и `\\`, `\` вне кавычек — следующий знак буквально (`\` в конце строки — сам `\`). Слово,
//! в котором было что-то из этого, — «буквальное» (`Kind::Quoted`): `"+x"` и `--` в кавычках
//! оболочка не примет за capability и конец ключей. Незакрытая кавычка — ошибка.
//!
//! Строка — недоверенный ввод (оператор или набранное заранее): пределы — `LINE_MAX` байт и
//! `WORDS_MAX` слов и разделителей, фаззер `shell-words` с оракулом «записать обратно в кавычках и
//! разобрать заново — то же самое».

use aid_abi::term::LINE_MAX;

/// Слов и разделителей `|` в строке не больше.
pub const WORDS_MAX: usize = 64;

/// Вид слова.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Без кавычек и `\`.
    Word,
    /// С кавычками или `\` — текст буквально.
    Quoted,
    /// Разделитель звеньев `|`.
    Pipe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Кавычка не закрыта.
    Unclosed,
    /// Слов больше `WORDS_MAX`.
    TooMany,
}

/// Разобранная строка: тексты слов подряд в буфере.
pub struct Words {
    buf: [u8; LINE_MAX],
    used: usize,
    items: [(u16, u16, Kind); WORDS_MAX],
    n: usize,
}

impl Words {
    pub fn parse(line: &str) -> Result<Words, Error> {
        let mut w = Words { buf: [0; LINE_MAX], used: 0, items: [(0, 0, Kind::Word); WORDS_MAX], n: 0 };
        // Начатое слово: начало в буфере и было ли в нём буквальное.
        let mut word: Option<(usize, bool)> = None;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match c {
                ' ' => w.end(&mut word)?,
                '|' => {
                    w.end(&mut word)?;
                    w.push(w.used, w.used, Kind::Pipe)?;
                }
                '\'' | '"' => {
                    let start = word.map_or(w.used, |(s, _)| s);
                    word = Some((start, true));
                    let mut closed = false;
                    while let Some(q) = chars.next() {
                        if q == c {
                            closed = true;
                            break;
                        }
                        if c == '"' && q == '\\' {
                            // `\"` и `\\` — знак; прочее — `\` и знак.
                            match chars.clone().next() {
                                Some(n @ ('"' | '\\')) => {
                                    chars.next();
                                    w.put(n);
                                }
                                _ => w.put('\\'),
                            }
                            continue;
                        }
                        w.put(q);
                    }
                    if !closed {
                        return Err(Error::Unclosed);
                    }
                }
                '\\' => {
                    let start = word.map_or(w.used, |(s, _)| s);
                    word = Some((start, true));
                    w.put(chars.next().unwrap_or('\\'));
                }
                c => {
                    if word.is_none() {
                        word = Some((w.used, false));
                    }
                    w.put(c);
                }
            }
        }
        w.end(&mut word)?;
        Ok(w)
    }

    /// Знак в буфер (строка не длиннее `LINE_MAX` — снятые кавычки её только укорачивают).
    fn put(&mut self, c: char) {
        let n = c.len_utf8();
        if self.used + n <= LINE_MAX {
            c.encode_utf8(&mut self.buf[self.used..self.used + n]);
            self.used += n;
        }
    }

    fn end(&mut self, word: &mut Option<(usize, bool)>) -> Result<(), Error> {
        match word.take() {
            Some((start, quoted)) => self.push(start, self.used, if quoted { Kind::Quoted } else { Kind::Word }),
            None => Ok(()),
        }
    }

    fn push(&mut self, start: usize, end: usize, kind: Kind) -> Result<(), Error> {
        let slot = self.items.get_mut(self.n).ok_or(Error::TooMany)?;
        *slot = (start as u16, (end - start) as u16, kind);
        self.n += 1;
        Ok(())
    }

    /// Слов и разделителей.
    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Слово `i`: текст и вид (у `|` текст пуст).
    pub fn get(&self, i: usize) -> (&str, Kind) {
        let (s, l, k) = self.items[i];
        let (s, l) = (usize::from(s), usize::from(l));
        (core::str::from_utf8(&self.buf[s..s + l]).unwrap_or(""), k)
    }

    /// Есть ли разделитель звеньев.
    pub fn piped(&self) -> bool {
        self.items[..self.n].iter().any(|i| i.2 == Kind::Pipe)
    }

    /// Звенья — номера слов между разделителями (пустое звено — пустой диапазон).
    pub fn stages(&self) -> impl Iterator<Item = core::ops::Range<usize>> + '_ {
        let mut from = 0;
        let mut done = false;
        core::iter::from_fn(move || {
            if done {
                return None;
            }
            let end = (from..self.n).find(|&i| self.items[i].2 == Kind::Pipe).unwrap_or(self.n);
            let r = from..end;
            done = end == self.n;
            from = end + 1;
            Some(r)
        })
    }
}

#[cfg(test)]
mod tests;
