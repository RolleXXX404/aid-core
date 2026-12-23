// SPDX-License-Identifier: Apache-2.0
//! Декодер клавиш режима KEYS (Э3, ADR 062; концепт TTY 6.3): байты терминала → `KEY` протокола
//! сеанса (`aid_abi::term::key`).
//!
//! Понимает VT100 и xterm: CSI и SS3 (`ESC [ A`, `ESC O P`, `ESC [ 3 ~`), модификаторы xterm
//! (`ESC [ 1 ; 5 C` — Ctrl+→: параметр 1 + Shift·1 + Alt·2 + Ctrl·4, Meta·8 отбрасывается),
//! F1–F5 консоли Linux (`ESC [ [ A`), rxvt (`ESC [ 7 ~`, Alt — `ESC ESC [ A`), Shift+Tab
//! (`ESC [ Z`). Alt+клавиша — приставкой ESC, Ctrl+буква — C0. Неизвестная последовательность
//! или длиннее `SEQ_MAX` отбрасывается целиком (до завершающего байта), и её параметры не
//! становятся клавишами. Одиночный ESC отдаётся по сроку (`timeout`, `ESC_NS` у `tty`).
//! Ctrl+C (0x03) — всегда `Intr` и сброс разбора, кроме `INTR_AS_KEY`. Неверный UTF-8 — U+FFFD.
//!
//! Устройство недоверенное (Н5): разбор без кучи, состояние ограничено (`PARAMS_MAX`,
//! `SEQ_MAX`), каждая выданная клавиша проходит строгий разбор протокола (фаззер `term-keys`).

use aid_abi::term::key;
use aid_abi::term::session::Key;

use crate::utf8::{Step, Utf8};

/// Последовательность клавиши после `ESC [` или `ESC O` не длиннее, байт.
pub const SEQ_MAX: u8 = 32;
/// Числовых параметров не больше (`ESC [ 1 ; 5 C` — два).
pub const PARAMS_MAX: usize = 4;
/// Значение параметра не больше.
const VALUE_MAX: u32 = 9999;

/// Итог разбора.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Key(Key),
    /// Ctrl+C (без `INTR_AS_KEY`).
    Intr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ground,
    /// После ESC.
    Esc,
    /// `ESC [` — до завершающего байта.
    Csi,
    /// `ESC O` — до завершающего байта.
    Ss3,
}

/// Декодер одного терминала.
#[derive(Clone, Copy, Debug)]
pub struct Keys {
    utf8: Utf8,
    state: State,
    /// Следующей клавише — Alt (приставка ESC).
    alt: bool,
    /// В состоянии `Esc`: ESC перед этим ESC (`ESC ESC [ A` — Alt+↑ у rxvt; `ESC ESC x` — ESC
    /// и Alt+x).
    esc2: bool,
    params: [u16; PARAMS_MAX],
    /// Параметров начато (0 — ни одного байта параметров).
    n: u8,
    /// Байт после `ESC [` или `ESC O`.
    len: u8,
    /// Не из таблицы: дочитать до завершающего и отбросить.
    bad: bool,
    /// `ESC [ [` — F1–F5 консоли Linux.
    bracket: bool,
    /// Прошлый знак — CR: LF сразу за ним — та же клавиша Enter.
    cr: bool,
}

impl Default for Keys {
    fn default() -> Keys {
        Keys::new()
    }
}

impl Keys {
    pub const fn new() -> Keys {
        Keys {
            utf8: Utf8::new(),
            state: State::Ground,
            alt: false,
            esc2: false,
            params: [0; PARAMS_MAX],
            n: 0,
            len: 0,
            bad: false,
            bracket: false,
            cr: false,
        }
    }

    /// Не завершён знак UTF-8 или управляющая последовательность.
    pub fn pending(&self) -> bool {
        self.state != State::Ground || self.utf8.pending()
    }

    /// В Ground собирается и обычный знак UTF-8, и знак после Alt.
    /// У них нет неоднозначности с одиночным ESC.
    pub(crate) fn escape_pending(&self) -> bool {
        self.state != State::Ground
    }

    /// Забыть начатое (смена режима, SAK).
    pub fn reset(&mut self) {
        *self = Keys::new();
    }

    /// Принятый байт; итоги (до трёх) — в `f`.
    pub fn feed(&mut self, b: u8, intr_as_key: bool, mut f: impl FnMut(Event)) {
        match self.state {
            State::Ground => self.ground_byte(b, intr_as_key, &mut f),
            State::Esc => self.esc(b, intr_as_key, &mut f),
            State::Csi => self.csi(b, intr_as_key, &mut f),
            State::Ss3 => self.ss3(b, intr_as_key, &mut f),
        }
    }

    /// Срок вышел: одиночный ESC — клавиша ESC, `ESC [` — Alt+[, `ESC O` — Alt+O, оборванный
    /// знак UTF-8 — U+FFFD, прочая начатая последовательность — отброшена.
    pub fn timeout(&mut self, mut f: impl FnMut(Event)) {
        match self.state {
            State::Esc => {
                if core::mem::take(&mut self.esc2) {
                    self.emit(key::ESC, 0, 0, &mut f);
                }
                self.emit(key::ESC, 0, 0, &mut f);
            }
            State::Csi if self.len == 0 => self.emit(key::CHAR, key::ALT, '[' as u32, &mut f),
            State::Ss3 if self.len == 0 => self.emit(key::CHAR, key::ALT, 'O' as u32, &mut f),
            State::Csi | State::Ss3 => self.alt = false,
            State::Ground => {
                if self.utf8.pending() {
                    self.utf8.reset();
                    self.emit(key::CHAR, 0, 0xfffd, &mut f);
                }
            }
        }
        self.state = State::Ground;
    }

    fn begin(&mut self, s: State) {
        self.state = s;
        self.params = [0; PARAMS_MAX];
        self.n = 0;
        self.len = 0;
        self.bad = false;
        self.bracket = false;
        if s == State::Esc {
            self.esc2 = false;
        }
    }

    fn emit(&mut self, code: u16, mods: u8, ch: u32, f: &mut impl FnMut(Event)) {
        let mods = if core::mem::take(&mut self.alt) { mods | key::ALT } else { mods };
        f(Event::Key(Key { code, mods, ch }));
    }

    fn ground_byte(&mut self, b: u8, intr_as_key: bool, f: &mut impl FnMut(Event)) {
        let mut u = self.utf8;
        u.feed(b, |s| self.ground(s, intr_as_key, f));
        self.utf8 = u;
    }

    fn ground(&mut self, s: Step, intr_as_key: bool, f: &mut impl FnMut(Event)) {
        let c = match s {
            Step::Pending => return,
            Step::Invalid => '\u{fffd}',
            Step::Char(c) => c,
        };
        let cr = core::mem::replace(&mut self.cr, c == '\r');
        let (code, mods, ch) = match c {
            '\x1b' => return self.begin(State::Esc),
            '\x03' if !intr_as_key => {
                self.alt = false;
                return f(Event::Intr);
            }
            '\r' => (key::ENTER, 0, 0),
            '\n' if cr => return,
            '\n' => (key::ENTER, 0, 0),
            '\t' => (key::TAB, 0, 0),
            '\x08' | '\x7f' => (key::BACKSPACE, 0, 0),
            '\0' => (key::CHAR, key::CTRL, ' ' as u32),
            '\x01'..='\x1a' => (key::CHAR, key::CTRL, c as u32 + 0x60),
            '\x1c'..='\x1f' => (key::CHAR, key::CTRL, c as u32 + 0x40),
            // C1 CSI и SS3 восьмибитного терминала в форме UTF-8.
            '\u{9b}' => return self.begin(State::Csi),
            '\u{8f}' => return self.begin(State::Ss3),
            c if aid_abi::term::is_control(c) => {
                self.alt = false;
                return;
            }
            c => (key::CHAR, 0, c as u32),
        };
        self.emit(code, mods, ch, f);
    }

    fn esc(&mut self, b: u8, intr_as_key: bool, f: &mut impl FnMut(Event)) {
        match b {
            b'[' | b'O' => {
                self.alt = core::mem::take(&mut self.esc2);
                self.begin(if b == b'[' { State::Csi } else { State::Ss3 });
            }
            0x1b => {
                if self.esc2 {
                    self.emit(key::ESC, 0, 0, f);
                }
                self.esc2 = true;
            }
            _ => {
                // Alt+клавиша; ESC перед этим ESC — отдельной клавишей.
                if core::mem::take(&mut self.esc2) {
                    self.emit(key::ESC, 0, 0, f);
                }
                self.state = State::Ground;
                self.alt = true;
                self.ground_byte(b, intr_as_key, f);
            }
        }
    }

    /// Последовательность оборвана байтом `b` (C0, DEL, не ASCII, ESC): она отброшена, `b` —
    /// как обычно.
    fn abort(&mut self, b: u8, intr_as_key: bool, f: &mut impl FnMut(Event)) {
        self.alt = false;
        if b == 0x1b {
            return self.begin(State::Esc);
        }
        self.state = State::Ground;
        self.ground_byte(b, intr_as_key, f);
    }

    fn digit(&mut self, b: u8) {
        if self.n == 0 {
            self.n = 1;
        }
        let i = usize::from(self.n) - 1;
        let v = u32::from(self.params[i]) * 10 + u32::from(b - b'0');
        if v > VALUE_MAX {
            self.bad = true;
        } else {
            self.params[i] = v as u16;
        }
    }

    fn csi(&mut self, b: u8, intr_as_key: bool, f: &mut impl FnMut(Event)) {
        let first = self.len == 0;
        self.len = self.len.saturating_add(1);
        if self.len > SEQ_MAX {
            self.bad = true;
        }
        match b {
            b'0'..=b'9' => self.digit(b),
            b';' => {
                if self.n == 0 {
                    self.n = 1;
                }
                if usize::from(self.n) < PARAMS_MAX {
                    self.n += 1;
                } else {
                    self.bad = true;
                }
            }
            b'[' if first => self.bracket = true,
            0x20..=0x3f => self.bad = true,
            0x40..=0x7e => {
                self.state = State::Ground;
                match self.csi_key(b) {
                    Some((code, mods)) if !self.bad => self.emit(code, mods, 0, f),
                    _ => self.alt = false,
                }
            }
            _ => self.abort(b, intr_as_key, f),
        }
    }

    fn ss3(&mut self, b: u8, intr_as_key: bool, f: &mut impl FnMut(Event)) {
        self.len = self.len.saturating_add(1);
        match b {
            b'0'..=b'9' if self.n == 0 => {
                self.n = 1;
                self.params[0] = u16::from(b - b'0');
            }
            0x20..=0x3f => self.bad = true,
            0x40..=0x7e => {
                self.state = State::Ground;
                let m = if self.n == 1 { self.params[0].max(1) } else { 1 };
                match (letter_key(b), modifiers(m)) {
                    (Some(code), Some(mods)) if !self.bad => self.emit(code, mods, 0, f),
                    _ => self.alt = false,
                }
            }
            _ => self.abort(b, intr_as_key, f),
        }
    }

    /// Клавиша CSI по завершающему байту и параметрам.
    fn csi_key(&self, fin: u8) -> Option<(u16, u8)> {
        let p = &self.params[..usize::from(self.n)];
        if self.bracket {
            return match (fin, p) {
                (b'A'..=b'E', []) => Some((key::F1 + u16::from(fin - b'A'), 0)),
                _ => None,
            };
        }
        let (first, m) = match *p {
            [] => (1, 1),
            [a] => (a.max(1), 1),
            [a, m] => (a.max(1), m.max(1)),
            _ => return None,
        };
        let mods = modifiers(m)?;
        match fin {
            b'~' if !p.is_empty() => tilde_key(first).map(|code| (code, mods)),
            b'Z' if first == 1 => Some((key::TAB, mods | key::SHIFT)),
            _ if first == 1 => letter_key(fin).map(|code| (code, mods)),
            _ => None,
        }
    }
}

/// Модификаторы xterm: параметр 1 + Shift·1 + Alt·2 + Ctrl·4 (+ Meta·8 — отбрасывается).
fn modifiers(m: u16) -> Option<u8> {
    m.checked_sub(1).filter(|&v| v < 16).map(|v| v as u8 & key::MODS)
}

/// Клавиша по букве CSI или SS3: стрелки, Home, End, F1–F4.
fn letter_key(fin: u8) -> Option<u16> {
    Some(match fin {
        b'A' => key::UP,
        b'B' => key::DOWN,
        b'C' => key::RIGHT,
        b'D' => key::LEFT,
        b'H' => key::HOME,
        b'F' => key::END,
        b'P'..=b'S' => key::F1 + u16::from(fin - b'P'),
        _ => return None,
    })
}

/// Клавиша `ESC [ n ~` (VT220, xterm, rxvt).
fn tilde_key(n: u16) -> Option<u16> {
    Some(match n {
        1 | 7 => key::HOME,
        2 => key::INSERT,
        3 => key::DELETE,
        4 | 8 => key::END,
        5 => key::PAGE_UP,
        6 => key::PAGE_DOWN,
        11..=15 => key::F1 + (n - 11),
        17..=21 => key::F1 + 5 + (n - 17),
        23 | 24 => key::F1 + 10 + (n - 23),
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
