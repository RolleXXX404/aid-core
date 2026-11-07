//! aid-term — дисциплина строки терминала для драйверов консоли в EL0 (ADR 047).
//!
//! Терминал по ту сторону последовательного порта сам ввод не отражает: строку ведёт драйвер.
//! `Editor` разбирает принятые байты — эхо, `Backspace` (UTF-8 — со всеми байтами знака),
//! `Enter` (CR, LF или CRLF — одна строка), escape-последовательности клавиш (стрелки и
//! прочее отбрасываются целиком, а не попадают в строку). `Output` готовит вывод клиента к
//! порту: `\n` → `\r\n`, управляющие байты (кроме `\t`) отбрасываются, `@` в начале строки
//! экранируется — строку `@aid:` в журнале пишет только ядро (S3).
//!
//! Протокол канала «клиент — драйвер консоли» (`uart`, `vcon`): клиент пишет текст, драйвер
//! отдаёт готовые строки ввода (с `\r` на конце). Пустое сообщение клиента — **барьер вывода**:
//! драйвер отвечает пустым сообщением, когда всё, что клиент написал раньше, уже отдано
//! устройству (`uart` — в FIFO порта, `vcon` — устройство забрало буферы передачи). Так клиент
//! знает, что его текст в порту раньше того, что напишут после (журнал ядра в тот же порт при
//! выключении), — без расчёта на время.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Барьер вывода: пустое сообщение в канале консоли (см. протокол выше).
pub const BARRIER: &[u8] = &[];

/// Длина строки ввода.
pub const LINE_MAX: usize = 256;

/// Что сделать с принятым байтом.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// Ничего: байт отброшен или поглощён (escape-последовательность, LF после CR).
    Nothing,
    /// Байт добавлен в строку — отразить его.
    Echo(u8),
    /// Последний знак убран — стереть его на экране (`ERASE`).
    Erase,
    /// Строка готова: `Editor::line`, затем `Editor::clear`.
    Enter,
}

/// Стирание знака на экране: назад, пробел, назад.
pub const ERASE: &[u8] = b"\x08 \x08";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Esc {
    None,
    /// Принят ESC.
    Start,
    /// Внутри CSI/SS3 (`ESC [`, `ESC O`): до завершающего байта.
    Seq,
}

/// Правка строки ввода.
pub struct Editor {
    line: [u8; LINE_MAX],
    len: usize,
    last_cr: bool,
    esc: Esc,
}

impl Default for Editor {
    fn default() -> Editor {
        Editor::new()
    }
}

impl Editor {
    pub const fn new() -> Editor {
        Editor {
            line: [0; LINE_MAX],
            len: 0,
            last_cr: false,
            esc: Esc::None,
        }
    }

    /// Текущая строка (без конца строки).
    pub fn line(&self) -> &[u8] {
        &self.line[..self.len]
    }

    /// Начать новую строку.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Принятый байт.
    pub fn feed(&mut self, b: u8) -> Input {
        match self.esc {
            Esc::Start => {
                self.esc = Esc::None;
                if b == b'[' || b == b'O' {
                    self.esc = Esc::Seq;
                    return Input::Nothing;
                }
                // Alt+клавиша: отбросить; управляющий байт — исполнить как обычно.
                if !is_control(b) {
                    return Input::Nothing;
                }
            }
            Esc::Seq => {
                if (0x20..=0x3f).contains(&b) {
                    return Input::Nothing;
                }
                self.esc = Esc::None;
                // Завершающий байт — конец последовательности; управляющий — исполнить.
                if (0x40..=0x7e).contains(&b) {
                    return Input::Nothing;
                }
            }
            Esc::None => {}
        }
        let lf_after_cr = self.last_cr && b == b'\n';
        self.last_cr = b == b'\r';
        match b {
            _ if lf_after_cr => Input::Nothing,
            b'\r' | b'\n' => Input::Enter,
            0x1b => {
                self.esc = Esc::Start;
                Input::Nothing
            }
            0x08 | 0x7f => {
                if self.len == 0 {
                    return Input::Nothing;
                }
                // Продолжающие байты UTF-8 (10xxxxxx) — вместе с первым байтом знака.
                while self.len > 0 && self.line[self.len - 1] & 0xc0 == 0x80 {
                    self.len -= 1;
                }
                self.len = self.len.saturating_sub(1);
                Input::Erase
            }
            b if is_control(b) => Input::Nothing,
            b => {
                if self.len == LINE_MAX {
                    return Input::Nothing;
                }
                self.line[self.len] = b;
                self.len += 1;
                Input::Echo(b)
            }
        }
    }
}

fn is_control(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

/// Вывод в порт: отслеживает начало строки своего потока.
pub struct Output {
    col0: bool,
}

impl Default for Output {
    fn default() -> Output {
        Output::new()
    }
}

impl Output {
    pub const fn new() -> Output {
        Output { col0: true }
    }

    /// Байт вывода → байты для порта (0–2): `\n` → `\r\n`; управляющие, кроме `\t`, —
    /// отбросить (ESC и прочее не должны управлять терминалом оператора); `@` в начале
    /// строки — `\@`.
    pub fn map(&mut self, b: u8, out: &mut [u8; 2]) -> usize {
        let n = match b {
            b'\n' => {
                *out = *b"\r\n";
                2
            }
            b'\t' => {
                out[0] = b;
                1
            }
            b if is_control(b) => return 0,
            b'@' if self.col0 => {
                *out = *b"\\@";
                2
            }
            b => {
                out[0] = b;
                1
            }
        };
        self.col0 = b == b'\n';
        n
    }
}

#[cfg(test)]
mod tests;
