// SPDX-License-Identifier: Apache-2.0
//! Последняя ступень вывода у драйвера порта, который делит порт с ядром (Э3, ADR 062; В-Э3-5).
//!
//! Фильтр `tty` ведёт модель экрана, но о строке ядра в порту узнаёт с опозданием: точно и
//! вовремя знает только тот, кто в порт пишет. `@`, собранный под курсор «посреди строки», после
//! строки ядра встал бы в столбец 0 — вид строки ядра на экране оператора. Поэтому драйвер порта
//! прогоняет канонический вывод `tty` через ту же модель ещё раз (`Term::replay_one`) и пишет
//! куски с флагом `console::QUIET`: ядро печатало с прошлого куска — кусок не уходит, модель
//! встаёт в начало строки (зеркало защиты — в начало строки потока), кусок собирается заново с
//! того же места входа и уходит уже без флага. Второй отказ не нужен: после любого числа строк
//! ядра состояние порта одно и то же — курсор в столбце 0, защита в начале строки.
//!
//! Кусок порта (`CONSOLE_WRITE`) — из целых единиц вывода: единица, не вошедшая целиком,
//! начинает следующий кусок (модель возвращается к состоянию до неё). В конце куска SGR — к
//! умолчанию (строка ядра цвета не наследует), в начале следующего стиль восстанавливается.
//!
//! Сколько байт вставит защита ядра, модель знает заранее (зеркало) — ответ ядра (x3) с этим
//! сверяется. Расхождение значит ошибку в модели или в ядре; чинит его перевод строки: после
//! него известны и курсор, и защита (`mismatched` — счёт, драйвер пишет о нём в журнал).

mod rx;
pub use rx::{RX_BURST, UartInput, read_uart_burst};

use aid_abi::console::WRITE_MAX;

use crate::ansi::{Sink, Term};

/// Итог записи куска в порт (`CONSOLE_WRITE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wrote {
    /// Передано байт куска (x1); порт мёртв или консоль отдана завершающему ЦП-ядру — 0.
    pub sent: usize,
    /// Печатей ядра в порт с прошлого куска (x2).
    pub lines: u32,
    /// Байт вставила защита строк журнала ядра (x3).
    pub added: usize,
}

/// Порт, в который пишет и ядро.
pub trait Port {
    /// Кусок — в порт. `quiet` (`console::QUIET`) — только если ядро с прошлого куска не
    /// печатало: печатало — не передано ничего, `lines` — сколько раз. Пустой кусок — проба.
    fn write(&mut self, chunk: &[u8], quiet: bool) -> Wrote;
}

/// Кусок порта: единицы подряд. `closed` — модель закончила сообщение (единице не хватило места
/// или кусок закончен): дальнейшее в него не идёт.
struct Chunk {
    buf: [u8; WRITE_MAX],
    len: usize,
    closed: bool,
}

impl Chunk {
    const fn new() -> Chunk {
        Chunk {
            buf: [0; WRITE_MAX],
            len: 0,
            closed: false,
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Sink for Chunk {
    fn room(&self) -> usize {
        if self.closed { 0 } else { WRITE_MAX - self.len }
    }

    fn put(&mut self, unit: &[u8]) {
        if self.closed || unit.len() > WRITE_MAX - self.len {
            self.closed = true;
            return;
        }
        self.buf[self.len..self.len + unit.len()].copy_from_slice(unit);
        self.len += unit.len();
    }

    fn cut(&mut self) {
        self.closed = true;
    }
}

/// Щит порта: модель экрана драйвера и сборка кусков.
pub struct Shield {
    term: Term,
    /// Сколько раз вставки ядра разошлись с зеркалом.
    mismatched: u32,
    /// Сколько единиц входа отброшено: не из канонического вывода.
    rejected: u32,
}

impl Shield {
    /// `ansi` и `cols` — те же, что драйвер назвал `tty` в `INFO`.
    pub const fn new(ansi: bool, cols: u16) -> Shield {
        Shield {
            term: Term::new(ansi, true, cols),
            mismatched: 0,
            rejected: 0,
        }
    }

    /// Вставки ядра разошлись с зеркалом — сколько раз (не должно случаться).
    pub const fn mismatched(&self) -> u32 {
        self.mismatched
    }

    /// Единиц не из канонического вывода отброшено.
    pub const fn rejected(&self) -> u32 {
        self.rejected
    }

    /// Начало работы с портом. Что оставил на нём прежний драйвер (где курсор, что помнит защита
    /// ядра), модель не знает; после строки ядра знает: курсор в начале строки, защита — в начале
    /// строки потока. Ядро с прошлого куска печатало (проба) — так и есть; нет — перевод строки
    /// приводит порт к тому же. Видимость курсора остаётся неизвестной.
    pub fn start(&mut self, port: &mut impl Port) {
        if port.write(&[], false).lines == 0 {
            let _ = port.write(b"\r\n", false);
        }
        self.term.kernel_line();
        // Прежний драйвер мог оставить курсор спрятанным: первый показ или скрытие от `tty`
        // (у него видимость после смены устройства тоже неизвестна) пройдёт в порт.
        self.term.forget_cursor();
    }

    /// Ядро печатало в порт (узнано пробой — пустым куском): курсор в начале строки.
    pub fn kernel_lines(&mut self) {
        self.term.kernel_line();
    }

    /// Сообщение `OUTPUT` от `tty` — в порт. Ответ — сколько раз ядро печатало в порт с прошлого
    /// куска и между кусками этого сообщения (драйвер сообщает `tty`: `KLINES`).
    pub fn output(&mut self, data: &[u8], port: &mut impl Port) -> u32 {
        let mut lines = 0u32;
        let mut at = 0;
        while at < data.len() {
            // Модель в начале куска: прошлый кусок закрыт.
            let start = self.term;
            let mut quiet = true;
            at = loop {
                let mut chunk = Chunk::new();
                let end = self.compose(data, at, &mut chunk);
                let expect = self.term.take_inserted();
                if chunk.len == 0 {
                    // Единицы без вывода (курсор уже показан, табуляция при отложенном переносе).
                    break end;
                }
                let w = port.write(chunk.bytes(), quiet);
                lines = lines.saturating_add(w.lines);
                if quiet && w.lines != 0 {
                    // Ядро печатало, кусок не ушёл: курсор в начале строки, защита — в начале
                    // строки потока. Собрать заново; что бы ядро ни напечатало ещё — то же.
                    self.term = start;
                    self.term.kernel_line();
                    quiet = false;
                    continue;
                }
                if w.sent == chunk.len && w.added != expect {
                    lines = lines.saturating_add(self.resync(port));
                }
                break end;
            };
        }
        lines
    }

    /// Кусок из единиц входа с места `at`, пока входят целиком; кусок закончен. Ответ — место
    /// входа за последней вошедшей единицей.
    fn compose(&mut self, data: &[u8], mut at: usize, chunk: &mut Chunk) -> usize {
        while at < data.len() {
            let (before, len) = (self.term, chunk.len);
            let (n, canonical) = self.term.replay_one(&data[at..], chunk);
            if chunk.closed {
                // Единица не вошла — модель сама закончила кусок: вернуть её и кусок.
                self.term = before;
                chunk.len = len;
                chunk.closed = false;
                if len != 0 {
                    break;
                }
                // Не входит и в пустой кусок: в каноническом выводе таких единиц нет.
                self.rejected = self.rejected.saturating_add(1);
            } else if !canonical {
                self.rejected = self.rejected.saturating_add(1);
            }
            at += n.max(1);
        }
        self.term.end_chunk(chunk);
        at
    }

    /// Вставки ядра разошлись с зеркалом: порт и модель — в известное состояние. После `\r\n`
    /// курсор в столбце 0, а защита ядра — в начале строки потока (конец куска закрыл
    /// незаконченное). Ответ — печатей ядра перед этим куском.
    fn resync(&mut self, port: &mut impl Port) -> u32 {
        self.mismatched = self.mismatched.saturating_add(1);
        let mut chunk = Chunk::new();
        self.term.crlf(&mut chunk);
        self.term.end_chunk(&mut chunk);
        let _ = self.term.take_inserted();
        let w = port.write(chunk.bytes(), false);
        self.term.kernel_line();
        w.lines
    }
}

#[cfg(test)]
mod tests;
