// SPDX-License-Identifier: Apache-2.0
//! Экран оператора для тестов: терминал-оракул — свой разбор вывода единица за единицей и своя
//! модель курсора и SGR (независимо от `ansi::Term`; общая только таблица ширин) — и, для порта,
//! который пишет и ядро, само ядро: настоящий `aid_fbcon::Guard` над каждым сообщением, как в
//! `console::el0_write` (вставки перед `@`, закрытие в конце куска, строка ядра).

use aid_fbcon::Guard;

use crate::ansi::UNIT_MAX;

/// SGR на терминале: группы параметров как были выданы.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Look {
    pub bold: bool,
    pub underline: bool,
    pub reverse: bool,
    pub fg: Vec<u16>,
    pub bg: Vec<u16>,
}

pub struct Oracle {
    pub ansi: bool,
    pub cols: u16,
    pub col: u16,
    pub wrap: bool,
    /// Отложенный перенос после стирания или сдвига по строкам — у терминалов разный.
    pub unsure: bool,
    pub hidden: bool,
    pub look: Look,
    /// Напечатанные знаки по порядку, каждый — со стилем, которым напечатан.
    pub printed: Vec<(char, Look)>,
    /// Экран: строки сверху вниз, клетка — знак (правая половина широкого — `'\0'`). Прокрутки
    /// нет: строк столько, сколько напечатано.
    pub rows: Vec<Vec<char>>,
    /// Строка экрана — продолжение предыдущей (перенос знака за край), по строкам.
    pub cont: Vec<bool>,
    /// Строка курсора.
    pub row: usize,
}

/// Знак строки ядра в клетках экрана (`Screen::kernel_line`): в тексте программ его нет.
pub const KERNEL_MARK: char = '\u{1}';

impl Oracle {
    pub fn new(ansi: bool, cols: u16) -> Oracle {
        let cols = match cols {
            0 => 80,
            1 => 2,
            c => c,
        };
        Oracle {
            ansi,
            cols,
            col: 0,
            wrap: false,
            unsure: false,
            hidden: false,
            look: Look::default(),
            printed: Vec::new(),
            rows: Vec::new(),
            cont: Vec::new(),
            row: 0,
        }
    }

    /// Новая ширина. `reflow` — терминал переносит логические строки (строку экрана с её
    /// продолжениями) заново, как VTE и kitty, и курсор — вместе с текстом; иначе (xterm) строки
    /// обрезаются, курсор — не дальше края. Отложенный перенос снят у обоих.
    pub fn resize(&mut self, cols: u16, reflow: bool) {
        let cols = Oracle::new(self.ansi, cols).cols;
        if cols == self.cols {
            return;
        }
        if !reflow {
            for line in &mut self.rows {
                line.truncate(usize::from(cols));
            }
            self.col = self.col.min(cols - 1);
            self.cols = cols;
            self.settled();
            return;
        }
        let (old, new) = (usize::from(self.cols), usize::from(cols));
        self.line();
        // Логические строки и место курсора в своей: строка-продолжение начинается через `old`
        // клеток от начала предыдущей (недостающее — пробелы).
        let mut lines: Vec<Vec<char>> = Vec::new();
        let (mut at, mut k) = ((0, 0), 0);
        for (r, row) in self.rows.iter().enumerate() {
            if r == 0 || !self.cont[r] {
                lines.push(Vec::new());
                k = 0;
            } else {
                k += 1;
            }
            let line = lines.last_mut().expect("строка");
            line.resize(k * old, ' ');
            line.extend(row);
            if r == self.row {
                at = (lines.len() - 1, k * old + usize::from(self.col) + usize::from(self.wrap));
            }
        }
        let (mut rows, mut cont) = (Vec::new(), Vec::new());
        let mut cursor = (0, 0);
        for (i, mut cells) in lines.into_iter().enumerate() {
            let target = (i == at.0).then_some(at.1);
            if let Some(t) = target
                && cells.len() < t
            {
                cells.resize(t, ' ');
            }
            let mut row = Vec::new();
            let mut first = true;
            let mut x = 0;
            loop {
                let w = if cells.get(x + 1) == Some(&'\0') { 2 } else { 1 };
                if x < cells.len() && row.len() + w > new || x == cells.len() && row.len() == new && target == Some(x) {
                    rows.push(core::mem::take(&mut row));
                    cont.push(!first);
                    first = false;
                }
                if let Some(t) = target
                    && (x..x + w).contains(&t)
                {
                    cursor = (rows.len(), row.len() + (t - x));
                }
                let Some(&c) = cells.get(x) else { break };
                row.push(c);
                if w == 2 {
                    row.push('\0');
                }
                x += w;
            }
            rows.push(row);
            cont.push(!first);
        }
        (self.rows, self.cont, self.cols) = (rows, cont, cols);
        (self.row, self.col) = (cursor.0, (cursor.1 as u16).min(cols - 1));
        self.settled();
    }

    fn settled(&mut self) {
        (self.wrap, self.unsure) = (false, false);
    }

    /// Строка курсора в клетках (создаётся по надобности).
    fn line(&mut self) -> &mut Vec<char> {
        if self.rows.len() <= self.row {
            self.rows.resize(self.row + 1, Vec::new());
            self.cont.resize(self.row + 1, false);
        }
        &mut self.rows[self.row]
    }

    /// Стереть в строке курсора: 0 — от курсора до конца, 1 — от начала до курсора
    /// включительно, 2 — всю.
    fn erase_line(&mut self, mode: u16) {
        let col = usize::from(self.col);
        let line = self.line();
        match mode {
            0 => line.truncate(col),
            1 => line.iter_mut().take(col + 1).for_each(|c| *c = ' '),
            _ => line.clear(),
        }
    }

    /// Непустое на экране от клетки (`row`, `col`) до конца экрана, без пробелов и половин
    /// широких знаков, — что оператор там видит.
    pub fn text_from(&self, row: usize, col: usize) -> String {
        let mut text = String::new();
        for (i, line) in self.rows.iter().enumerate().skip(row) {
            let from = if i == row { col } else { 0 };
            text.extend(line.iter().skip(from).filter(|&&c| c != ' ' && c != '\0'));
        }
        text
    }

    /// Непустое на экране от клетки (`row`, `col`) до курсора — клетки перед ним (при отложенном
    /// переносе — и последняя клетка строки), без пробелов и половин широких знаков.
    pub fn text_to_cursor(&self, row: usize, col: usize) -> String {
        let mut text = String::new();
        for (i, line) in self.rows.iter().enumerate().skip(row).take((self.row + 1).saturating_sub(row)) {
            let from = if i == row { col } else { 0 };
            let to = if i == self.row { usize::from(self.col) + usize::from(self.wrap) } else { line.len() };
            text.extend(line.iter().take(to).skip(from).filter(|&&c| c != ' ' && c != '\0'));
        }
        text
    }

    /// Единица вывода: ошибка — то, чего у терминала быть не должно.
    pub fn unit(&mut self, u: &[u8]) -> Result<(), String> {
        if u.is_empty() || u.len() > UNIT_MAX {
            return Err(format!("единица длины {}", u.len()));
        }
        let s = core::str::from_utf8(u).map_err(|_| format!("не UTF-8: {u:x?}"))?;
        match s {
            _ if u[0] == 0x1b => self.seq(s),
            "\r\n" => {
                self.col = 0;
                self.row += 1;
                self.settled();
                Ok(())
            }
            "\r" if self.ansi => {
                self.col = 0;
                self.settled();
                Ok(())
            }
            "\t" if !self.wrap => {
                self.col = ((self.col / 8 + 1) * 8).min(self.cols - 1);
                Ok(())
            }
            "\x08" if !self.wrap && self.col > 0 => {
                self.col -= 1;
                Ok(())
            }
            _ => {
                let mut it = s.chars();
                let (Some(c), None) = (it.next(), it.next()) else {
                    return Err(format!("единица не из одного знака: {s:?}"));
                };
                self.print(c)
            }
        }
    }

    fn print(&mut self, c: char) -> Result<(), String> {
        let code = c as u32;
        let forbidden = code < 0x20
            || (0x7f..=0x9f).contains(&code)
            || matches!(code, 0x61c | 0x200e | 0x200f | 0x2028..=0x202e | 0x2066..=0x2069);
        if forbidden {
            return Err(format!("запрещённый знак {c:?}"));
        }
        if self.unsure {
            return Err(format!("знак {c:?} при неоднозначном курсоре"));
        }
        self.printed.push((c, self.look.clone()));
        let w = crate::utf8::width(c);
        if w == 0 {
            return Ok(());
        }
        if self.wrap || self.col + w > self.cols {
            self.col = 0;
            self.row += 1;
            self.line();
            self.cont[self.row] = true;
        }
        if c == '@' && self.col == 0 {
            return Err("@ в столбце 0".into());
        }
        let (at, wide) = (usize::from(self.col), w == 2);
        let line = self.line();
        if line.len() < at + usize::from(w) {
            line.resize(at + usize::from(w), ' ');
        }
        line[at] = c;
        if wide {
            line[at + 1] = '\0';
        }
        self.col += w;
        self.wrap = self.col >= self.cols;
        if self.wrap {
            self.col = self.cols - 1;
        }
        Ok(())
    }

    fn seq(&mut self, text: &str) -> Result<(), String> {
        if !self.ansi {
            return Err(format!("последовательность простому терминалу: {text:?}"));
        }
        let body = text.strip_prefix("\x1b[").ok_or_else(|| format!("не CSI: {text:?}"))?;
        let (body, fin) = body.split_at(body.len().saturating_sub(1));
        let (private, body) = match body.strip_prefix('?') {
            Some(rest) => (true, rest),
            None => (false, body),
        };
        let mut p = Vec::new();
        if !body.is_empty() {
            for part in body.split(';') {
                let canonical = !part.is_empty() && (part == "0" || !part.starts_with('0'));
                let v: u16 = part.parse().map_err(|_| format!("параметр {part:?} в {text:?}"))?;
                if !canonical {
                    return Err(format!("не каноническая запись {text:?}"));
                }
                p.push(v);
            }
        }
        if private {
            return match (fin, p.as_slice()) {
                ("h", [25]) => {
                    self.hidden = false;
                    Ok(())
                }
                ("l", [25]) => {
                    self.hidden = true;
                    Ok(())
                }
                _ => Err(format!("частный режим {text:?}")),
            };
        }
        let one = |p: &[u16]| -> Result<u16, String> {
            match *p {
                [] => Ok(1),
                [v] if v > 1 => Ok(v),
                _ => Err(format!("параметры {text:?}")),
            }
        };
        match fin {
            "m" => self.sgr(&p),
            "A" | "B" => {
                let n = usize::from(one(&p)?);
                self.row = if fin == "A" { self.row.saturating_sub(n) } else { self.row + n };
                self.unsure |= self.wrap;
                Ok(())
            }
            "C" => {
                self.col = (self.col + one(&p)?).min(self.cols - 1);
                self.settled();
                Ok(())
            }
            "D" => {
                self.col = self.col.saturating_sub(one(&p)?);
                self.settled();
                Ok(())
            }
            "G" => {
                let c = one(&p)?;
                if c > self.cols {
                    return Err(format!("CHA за краем {text:?}"));
                }
                self.col = c - 1;
                self.settled();
                Ok(())
            }
            "H" => {
                let (r, c) = match *p.as_slice() {
                    [] => (1, 1),
                    [r] if r > 1 => (r, 1),
                    [r, c] if c > 1 => (r, c),
                    _ => return Err(format!("CUP {text:?}")),
                };
                // Строка — от верха экрана; без прокрутки верх — первая строка.
                self.row = usize::from(r.max(1)) - 1;
                self.col = (c - 1).min(self.cols - 1);
                self.settled();
                Ok(())
            }
            "K" | "J" => match *p.as_slice() {
                [] | [1] | [2] => {
                    let mode = p.first().copied().unwrap_or(0);
                    self.erase_line(mode);
                    if fin == "J" {
                        // Экран ниже курсора (0), выше (1) или весь (2).
                        let row = self.row;
                        for (i, line) in self.rows.iter_mut().enumerate() {
                            if (mode == 0 && i > row) || (mode == 1 && i < row) || mode == 2 {
                                line.clear();
                            }
                        }
                    }
                    self.unsure |= self.wrap;
                    Ok(())
                }
                _ => Err(format!("стирание {text:?}")),
            },
            _ => Err(format!("CSI не из списка {text:?}")),
        }
    }

    fn sgr(&mut self, p: &[u16]) -> Result<(), String> {
        if p.is_empty() {
            return Err("SGR без параметров".into());
        }
        let mut i = 0;
        while i < p.len() {
            let v = p[i];
            match v {
                0 => self.look = Look::default(),
                1 | 22 => self.look.bold = v == 1,
                4 | 24 => self.look.underline = v == 4,
                7 | 27 => self.look.reverse = v == 7,
                30..=37 | 90..=97 => self.look.fg = vec![v],
                39 => self.look.fg = vec![],
                40..=47 | 100..=107 => self.look.bg = vec![v],
                49 => self.look.bg = vec![],
                38 | 48 => {
                    let n = match p.get(i + 1) {
                        Some(5) => 3,
                        Some(2) => 5,
                        _ => return Err(format!("цвет {p:?}")),
                    };
                    let group = p.get(i..i + n).ok_or_else(|| format!("цвет {p:?}"))?;
                    if group[2..].iter().any(|&x| x > 255) {
                        return Err(format!("цвет {p:?}"));
                    }
                    if v == 38 {
                        self.look.fg = group.to_vec();
                    } else {
                        self.look.bg = group.to_vec();
                    }
                    i += n;
                    continue;
                }
                _ => return Err(format!("SGR {v} не из списка")),
            }
            i += 1;
        }
        Ok(())
    }
}

/// Сообщение устройству — на единицы: своим разбором, не `ansi::unit_len`.
pub fn units(msg: &[u8]) -> Result<Vec<&[u8]>, String> {
    let text = core::str::from_utf8(msg).map_err(|_| format!("сообщение не UTF-8: {msg:x?}"))?;
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let len = if c == '\x1b' {
            let body = rest.strip_prefix("\x1b[").ok_or_else(|| format!("ESC без `[`: {rest:?}"))?;
            let fin = body.find(|x: char| ('\x40'..='\x7e').contains(&x)).ok_or_else(|| format!("CSI без конца: {rest:?}"))?;
            2 + fin + 1
        } else if rest.starts_with("\r\n") {
            2
        } else {
            c.len_utf8()
        };
        out.push(&rest.as_bytes()[..len]);
        rest = &rest[len..];
    }
    Ok(out)
}

/// Экран оператора: терминал и, если порт делится с ядром, `Guard` ядра перед ним.
pub struct Screen {
    pub term: Oracle,
    pub kernel: Option<Guard>,
    /// Сколько `\` вставило ядро.
    pub inserted: usize,
    /// Сколько байт вставило ядро (вставки перед `@` и закрытия в конце куска) — x3
    /// `CONSOLE_WRITE`.
    pub added: usize,
}

impl Screen {
    pub fn new(ansi: bool, guarded: bool, cols: u16) -> Screen {
        Screen { term: Oracle::new(ansi, cols), kernel: guarded.then(Guard::new), inserted: 0, added: 0 }
    }

    /// Сообщение устройству — один кусок `CONSOLE_WRITE`: единицы — терминалу; ядро вставляет
    /// своё перед `@` и закрывает незаконченное в конце куска.
    pub fn message(&mut self, msg: &[u8]) -> Result<(), String> {
        for u in units(msg)? {
            if let Some(g) = &mut self.kernel {
                for c in core::str::from_utf8(u).unwrap_or("").chars() {
                    let insert = g.escape(c);
                    self.added += insert.len();
                    // `\` — знак на экране; закрытие (ST) терминал не рисует.
                    if insert.ends_with('\\') && !insert.is_empty() {
                        self.inserted += 1;
                        self.term.unit(b"\\")?;
                    }
                }
            }
            self.term.unit(u)?;
        }
        if let Some(g) = &mut self.kernel {
            self.added += g.finish().len();
        }
        Ok(())
    }

    /// Ядро напечатало свою строку: курсор — в начале строки, `Guard` — в начале строки потока.
    /// На экране строка ядра — с начала строки (после незаконченной — с новой), курсор — под ней.
    pub fn kernel_line(&mut self) {
        let t = &mut self.term;
        if t.col != 0 || t.rows.get(t.row).is_some_and(|line| !line.is_empty()) {
            t.row += 1;
        }
        t.line().push(KERNEL_MARK);
        t.row += 1;
        self.term.col = 0;
        self.term.settled();
        if let Some(g) = &mut self.kernel {
            g.kernel_line();
        }
    }

    /// Курсор: столбец, отложенный перенос, неоднозначность.
    pub fn cursor(&self) -> (u16, bool, bool) {
        (self.term.col, self.term.wrap, self.term.unsure)
    }
}

/// Приёмник сообщений для тестов: сообщения не длиннее `chunk`.
pub struct Messages {
    pub chunk: usize,
    /// Кончать сообщение на границе строки, когда места мало (как буфер вывода `tty`); у
    /// драйвера порта куски — по сообщениям `tty`, сам он строк не ищет.
    pub lines: bool,
    pub open: Vec<u8>,
    pub done: Vec<Vec<u8>>,
    /// Единица не поместилась в пустое сообщение.
    pub overflow: bool,
}

impl Messages {
    pub fn new(chunk: usize) -> Messages {
        Messages { chunk, lines: true, open: Vec::new(), done: Vec::new(), overflow: false }
    }

    /// Приёмник драйвера порта: куски — только по месту.
    pub fn port(chunk: usize) -> Messages {
        Messages { lines: false, ..Messages::new(chunk) }
    }

    /// Все законченные сообщения (открытое — закончить).
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        crate::ansi::Sink::cut(self);
        core::mem::take(&mut self.done)
    }
}

impl crate::ansi::Sink for Messages {
    fn room(&self) -> usize {
        self.chunk.saturating_sub(self.open.len())
    }

    fn late(&self) -> bool {
        self.lines && crate::ansi::late(self.open.len(), self.chunk)
    }

    fn put(&mut self, unit: &[u8]) {
        self.overflow |= unit.len() > self.room();
        self.open.extend_from_slice(unit);
    }

    fn cut(&mut self) {
        if !self.open.is_empty() {
            self.done.push(core::mem::take(&mut self.open));
        }
    }
}
