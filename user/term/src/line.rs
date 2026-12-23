// SPDX-License-Identifier: Apache-2.0
//! Редактор строки режима LINE (Э3, ADR 062; концепт TTY 6.3): байты терминала → строка
//! `LINE` протокола сеанса.
//!
//! Строка — верный UTF-8 без управляющих знаков, не длиннее `aid_abi::term::LINE_MAX`: неверный
//! байт — «?», знак, не помещающийся целиком, отбрасывается. Backspace (DEL, BS) стирает знак
//! целиком вместе с комбинирующими после него, Ctrl+U — строку, Ctrl+W — слово с пробелами за
//! ним. Enter — CR, LF или CRLF (одна строка). ESC-последовательности (стрелки, F1, Alt+клавиша)
//! отбрасываются целиком; управляющий байт внутри последовательности обрывает её и исполняется.
//!
//! Курсор внутри строки (Э4, ADR 063) — когда `tty` его включил (`set_keys`: терминал с ANSI и
//! эхо): ←/→ — на знак (с комбинирующими после него), Home/End и Ctrl+A/E — в начало и конец,
//! Delete — знак у курсора, Ctrl+K — до конца; Backspace, Ctrl+U и Ctrl+W стирают до курсора.
//! ↑/↓ — история (`Older`/`Newer`; строку ставит `tty` — `set`), когда она включена. Без них
//! эти клавиши отбрасываются, как прочие последовательности.
//!
//! Поиск по истории (Ctrl+R, когда история включена): знаки — в запрос (до `QUERY_MAX` байт), в
//! строке — новейшая запись с ним (курсор — на начале совпадения), Ctrl+R — следующая старше,
//! Backspace укорачивает запрос (поиск — снова с новейшей; пустой запрос — строка, что была до
//! поиска). Не нашлось — неудача (`search()`), строка прежняя. Ctrl+G — отмена (строка до поиска),
//! Enter, Ctrl+C, прочие управляющие, клавиши курсора и ESC — конец поиска с найденным, затем
//! сама клавиша. Записи даёт `tty` (`Recall`) — с каждым байтом.
//!
//! Tab — `Tab` (дополнение у клиента, `set_keys`), иначе ничего; Ctrl+\\ и Ctrl+Z в LINE ничего
//! не делают (В5). Ctrl+C — `Intr` и пустая строка, Ctrl+D на пустой строке — `Eof`. Одиночный
//! ESC забывается по сроку (`timeout`). Что показать на экране, решает `tty` по итогам (`Edit`),
//! `text()` и `search()`.
//!
//! Устройство недоверенное (Н5): без кучи, строка ограничена (фаззер `term-line`).

use aid_abi::term::{LINE_MAX, is_control, key, session::Key};

use crate::utf8::{Step, Utf8, width};

/// Запрос поиска по истории, байт.
pub const QUERY_MAX: usize = 64;

/// Записи истории для поиска: `k`-я с новейшей (0 — новейшая), за последней — `None`.
pub trait Recall {
    fn recall(&self, k: usize) -> Option<&str>;
}

impl Recall for [&str] {
    fn recall(&self, k: usize) -> Option<&str> {
        self.get(k).copied()
    }
}

/// Нет истории.
pub const NO_HISTORY: &[&str] = &[];

/// Итог байта.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    /// Знак добавлен в конец строки (курсор был в конце) — отразить.
    Insert(char),
    /// Конец строки убран (Backspace, Ctrl+U, Ctrl+W при курсоре в конце): стереть на экране
    /// то, чего в `text()` больше нет; курсор — в конце.
    Erase,
    /// Строка изменена начиная с байта `from` (правка при курсоре не в конце, Ctrl+K, Delete):
    /// до `from` она та же; курсор — `cursor()`.
    Change(usize),
    /// Курсор передвинут, строка та же.
    Move,
    /// ↑ и ↓: строка постарше и поновее из истории (`tty` ставит её — `set`).
    Older,
    Newer,
    /// Поиск по истории начат или сделал шаг: запрос, строка, курсор или неудача (`search()`)
    /// другие — строку ввода рисовать целиком, с приглашением поиска.
    Find,
    /// Поиск окончен: в строке найденное (или строка до поиска — Ctrl+G); приглашение — прежнее.
    FindEnd,
    /// Tab (дополнение включено): строку и курсор — клиенту.
    Tab,
    /// Строка готова: `text()`; следующий байт начнёт новую.
    Enter,
    /// Ctrl+C: строка сброшена.
    Intr,
    /// Ctrl+D на пустой строке.
    Eof,
}

/// Итоги одного байта: неверный знак перед ним («?»), конец поиска и итог самого байта.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edits {
    items: [Option<Edit>; 3],
}

impl Edits {
    fn push(&mut self, e: Edit) {
        if let Some(slot) = self.items.iter_mut().find(|s| s.is_none()) {
            *slot = Some(e);
        }
    }
}

impl Iterator for Edits {
    type Item = Edit;

    fn next(&mut self) -> Option<Edit> {
        let e = self.items[0].take();
        self.items.rotate_left(1);
        e
    }
}

/// Поиск по истории.
#[derive(Clone, Copy, Debug)]
struct Search {
    query: [u8; QUERY_MAX],
    len: usize,
    /// Запись в строке (с новейшей); `None` — строка до поиска.
    found: Option<usize>,
    /// Последний шаг не нашёл.
    failed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Esc {
    None,
    /// Принят ESC.
    Start,
    /// Внутри CSI или SS3 — до завершающего байта.
    Seq,
}

/// Клавиша курсора или истории из последовательности.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nav {
    Left,
    Right,
    Home,
    End,
    Delete,
    Up,
    Down,
}

/// Строка ввода терминала.
#[derive(Clone, Debug)]
pub struct Line {
    buf: [u8; LINE_MAX],
    len: usize,
    /// Строка отдана (`Enter`): следующий байт начинает новую.
    done: bool,
    /// Курсор: байт, перед которым встанет набранное (граница знака, не больше `len`).
    cursor: usize,
    utf8: Utf8,
    esc: Esc,
    /// Последовательность: первый числовой параметр (не больше 9999), был ли второй.
    param: u16,
    more: bool,
    /// Прошлый знак — CR: LF сразу за ним — тот же Enter.
    cr: bool,
    /// Включены курсор внутри строки, история и дополнение (`set_keys`).
    nav: bool,
    history: bool,
    tab: bool,
    search: Option<Search>,
    /// Строка до поиска.
    draft: [u8; LINE_MAX],
    draft_len: usize,
}

impl Default for Line {
    fn default() -> Line {
        Line::new()
    }
}

impl Line {
    pub const fn new() -> Line {
        Line {
            buf: [0; LINE_MAX],
            len: 0,
            done: false,
            cursor: 0,
            utf8: Utf8::new(),
            esc: Esc::None,
            param: 0,
            more: false,
            cr: false,
            nav: false,
            history: false,
            tab: false,
            search: None,
            draft: [0; LINE_MAX],
            draft_len: 0,
        }
    }

    /// Курсор внутри строки (`nav`), история (`history`) и дополнение (`tab`) — включить или
    /// выключить. Без истории начатый поиск окончен (строка — найденная): `tty` сверяет
    /// `search()` до и после.
    pub fn set_keys(&mut self, nav: bool, history: bool, tab: bool) {
        (self.nav, self.history, self.tab) = (nav, history, tab);
        if !nav {
            self.cursor = self.len;
        }
        if !history {
            self.search = None;
        }
    }

    /// Поиск по истории идёт: запрос и неудача последнего шага.
    pub fn search(&self) -> Option<(&str, bool)> {
        self.search.as_ref().map(|s| (core::str::from_utf8(&s.query[..s.len]).unwrap_or(""), s.failed))
    }

    /// Окончить поиск, оставив найденное (сменился читатель: его история — другая). `true` — шёл.
    pub fn stop_search(&mut self) -> bool {
        self.search.take().is_some()
    }

    /// Курсор: байт строки, перед которым встанет набранное.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Строка из истории (верный текст без управляющих знаков, не длиннее `LINE_MAX`, — иначе ничего);
    /// курсор — в конце.
    pub fn set(&mut self, text: &str) {
        self.set_at(text, text.len());
    }

    /// Строка и курсор (`EDIT` клиента): курсор — граница знака не дальше конца, без курсора внутри
    /// строки — в конце. Текст не тот — ничего.
    pub fn set_at(&mut self, text: &str, cursor: usize) {
        if text.len() > LINE_MAX || text.chars().any(is_control) {
            return;
        }
        self.buf[..text.len()].copy_from_slice(text.as_bytes());
        let cursor = if self.nav && text.is_char_boundary(cursor) { cursor } else { text.len() };
        (self.len, self.cursor, self.done) = (text.len(), cursor, false);
    }

    /// Набранное (после `Enter` — готовая строка до следующего байта).
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    /// Готовая строка забрана: набранного больше нет (LF сразу за CR всё ещё тот же Enter).
    pub fn take(&mut self) {
        self.len = 0;
        self.cursor = 0;
        self.done = false;
        self.search = None;
    }

    /// Забыть строку, поиск и начатый разбор (SAK, обрыв сеанса); включённые клавиши — те же.
    pub fn clear(&mut self) {
        let (nav, history, tab) = (self.nav, self.history, self.tab);
        *self = Line::new();
        (self.nav, self.history, self.tab) = (nav, history, tab);
    }

    /// Другой читатель не продолжает начатую ESC-последовательность
    /// или знак. Только в том же потоке ввода LF после CR — часть CRLF.
    pub(crate) fn reset_input(&mut self, new_device: bool) {
        self.utf8.reset();
        self.esc = Esc::None;
        if new_device {
            self.cr = false;
        }
    }

    /// Не завершён знак UTF-8 или управляющая последовательность.
    pub fn pending(&self) -> bool {
        self.esc != Esc::None || self.utf8.pending()
    }

    /// Срок нужен у ESC, пока следующий знак не начат. Многобайтный
    /// знак продолжается в следующем сообщении независимо от задержки.
    pub(crate) fn escape_pending(&self) -> bool {
        self.esc != Esc::None && !self.utf8.pending()
    }

    /// Срок вышел: начатая последовательность забыта (одиночный ESC в LINE ничего не значит, и
    /// следующий знак — уже не «Alt+знак»; при поиске ESC его кончает), оборванный знак UTF-8 —
    /// «?».
    pub fn timeout<H: Recall + ?Sized>(&mut self, hist: &H) -> Edits {
        let mut edits = Edits::default();
        let in_escape = core::mem::replace(&mut self.esc, Esc::None) != Esc::None;
        if self.utf8.pending() {
            self.utf8.reset();
            if !in_escape {
                self.text_char('?', hist, &mut edits);
            }
        }
        if in_escape {
            self.end_search(&mut edits);
        }
        edits
    }

    /// Принятый байт; `hist` — записи для поиска.
    pub fn feed<H: Recall + ?Sized>(&mut self, b: u8, hist: &H) -> Edits {
        if core::mem::take(&mut self.done) {
            self.len = 0;
            self.cursor = 0;
        }
        let mut edits = Edits::default();
        let mut u = self.utf8;
        u.feed(b, |s| self.step(s, hist, &mut edits));
        self.utf8 = u;
        edits
    }

    /// Дискретная клавиша. В ней нет префикса ESC или половины знака,
    /// поэтому курсор и история работают без таймера байтового потока.
    pub(crate) fn feed_key<H: Recall + ?Sized>(&mut self, k: Key, hist: &H) -> Edits {
        let mut edits = Edits::default();
        if self.done {
            self.take();
        }
        let ch = match k.code {
            key::CHAR => char::from_u32(k.ch).and_then(|c| {
                if k.mods & key::CTRL != 0 {
                    match c.to_ascii_lowercase() {
                        'a'..='z' => char::from_u32(c.to_ascii_lowercase() as u32 - 0x60),
                        _ => None,
                    }
                } else {
                    (k.mods & key::ALT == 0 && !is_control(c)).then_some(c)
                }
            }),
            key::ENTER => Some('\r'),
            key::TAB => Some('\t'),
            key::BACKSPACE => Some('\x7f'),
            _ => None,
        };
        if let Some(ch) = ch {
            self.step(Step::Char(ch), hist, &mut edits);
        } else {
            self.end_search(&mut edits);
            if k.mods == 0 {
                let nav = match k.code {
                    key::UP if self.history => Nav::Up,
                    key::DOWN if self.history => Nav::Down,
                    key::LEFT if self.nav => Nav::Left,
                    key::RIGHT if self.nav => Nav::Right,
                    key::HOME if self.nav => Nav::Home,
                    key::END if self.nav => Nav::End,
                    key::DELETE if self.nav => Nav::Delete,
                    _ => return edits,
                };
                self.navigate(nav, &mut edits);
            }
        }
        edits
    }

    /// Знак текста: в запрос при поиске, иначе в строку.
    fn text_char<H: Recall + ?Sized>(&mut self, c: char, hist: &H, edits: &mut Edits) {
        if self.search.is_some() { self.query_push(c, hist, edits) } else { self.insert(c, edits) }
    }

    fn step<H: Recall + ?Sized>(&mut self, s: Step, hist: &H, edits: &mut Edits) {
        let c = match s {
            Step::Pending => return,
            // Неверный байт внутри последовательности — её мусор, иначе «?».
            Step::Invalid if self.esc != Esc::None => {
                self.esc = Esc::None;
                return;
            }
            Step::Invalid => '?',
            Step::Char(c) => c,
        };
        let cr = core::mem::replace(&mut self.cr, c == '\r');
        match self.esc {
            Esc::None => {}
            Esc::Start => {
                self.esc = Esc::None;
                match c {
                    '[' | 'O' => {
                        (self.esc, self.param, self.more) = (Esc::Seq, 0, false);
                        return;
                    }
                    // Alt+знак — отбросить (поиск — окончить); управляющий — исполнить.
                    c if !is_control(c) => return self.end_search(edits),
                    _ => {}
                }
            }
            Esc::Seq => {
                if ('\x20'..='\x3f').contains(&c) {
                    match c.to_digit(10) {
                        Some(d) if !self.more => self.param = (u32::from(self.param) * 10 + d).min(9999) as u16,
                        _ => self.more = true,
                    }
                    return;
                }
                self.esc = Esc::None;
                // Завершающий байт — конец (поиск — окончить; клавиша курсора — исполнить); прочее
                // обрывает последовательность и исполняется.
                if ('\x40'..='\x7e').contains(&c) {
                    self.end_search(edits);
                    if let Some(k) = self.nav_key(c) {
                        self.navigate(k, edits);
                    }
                    return;
                }
            }
        }
        if self.search.is_some() {
            match c {
                '\x12' => return self.find_next(hist, edits),
                '\x07' => return self.cancel_search(edits),
                '\x08' | '\x7f' => return self.query_pop(hist, edits),
                // Начало последовательности: поиск кончит она сама, когда завершится.
                '\x1b' | '\u{9b}' | '\u{8f}' => {}
                c if !is_control(c) => return self.query_push(c, hist, edits),
                _ => self.end_search(edits),
            }
        }
        match c {
            '\r' => self.enter(edits),
            '\n' if !cr => self.enter(edits),
            '\x08' | '\x7f' => self.backspace(edits),
            '\x03' => {
                self.len = 0;
                self.cursor = 0;
                edits.push(Edit::Intr);
            }
            '\x04' if self.len == 0 => edits.push(Edit::Eof),
            '\x15' if self.cursor > 0 => self.cut(0, self.cursor, edits),
            '\x17' => self.erase_word(edits),
            '\x01' if self.nav => self.navigate(Nav::Home, edits),
            '\x05' if self.nav => self.navigate(Nav::End, edits),
            '\x0b' if self.nav && self.cursor < self.len => self.cut(self.cursor, self.len, edits),
            '\x12' if self.history => self.start_search(edits),
            '\t' if self.tab => edits.push(Edit::Tab),
            '\x1b' => self.esc = Esc::Start,
            // C1 CSI и SS3 восьмибитного терминала в форме UTF-8.
            '\u{9b}' | '\u{8f}' => (self.esc, self.param, self.more) = (Esc::Seq, 0, false),
            c if is_control(c) => {}
            c => self.insert(c, edits),
        }
    }

    /// Ctrl+R: поиск — с пустым запросом, строка пока та же (и она же — для отмены).
    fn start_search(&mut self, edits: &mut Edits) {
        self.draft[..self.len].copy_from_slice(&self.buf[..self.len]);
        self.draft_len = self.len;
        self.search = Some(Search { query: [0; QUERY_MAX], len: 0, found: None, failed: false });
        edits.push(Edit::Find);
    }

    /// Запрос — с записи `from` (включительно) к старым: нашлась — в строку, курсор — на начало
    /// совпадения (без курсора внутри строки — в конец); нет — неудача, строка та же.
    fn find<H: Recall + ?Sized>(&mut self, from: usize, hist: &H) {
        let Some(mut s) = self.search else { return };
        let query = core::str::from_utf8(&s.query[..s.len]).unwrap_or("");
        s.failed = true;
        for k in from.. {
            let Some(entry) = hist.recall(k) else { break };
            let Some(at) = entry.find(query) else { continue };
            if entry.len() > LINE_MAX || entry.chars().any(is_control) {
                continue;
            }
            self.buf[..entry.len()].copy_from_slice(entry.as_bytes());
            self.len = entry.len();
            self.cursor = if self.nav { at } else { entry.len() };
            (s.found, s.failed) = (Some(k), false);
            break;
        }
        self.search = Some(s);
    }

    /// Ctrl+R при поиске: следующая запись старше найденной.
    fn find_next<H: Recall + ?Sized>(&mut self, hist: &H, edits: &mut Edits) {
        let from = self.search.and_then(|s| s.found).map_or(0, |k| k + 1);
        self.find(from, hist);
        edits.push(Edit::Find);
    }

    /// Знак в запрос (не помещается — отброшен): поиск — с найденной (она может подойти и дальше).
    fn query_push<H: Recall + ?Sized>(&mut self, c: char, hist: &H, edits: &mut Edits) {
        let Some(s) = self.search.as_mut() else { return };
        let n = c.len_utf8();
        if s.len + n > QUERY_MAX {
            return;
        }
        c.encode_utf8(&mut s.query[s.len..s.len + n]);
        s.len += n;
        let from = s.found.unwrap_or(0);
        self.find(from, hist);
        edits.push(Edit::Find);
    }

    /// Backspace при поиске: последний знак запроса прочь; поиск — снова с новейшей, пустой
    /// запрос — строка до поиска.
    fn query_pop<H: Recall + ?Sized>(&mut self, hist: &H, edits: &mut Edits) {
        let Some(s) = self.search.as_mut() else { return };
        let Some(c) = core::str::from_utf8(&s.query[..s.len]).ok().and_then(|q| q.chars().next_back()) else {
            return;
        };
        s.len -= c.len_utf8();
        if s.len == 0 {
            (s.found, s.failed) = (None, false);
            self.restore_draft();
        } else {
            self.find(0, hist);
        }
        edits.push(Edit::Find);
    }

    fn restore_draft(&mut self) {
        self.buf[..self.draft_len].copy_from_slice(&self.draft[..self.draft_len]);
        (self.len, self.cursor) = (self.draft_len, self.draft_len);
    }

    /// Ctrl+G: поиск отменён, строка — до поиска.
    fn cancel_search(&mut self, edits: &mut Edits) {
        self.restore_draft();
        self.search = None;
        edits.push(Edit::FindEnd);
    }

    /// Поиск окончен (если шёл), найденное — в строке.
    fn end_search(&mut self, edits: &mut Edits) {
        if self.search.take().is_some() {
            edits.push(Edit::FindEnd);
        }
    }

    fn enter(&mut self, edits: &mut Edits) {
        self.done = true;
        edits.push(Edit::Enter);
    }

    fn insert(&mut self, c: char, edits: &mut Edits) {
        let mut b = [0u8; 4];
        let s = c.encode_utf8(&mut b).as_bytes();
        let Some(end) = self.len.checked_add(s.len()).filter(|&e| e <= LINE_MAX) else {
            return;
        };
        let at = self.cursor;
        self.buf.copy_within(at..self.len, at + s.len());
        self.buf[at..at + s.len()].copy_from_slice(s);
        self.len = end;
        self.cursor = at + s.len();
        edits.push(if at + s.len() == self.len { Edit::Insert(c) } else { Edit::Change(at) });
    }

    /// Убрать байты `from..to` (границы знаков); курсор — в `from`. Курсор был в конце и
    /// остался в конце — `Erase`, иначе — `Change`.
    fn cut(&mut self, from: usize, to: usize, edits: &mut Edits) {
        if from >= to {
            return;
        }
        let at_end = self.cursor == self.len && to == self.len;
        self.buf.copy_within(to..self.len, from);
        self.len -= to - from;
        self.cursor = from;
        edits.push(if at_end { Edit::Erase } else { Edit::Change(from) });
    }

    /// Начало знака перед байтом `at` вместе с комбинирующими (ширины 0) после него.
    fn back_of(&self, at: usize) -> usize {
        let mut i = at;
        while let Some(c) = self.text()[..i].chars().next_back() {
            i -= c.len_utf8();
            if width(c) != 0 {
                break;
            }
        }
        i
    }

    /// Конец знака с байта `at` вместе с комбинирующими после него.
    fn forward_of(&self, at: usize) -> usize {
        let mut it = self.text()[at..].char_indices();
        let Some((_, first)) = it.next() else { return at };
        let mut end = at + first.len_utf8();
        for (i, c) in it {
            if width(c) != 0 {
                break;
            }
            end = at + i + c.len_utf8();
        }
        end
    }

    /// Знак перед курсором вместе с комбинирующими после него.
    fn backspace(&mut self, edits: &mut Edits) {
        if self.cursor == 0 {
            return;
        }
        let from = self.back_of(self.cursor);
        self.cut(from, self.cursor, edits);
    }

    /// Слово перед курсором и пробелы за ним (как `unix-word-rubout`).
    fn erase_word(&mut self, edits: &mut Edits) {
        let t = &self.text()[..self.cursor];
        let trimmed = t.trim_end();
        let keep = trimmed
            .char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace())
            .map_or(0, |(i, c)| i + c.len_utf8());
        self.cut(keep, self.cursor, edits);
    }

    /// Клавиша курсора или истории по завершающему байту и параметру последовательности (CSI
    /// `A B C D H F`, `1~ 7~` — Home, `4~ 8~` — End, `3~` — Delete; SS3 — те же буквы); с
    /// модификаторами (второй параметр) — нет.
    fn nav_key(&self, fin: char) -> Option<Nav> {
        if self.more {
            return None;
        }
        let k = match (fin, self.param) {
            ('D', 0 | 1) => Nav::Left,
            ('C', 0 | 1) => Nav::Right,
            ('A', 0 | 1) => Nav::Up,
            ('B', 0 | 1) => Nav::Down,
            ('H', 0 | 1) | ('~', 1 | 7) => Nav::Home,
            ('F', 0 | 1) | ('~', 4 | 8) => Nav::End,
            ('~', 3) => Nav::Delete,
            _ => return None,
        };
        let history = matches!(k, Nav::Up | Nav::Down);
        ((history && self.history) || (!history && self.nav)).then_some(k)
    }

    fn navigate(&mut self, k: Nav, edits: &mut Edits) {
        let to = match k {
            Nav::Up => return edits.push(Edit::Older),
            Nav::Down => return edits.push(Edit::Newer),
            Nav::Delete => {
                let end = self.forward_of(self.cursor);
                return self.cut(self.cursor, end, edits);
            }
            Nav::Left => self.back_of(self.cursor),
            Nav::Right => self.forward_of(self.cursor),
            Nav::Home => 0,
            Nav::End => self.len,
        };
        if to != self.cursor {
            self.cursor = to;
            edits.push(Edit::Move);
        }
    }
}

#[cfg(test)]
mod tests;
