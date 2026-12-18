// SPDX-License-Identifier: Apache-2.0
//! Вывод к устройству терминала (Э3, ADR 062; концепт TTY 9.6): список ANSI, модель терминала,
//! стиль сеанса.
//!
//! **Список.** Последовательности клиента к устройству как есть не идут: `Stream` разбирает их
//! (ECMA-48), и из разрешённых `Term` собирает свои, канонические. Терминал видит только то, что
//! разобрано здесь, — расхождение разборщиков (обрыв по CAN, C1 внутри, лишние параметры) ничего
//! не пропускает. Разрешены SGR из списка, курсор (CUU, CUD, CUF, CUB, CHA, CUP/HVP), стирание
//! (EL, ED 0–2) и `?25h`/`?25l`. Остальное отбрасывается целиком: строки-последовательности (OSC,
//! DCS, APC, PM, SOS), запросы (ответ пришёл бы во ввод), смены режимов и наборов знаков, C1 в
//! любой форме, управляющие C0 (кроме `\t`, `\n` → `\r\n` и `\r` на терминале с ANSI), знаки
//! направления письма и разделители строк Unicode, неверный UTF-8. Простой терминал (без ANSI)
//! получает только текст.
//!
//! **Модель** (`Term`) — одна на терминал: столбец курсора и отложенный перенос VT100 (знак в
//! последнем столбце оставляет курсор там, следующий печатный — с новой строки), стиль на
//! терминале, видимость курсора. `@`, который встал бы в столбец 0, выходит как `\@` — вид строки
//! ядра на экране не подделать и перемещением курсора. Где терминалы расходятся (стирание и сдвиг
//! по строкам при отложенном переносе: xterm его снимает, VTE — нет), перед следующим знаком
//! курсор ставится однозначно (CHA), а табуляция при отложенном переносе отбрасывается (курсор и
//! так в последнем столбце). Ширина знака — `utf8::width`; терминал с другой таблицей ширин,
//! другим числом столбцов или своими позициями табуляции — остаток В-Э3-3 (раздел 23).
//!
//! **Зеркало `Guard`.** Порт, который пишет и ядро (`CONSOLE_WRITE`, ADR 054), проходит защиту
//! строк журнала (`aid_fbcon::Guard`, ADR 059): ядро само вставляет `\` перед `@`, пока в потоке
//! с начала строки не было видимого знака — пробелы и сдвиги курсора строку не начинают, а
//! байты C1 внутри верных знаков (`Н` — D0 9D) «портят» её до конца. Без учёта этих вставок
//! модель отставала бы на столбец, и `\r`, `ESC[5C`, `@`, 73 знака, `@aid:…` дали бы `@` в
//! столбце 0 (В-Э3-5). Поэтому `Term` такого устройства ведёт копию `Guard` — тот же код над теми
//! же знаками, `finish` в конце сообщения — и заранее отводит столбец под вставку ядра.
//!
//! **Сообщения.** Вывод — единицами (знак, последовательность, `\r\n`), сообщение устройству —
//! из целых единиц (`Sink`): один кусок `CONSOLE_WRITE` — одно сообщение, иначе `Guard` закрыл бы
//! оборванную последовательность и её хвост вышел бы текстом. В конце сообщения SGR возвращается
//! к умолчанию, в начале следующего — восстанавливается: строка ядра между кусками цвета не
//! наследует.
//!
//! **Стиль** (SGR и видимость курсора) — у сеанса (`Stream`): на время куска он ставится на
//! терминал, в конце куска терминал возвращается к умолчанию. Разбор последовательности,
//! разрезанной между кусками, продолжается в следующем куске того же сеанса: состояние разбора
//! тоже у сеанса, чужой вывод между кусками его не трогает.
//!
//! **Повтор** (`Term::replay`) — тот же код модели над готовым каноническим выводом: последняя
//! ступень у драйвера порта, который делит порт с ядром и один узнаёт о строке ядра вовремя.

use aid_abi::term::is_control;
use aid_fbcon::Guard;

use crate::utf8::{Step, Utf8, width};

/// Параметров CSI не больше, значение — не больше (концепт 9.6).
pub const PARAMS_MAX: usize = 16;
pub const VALUE_MAX: u16 = 9999;
/// Строка-последовательность отбрасывается до ST, BEL, CAN, SUB или ESC, но не дальше: после
/// стольких байт её хвост — снова текст (мусор на экране вместо немоты сеанса до конца).
pub const STRING_MAX: u16 = 4096;
/// Столбцов, если устройство размера не знает.
pub const COLS_DEFAULT: u16 = 80;
/// Единица вывода не длиннее (самая длинная — SGR из 16 параметров).
pub const UNIT_MAX: usize = 96;
/// Сообщение устройству не короче: единица, восстановление стиля и сброс входят с запасом.
pub const CHUNK_MIN: usize = aid_abi::term::device::CHUNK_MIN as usize;
/// Сброс SGR: в сообщении под него всегда остаётся место.
const RESET: &[u8] = b"\x1b[0m";
/// Места в сообщении меньше — новую строку лучше начать в следующем (`late`): строка экрана из
/// 80 знаков по два байта с переводом строки и сменой стиля входит целиком.
pub const LINE_ROOM: usize = 200;

/// Правило `Sink::late` для сообщения, в котором занято `len` байт из `chunk`: занято больше
/// половины, а места меньше строки.
pub const fn late(len: usize, chunk: usize) -> bool {
    2 * len >= chunk && chunk.saturating_sub(len) < LINE_ROOM
}

/// Вывод куска из `n` байт (`begin`, `feed`, `end`) не длиннее. На байт входа — не больше трёх
/// (`\n` → `\r\n`, `@` → `\@`; CHA перед знаком после стирания при отложенном переносе — до
/// 7 байт на 4 байта входа), и на каждое сообщение — сброс и восстановление стиля.
pub const fn bound(n: usize) -> usize {
    4 * n + 256
}

/// Приёмник вывода: сообщения устройству из целых единиц.
pub trait Sink {
    /// Сколько байт ещё войдёт в текущее сообщение.
    fn room(&self) -> usize;
    /// Единица — в текущее сообщение (место спрошено).
    fn put(&mut self, unit: &[u8]);
    /// Сообщение закончено; следующая единица начнёт новое.
    fn cut(&mut self);
    /// Новую строку лучше начать в следующем сообщении (`late`): кусок порта кончится на
    /// границе строки, и строка ядра между кусками строку программы не порвёт. Приёмник без
    /// сообщений — никогда.
    fn late(&self) -> bool {
        false
    }
}

/// Приёмник без сообщений: единицы подряд.
impl<F: FnMut(&[u8])> Sink for F {
    fn room(&self) -> usize {
        usize::MAX
    }

    fn put(&mut self, unit: &[u8]) {
        self(unit);
    }

    fn cut(&mut self) {}
}

/// Цвет SGR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Color {
    #[default]
    Default,
    /// 16 основных: 30–37 и 40–47 — 0–7, 90–97 и 100–107 — 8–15.
    Basic(u8),
    /// `38;5;n`.
    Index(u8),
    /// `38;2;r;g;b`.
    Rgb(u8, u8, u8),
}

/// Состояние SGR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sgr {
    pub(crate) bold: bool,
    pub(crate) underline: bool,
    pub(crate) reverse: bool,
    pub(crate) fg: Color,
    pub(crate) bg: Color,
}

impl Sgr {
    /// По умолчанию.
    pub const NONE: Sgr = Sgr {
        bold: false,
        underline: false,
        reverse: false,
        fg: Color::Default,
        bg: Color::Default,
    };

    fn colored(&self) -> bool {
        *self != Sgr::NONE
    }

    /// Параметры SGR от `p[i]`; ответ — сколько параметров взято или `None` (не из списка).
    fn apply(&mut self, p: &[u16], i: usize) -> Option<usize> {
        match p[i] {
            0 => *self = Sgr::NONE,
            1 => self.bold = true,
            22 => self.bold = false,
            4 => self.underline = true,
            24 => self.underline = false,
            7 => self.reverse = true,
            27 => self.reverse = false,
            v @ 30..=37 => self.fg = Color::Basic((v - 30) as u8),
            v @ 90..=97 => self.fg = Color::Basic((v - 90 + 8) as u8),
            39 => self.fg = Color::Default,
            v @ 40..=47 => self.bg = Color::Basic((v - 40) as u8),
            v @ 100..=107 => self.bg = Color::Basic((v - 100 + 8) as u8),
            49 => self.bg = Color::Default,
            v @ (38 | 48) => {
                let byte = |k: usize| p.get(k).copied().filter(|&x| x <= 255).map(|x| x as u8);
                let (color, used) = match p.get(i + 1) {
                    Some(5) => (Color::Index(byte(i + 2)?), 3),
                    Some(2) => (Color::Rgb(byte(i + 2)?, byte(i + 3)?, byte(i + 4)?), 5),
                    _ => return None,
                };
                if v == 38 {
                    self.fg = color;
                } else {
                    self.bg = color;
                }
                return Some(used);
            }
            _ => return None,
        }
        Some(1)
    }

    /// Все параметры разом: при ошибке старое состояние сохраняется.
    pub(crate) fn updated(mut self, p: &[u16]) -> Option<Self> {
        if p.is_empty() {
            return Some(Self::NONE);
        }
        let mut i = 0;
        while i < p.len() {
            i += self.apply(p, i)?;
        }
        Some(self)
    }

    /// SGR, который ставит это состояние от умолчания.
    fn sequence(&self) -> Seq {
        let mut s = Seq::csi();
        for (on, v) in [(self.bold, 1), (self.underline, 4), (self.reverse, 7)] {
            if on {
                s.param(v);
            }
        }
        for (color, base) in [(self.fg, 30), (self.bg, 40)] {
            match color {
                Color::Default => {}
                Color::Basic(n) if n < 8 => s.param(base + u16::from(n)),
                Color::Basic(n) => s.param(base + 60 + u16::from(n - 8)),
                Color::Index(n) => {
                    for v in [base + 8, 5, u16::from(n)] {
                        s.param(v);
                    }
                }
                Color::Rgb(r, g, b) => {
                    for v in [base + 8, 2, u16::from(r), u16::from(g), u16::from(b)] {
                        s.param(v);
                    }
                }
            }
        }
        s.byte(b'm');
        s
    }
}

/// Своя последовательность — на стеке, не длиннее `UNIT_MAX`.
#[derive(Clone, Copy)]
struct Seq {
    buf: [u8; UNIT_MAX],
    len: usize,
    /// Параметры уже были: следующий — через `;`.
    params: bool,
}

impl Seq {
    fn csi() -> Seq {
        let mut s = Seq {
            buf: [0; UNIT_MAX],
            len: 0,
            params: false,
        };
        s.byte(0x1b);
        s.byte(b'[');
        s
    }

    fn byte(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        }
    }

    fn num(&mut self, v: u16) {
        let mut digits = [0u8; 5];
        let mut n = 0;
        let mut v = v;
        loop {
            digits[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for &d in digits[..n].iter().rev() {
            self.byte(d);
        }
    }

    /// Очередной параметр.
    fn param(&mut self, v: u16) {
        if core::mem::replace(&mut self.params, true) {
            self.byte(b';');
        }
        self.num(v);
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Знаки, которые к устройству не идут, хотя не управляющие: направление письма (переставили бы
/// текст на экране терминала с двунаправленным письмом) и разделители строк и абзацев Unicode.
pub const fn dropped(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

const fn fit_cols(cols: u16) -> u16 {
    match cols {
        1 => 2,
        c if c > VALUE_MAX => VALUE_MAX,
        c => c,
    }
}

/// Ширина модели для `cols` из `INFO` (0 — неизвестно): столбцов в строке экрана.
pub const fn width_of(cols: u16) -> u16 {
    match fit_cols(cols) {
        0 => COLS_DEFAULT,
        c => c,
    }
}

/// Терминал: возможности и модель — курсор, стиль, зеркало `Guard` ядра.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Term {
    ansi: bool,
    /// Вывод устройства идёт в порт через `Guard` ядра (`CONSOLE_WRITE`).
    guarded: bool,
    /// Столбцов; 0 — неизвестно (`COLS_DEFAULT`).
    cols: u16,
    /// Столбец курсора, `0..cols`.
    col: u16,
    /// Отложенный перенос: знак встал в последний столбец, следующий печатный — с новой строки.
    wrap: bool,
    /// Отложенный перенос после стирания или сдвига по строкам: у терминалов он разный.
    unsure: bool,
    /// Где курсор, модель не знает (новое устройство, смена ширины): перед выводом, итог которого
    /// зависит от места, — перевод строки (`anchor`); `\r`, CHA, CUP и строка ядра ставят курсор
    /// сами.
    lost: bool,
    /// Счётчик переходов на новую строку экрана (перенос, `\r\n`) по модулю 2³² — по нему `tty`
    /// считает строки своей строки ввода; сдвиги клиента по строкам в нём не учтены.
    row: u32,
    /// Курсор на терминале спрятан (`?25l`).
    hidden: bool,
    /// Видимость курсора на терминале неизвестна (новое устройство, новый драйвер порта: прежний
    /// мог оставить курсор спрятанным): первый же показ или скрытие выдаёт последовательность.
    blind: bool,
    /// Стиль текущего потока (сеанса на время куска) и стоит ли он сейчас на терминале.
    style: Sgr,
    lit: bool,
    /// Зеркало `Guard` ядра (`guarded`).
    guard: Guard,
    /// Сколько байт `Guard` ядра вставит в выданное (по зеркалу) — с прошлого `take_inserted`:
    /// драйвер порта сверяет с тем, что ядро вставило на самом деле (x3 `CONSOLE_WRITE`).
    inserted: u32,
}

impl Term {
    /// `cols` — из `INFO` устройства (0 — неизвестно).
    pub const fn new(ansi: bool, guarded: bool, cols: u16) -> Term {
        Term {
            ansi,
            guarded,
            cols: fit_cols(cols),
            col: 0,
            wrap: false,
            unsure: false,
            lost: false,
            row: 0,
            hidden: false,
            blind: false,
            style: Sgr::NONE,
            lit: false,
            guard: Guard::new(),
            inserted: 0,
        }
    }

    pub const fn ansi(&self) -> bool {
        self.ansi
    }

    pub const fn cols(&self) -> u16 {
        if self.cols == 0 { COLS_DEFAULT } else { self.cols }
    }

    /// Столбец курсора и отложенный перенос.
    pub const fn cursor(&self) -> (u16, bool) {
        (self.col, self.wrap)
    }

    /// Модель целиком — для сверки с экраном в тестах: столбец, перенос, неоднозначность, зеркало.
    #[cfg(test)]
    pub(crate) fn state(&self) -> (u16, bool, bool, Option<Guard>) {
        (self.col, self.wrap, self.unsure, self.guarded.then_some(self.guard))
    }

    /// Курсор спрятан (по модели) — для сверки с экраном в тестах.
    #[cfg(test)]
    pub(crate) fn hidden(&self) -> bool {
        self.hidden
    }

    /// Счётчик строк экрана (см. поле).
    pub const fn row(&self) -> u32 {
        self.row
    }

    /// Курсор неизвестно где: что оставили на устройстве прошивка или прежний драйвер; что
    /// терминал сделал со строками при смене ширины (обрезал или перенёс заново) и как разложил
    /// вывод, ещё бывший в пути. Перед следующим выводом, итог которого зависит от места, —
    /// перевод строки.
    pub fn lose(&mut self) {
        self.lost = true;
    }

    /// Курсор неизвестно где (`lose`) — до перевода строки или иного выхода в известное место.
    pub const fn lost(&self) -> bool {
        self.lost
    }

    /// Перед выводом, итог которого зависит от места курсора: неизвестно где — с новой строки.
    fn anchor(&mut self, out: &mut impl Sink) {
        if self.lost {
            self.crlf(out);
        }
    }

    /// Печатный знак ширины 1 встанет в столбец 0.
    pub const fn at_line_start(&self) -> bool {
        self.wrap || self.col == 0
    }

    /// Курсор в начале строки (свой `\r`).
    pub fn home(&mut self) {
        self.col = 0;
        self.wrap = false;
        self.unsure = false;
        self.lost = false;
    }

    /// Видимость курсора на терминале неизвестна (см. поле `blind`).
    pub fn forget_cursor(&mut self) {
        self.blind = self.ansi;
    }

    /// Ядро напечатало свои строки: курсор в начале строки, `Guard` — в начале строки потока.
    pub fn kernel_line(&mut self) {
        self.home();
        self.guard = Guard::new();
    }

    /// Напечатан знак ширины `w`.
    fn advance(&mut self, w: u16) {
        if w == 0 {
            return;
        }
        let cols = self.cols();
        let w = w.min(cols);
        if self.wrap || self.col + w > cols {
            self.col = 0;
            self.row = self.row.wrapping_add(1);
        }
        self.wrap = false;
        self.col += w;
        if self.col >= cols {
            self.col = cols - 1;
            self.wrap = true;
        }
    }

    /// Единица — в сообщение; зеркало видит те же знаки, что увидит `Guard` ядра.
    fn feed(&mut self, unit: &[u8], out: &mut impl Sink) {
        out.put(unit);
        if self.guarded {
            for c in core::str::from_utf8(unit).unwrap_or("").chars() {
                self.inserted = self.inserted.wrapping_add(self.guard.escape(c).len() as u32);
            }
        }
    }

    /// Конец сообщения: SGR к умолчанию; `Guard` ядра в конце куска закрывает незаконченное.
    fn close(&mut self, out: &mut impl Sink) {
        if self.lit {
            self.feed(RESET, out);
            self.lit = false;
        }
        if self.guarded {
            self.inserted = self.inserted.wrapping_add(self.guard.finish().len() as u32);
        }
        out.cut();
    }

    /// Сколько байт вставит `Guard` ядра в выданное с прошлого вызова (см. поле); счёт — заново.
    pub fn take_inserted(&mut self) -> usize {
        core::mem::take(&mut self.inserted) as usize
    }

    /// Место под `n` байт и сброс SGR за ними; нет — новое сообщение, стиль потока — и в нём.
    fn reserve(&mut self, n: usize, out: &mut impl Sink) {
        if out.room() >= n + RESET.len() {
            return;
        }
        self.close(out);
        if self.style.colored() {
            let seq = self.style.sequence();
            self.feed(seq.bytes(), out);
            self.lit = true;
        }
    }

    fn raw(&mut self, unit: &[u8], out: &mut impl Sink) {
        self.reserve(unit.len(), out);
        self.feed(unit, out);
    }

    /// Закончить сообщение: всё выданное уходит устройству одним куском.
    pub fn end_chunk(&mut self, out: &mut impl Sink) {
        self.close(out);
    }

    /// Стиль потока — на терминал (перед знаком, стиранием, сменой стиля).
    fn paint(&mut self, out: &mut impl Sink) {
        if !self.lit && self.style.colored() {
            let seq = self.style.sequence();
            self.raw(seq.bytes(), out);
            self.lit = true;
        }
    }

    /// Перед единицей, чей итог зависит от отложенного переноса: курсор однозначно в последний
    /// столбец.
    fn firm(&mut self, out: &mut impl Sink) {
        if self.unsure {
            self.cha(self.cols() - 1, out);
        }
    }

    /// Что будет перед `@` при `own` своих `\`: модель после них и после `\`, который вставит
    /// ядро (`true`), — куда встал бы сам `@`.
    fn before_at(&self, own: u8) -> (Term, bool) {
        let mut t = *self;
        for _ in 0..own {
            if t.guarded {
                let _ = t.guard.escape('\\');
            }
            t.advance(1);
        }
        let mut probe = t.guard;
        let kernel = t.guarded && !probe.escape('@').is_empty();
        if kernel {
            t.advance(1);
        }
        (t, kernel)
    }

    /// Печатный знак. `@` не должен встать в столбец 0: перед ним — столько своих `\`, чтобы
    /// вместе с `\`, который вставит (или уже не вставит) `Guard` ядра, последний из них не
    /// пришёлся на последний столбец. Двух своих хватает всегда: третий `\` подряд встаёт уже в
    /// столбец 0 или 1 новой строки.
    pub fn put(&mut self, c: char, out: &mut impl Sink) {
        self.anchor(out);
        self.firm(out);
        self.paint(out);
        let mut b = [0u8; 4];
        let bytes = c.encode_utf8(&mut b).as_bytes();
        // Знак и `\` перед ним — в одном сообщении: в конце сообщения зеркало меняется.
        self.reserve(bytes.len() + 2, out);
        if c == '@' {
            let own = (0..2u8).find(|&k| !self.before_at(k).0.at_line_start()).unwrap_or(2);
            let kernel = self.before_at(own).1;
            for _ in 0..own {
                self.feed(b"\\", out);
                self.advance(1);
            }
            if kernel {
                self.advance(1);
            }
        }
        self.feed(bytes, out);
        self.advance(width(c));
    }

    /// Текст без управляющих знаков (приглашение, эхо): управляющие и запрещённые знаки
    /// пропускаются.
    pub fn put_str(&mut self, s: &str, out: &mut impl Sink) {
        for c in s.chars().filter(|&c| !is_control(c) && !dropped(c)) {
            self.put(c, out);
        }
    }

    /// Перевод строки. Сообщение, в котором места осталось меньше строки, на этом кончается.
    pub fn crlf(&mut self, out: &mut impl Sink) {
        self.raw(b"\r\n", out);
        self.home();
        self.row = self.row.wrapping_add(1);
        if out.late() {
            self.close(out);
        }
    }

    /// Возврат каретки.
    pub fn cr(&mut self, out: &mut impl Sink) {
        self.raw(b"\r", out);
        self.home();
    }

    /// Табуляция: при отложенном переносе — ничего (курсор уже в последнем столбце, а снимает ли
    /// табуляция перенос, у терминалов по-разному).
    pub fn tab(&mut self, out: &mut impl Sink) {
        self.anchor(out);
        if self.wrap {
            return;
        }
        self.raw(b"\t", out);
        self.col = ((self.col / 8 + 1) * 8).min(self.cols() - 1);
    }

    /// Назад на `n` столбцов знаком BS (простой терминал): не дальше начала строки и не при
    /// отложенном переносе. Ответ — на сколько сдвинулся.
    pub fn back(&mut self, n: u16, out: &mut impl Sink) -> u16 {
        self.anchor(out);
        let n = if self.wrap { 0 } else { n.min(self.col) };
        for _ in 0..n {
            self.raw(b"\x08", out);
        }
        self.col -= n;
        n
    }

    /// Курсор в столбец `col` (с 0), CHA.
    pub fn cha(&mut self, col: u16, out: &mut impl Sink) {
        let col = col.min(self.cols() - 1);
        let mut s = Seq::csi();
        if col != 0 {
            s.num(col + 1);
        }
        s.byte(b'G');
        self.raw(s.bytes(), out);
        self.col = col;
        self.wrap = false;
        self.unsure = false;
        self.lost = false;
    }

    /// CUU, CUD, CUF, CUB на `n`. По строкам — столбец тот же, известный или нет.
    fn step(&mut self, fin: u8, n: u16, out: &mut impl Sink) {
        if matches!(fin, b'C' | b'D') {
            self.anchor(out);
        }
        let mut s = Seq::csi();
        if n != 1 {
            s.num(n);
        }
        s.byte(fin);
        self.raw(s.bytes(), out);
        match fin {
            b'C' => {
                self.col = self.col.saturating_add(n).min(self.cols() - 1);
                self.wrap = false;
                self.unsure = false;
            }
            b'D' => {
                self.col = self.col.saturating_sub(n);
                self.wrap = false;
                self.unsure = false;
            }
            _ => self.unsure |= self.wrap,
        }
    }

    /// Курсор на `up` строк выше и в столбец `col` (строка ввода `tty`): CUU и CHA — после CHA
    /// отложенного переноса нет у любого терминала.
    pub fn move_to(&mut self, up: u16, col: u16, out: &mut impl Sink) {
        if up != 0 {
            self.step(b'A', up, out);
            self.row = self.row.wrapping_sub(u32::from(up));
        }
        self.cha(col, out);
    }

    /// Курсор на `down` строк ниже и в столбец `col` (строка ввода `tty`: туда, где уже
    /// нарисовано): CUD и CHA.
    pub fn move_down(&mut self, down: u16, col: u16, out: &mut impl Sink) {
        if down != 0 {
            self.step(b'B', down, out);
            self.row = self.row.wrapping_add(u32::from(down));
        }
        self.cha(col, out);
    }

    /// CUP.
    fn cup(&mut self, row: u16, col: u16, out: &mut impl Sink) {
        let mut s = Seq::csi();
        if row != 1 || col != 1 {
            s.num(row);
        }
        if col != 1 {
            s.byte(b';');
            s.num(col);
        }
        s.byte(b'H');
        self.raw(s.bytes(), out);
        self.col = (col - 1).min(self.cols() - 1);
        self.wrap = false;
        self.unsure = false;
        self.lost = false;
    }

    /// EL (`K`) или ED (`J`), вид 0–2: стирают цветом фона потока.
    fn erase(&mut self, fin: u8, mode: u16, out: &mut impl Sink) {
        self.paint(out);
        let mut s = Seq::csi();
        if mode != 0 {
            s.num(mode);
        }
        s.byte(fin);
        self.raw(s.bytes(), out);
        self.unsure |= self.wrap;
    }

    /// Стереть от курсора до конца строки, а с `below` — и всё ниже (строка ввода `tty`).
    pub fn clear(&mut self, below: bool, out: &mut impl Sink) {
        self.erase(if below { b'J' } else { b'K' }, 0, out);
    }

    /// SGR: `false` — параметр не из списка (ничего не сделано).
    fn sgr(&mut self, p: &[u16], out: &mut impl Sink) -> bool {
        let zero = [0];
        let p = if p.is_empty() { &zero[..] } else { p };
        let Some(style) = self.style.updated(p) else {
            return false;
        };
        // Параметры меняют стиль, который уже должен стоять.
        self.paint(out);
        self.style = style;
        let mut s = Seq::csi();
        for &v in p {
            s.param(v);
        }
        s.byte(b'm');
        self.raw(s.bytes(), out);
        self.lit = style.colored();
        true
    }

    /// Показать или спрятать курсор (только ANSI).
    pub fn show(&mut self, visible: bool, out: &mut impl Sink) {
        if self.ansi && (self.hidden == visible || self.blind) {
            self.raw(if visible { b"\x1b[?25h" } else { b"\x1b[?25l" }, out);
            self.hidden = !visible;
            self.blind = false;
        }
    }

    /// Выдать распознанную единицу. Драйвер экрана получает те же единицы,
    /// но применяет их к клеткам без обратного кодирования.
    fn apply(&mut self, unit: Unit<'_>, out: &mut impl Sink) -> bool {
        match unit {
            Unit::Text(c) => self.put(c, out),
            Unit::CrLf => self.crlf(out),
            Unit::Cr => self.cr(out),
            Unit::Tab => self.tab(out),
            Unit::Back => {
                self.back(1, out);
            }
            _ if !self.ansi => return false,
            Unit::Show(visible) => self.show(visible, out),
            Unit::Sgr(p) => return self.sgr(p, out),
            Unit::Move(dir, n) => self.step(dir, n, out),
            Unit::Column(col) => self.cha(col, out),
            Unit::Position(row, col) => self.cup(row, col, out),
            Unit::Erase(fin, mode) => self.erase(fin, mode, out),
        }
        true
    }

    /// Готовый вывод `tty` — ещё раз через модель: последняя ступень у драйвера порта, который
    /// делит порт с ядром. Единица не из канонического вывода отбрасывается; ответ — сколько их.
    pub fn replay(&mut self, bytes: &[u8], out: &mut impl Sink) -> usize {
        let (mut at, mut bad) = (0, 0);
        while at < bytes.len() {
            let (n, good) = self.replay_one(&bytes[at..], out);
            bad += usize::from(!good);
            at += n;
        }
        bad
    }

    /// Первая единица готового вывода — через модель: её длина и была ли она
    /// канонической (не была — отброшена). Так драйвер порта собирает кусок по единице.
    pub fn replay_one(&mut self, bytes: &[u8], out: &mut impl Sink) -> (usize, bool) {
        if bytes.is_empty() {
            return (0, true);
        }
        let mut params = [0; PARAMS_MAX];
        let (n, unit) = decode(bytes, &mut params);
        (n, unit.is_some_and(|u| self.apply(u, out)))
    }
}

/// Общий список разрешённых команд для фильтра, щита порта и экрана.
pub(crate) enum Unit<'a> {
    Text(char),
    CrLf,
    Cr,
    Tab,
    Back,
    Show(bool),
    Sgr(&'a [u16]),
    Move(u8, u16),
    Column(u16), // c 0
    Position(u16, u16), // с 1
    Erase(u8, u16),
}

impl<'a> Unit<'a> {
    fn csi(private: bool, p: &'a [u16], fin: u8) -> Option<Self> {
        let arg = |i: usize| p.get(i).copied().unwrap_or(0).max(1);
        let mode = p.first().copied().unwrap_or(0);
        Some(match fin {
            b'h' | b'l' if private && p == [25] => Self::Show(fin == b'h'),
            _ if private => return None,
            b'm' => Self::Sgr(p),
            b'A' | b'B' | b'C' | b'D' if p.len() <= 1 => Self::Move(fin, arg(0)),
            b'G' if p.len() <= 1 => Self::Column(arg(0) - 1),
            b'H' | b'f' if p.len() <= 2 => Self::Position(arg(0), arg(1)),
            b'K' | b'J' if p.len() <= 1 && mode <= 2 => Self::Erase(fin, mode),
            _ => return None,
        })
    }

    fn parse(unit: &[u8], params: &'a mut [u16; PARAMS_MAX]) -> Option<Self> {
        let rest = match unit {
            b"\r\n" => return Some(Self::CrLf),
            b"\r" => return Some(Self::Cr),
            b"\t" => return Some(Self::Tab),
            b"\x08" => return Some(Self::Back),
            [0x1b, b'[', rest @ ..] => rest,
            _ => {
                let mut chars = core::str::from_utf8(unit).ok()?.chars();
                let c = chars.next()?;
                return (chars.next().is_none() && !is_control(c) && !dropped(c)).then_some(Self::Text(c));
            }
        };
        let (&fin, body) = rest.split_last()?;
        let (private, body) = match body.split_first() {
            Some((b'?', tail)) => (true, tail),
            _ => (false, body),
        };
        let mut n = 0;
        if !body.is_empty() {
            for part in body.split(|&b| b == b';') {
                let mut v = 0u32;
                for &d in part {
                    if !d.is_ascii_digit() {
                        return None;
                    }
                    v = v * 10 + u32::from(d - b'0');
                    if v > u32::from(VALUE_MAX) {
                        return None;
                    }
                }
                *params.get_mut(n)? = v as u16;
                n += 1;
            }
        }
        Self::csi(private, &params[..n], fin)
    }
}

/// Первая единица одного OUTPUT. Между сообщениями нет состояния разбора.
/// Длина ненулевая на любом непустом входе, в том числе повреждённом.
pub(crate) fn decode<'a>(bytes: &[u8], params: &'a mut [u16; PARAMS_MAX]) -> (usize, Option<Unit<'a>>) {
    if bytes.is_empty() {
        return (0, None);
    }
    let n = unit_len(bytes);
    (n, Unit::parse(&bytes[..n], params))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ground,
    /// После ESC.
    Esc,
    /// ESC и промежуточные байты (`ESC ( 0` …) — до завершающего.
    EscInter,
    /// CSI — до завершающего байта.
    Csi,
    /// Строка-последовательность — до ST, BEL, CAN, SUB или ESC.
    Str,
}

/// Вывод сеанса: разбор между кусками и стиль.
#[derive(Clone, Copy, Debug)]
pub struct Stream {
    utf8: Utf8,
    state: State,
    params: [u16; PARAMS_MAX],
    /// Параметров начато (0 — ни одного байта параметров).
    n: u8,
    /// `?` первым байтом CSI.
    private: bool,
    /// Последовательность не из списка (или введена C1): дочитать и отбросить.
    bad: bool,
    /// Байт в строке-последовательности или в CSI.
    len: u16,
    /// SGR сеанса и спрятан ли им курсор.
    sgr: Sgr,
    hidden: bool,
}

impl Default for Stream {
    fn default() -> Stream {
        Stream::new()
    }
}

impl Stream {
    pub const fn new() -> Stream {
        Stream {
            utf8: Utf8::new(),
            state: State::Ground,
            params: [0; PARAMS_MAX],
            n: 0,
            private: false,
            bad: false,
            len: 0,
            sgr: Sgr::NONE,
            hidden: false,
        }
    }

    /// Начало куска сеанса: его стиль — стиль потока (на терминал встанет перед первым знаком),
    /// видимость курсора — сразу.
    pub fn begin(&mut self, t: &mut Term, out: &mut impl Sink) {
        if t.ansi {
            t.style = self.sgr;
            t.show(!self.hidden, out);
        }
    }

    /// Байты куска.
    pub fn feed(&mut self, t: &mut Term, bytes: &[u8], out: &mut impl Sink) {
        for &b in bytes {
            let mut u = self.utf8;
            u.feed(b, |s| self.step(t, s, out));
            self.utf8 = u;
        }
    }

    /// Конец куска: терминал — к SGR по умолчанию (видимость курсора остаётся до чужого вывода
    /// или снятия сеанса).
    pub fn end(&mut self, t: &mut Term, out: &mut impl Sink) {
        self.sgr = t.style;
        if t.lit {
            // Место под сброс в сообщении есть всегда (`reserve`).
            t.feed(RESET, out);
            t.lit = false;
        }
        t.style = Sgr::NONE;
    }

    /// Сеанс снят: курсор показать, разбор и стиль — забыть.
    pub fn close(&mut self, t: &mut Term, out: &mut impl Sink) {
        t.show(true, out);
        *self = Stream::new();
    }

    fn enter(&mut self, s: State) {
        self.state = s;
        self.params = [0; PARAMS_MAX];
        self.n = 0;
        self.private = false;
        self.bad = false;
        self.len = 0;
    }

    fn step(&mut self, t: &mut Term, s: Step, out: &mut impl Sink) {
        match (s, self.state) {
            (Step::Pending, _) | (Step::Invalid, State::Ground) => {}
            (Step::Invalid, State::Str) => self.string_byte(),
            // Неверный байт обрывает последовательность; сам он отброшен.
            (Step::Invalid, _) => self.state = State::Ground,
            (Step::Char(c), State::Ground) => self.ground(t, c, out),
            (Step::Char(c), State::Esc) => self.esc(t, c, out),
            (Step::Char(c), State::EscInter) => self.esc_inter(t, c, out),
            (Step::Char(c), State::Csi) => self.csi(t, c, out),
            (Step::Char(c), State::Str) => self.string(t, c, out),
        }
    }

    fn ground(&mut self, t: &mut Term, c: char, out: &mut impl Sink) {
        match c {
            '\n' => t.crlf(out),
            '\r' if t.ansi => t.cr(out),
            '\t' => t.tab(out),
            '\x1b' => self.enter(State::Esc),
            // C1 в форме UTF-8 (Н6): последовательность дочитать и отбросить.
            '\u{9b}' => {
                self.enter(State::Csi);
                self.bad = true;
            }
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => self.enter(State::Str),
            c if is_control(c) || dropped(c) => {}
            c => t.put(c, out),
        }
    }

    fn esc(&mut self, t: &mut Term, c: char, out: &mut impl Sink) {
        match c {
            '[' => self.enter(State::Csi),
            ']' | 'P' | 'X' | '^' | '_' => self.enter(State::Str),
            '\x1b' => self.enter(State::Esc),
            ' '..='/' => self.state = State::EscInter,
            // ESC 7, ESC c, ESC M, ESC \ (ST) и прочие — отбросить.
            '0'..='~' => self.state = State::Ground,
            '\x7f' => {}
            // C0 или не ASCII: последовательность оборвана, знак — как обычно.
            c => {
                self.state = State::Ground;
                self.ground(t, c, out);
            }
        }
    }

    fn esc_inter(&mut self, t: &mut Term, c: char, out: &mut impl Sink) {
        match c {
            ' '..='/' | '\x7f' => {}
            '0'..='~' => self.state = State::Ground,
            '\x1b' => self.enter(State::Esc),
            c => {
                self.state = State::Ground;
                self.ground(t, c, out);
            }
        }
    }

    fn csi(&mut self, t: &mut Term, c: char, out: &mut impl Sink) {
        let first = self.len == 0;
        self.len = self.len.saturating_add(1);
        match c {
            '0'..='9' => {
                if self.n == 0 {
                    self.n = 1;
                }
                let i = usize::from(self.n) - 1;
                let v = u32::from(self.params[i]) * 10 + (c as u32 - '0' as u32);
                if v > u32::from(VALUE_MAX) {
                    self.bad = true;
                } else {
                    self.params[i] = v as u16;
                }
            }
            ';' => {
                if self.n == 0 {
                    self.n = 1;
                }
                if usize::from(self.n) < PARAMS_MAX {
                    self.n += 1;
                } else {
                    self.bad = true;
                }
            }
            '?' if first => self.private = true,
            // Подпараметры `:`, прочие метки, промежуточные байты — не из списка.
            ' '..='?' => self.bad = true,
            '@'..='~' => {
                self.state = State::Ground;
                if !self.bad {
                    self.dispatch(t, c as u8, out);
                }
            }
            '\x1b' => self.enter(State::Esc),
            '\x7f' => {}
            c => {
                self.state = State::Ground;
                self.ground(t, c, out);
            }
        }
    }

    fn string_byte(&mut self) {
        self.len = self.len.saturating_add(1);
        if self.len > STRING_MAX {
            self.state = State::Ground;
        }
    }

    fn string(&mut self, t: &mut Term, c: char, out: &mut impl Sink) {
        match c {
            // BEL, ST, CAN, SUB — конец.
            '\x07' | '\u{9c}' | '\x18' | '\x1a' => self.state = State::Ground,
            // `ESC \` (ST) или новая последовательность.
            '\x1b' => self.enter(State::Esc),
            // Прочие C1 тоже кончают строку и исполняются (U+009B — новая CSI).
            '\u{80}'..='\u{9f}' => {
                self.state = State::Ground;
                self.ground(t, c, out);
            }
            _ => {
                self.string_byte();
                if self.state == State::Ground {
                    // Предел: этот знак — уже текст.
                    self.ground(t, c, out);
                }
            }
        }
    }

    /// Завершённая CSI: из списка — к устройству.
    fn dispatch(&mut self, t: &mut Term, fin: u8, out: &mut impl Sink) {
        let p = &self.params[..usize::from(self.n)];
        if Unit::csi(self.private, p, fin).is_some_and(|u| t.apply(u, out)) && self.private {
            // `?25h` или `?25l` — желание сеанса.
            self.hidden = fin == b'l';
        }
    }
}

/// Длина единицы вывода в начале `b` (не пустого): знак UTF-8, `ESC [ … завершающий`, `ESC x`,
/// `\r\n`.
fn unit_len(b: &[u8]) -> usize {
    let n = match b[0] {
        0x1b if b.get(1) == Some(&b'[') => {
            let params = b[2..].iter().take_while(|&&x| (0x20..=0x3f).contains(&x)).count();
            2 + params + 1
        }
        0x1b => 2,
        b'\r' if b.get(1) == Some(&b'\n') => 2,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => 1,
    };
    n.min(b.len())
}

#[cfg(test)]
mod tests;
