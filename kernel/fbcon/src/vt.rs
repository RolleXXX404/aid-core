// SPDX-License-Identifier: Apache-2.0
//! Разбор вывода как потока терминала (ADR 059): какой знак рисуется, какой исполняется, какой
//! поглощается. Подмножество ECMA-48 по автомату DEC STD 070, как у эмуляторов VT: ESC и CSI с
//! параметрами, строки OSC, DCS, SOS, PM и APC — до BEL (OSC у xterm) или ST, SS2 и SS3 со своим
//! знаком, C1 в виде знаков U+0080–U+009F. CAN и SUB обрывают последовательность, ESC начинает
//! новую из любого состояния, C0 исполняется и посреди последовательности.
//!
//! Экран журнала последовательностей не исполняет (цвет и курсор — у экранного терминала в EL0,
//! этап Э5): он лишь не рисует их мусором. Тот же разбор решает, где у вывода программы начало
//! строки (`Guard`): знак, которого не видно, строку не начинает.

/// Состояние разбора между знаками (и между кусками вывода).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Vt {
    /// Обычный текст.
    #[default]
    Ground = 0,
    /// Принят ESC.
    Esc = 1,
    /// ESC и промежуточные байты (`ESC ( B`) — до завершающего.
    EscInter = 2,
    /// CSI (`ESC [` или U+009B): параметры и промежуточные — до завершающего байта.
    Csi = 3,
    /// Строка OSC, DCS, SOS, PM или APC — до BEL или ST.
    Str = 4,
    /// SS2 или SS3: следующий знак — часть последовательности.
    Single = 5,
}

/// Что делать со знаком.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Нарисовать.
    Print,
    /// Управляющий C0 (`\n`, `\r`, BS и прочие) — исполнить; разбор последовательности идёт
    /// дальше.
    Exec,
    /// Часть последовательности или знак без изображения (DEL, C1) — пропустить.
    Absorb,
}

impl Vt {
    /// Следующий знак потока.
    pub fn step(&mut self, c: char) -> Act {
        match c {
            // CAN, SUB и ST (C1) обрывают или завершают последовательность.
            '\u{18}' | '\u{1a}' | '\u{9c}' => {
                *self = Vt::Ground;
                return Act::Absorb;
            }
            '\u{1b}' => {
                *self = Vt::Esc;
                return Act::Absorb;
            }
            // C1 в виде знаков: CSI и начала строк (DCS, SOS, OSC, PM, APC).
            '\u{9b}' => {
                *self = Vt::Csi;
                return Act::Absorb;
            }
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => {
                *self = Vt::Str;
                return Act::Absorb;
            }
            _ => {}
        }
        let b = c as u32;
        let next = match (*self, b) {
            // BEL завершает строку OSC (xterm); прочее в строке — её содержимое.
            (Vt::Str, 0x07) => Some(Vt::Ground),
            (Vt::Str, _) => Some(Vt::Str),
            (Vt::Esc, 0x5b) => Some(Vt::Csi),
            (Vt::Esc, 0x50 | 0x58 | 0x5d | 0x5e | 0x5f) => Some(Vt::Str),
            (Vt::Esc, 0x4e | 0x4f) => Some(Vt::Single),
            (Vt::Esc | Vt::EscInter, 0x20..=0x2f) => Some(Vt::EscInter),
            (Vt::Esc | Vt::EscInter, 0x30..=0x7e) => Some(Vt::Ground),
            (Vt::Csi, 0x20..=0x3f) => Some(Vt::Csi),
            (Vt::Csi, 0x40..=0x7e) => Some(Vt::Ground),
            (Vt::Single, 0x20..=0x7e) => Some(Vt::Ground),
            _ => None,
        };
        if let Some(next) = next {
            *self = next;
            return Act::Absorb;
        }
        // C0 исполняется и посреди последовательности (DEC STD 070), DEL не значит ничего.
        if b < 0x20 {
            return Act::Exec;
        }
        if b == 0x7f {
            return Act::Absorb;
        }
        // Прочий знак посреди последовательности (не ASCII) её обрывает и идёт как обычный.
        *self = Vt::Ground;
        if c.is_control() {
            Act::Absorb
        } else {
            Act::Print
        }
    }

    pub const fn to_bits(self) -> u8 {
        self as u8
    }

    /// Обратно из `to_bits`; неизвестное — `Ground`.
    pub const fn from_bits(bits: u8) -> Vt {
        match bits {
            1 => Vt::Esc,
            2 => Vt::EscInter,
            3 => Vt::Csi,
            4 => Vt::Str,
            5 => Vt::Single,
            _ => Vt::Ground,
        }
    }
}

/// Защита строк журнала от вывода программы (Н1, ADR 059): ядро вставляет `\` перед `@`, с
/// которого вывод программы начал бы строку журнала, — строку `@aid:` пишет только ядро.
///
/// Читатель — машинный разбор журнала (aidctl, журнал из QR, сторонние инструменты), а не
/// отрисовка терминалом. Читатели разные, и защита рассчитана на худшего из них:
/// - байты порта декодируют как UTF-8 с заменой неверного (U+FFFD), как UTF-8 с отбрасыванием
///   неверного или как Latin-1 (байт — знак U+0000–U+00FF, в том числе управляющие C1: 0x9B —
///   CSI, 0x90, 0x98, 0x9D–0x9F — строка-последовательность, 0x9C — ST, 0x85 — NEL), и это
///   касается и байтов внутри верных знаков: `Л` — D0 9B, `П` — D0 9F, `Å` — C3 85;
/// - строки делят по `\n`, `\r` и прочим разделителям (`line_break`: как `str.splitlines` в
///   Python), до или после вырезания последовательностей;
/// - в начале строки срезают пробелы, управляющие и невидимые знаки и последовательности
///   ECMA-48; строку-последовательность кончают на BEL или только на ST, CAN и SUB
///   последовательность не обрывают, а знак, оборвавший последовательность, съедают.
///
/// Поэтому защита ведёт поток в двух видах (`View`): знаками UTF-8 (неверные байты такой
/// читатель отбрасывает; читатель с заменой видит на их месте видимый знак, а он строку только
/// начинает или последовательность обрывает — это даёт лишь лишнюю вставку) и байтами как
/// Latin-1 (`opaque` кормит только его). В каждом виде строку начинает только видимый знак
/// обычного текста, пока строка не «испорчена» открытой строкой-последовательностью (до ST;
/// разделитель внутри неё порчу сохраняет). `@` экранируется, если строка не начата хоть в
/// одном виде; посреди последовательности (ESC, CSI) хоть в одном виде — сначала её закрытие,
/// иначе `\` стал бы её байтом. В конце куска незаконченное хоть в одном виде закрывается
/// (`finish`): строка ядра никогда не оказывается внутри последовательности программы. Начало
/// строки — ещё начало потока и строка ядра (`kernel_line`). Курсор (BS, CSI) не учитывается: вид
/// строки на экране терминала — не разбор журнала, а подделать вид можно и без `@` (похожие
/// знаки).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Guard {
    /// Поток знаками UTF-8 (неверные байты отброшены).
    utf8: View,
    /// Поток байтами как Latin-1 (управляющие C1 разбираются).
    latin1: View,
}

/// Поток глазами одного читателя.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct View {
    /// В строке уже был видимый знак (нулевое состояние — начало строки).
    begun: bool,
    /// Строку ничто не начнёт до разделителя: была строка-последовательность.
    tainted: bool,
    /// Строка-последовательность начата, ST (`ESC \`, U+009C) после неё ещё не было.
    open: bool,
    /// Предыдущий знак — ESC: ST — только `ESC \` вплотную (у худшего читателя управляющий знак
    /// между ними возвращает в строку, у читателя по DEC он исполняется посреди ESC).
    esc: bool,
    vt: Vt,
}

/// Закрытие последовательности в конце куска (`Guard::finish`): ST. Он кончает строку-
/// последовательность у любого читателя, а незаконченную CSI или ESC обрывает (ESC).
pub const CLOSE: &str = "\u{1b}\\";

/// Вставка перед `@` посреди последовательности: закрытие (`CLOSE`) и `\`.
const ESCAPE_AFTER_CLOSE: &str = "\u{1b}\\\\";

impl View {
    const fn new() -> View {
        View {
            begun: false,
            tainted: false,
            open: false,
            esc: false,
            vt: Vt::Ground,
        }
    }

    /// Посреди ESC или CSI: следующий знак станет её частью.
    const fn in_sequence(&self) -> bool {
        matches!(self.vt, Vt::Esc | Vt::EscInter | Vt::Csi | Vt::Single)
    }

    /// Не закончена последовательность или строка-последовательность.
    fn unfinished(&self) -> bool {
        self.vt != Vt::Ground || self.open
    }

    fn feed(&mut self, c: char) {
        let ground = self.vt == Vt::Ground;
        if (self.esc && c == '\\') || c == '\u{9c}' {
            self.open = false;
        }
        self.esc = c == '\u{1b}';
        // CAN и SUB обрывают последовательность только у читателей по DEC: худший их не знает.
        let act = if matches!(c, '\u{18}' | '\u{1a}') {
            Act::Exec
        } else {
            self.vt.step(c)
        };
        if self.vt == Vt::Str {
            // Строка-последовательность: открыта до ST, строку до разделителя ничто не начнёт.
            self.open = true;
            self.tainted = true;
        }
        if line_break(c) {
            // Разделитель внутри открытой строки-последовательности: новая строка начинается
            // внутри неё (читатель «сначала вырезать» склеит строки) — порча остаётся.
            self.begun = false;
            self.tainted = self.open;
        } else if ground && act == Act::Print && visible(c) && !self.tainted {
            self.begun = true;
        }
    }

    /// 7 бит: 0 — строка начата, 1 — порча, 2 — строка-последовательность открыта, 3 —
    /// предыдущий знак ESC, 4–6 — разбор.
    const fn to_bits(self) -> u32 {
        self.begun as u32
            | (self.tainted as u32) << 1
            | (self.open as u32) << 2
            | (self.esc as u32) << 3
            | (self.vt.to_bits() as u32 & 7) << 4
    }

    const fn from_bits(bits: u32) -> View {
        View {
            begun: bits & 1 != 0,
            tainted: bits & 2 != 0,
            open: bits & 4 != 0,
            esc: bits & 8 != 0,
            vt: Vt::from_bits(((bits >> 4) & 7) as u8),
        }
    }
}

impl Guard {
    pub const fn new() -> Guard {
        Guard {
            utf8: View::new(),
            latin1: View::new(),
        }
    }

    /// Знак вывода программы; ответ — что ядро вставляет перед ним (защита видит и это): перед
    /// `@` в начале строки — `\`, а посреди последовательности — сначала её закрытие (`CLOSE`):
    /// иначе `\` стал бы её последним байтом (`ESC \` — ST, в CSI — завершающий байт) и `@`
    /// снова оказался бы первым.
    pub fn escape(&mut self, c: char) -> &'static str {
        let insert = if c != '@' || (self.utf8.begun && self.latin1.begun) {
            ""
        } else if self.utf8.in_sequence() || self.latin1.in_sequence() {
            ESCAPE_AFTER_CLOSE
        } else {
            "\\"
        };
        for ch in insert.chars() {
            self.feed(ch);
        }
        self.feed(c);
        insert
    }

    /// Знак — в оба вида: в Latin-1 — каждым своим байтом.
    fn feed(&mut self, c: char) {
        self.utf8.feed(c);
        let mut buf = [0u8; 4];
        for &b in c.encode_utf8(&mut buf).as_bytes() {
            self.latin1.feed(char::from(b));
        }
    }

    /// Байты неверного UTF-8 (в порт они идут как есть): читатель UTF-8 их отбрасывает или
    /// видит знак замены, читатель Latin-1 — знаки U+0080–U+00FF, среди них C1 и NEL.
    pub fn opaque(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.latin1.feed(char::from(b));
        }
    }

    /// Конец куска вывода: что ядро дописывает — `CLOSE`, если хоть в одном виде
    /// последовательность не закончена или строка-последовательность открыта (иначе строка ядра,
    /// вклинившись, стала бы её частью), или ничего. Порча строки остаётся до разделителя.
    pub fn finish(&mut self) -> &'static str {
        if !self.utf8.unfinished() && !self.latin1.unfinished() {
            return "";
        }
        for c in CLOSE.chars() {
            self.feed(c);
        }
        CLOSE
    }

    /// Вклинилась строка ядра: дальше вывод программы — с начала строки.
    pub fn kernel_line(&mut self) {
        *self = Guard::new();
    }

    /// Слово для атомика: биты 0–6 — вид UTF-8, 8–14 — вид Latin-1 (`View::to_bits`); ноль —
    /// начало строки.
    pub const fn to_bits(self) -> u32 {
        self.utf8.to_bits() | self.latin1.to_bits() << 8
    }

    pub const fn from_bits(bits: u32) -> Guard {
        Guard {
            utf8: View::from_bits(bits & 0x7f),
            latin1: View::from_bits((bits >> 8) & 0x7f),
        }
    }
}

/// Разделитель строк для читателя журнала: `\n`, `\r`, VT, FF, FS, GS, RS, NEL, LS, PS (как
/// `str.splitlines` в Python; Rust `lines` делит только по `\n`).
pub fn line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// Знак, который читатель увидит: не пробельный, не управляющий и не невидимый.
fn visible(c: char) -> bool {
    !c.is_whitespace() && !c.is_control() && !invisible(c)
}

/// Знак без изображения (Default_Ignorable_Code_Point, Unicode 16): мягкий перенос, знаки
/// нулевой ширины, управление направлением письма, заполнители, селекторы вариантов, теги.
pub fn invisible(c: char) -> bool {
    matches!(
        c as u32,
        0x00ad
            | 0x034f
            | 0x061c
            | 0x115f..=0x1160
            | 0x17b4..=0x17b5
            | 0x180b..=0x180f
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x206f
            | 0x3164
            | 0xfe00..=0xfe0f
            | 0xfeff
            | 0xffa0
            | 0xfff0..=0xfff8
            | 0x1bca0..=0x1bca3
            | 0x1d173..=0x1d17a
            | 0xe0000..=0xe0fff
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Перед какими знаками `Guard` вставил бы своё: номера знаков.
    fn escapes(g: &mut Guard, text: &str) -> Vec<usize> {
        text.chars()
            .enumerate()
            .filter_map(|(i, c)| (!g.escape(c).is_empty()).then_some(i))
            .collect()
    }

    #[test]
    fn can_does_not_close_a_sequence_for_the_worst_reader() {
        // Читатель, не знающий CAN, всё ещё в CSI: `\` стал бы её завершающим байтом.
        let mut g = Guard::new();
        escapes(&mut g, "\x1b[1\n\x18");
        assert_eq!(g.escape('@'), ESCAPE_AFTER_CLOSE);
        let mut g = Guard::new();
        escapes(&mut g, "\x1b[1\x1a");
        assert_eq!(g.finish(), CLOSE, "незаконченная у худшего читателя — закрыть");
    }

    #[test]
    fn at_sign_inside_a_sequence_gets_the_sequence_closed_first() {
        // `\` сразу за ESC — это ST, в CSI — завершающий байт: он съелся бы, и `@` остался бы
        // первым у читателя, вырезающего последовательности. Сначала — закрытие.
        for (text, prefix) in [
            ("\n@", "\\"),
            ("\n\x1b\x0b@", "\x1b\\\\"),
            ("\n\x1b[\n@", "\x1b\\\\"),
            ("\n\x1b(\r@", "\x1b\\\\"),
            ("\n\x1bN\n@", "\x1b\\\\"),
        ] {
            let mut g = Guard::new();
            let mut got = "";
            for c in text.chars() {
                got = g.escape(c);
            }
            assert_eq!(got, prefix, "{text:?}");
            assert_eq!(escapes(&mut g, "@"), [], "после вставки строка начата: {text:?}");
        }
        // Внутри строки-последовательности `\` — её содержимое: читатель, делящий строки
        // раньше, увидит `\@`, вырезающий раньше — ничего. Строка не начата и дальше.
        let mut g = Guard::new();
        assert_eq!(escapes(&mut g, "\n\x1b]0;\n@@"), [6, 7]);
    }

    #[test]
    fn guard_escapes_at_sign_that_starts_a_line() {
        let mut g = Guard::new();
        // С начала потока, после `\n` и после `\r` — да; посреди строки — нет.
        assert_eq!(escapes(&mut g, "@a\n@b x@c\r@d"), [0, 3, 10]);
        // Строка, начатая видимым знаком, — уже не в начале.
        assert_eq!(escapes(&mut g, "\n-@e"), []);
    }

    #[test]
    fn invisible_prefix_does_not_start_a_line() {
        let mut g = Guard::new();
        // Последовательности, C0, DEL, C1 и невидимые знаки Unicode строку не начинают: разбор
        // журнала, убравший их, увидел бы `@aid:` в начале строки.
        let cases = [
            "\n\x1b[0m@",
            "\n\x07\t\x08@",
            "\n\x7f@",
            "\n\u{85}@",
            "\n\u{9b}1G@",
            "\n\x1b]0;t\x07@",
            "\n\u{200b}\u{feff}\u{202e}\u{e0041}@",
            "\n\x1b[\n@",
        ];
        for text in cases {
            let at = text.chars().count() - 1;
            assert_eq!(escapes(&mut g, text), [at], "{text:?}");
        }
    }

    #[test]
    fn line_breaks_of_any_reader_restart_the_line() {
        // Строки делит не только `\n`: `str.splitlines` в Python режет и по VT, FF, FS, GS, RS,
        // NEL, LS и PS — `@` за любым из них для такого читателя начинает строку.
        let mut g = Guard::new();
        for brk in ['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}'] {
            let text = format!("x{brk}@");
            assert_eq!(escapes(&mut g, &text), [2], "{text:?}");
        }
    }

    #[test]
    fn blank_prefix_does_not_start_a_line() {
        // Читатель вправе срезать пробелы в начале строки (`trim`): `@` за ними — в начале.
        let mut g = Guard::new();
        for text in ["\n @", "\n\t@", "\n\u{a0}@", "\n\u{3000}@", "\n \x1b[1m\u{200b} @"] {
            let at = text.chars().count() - 1;
            assert_eq!(escapes(&mut g, text), [at], "{text:?}");
        }
    }

    #[test]
    fn line_break_inside_a_sequence_still_restarts_the_line() {
        // Терминал перевод строки внутри OSC пропускает, а разбор журнала по строкам — нет.
        let mut g = Guard::new();
        for text in ["x\x1b]0;\n@", "\nx\x1b[1\n@", "\nx\x1bP\r@"] {
            let at = text.chars().count() - 1;
            assert_eq!(escapes(&mut g, text), [at], "{text:?}");
            g.finish();
            g.kernel_line();
        }
    }

    #[test]
    fn string_sequence_taints_the_line() {
        // Конец строки-последовательности толкуют по-разному: BEL (OSC у xterm) или только
        // ST. Видимый знак после её начала мог оказаться внутри неё — строку он не начинает.
        let mut g = Guard::new();
        let cases = [
            "\n\x1bPq\x07y\x1b\\@",
            "\n\x1b_x\x18y@",
            "\n\u{9d}t\x07y@",
            "\n\x1b]0;t\x1b\\y@",
        ];
        for text in cases {
            let at = text.chars().count() - 1;
            assert_eq!(escapes(&mut g, text), [at], "{text:?}");
        }
        // До разделителя строки; видимый знак до последовательности строку уже начал.
        assert_eq!(escapes(&mut g, "\nz@"), []);
        assert_eq!(escapes(&mut g, "\nx\x1b]0;t\x07@"), []);
        // Разделитель внутри открытой строки-последовательности порчу не снимает.
        let text = "\n\x1bPq\n\x07y@";
        assert_eq!(escapes(&mut g, text), [text.chars().count() - 1]);
    }

    #[test]
    fn char_that_breaks_a_sequence_does_not_start_a_line() {
        // `ESC Ж` — не последовательность; читатель, срезающий «ESC и знак», срежет и Ж.
        let mut g = Guard::new();
        assert_eq!(escapes(&mut g, "\n\x1bЖ@"), [3]);
        assert_eq!(escapes(&mut g, "\n\x1b(Ж@"), [4]);
        assert_eq!(escapes(&mut g, "\n\x1b[Ж@"), [4]);
    }

    #[test]
    fn latin1_nel_inside_a_char_restarts_the_line() {
        // `Å` — C3 85, `ą` — C4 85: у читателя Latin-1 за ними новая строка.
        let mut g = Guard::new();
        assert_eq!(escapes(&mut g, "xÅ@"), [2]);
        assert_eq!(escapes(&mut g, "\nxą@"), [3]);
        assert_eq!(escapes(&mut g, "\nÅx@"), [], "видимый знак после — строка начата");
    }

    #[test]
    fn finish_closes_open_sequences_for_every_reader() {
        // Кусок вывода кончается обычным текстом у любого читателя: незаконченное ядро
        // закрывает ST, иначе строка ядра стала бы частью последовательности программы.
        let mut g = Guard::new();
        assert_eq!(g.finish(), "", "последовательности нет — дописывать нечего");
        for open in ["x\x1b]0;t", "x\x1b[1", "\x1b", "\x1bP", "\u{9b}", "\x1bPq\x07"] {
            escapes(&mut g, open);
            assert_eq!(g.finish(), CLOSE, "{open:?}");
            assert_eq!(g.finish(), "", "уже закрыта: {open:?}");
        }
        // Строка, закрытая ST, — закрыта; порча строки закрытием не снимается.
        escapes(&mut g, "\n\x1b]0;t\x1b\\");
        assert_eq!(g.finish(), "");
        escapes(&mut g, "\n\x1b]0;t");
        assert_eq!(g.finish(), CLOSE);
        assert_eq!(escapes(&mut g, "y@"), [1]);
    }

    #[test]
    fn string_open_until_st_for_the_worst_reader() {
        // BEL кончает строку-последовательность не у всех: до ST она открыта, и разделитель
        // строки внутри порчу сохраняет (читатель «сначала вырезать» склеит строки).
        let mut g = Guard::new();
        let text = "\n\x1bPq\x07\nx\x1b\\@";
        assert_eq!(escapes(&mut g, text), [text.chars().count() - 1]);
        assert_eq!(escapes(&mut g, "\nz@"), [], "после ST и разделителя — как обычно");
    }

    #[test]
    fn latin1_reader_sees_c1_inside_valid_chars() {
        // `Л` — D0 9B: у читателя Latin-1 байт 0x9B открывает CSI, `П` — D0 9F — строку APC. У
        // читателя UTF-8 это обычные буквы: закрывать нужно ради Latin-1.
        for open in ["xЛ", "xП", "x⅝"] {
            let mut g = Guard::new();
            escapes(&mut g, open);
            assert_eq!(g.finish(), CLOSE, "{open:?}");
            assert_eq!(g.finish(), "", "уже закрыта: {open:?}");
        }
        // Строка испорчена (DCS, закрытая BEL, у худшего читателя открыта), потом `Л`: у читателя
        // Latin-1 `@` — внутри CSI. Сначала закрытие, затем `\`.
        let mut g = Guard::new();
        escapes(&mut g, "\n\u{1b}Pq\u{7}Л");
        assert_eq!(g.escape('@'), ESCAPE_AFTER_CLOSE);
        // Обычная кириллица в начале строки строку начинает в обоих видах.
        let mut g = Guard::new();
        assert_eq!(escapes(&mut g, "\nЛ@"), []);
    }

    #[test]
    fn opaque_bytes_feed_only_the_latin1_view() {
        // Неверный UTF-8: читатель Latin-1 видит знаки C1 и NEL, читатель UTF-8 — ничего.
        let mut g = Guard::new();
        escapes(&mut g, "x");
        g.opaque(&[0x85]);
        assert_eq!(g.escape('@'), "\\", "NEL у Latin-1 — новая строка");
        let mut g = Guard::new();
        escapes(&mut g, "x");
        g.opaque(&[0x9b]);
        assert_eq!(g.finish(), CLOSE, "CSI только у Latin-1 — закрыть");
        let mut g = Guard::new();
        g.opaque(&[0xc3]);
        assert_eq!(g.escape('@'), "\\", "у читателя UTF-8 строка не начата");
        let mut g = Guard::new();
        escapes(&mut g, "y");
        g.opaque(&[0xc3]);
        assert_eq!(g.escape('@'), "", "оба вида: строка начата");
    }

    #[test]
    fn st_only_when_backslash_follows_esc_directly() {
        // Находки фаззера: `ESC SO \` и `ESC \n \` — не ST у худшего читателя (управляющий знак
        // между ESC и `\` возвращает в строку), хотя по DEC знак C0 исполняется посреди ESC. Строка
        // открыта: перевод строки порчу не снимает, `@` экранируется и после настоящего ST.
        for text in ["\u{1b}_\u{e}\u{0}\u{1b}\u{e}\\x\n", "\u{1b}_t\u{1b}\n\\\n"] {
            let mut g = Guard::new();
            escapes(&mut g, text);
            assert_eq!(escapes(&mut g, "y@"), [1], "строка ещё открыта: {text:?}");
            assert_eq!(escapes(&mut g, "\u{1b}\\@"), [2], "ST, но порча — до разделителя: {text:?}");
            assert_eq!(g.finish(), "", "закрыта настоящим ST: {text:?}");
        }
    }

    #[test]
    fn kernel_line_restarts_the_line() {
        let mut g = Guard::new();
        assert_eq!(escapes(&mut g, "x"), []);
        g.kernel_line();
        assert_eq!(escapes(&mut g, "@"), [0], "после строки ядра — начало строки");
        escapes(&mut g, "\x1b]0;t");
        g.finish();
        g.kernel_line();
        assert_eq!(escapes(&mut g, "y@"), [], "строка ядра снимает порчу");
    }

    #[test]
    fn guard_survives_packing() {
        let mut g = Guard::new();
        assert_eq!(Guard::from_bits(0), g, "нулевое слово — начало строки");
        escapes(&mut g, "x\x1b[1");
        let back = Guard::from_bits(g.to_bits());
        assert_eq!(back, g);
        assert_eq!(escapes(&mut g.clone(), "m@"), []);
        // Порча и открытая строка-последовательность тоже переживают упаковку.
        let mut g = Guard::new();
        escapes(&mut g, "\x1b]0;t");
        let back = Guard::from_bits(g.to_bits());
        assert_eq!(back, g);
        assert_eq!(g.finish(), CLOSE);
        assert_eq!(escapes(&mut Guard::from_bits(g.to_bits()), "y@"), [1]);
    }
}
