// SPDX-License-Identifier: Apache-2.0
//! Автомат сервера терминалов `tty` (Э3, ADR 062; концепт TTY 6) — без системных вызовов: на
//! входе события (сообщение канала, закрытие, место в очереди, срок), на выходе действия (`Io`).
//! Обвязка `user/tty` держит дескрипторы и порт; здесь — только номера конечных точек (`Ep`).
//!
//! **Терминал** — устройство (драйвер консоли по `aid.term.Device`) и стек сеансов
//! (`aid.term.Session`): ввод получает только верхний, писать может любой. Модель экрана
//! (`ansi::Term`), редактор строки и декодер клавиш — у терминала, разбор вывода и стиль — у
//! сеанса. Состояние терминала переживает перезапуск драйвера (повторный `DEVICE`).
//!
//! **Вывод** копится в буфере терминала готовыми сообщениями `OUTPUT` (целые единицы, не длиннее
//! куска устройства) и уходит в канал, пока тот берёт; упёрся — ждёт `WRITABLE`. Сообщение
//! сеанса читается, только когда в буфере есть место под худший случай (`accepts`): обратное
//! давление — очередь канала клиента. Ввод устройства читается всегда — иначе Ctrl+C и BREAK
//! застряли бы за чужим выводом; эхо, которому не хватило места, заменяет перерисовка строки.
//!
//! **Строка ввода** (режим LINE): приглашение верхнего читателя и набранное. Перед чужим
//! выводом она снимается с экрана (ANSI: курсор в её начало и стирание до конца экрана; простой
//! терминал — перевод строки), после — рисуется заново (`settle`). На экране в строке ввода —
//! ровно приглашение и то из набранного, что отражается: рисуя её, `tty` стирает всё правее и
//! ниже (ANSI), а при смене эха или читателя рисует заново, — чужой текст оператор за набранное
//! не примет. Где на экране встал каждый знак набранного, `tty` запоминает, когда рисует его
//! (`pos`): ширины и `\` перед `@` не пересчитываются — модель идёт за тем, что выдано на самом
//! деле. Стирание и правка — с места правки: курсор туда шагом назад (на той же строке экрана —
//! так понимают и простой терминал, и экран журнала ядра, HDMI-копия сеанса) или CUU+CHA,
//! хвост — заново, остаток старого — пробелами (та же строка экрана) или стиранием до конца
//! экрана, курсор — на место. Простой терминал правит только конец строки (курсор внутри строки
//! у него выключен); не вышло шагом назад — перерисовка с новой строки. Эхо проходит тот же
//! фильтр, что и вывод клиента.
//!
//! **История** (Э4, ADR 063): у сеанса с флагом `HISTORY` режима LINE — до `HIST_MAX` строк
//! (`HIST_BYTES` байт), отданных ему при включённом эхо; ↑/↓ ставят их в строку ввода
//! (начатая — черновик, ↓ за новейшей возвращает его), Ctrl+R — поиск по ним (`line`): пока он
//! идёт, приглашение строки ввода — его (`поиск «запрос»: `, неудача — `поиск «запрос» — нет: `),
//! строка — найденная. Снятый сеанс историю забывает.
//!
//! **Дополнение** (Э4, ADR 063): у верхнего с флагом `COMPLETE` Tab — `TAB` с номером состояния
//! строки `rev` (растёт с каждой правкой, сменой читателя и закрытием строки); `EDIT` с тем же
//! номером ставит строку и курсор, с другим — ничего (оператор успел набрать дальше).
//!
//! **Клиенту** управляющие сообщения (`HELLO`, `PUSHED`, `POPPED`, `INTR`, `CHILD_INTR`,
//! `RESIZE`, `REDRAW`, ответ на барьер) не теряются: очередь полна — ждут `WRITABLE`.
//!
//! **Набранное заранее.** Строки (`LINE`) и `EOF` получает верхний сеанс, объявивший себя
//! читателем строк: `MODE LINE` или `PROMPT`. До того, пока его очередь полна и пока верхний
//! читает клавиши, они ждут в `tty` по порядку (`Typed`, до `TYPED_CAP` байт; не вошедшее —
//! прочь со счётом) и уходят первому читателю строк, ставшему верхним, — как в Unix набранное
//! во время работы программы, которая ввод не читает, достаётся оболочке после неё. Ctrl+C
//! (`INTR` — верхнему всегда) и обрыв стека набранное сбрасывают. Клавиши (`KEY`) — только
//! верхнему в режиме KEYS; его очередь полна — прочь со счётом.
//! Скрытый ввод (ECHO_OFF) принадлежит читателю, при смене верхнего
//! сбрасывается и в историю не попадает даже при отложенной доставке.

use aid_abi::Error;
use aid_abi::channel::DATA_MAX;
use aid_abi::term::control::{self, FromTty, ToTty};
use aid_abi::term::device::{self, FromDriver, ToDriver};
use aid_abi::term::session::{self, FromClient, FromServer, Hello};
use aid_abi::term::{ESC_NS, LINE_MAX, OUTPUT_MAX, PROMPT_MAX, STACK_MAX, TERMINALS_MAX, Violation, WRITE_MAX};

use crate::ansi::{self, Sink, Stream, Term};
use crate::keys::{Event, Keys};
use crate::line::{Edit, Line, QUERY_MAX, Recall};

/// Буфер вывода терминала, байт (сообщения с рамками по 2 байта).
pub const OUT_CAP: usize = 32 << 10;
/// Перерисовка строки ввода не длиннее: приглашение и строка (каждый `@` — до трёх байт) и
/// сдвиги курсора.
const ECHO_ROOM: usize = 4096;
/// Место, при котором сообщение сеанса читается: кусок в худшем случае, рамки его сообщений и
/// две перерисовки строки ввода.
const WRITE_ROOM: usize = ansi::bound(WRITE_MAX) + 512 + 2 * ECHO_ROOM;
/// История сеанса: строк и байт не больше.
const HIST_MAX: usize = 64;
const HIST_BYTES: usize = 4096;
/// Набранное заранее, байт (строки с длинами): четыре строки предельной длины.
pub const TYPED_CAP: usize = 4 * (2 + LINE_MAX);
/// Старший бит в длине записи. Для EOF зарезервированы все оставшиеся биты.
const TYPED_HIDDEN: u16 = 1 << 15;
const TYPED_EOF: u16 = TYPED_HIDDEN - 1;
const _: () = assert!(LINE_MAX < TYPED_EOF as usize);
/// Шагом назад курсор идёт не дальше столбцов (три байта на столбец); дальше — CHA.
const STEP_MAX: u16 = 256;
/// Приглашение поиска по истории: запрос и слова вокруг.
const SEARCH_PROMPT: usize = QUERY_MAX + 32;

/// Приглашение поиска: запрос `q`, неудача последнего шага.
fn search_prompt<'a>(q: &str, failed: bool, buf: &'a mut [u8; SEARCH_PROMPT]) -> &'a str {
    let mut n = 0;
    for part in ["поиск «", q, if failed { "» — нет: " } else { "»: " }] {
        buf[n..n + part.len()].copy_from_slice(part.as_bytes());
        n += part.len();
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("")
}

/// Клетка экрана относительно начала строки ввода: строка экрана ниже начала и столбец.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Cell {
    row: u16,
    col: u16,
}

/// История строк сеанса: записи `[длина u16][байты]` от старой к новой.
struct History {
    buf: [u8; HIST_BYTES],
    len: usize,
    count: usize,
}

impl History {
    const NEW: History = History { buf: [0; HIST_BYTES], len: 0, count: 0 };

    fn clear(&mut self) {
        (self.len, self.count) = (0, 0);
    }

    /// Запись `k` с новой (0 — новейшая).
    fn get(&self, k: usize) -> Option<&str> {
        let skip = self.count.checked_sub(k + 1)?;
        let mut at = 0;
        for _ in 0..skip {
            at += 2 + usize::from(u16::from_le_bytes([self.buf[at], self.buf[at + 1]]));
        }
        let n = usize::from(u16::from_le_bytes([self.buf[at], self.buf[at + 1]]));
        core::str::from_utf8(&self.buf[at + 2..at + 2 + n]).ok()
    }

    /// Новая строка — в конец (пустая и равная новейшей — нет); старые уходят, пока не войдёт.
    fn push(&mut self, line: &str) {
        let n = line.len();
        if n == 0 || 2 + n > HIST_BYTES || self.get(0) == Some(line) {
            return;
        }
        while self.count == HIST_MAX || self.len + 2 + n > HIST_BYTES {
            let first = 2 + usize::from(u16::from_le_bytes([self.buf[0], self.buf[1]]));
            self.buf.copy_within(first..self.len, 0);
            self.len -= first;
            self.count -= 1;
        }
        self.buf[self.len..self.len + 2].copy_from_slice(&(n as u16).to_le_bytes());
        self.buf[self.len + 2..self.len + 2 + n].copy_from_slice(line.as_bytes());
        self.len += 2 + n;
        self.count += 1;
    }
}

impl Recall for History {
    fn recall(&self, k: usize) -> Option<&str> {
        self.get(k)
    }
}

const _: () = assert!(WRITE_ROOM + ECHO_ROOM <= OUT_CAP);
// Перерисовка строки при поиске: приглашение поиска и строка (`@` — до трёх байт), сдвиги.
const _: () = assert!(3 * SEARCH_PROMPT + 3 * LINE_MAX + 256 <= ECHO_ROOM);

/// Конечная точка: канал управления, устройство терминала, сеанс (терминал, слот).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ep {
    Control,
    Device(u8),
    Session(u8, u8),
}

/// Итог отправки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Ok,
    /// Очередь канала полна: придёт `writable`.
    Full,
    /// Собеседник закрыл канал.
    Gone,
}

/// Откуда конечная точка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Дескриптор, отданный init (`HANDLE_GIVE`), — номер из `DEVICE` или `SESSION`.
    Given(u32),
    /// Capability сообщения `PUSH`, которое сейчас разбирается.
    Pushed,
}

/// Заметка для журнала `tty`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// Нарушение протокола: канал закрыт.
    Violation(Ep, Violation),
    /// Отданное — не конец канала с READ и WRITE (или init отдал его с TRANSFER).
    BadHandle(Ep),
    /// Ввод терминала отброшен: очередь верхнего читателя полна.
    Dropped(u8),
}

/// Действия автомата.
pub trait Io {
    /// Сообщение в канал конечной точки.
    fn send(&mut self, ep: Ep, msg: &[u8]) -> Sent;
    /// Закрыть конечную точку (дескриптор и привязку к порту).
    fn close(&mut self, ep: Ep);
    /// Принять дескриптор как конечную точку; `false` — не годится (он закрыт).
    fn adopt(&mut self, from: Source, ep: Ep) -> bool;
    /// Срок одиночного ESC (монотонное время, нс) или его снятие.
    fn timer(&mut self, deadline: Option<u64>);
    fn note(&mut self, note: Note);
}

/// Буфер вывода терминала: сообщения `[длина u16][данные]` подряд; последнее может быть открыто.
struct Out {
    buf: [u8; OUT_CAP],
    head: usize,
    tail: usize,
    /// Рамка открытого сообщения; `tail` — открытого нет.
    open: usize,
    /// Данных в сообщении не больше (0 — `OUTPUT_MAX`).
    chunk: u16,
    /// Байт данных принято и отдано каналу устройства — за всё время (барьеры).
    queued: u64,
    sent: u64,
    /// Единица не поместилась (место спрашивается заранее — не должно случаться).
    lost: bool,
}

impl Out {
    const fn new() -> Out {
        Out {
            buf: [0; OUT_CAP],
            head: 0,
            tail: 0,
            open: 0,
            chunk: 0,
            queued: 0,
            sent: 0,
            lost: false,
        }
    }

    fn chunk(&self) -> usize {
        match usize::from(self.chunk) {
            0 => OUTPUT_MAX,
            c => c.clamp(ansi::CHUNK_MIN, OUTPUT_MAX),
        }
    }

    /// Свободно в буфере.
    fn free(&self) -> usize {
        OUT_CAP - (self.tail - self.head)
    }

    /// Данных в открытом сообщении.
    fn open_len(&self) -> usize {
        if self.open == self.tail { 0 } else { self.tail - self.open - 2 }
    }

    /// Первое законченное сообщение.
    fn first(&self) -> Option<&[u8]> {
        if self.head == self.open {
            return None;
        }
        let len = usize::from(u16::from_le_bytes([self.buf[self.head], self.buf[self.head + 1]]));
        Some(&self.buf[self.head + 2..self.head + 2 + len])
    }

    /// Первое сообщение отдано.
    fn pop(&mut self) {
        if let Some(len) = self.first().map(<[u8]>::len) {
            self.head += 2 + len;
            self.sent += len as u64;
            if self.head == self.tail {
                (self.head, self.tail, self.open) = (0, 0, 0);
            }
        }
    }

    /// Вынуть всё невыданное (с рамками) в `to`; ответ — сколько байт.
    fn take(&mut self, to: &mut [u8; OUT_CAP]) -> usize {
        let len = self.tail - self.head;
        to[..len].copy_from_slice(&self.buf[self.head..self.tail]);
        self.sent = self.queued;
        (self.head, self.tail, self.open) = (0, 0, 0);
        len
    }
}

impl Sink for Out {
    fn room(&self) -> usize {
        // Новому сообщению нужна ещё рамка.
        let frame = if self.open == self.tail { 2 } else { 0 };
        (self.chunk() - self.open_len()).min(self.free().saturating_sub(frame))
    }

    fn put(&mut self, unit: &[u8]) {
        let frame = if self.open == self.tail { 2 } else { 0 };
        if unit.len() + frame > self.free() || self.open_len() + unit.len() > self.chunk() {
            self.lost = true;
            return;
        }
        if self.tail + frame + unit.len() > OUT_CAP {
            self.buf.copy_within(self.head..self.tail, 0);
            self.open -= self.head;
            self.tail -= self.head;
            self.head = 0;
        }
        if frame != 0 {
            self.open = self.tail;
            self.tail += 2;
        }
        self.buf[self.tail..self.tail + unit.len()].copy_from_slice(unit);
        self.tail += unit.len();
        self.queued += unit.len() as u64;
        let len = self.open_len() as u16;
        self.buf[self.open..self.open + 2].copy_from_slice(&len.to_le_bytes());
    }

    fn cut(&mut self) {
        self.open = self.tail;
    }

    fn late(&self) -> bool {
        ansi::late(self.open_len(), self.chunk())
    }
}

/// Строки и `EOF`, ждущие читателя строк: записи `[длина u16][текст]` подряд (`EOF` — длина
/// `TYPED_EOF` без текста). Старший бит слова означает скрытый ввод.
struct Typed {
    buf: [u8; TYPED_CAP],
    len: usize,
}

/// Запись набранного заранее.
enum Ahead<'a> {
    Line(&'a str),
    Eof,
}

impl Typed {
    const fn new() -> Typed {
        Typed { buf: [0; TYPED_CAP], len: 0 }
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    /// Запись в конец; места нет — `false`.
    fn push(&mut self, item: &Ahead<'_>, hidden: bool) -> bool {
        let (mark, text) = match *item {
            Ahead::Line(t) => (t.len() as u16, t.as_bytes()),
            Ahead::Eof => (TYPED_EOF, &[][..]),
        };
        let end = self.len + 2 + text.len();
        if end > TYPED_CAP {
            return false;
        }
        let mark = if hidden { mark | TYPED_HIDDEN } else { mark };
        self.buf[self.len..self.len + 2].copy_from_slice(&mark.to_le_bytes());
        self.buf[self.len + 2..end].copy_from_slice(text);
        self.len = end;
        true
    }

    /// Пропустить скрытые строки при смене читателя. Обычный ввод,
    /// включая EOF, остаётся в том же порядке и не требует второго буфера.
    fn change_reader(&mut self) {
        let (mut src, mut dst) = (0, 0);
        while let Some((_, hidden, size)) = Self::record(&self.buf[src..self.len]) {
            if !hidden {
                if dst != src {
                    self.buf.copy_within(src..src + size, dst);
                }
                dst += size;
            }
            src += size;
        }
        self.len = dst;
    }

    fn record(b: &[u8]) -> Option<(u16, bool, usize)> {
        let [lo, hi, ..] = b else { return None };
        let mark = u16::from_le_bytes([*lo, *hi]);
        let n = mark & !TYPED_HIDDEN;
        let size = if n == TYPED_EOF { 2 } else { 2 + usize::from(n) };
        (size <= b.len()).then_some((n, mark & TYPED_HIDDEN != 0, size))
    }

    /// Первая запись, признак скрытого ввода и размер записи.
    fn front(&self) -> Option<(Ahead<'_>, bool, usize)> {
        let (n, hidden, size) = Self::record(&self.buf[..self.len])?;
        let item = if n == TYPED_EOF {
            Ahead::Eof
        } else {
            Ahead::Line(core::str::from_utf8(&self.buf[2..size]).ok()?)
        };
        Some((item, hidden, size))
    }

    fn pop(&mut self, size: usize) {
        self.buf.copy_within(size..self.len, 0);
        self.len -= size;
    }
}

/// Не отправленное клиенту: очередь его канала была полна (или устройство ещё не назвалось).
#[derive(Clone, Copy)]
struct Wait {
    hello: bool,
    pushed: bool,
    pushed_id: u32,
    pushed_status: i32,
    popped: bool,
    popped_id: u32,
    child_intr: bool,
    child_id: u32,
    intr: bool,
    resize: bool,
    redraw: bool,
    barriers: u16,
}

impl Wait {
    const NONE: Wait = Wait {
        hello: false,
        pushed: false,
        pushed_id: 0,
        pushed_status: 0,
        popped: false,
        popped_id: 0,
        child_intr: false,
        child_id: 0,
        intr: false,
        resize: false,
        redraw: false,
        barriers: 0,
    };

    fn any(&self) -> bool {
        self.hello
            || self.pushed
            || self.popped
            || self.child_intr
            || self.intr
            || self.resize
            || self.redraw
            || self.barriers != 0
    }
}

#[derive(Clone, Copy)]
struct Sess {
    live: bool,
    /// Канал закрыт (или нарушен протокол — `violated`): снять при уборке.
    dead: bool,
    violated: bool,
    /// Объявил себя читателем (`MODE` или `PROMPT`): получает ввод.
    reads: bool,
    id: u32,
    /// Слот поставившего (`PUSH`); у корня его нет.
    has_parent: bool,
    parent: u8,
    /// Режим KEYS (иначе LINE) и его флаги.
    keys: bool,
    flags: u8,
    stream: Stream,
    wait: Wait,
    /// Барьеры без ответа и позиция вывода, которую должно пройти устройство.
    barriers: u16,
    barrier_at: u64,
}

impl Sess {
    const NONE: Sess = Sess {
        live: false,
        dead: false,
        violated: false,
        reads: false,
        id: 0,
        has_parent: false,
        parent: 0,
        keys: false,
        flags: 0,
        stream: Stream::new(),
        wait: Wait::NONE,
        barriers: 0,
        barrier_at: 0,
    };
}

/// Как вернуть снятую строку ввода на экран.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Redraw {
    /// На месте, а если курсор ушёл и стоит не в начале строки — с новой строки.
    Here,
    /// С начала строки экрана (приглашение; эхо, которому не хватило места).
    Fresh,
    /// Ядро напечатало свои строки, пока строка была на экране: её копия осталась выше, курсор —
    /// в начале строки или за остатком своего же вывода — `\r` и стирание строки.
    Kernel,
    /// Курсор неизвестно где (строки ядра посреди чужого вывода, смена размера, новое
    /// устройство) — с новой строки.
    Lost,
}

/// Строка ввода на экране.
#[derive(Clone, Copy)]
struct Shown {
    /// Строка открыта: приглашение (может быть пустым) и набранное — на экране или будут.
    open: bool,
    /// Снята с экрана (или ещё не нарисована): нарисовать в `settle`.
    lifted: bool,
    redraw: Redraw,
    prompt: [u8; PROMPT_MAX],
    prompt_len: u8,
    /// Модель в начале строки ввода и после её снятия.
    origin_row: u32,
    origin_col: u16,
    rest_row: u32,
    rest_col: u16,
}

impl Shown {
    const NONE: Shown = Shown {
        open: false,
        lifted: false,
        redraw: Redraw::Here,
        prompt: [0; PROMPT_MAX],
        prompt_len: 0,
        origin_row: 0,
        origin_col: 0,
        rest_row: 0,
        rest_col: 0,
    };
}

struct Terminal {
    /// Конец Device принят; `INFO` получен; устройство у терминала уже бывало.
    dev: bool,
    info: bool,
    seen: bool,
    kind: u8,
    dflags: u8,
    cols: u16,
    rows: u16,
    term: Term,
    line: Line,
    keys: Keys,
    /// Набранное заранее: ждёт читателя строк.
    typed: Typed,
    sess: [Sess; STACK_MAX],
    /// Стек: слоты снизу вверх.
    order: [u8; STACK_MAX],
    depth: u8,
    out: Out,
    shown: Shown,
    /// Где начинается каждый нарисованный знак набранной строки — по байту строки (`pos[drawn]` —
    /// где кончается нарисованное, `end_wrap` — там отложенный перенос); `at` — байт, перед
    /// которым стоит курсор экрана. Верно, пока строка ввода на экране.
    pos: [Cell; LINE_MAX + 1],
    drawn: usize,
    at: usize,
    end_wrap: bool,
    /// Нарисованное (`drawn` байт): с ним сверяется строка, чтобы перерисовать только изменённое.
    shown_text: [u8; LINE_MAX],
    /// История сеансов (по слоту) и листание: какая запись в строке (с новейшей), черновик.
    hist: [History; STACK_MAX],
    browse: Option<usize>,
    draft: [u8; LINE_MAX],
    draft_len: usize,
    /// Номер состояния строки ввода (`TAB`/`EDIT`).
    rev: u32,
    /// Срок одиночного ESC (0 — нет).
    esc_at: u64,
    /// `BARRIER` устройству отправлен, ответа ещё нет; позиция вывода при отправке.
    barrier_sent: bool,
    barrier_pos: u64,
    /// Ввода отброшено.
    dropped: u32,
    /// Не отправленное init.
    opened: bool,
    opened_id: u32,
    sak: bool,
    hung: u8,
}

impl Terminal {
    const fn new() -> Terminal {
        Terminal {
            dev: false,
            info: false,
            seen: false,
            kind: 0,
            dflags: 0,
            cols: 0,
            rows: 0,
            term: Term::new(false, false, 0),
            line: Line::new(),
            keys: Keys::new(),
            typed: Typed::new(),
            sess: [Sess::NONE; STACK_MAX],
            order: [0; STACK_MAX],
            depth: 0,
            out: Out::new(),
            shown: Shown::NONE,
            pos: [Cell { row: 0, col: 0 }; LINE_MAX + 1],
            drawn: 0,
            at: 0,
            end_wrap: false,
            shown_text: [0; LINE_MAX],
            hist: [const { History::NEW }; STACK_MAX],
            browse: None,
            draft: [0; LINE_MAX],
            draft_len: 0,
            rev: 0,
            esc_at: 0,
            barrier_sent: false,
            barrier_pos: 0,
            dropped: 0,
            opened: false,
            opened_id: 0,
            sak: false,
            hung: 0,
        }
    }

    fn top(&self) -> Option<usize> {
        (self.depth > 0).then(|| usize::from(self.order[usize::from(self.depth) - 1]))
    }

    /// Верхний читает строки (LINE).
    fn line_mode(&self) -> bool {
        self.top().is_some_and(|s| !self.sess[s].keys)
    }

    /// Набранное отражает `tty`: верхний в LINE без `ECHO_OFF`, терминал сам не отражает.
    fn echo(&self) -> bool {
        self.dflags & device::LOCAL_ECHO == 0
            && self.top().is_some_and(|s| !self.sess[s].keys && self.sess[s].flags & session::ECHO_OFF == 0)
    }

    fn echo_off(&self) -> bool {
        self.top().is_some_and(|s| !self.sess[s].keys && self.sess[s].flags & session::ECHO_OFF != 0)
    }

    fn hello(&self, id: u32) -> Hello {
        Hello {
            kind: self.kind,
            caps: if self.dflags & device::ANSI != 0 { session::CAP_ANSI } else { 0 },
            cols: self.cols,
            rows: self.rows,
            id,
        }
    }

    /// Сообщение сеансу; собеседник ушёл — сеанс к уборке.
    fn tell(&mut self, io: &mut impl Io, t: u8, slot: usize, msg: &FromServer<'_>) -> Sent {
        // Самое длинное — `TAB`: заголовок, поля и строка.
        let mut buf = [0u8; 12 + LINE_MAX];
        let Some(n) = msg.encode(&mut buf) else {
            return Sent::Ok;
        };
        let sent = io.send(Ep::Session(t, slot as u8), &buf[..n]);
        if sent == Sent::Gone {
            self.sess[slot].dead = true;
        }
        sent
    }

    /// Отложенное клиенту — пока его очередь берёт. Первым — `HELLO`, и только после `INFO`.
    fn drain(&mut self, io: &mut impl Io, t: u8, slot: usize) {
        loop {
            let s = self.sess[slot];
            if !s.live || s.dead {
                return;
            }
            let w = s.wait;
            let msg = if w.hello {
                if !self.info {
                    return;
                }
                FromServer::Hello(self.hello(s.id))
            } else if w.pushed {
                FromServer::Pushed { id: w.pushed_id, status: w.pushed_status }
            } else if w.popped {
                FromServer::Popped(w.popped_id)
            } else if w.child_intr {
                FromServer::ChildIntr(w.child_id)
            } else if w.intr {
                FromServer::Intr
            } else if w.resize {
                FromServer::Resize { cols: self.cols, rows: self.rows }
            } else if w.redraw {
                FromServer::Redraw
            } else if w.barriers != 0 {
                FromServer::Barrier
            } else {
                return;
            };
            if self.tell(io, t, slot, &msg) != Sent::Ok {
                return;
            }
            let w = &mut self.sess[slot].wait;
            match msg {
                FromServer::Hello(_) => w.hello = false,
                FromServer::Pushed { .. } => w.pushed = false,
                FromServer::Popped(_) => w.popped = false,
                FromServer::ChildIntr(_) => w.child_intr = false,
                FromServer::Intr => w.intr = false,
                FromServer::Resize { .. } => w.resize = false,
                FromServer::Redraw => w.redraw = false,
                _ => w.barriers -= 1,
            }
        }
    }

    /// Ввод отброшен: счёт и заметка.
    fn drop_input(&mut self, io: &mut impl Io, t: u8) {
        self.dropped = self.dropped.wrapping_add(1);
        io.note(Note::Dropped(t));
    }

    /// В одном проходе `tty` после KLINES или чужого вывода может прийти
    /// INPUT до `settle`. Тогда REDRAW ещё даже не пытались отправить.
    /// Сначала выдать управление, затем ввод, сохраняя порядок в канале.
    fn send_input(&mut self, io: &mut impl Io, t: u8, slot: usize, msg: &FromServer<'_>) -> Sent {
        if self.sess[slot].wait.any() {
            self.drain(io, t, slot);
            if self.sess[slot].dead {
                return Sent::Gone;
            }
            if self.sess[slot].wait.any() {
                return Sent::Full;
            }
        }
        self.tell(io, t, slot, msg)
    }

    /// Клавиша верхнему читателю клавиш: очередь полна — отбросить со счётом; читатель умер —
    /// следующему (если и он читает клавиши).
    fn deliver_key(&mut self, io: &mut impl Io, t: u8, k: session::Key) {
        while let Some(top) = self.top().filter(|&s| self.sess[s].keys && self.sess[s].reads) {
            match self.send_input(io, t, top, &FromServer::Key(k)) {
                Sent::Ok => return,
                Sent::Full => return self.drop_input(io, t),
                Sent::Gone => self.reap(io, t),
            }
        }
    }

    /// Строка или `EOF` — в набранное заранее (места нет — прочь со счётом), оттуда — читателю.
    fn submit(&mut self, io: &mut impl Io, t: u8, item: &Ahead<'_>) {
        if !self.typed.push(item, self.echo_off()) {
            return self.drop_input(io, t);
        }
        self.pump(io, t);
    }

    /// Набранное заранее — верхнему, пока он читает строки и его очередь берёт; умер —
    /// следующему.
    fn pump(&mut self, io: &mut impl Io, t: u8) {
        while let Some(top) = self.top().filter(|&s| self.sess[s].reads && !self.sess[s].keys) {
            let Some((item, hidden, size)) = self.typed.front() else { return };
            // За ждущими управляющими сообщениями ввод не обгоняет.
            if self.sess[top].wait.any() {
                return;
            }
            let msg = match item {
                Ahead::Line(text) => FromServer::Line(text),
                Ahead::Eof => FromServer::Eof,
            };
            let mut buf = [0u8; 4 + LINE_MAX];
            let Some(n) = msg.encode(&mut buf) else {
                self.typed.pop(size);
                continue;
            };
            match io.send(Ep::Session(t, top as u8), &buf[..n]) {
                Sent::Ok => {
                    // В историю — отданная строка, если сеанс её ведёт и она была видна.
                    let flags = self.sess[top].flags;
                    if let Ahead::Line(text) = item
                        && !hidden
                        && flags & session::HISTORY != 0
                        && flags & session::ECHO_OFF == 0
                    {
                        self.hist[top].push(text);
                    }
                    self.typed.pop(size);
                }
                Sent::Full => return,
                Sent::Gone => {
                    self.sess[top].dead = true;
                    self.reap(io, t);
                }
            }
        }
    }

    /// Ctrl+C: `INTR` верхнему и `CHILD_INTR` поставившему его; набранное заранее сброшено.
    fn interrupt(&mut self, io: &mut impl Io, t: u8) {
        self.typed.clear();
        let Some(top) = self.top() else { return };
        let s = self.sess[top];
        self.sess[top].wait.intr = true;
        self.drain(io, t, top);
        if s.has_parent {
            let p = usize::from(s.parent);
            self.sess[p].wait.child_intr = true;
            self.sess[p].wait.child_id = s.id;
            self.drain(io, t, p);
        }
        self.reap(io, t);
    }

    /// Строка ввода открывается с текущего места; отложенный перенос — уже новая строка, курсор
    /// неизвестно где (`Term::lost`) — тоже.
    fn set_origin(&mut self) {
        if self.term.cursor().1 || self.term.lost() {
            self.term.crlf(&mut self.out);
        }
        self.shown.origin_row = self.term.row();
        self.shown.origin_col = self.term.cursor().0;
    }

    /// Приглашение и набранное — с начала строки ввода, курсор — на место. Идёт поиск по
    /// истории — приглашение его.
    fn paint_line(&mut self) {
        let mut buf = [0u8; SEARCH_PROMPT];
        let Terminal { term, out, shown, line, .. } = self;
        let prompt = match line.search() {
            Some((q, failed)) => search_prompt(q, failed, &mut buf),
            None => core::str::from_utf8(&shown.prompt[..usize::from(shown.prompt_len)]).unwrap_or(""),
        };
        term.put_str(prompt, out);
        self.at = 0;
        if self.echo() {
            self.print_from(0);
            self.goto(self.line.cursor());
        } else {
            self.pos[0] = self.here();
            (self.drawn, self.end_wrap) = (0, false);
        }
    }

    /// Правее и ниже строки ввода — чисто (ANSI): чужой текст, оставшийся там после сдвигов
    /// курсора, оператор принял бы за набранное.
    fn sweep(&mut self) {
        if self.term.ansi() {
            self.term.clear(true, &mut self.out);
        }
    }

    /// Клетка курсора экрана (отложенный перенос — уже начало следующей строки экрана)
    /// относительно начала строки ввода.
    fn here(&self) -> Cell {
        let (col, wrap) = self.term.cursor();
        let row = self.term.row().wrapping_sub(self.shown.origin_row).min(u32::from(ansi::VALUE_MAX)) as u16;
        if wrap { Cell { row: row + 1, col: 0 } } else { Cell { row, col } }
    }

    /// Где встанет знак `c` (у `@` — его первый `\`): при отложенном переносе или если широкий
    /// знак не помещается в строке экрана — в начале следующей. Знак нулевой ширины (и не
    /// пропущенный фильтром) места не занимает: курсор перед ним — где встанет следующий знак
    /// (`here`, с отложенным переносом).
    fn start_of(&self, c: char) -> Cell {
        let w = if c == '@' { 1 } else if ansi::dropped(c) { 0 } else { crate::utf8::width(c) };
        if w == 0 {
            return self.here();
        }
        let (col, wrap) = self.term.cursor();
        let row = self.term.row().wrapping_sub(self.shown.origin_row).min(u32::from(ansi::VALUE_MAX)) as u16;
        if wrap || col + w > self.term.cols() { Cell { row: row + 1, col: 0 } } else { Cell { row, col } }
    }

    /// Набранное с байта `from` до конца — на экран, с памятью о том, где встал каждый знак;
    /// курсор экрана — в конце. Эхо проходит фильтр вывода: знак, которого тот не пропускает
    /// (направление письма, разделители строк), не рисуется.
    fn print_from(&mut self, from: usize) {
        let mut text = [0u8; LINE_MAX];
        let len = self.line.text().len();
        text[..len].copy_from_slice(self.line.text().as_bytes());
        let s = core::str::from_utf8(&text[..len]).unwrap_or("");
        for (i, c) in s.get(from..).unwrap_or("").char_indices() {
            self.pos[from + i] = self.start_of(c);
            if !ansi::dropped(c) {
                self.term.put(c, &mut self.out);
            }
        }
        self.shown_text[from..len].copy_from_slice(&text[from..len]);
        // Конец — где встанет следующий знак (отложенный перенос — начало следующей строки).
        self.pos[len] = self.here();
        (self.drawn, self.at, self.end_wrap) = (len, len, self.term.cursor().1);
    }

    /// Курсор экрана — точно в клетку `to` (без отложенного переноса), туда, где уже нарисовано:
    /// там же — ничего, начало следующей строки при отложенном переносе — перевод строки, левее на
    /// той же строке — шагом назад, иначе (ANSI) — CUU/CUD и CHA. Знаков заново не печатает: как
    /// встанут перепечатанные, решает и `Guard` ядра по истории потока (`\` перед `@` после
    /// пробелов в начале строки), а не только место. `false` — так не дойти (простой терминал):
    /// ничего не выдано.
    fn goto_cell(&mut self, to: Cell) -> bool {
        let (col, wrap) = self.term.cursor();
        let row = self.term.row().wrapping_sub(self.shown.origin_row).min(u32::from(ansi::VALUE_MAX)) as u16;
        if to == (Cell { row, col }) && !wrap {
            return true;
        }
        if wrap && to == (Cell { row: row + 1, col: 0 }) {
            self.term.crlf(&mut self.out);
            return true;
        }
        if to.row == row && !wrap && to.col < col && col - to.col <= STEP_MAX {
            self.term.back(col - to.col, &mut self.out);
            return true;
        }
        if !self.term.ansi() {
            return false;
        }
        if to.row > row {
            self.term.move_down(to.row - row, to.col, &mut self.out);
        } else {
            self.term.move_to(row - to.row, to.col, &mut self.out);
        }
        true
    }

    /// Курсор экрана — перед байтом `i` нарисованного (`goto_cell` к его месту).
    fn goto(&mut self, i: usize) -> bool {
        let i = i.min(self.drawn);
        if i != self.at && !self.goto_cell(self.pos[i]) {
            return false;
        }
        self.at = i;
        true
    }

    /// Набранное изменилось с байта `from`: курсор экрана — туда, хвост — заново, остаток
    /// прежнего — пробелами (вся прежняя часть с `from` — на одной строке экрана) или стиранием
    /// до конца экрана (ANSI), курсор — на место. `false` — так не вышло (простой терминал):
    /// ничего не выдано.
    fn repaint(&mut self, from: usize) -> bool {
        let from = from.min(self.drawn);
        let (start, old_end, old_wrap) = (self.pos[from], self.pos[self.drawn], self.end_wrap);
        let same_row = !old_wrap && old_end.row == start.row;
        if !same_row && !self.term.ansi() {
            return false;
        }
        // Курсор — точно в клетку правки (отложенный перенос снят): стирание при нём у терминалов
        // разное.
        if !self.goto_cell(start) {
            return false;
        }
        self.at = from;
        if !same_row {
            self.term.clear(true, &mut self.out);
        }
        self.print_from(from);
        let end = self.here();
        if same_row && end.row == old_end.row && !self.end_wrap && end.col < old_end.col {
            let n = old_end.col - end.col;
            for _ in 0..n {
                self.term.put(' ', &mut self.out);
            }
            if !self.goto_cell(end) {
                // Пробелы дошли до края: курсор — в конец нарисованного иначе не вернуть.
                return false;
            }
        }
        self.goto(self.line.cursor())
    }

    /// Курсор — в начало строки ввода, всё от него стёрто (ANSI).
    fn wipe_line(&mut self) {
        let up = self.term.row().wrapping_sub(self.shown.origin_row).min(u32::from(ansi::VALUE_MAX)) as u16;
        self.term.move_to(up, self.shown.origin_col, &mut self.out);
        self.term.clear(up != 0, &mut self.out);
    }

    /// Снять строку ввода с экрана перед чужим выводом.
    fn lift(&mut self) {
        if !self.shown.open || self.shown.lifted {
            return;
        }
        self.shown.lifted = true;
        self.shown.redraw = Redraw::Here;
        if self.term.ansi() {
            self.wipe_line();
        } else if !self.term.at_line_start() {
            // Простой терминал стереть не может: чужой вывод — с новой строки.
            self.term.crlf(&mut self.out);
        }
        self.shown.rest_row = self.term.row();
        self.shown.rest_col = self.term.cursor().0;
    }

    /// Вернуть снятую строку ввода на экран (если устройство есть и в буфере есть место — иначе
    /// позже).
    fn show(&mut self) {
        if !self.shown.open || !self.shown.lifted || !self.info || self.out.free() < ECHO_ROOM {
            return;
        }
        let moved = (self.term.row(), self.term.cursor().0) != (self.shown.rest_row, self.shown.rest_col);
        match self.shown.redraw {
            // Курсор — в начале строки или за остатком своего же вывода: в начало (стирает всё
            // `sweep`). Простой терминал стереть не может: строка — там, где её оставило ядро.
            Redraw::Kernel if self.term.ansi() => self.term.cr(&mut self.out),
            Redraw::Lost => self.term.crlf(&mut self.out),
            Redraw::Fresh | Redraw::Here if !self.term.at_line_start() && (moved || self.shown.redraw == Redraw::Fresh) => {
                self.term.crlf(&mut self.out);
            }
            _ => {}
        }
        self.shown.lifted = false;
        self.shown.redraw = Redraw::Here;
        // Набирать — с видимым курсором.
        self.term.show(true, &mut self.out);
        self.set_origin();
        self.sweep();
        self.paint_line();
    }

    /// Строка ввода закрыта (Enter, Ctrl+C, смена верхнего): что на экране — остаётся.
    fn close_line(&mut self) {
        self.rev = self.rev.wrapping_add(1);
        self.shown.open = false;
        self.shown.lifted = false;
        self.shown.redraw = Redraw::Here;
        self.shown.prompt_len = 0;
        (self.drawn, self.at, self.end_wrap) = (0, 0, false);
        self.browse = None;
    }

    /// Перерисовать позже и с новой строки: эху не хватило места или терминал стирать не умеет.
    fn defer(&mut self) {
        self.shown.lifted = true;
        self.shown.redraw = Redraw::Fresh;
        self.shown.rest_row = self.term.row();
        self.shown.rest_col = self.term.cursor().0;
    }

    fn echo_insert(&mut self) {
        if !self.echo() {
            return;
        }
        if !self.shown.open {
            // Набор без приглашения: строка ввода — с текущего места.
            self.shown.open = true;
            self.shown.prompt_len = 0;
            if self.out.free() < ECHO_ROOM {
                return self.defer();
            }
            self.shown.lifted = false;
            // Набирать — с видимым курсором.
            self.term.show(true, &mut self.out);
            self.set_origin();
            self.sweep();
            self.pos[0] = self.here();
            (self.drawn, self.at, self.end_wrap) = (0, 0, false);
        }
        self.sync();
    }

    /// Экран — по строке: нарисованное сверяется с набранным, перерисовывается с первого
    /// различия (дописанное в конец — просто дописывается), курсор — на место; не вышло (простой
    /// терминал) — перерисовка с новой строки. Итоги правки не нужны: один байт ввода может дать
    /// два (неверный байт — «?», затем сам он), а рисуется то, что стало.
    fn sync(&mut self) {
        if !self.echo() || !self.shown.open || self.shown.lifted {
            return;
        }
        if self.out.free() < ECHO_ROOM {
            return self.defer();
        }
        let text = self.line.text();
        let drawn = &self.shown_text[..self.drawn];
        let same = text.as_bytes().iter().zip(drawn).take_while(|(a, b)| a == b).count();
        let from = (0..=same).rev().find(|&i| text.is_char_boundary(i) && core::str::from_utf8(&drawn[..i]).is_ok()).unwrap_or(0);
        let done = if from == self.drawn && self.at == self.drawn {
            self.print_from(from);
            self.goto(self.line.cursor())
        } else if from == self.drawn && from == text.len() {
            self.goto(self.line.cursor())
        } else {
            self.repaint(from)
        };
        if !done {
            self.defer();
        }
    }

    /// ↑ (`older`) или ↓: строка из истории верхнего — в строку ввода; начатая до листания —
    /// черновик (↓ за новейшей возвращает его).
    fn recall(&mut self, older: bool) {
        let Some(top) = self.top() else { return };
        let count = self.hist[top].count;
        let next = match (self.browse, older) {
            (None, true) if count > 0 => {
                let text = self.line.text();
                self.draft[..text.len()].copy_from_slice(text.as_bytes());
                self.draft_len = text.len();
                Some(0)
            }
            (Some(k), true) if k + 1 < count => Some(k + 1),
            (Some(0), false) => None,
            (Some(k), false) => Some(k - 1),
            _ => return,
        };
        let mut text = [0u8; LINE_MAX];
        let len = match next {
            Some(k) => {
                let s = self.hist[top].get(k).unwrap_or("");
                text[..s.len()].copy_from_slice(s.as_bytes());
                s.len()
            }
            None => {
                text[..self.draft_len].copy_from_slice(&self.draft[..self.draft_len]);
                self.draft_len
            }
        };
        self.browse = next;
        let new = core::str::from_utf8(&text[..len]).unwrap_or("");
        self.line.set(new);
        if !self.shown.open && self.echo() && !new.is_empty() {
            // Набор без приглашения: строка ввода — с текущего места.
            self.redo();
            return;
        }
        self.sync();
    }

    /// На экране в строке ввода уже не то, что должно быть (эхо включено или выключено): снять и
    /// нарисовать заново; набранное без приглашения, которого на экране ещё не было, — показать.
    fn redo(&mut self) {
        if self.shown.open {
            self.lift();
            self.shown.lifted = true;
        } else if self.echo() && !self.line.text().is_empty() {
            self.shown.open = true;
            self.shown.prompt_len = 0;
            self.defer();
            self.shown.redraw = Redraw::Here;
        }
    }

    /// Приглашение сменилось (поиск по истории начат, сделал шаг или кончился): строку ввода —
    /// заново целиком; набор без приглашения — с текущего места, и пустой (поиск виден сразу).
    fn restyle(&mut self) {
        if !self.echo() {
            return;
        }
        if self.shown.open {
            self.lift();
            self.shown.lifted = true;
        } else {
            self.shown.open = true;
            self.shown.prompt_len = 0;
            self.defer();
            self.shown.redraw = Redraw::Here;
        }
    }

    /// Клавиши редактора — по верхнему: курсор внутри строки (ANSI и эхо), история (`HISTORY` и
    /// эхо), дополнение (`COMPLETE`). Поиск, оставшийся без истории, кончается — строка ввода
    /// заново, с приглашением сеанса.
    fn rekey(&mut self) {
        let Some(top) = self.top() else { return };
        let (echo, flags) = (self.echo(), self.sess[top].flags);
        let searching = self.line.search().is_some();
        self.line.set_keys(echo && self.term.ansi(), echo && flags & session::HISTORY != 0, flags & session::COMPLETE != 0);
        if searching && self.line.search().is_none() {
            self.restyle();
        }
    }

    /// Tab: строка, курсор и номер её состояния — верхнему (`TAB`), после управления.
    fn complete(&mut self, io: &mut impl Io, t: u8) {
        let Some(top) = self.top().filter(|&s| !self.sess[s].keys && self.sess[s].flags & session::COMPLETE != 0) else {
            return;
        };
        let mut text = [0u8; LINE_MAX];
        let len = self.line.text().len();
        text[..len].copy_from_slice(self.line.text().as_bytes());
        let msg = FromServer::Tab {
            rev: self.rev,
            cursor: self.line.cursor() as u16,
            text: core::str::from_utf8(&text[..len]).unwrap_or(""),
        };
        match self.send_input(io, t, top, &msg) {
            Sent::Ok => {}
            Sent::Full => self.drop_input(io, t),
            Sent::Gone => self.reap(io, t),
        }
    }

    /// `EDIT` верхнего: строка и курсор — его (номер состояния уже сверен).
    fn apply_edit(&mut self, text: &str, cursor: usize) {
        self.rekey();
        self.rev = self.rev.wrapping_add(1);
        self.browse = None;
        self.line.set_at(text, cursor);
        if !self.shown.open && self.echo() && !text.is_empty() {
            // Набор без приглашения: строка ввода — с текущего места.
            self.redo();
            return;
        }
        self.sync();
    }

    /// Конец строки ввода: набранное — на экран, если ещё не там; перевод строки.
    fn echo_end(&mut self, mark: &str) {
        if self.dflags & device::LOCAL_ECHO != 0 {
            // Терминал отразил строку и перевёл её сам.
            self.term.home();
        } else if self.out.free() >= ECHO_ROOM && (self.shown.open || self.echo() || !mark.is_empty()) {
            self.show();
            // Курсор был внутри строки — сначала в конец нарисованного: строка остаётся на экране
            // целиком (после Ctrl+C набранного уже нет — конец по нарисованному).
            if self.shown.open && !self.shown.lifted && self.echo() {
                self.goto(self.drawn);
            }
            self.term.put_str(mark, &mut self.out);
            self.term.crlf(&mut self.out);
        }
        self.close_line();
    }

    fn reset_input(&mut self, new_device: bool) {
        self.keys.reset();
        self.line.reset_input(new_device);
        self.esc_at = 0;
    }

    /// До изменения стека видим режим прежнего читателя. У уже
    /// отправленных строк свой признак, даже если эхо снова включено.
    fn change_reader(&mut self) {
        if self.echo_off() {
            self.line.clear();
        }
        self.typed.change_reader();
    }

    /// Смена читателя или режима. Начатую видимую строку получает
    /// следующий читатель строк. Скрытый ввод остаётся у прежнего.
    fn retop(&mut self, new_reader: bool) {
        self.reset_input(false);
        // Поиск шёл по истории прежнего: найденное остаётся строкой.
        self.line.stop_search();
        self.rev = self.rev.wrapping_add(1);
        if self.shown.open {
            if new_reader && !self.shown.lifted && !self.term.at_line_start() && self.out.free() >= ECHO_ROOM {
                self.term.crlf(&mut self.out);
            }
            self.close_line();
        }
        if !self.line_mode() {
            self.line.clear();
        } else if self.echo() && !self.line.text().is_empty() {
            self.shown.open = true;
            self.defer();
        }
    }

    /// Снять сеансы, чьи каналы закрыты.
    fn reap(&mut self, io: &mut impl Io, t: u8) {
        while let Some(slot) = (0..STACK_MAX).find(|&i| self.sess[i].live && self.sess[i].dead) {
            self.remove(io, t, slot);
        }
    }

    fn remove(&mut self, io: &mut impl Io, t: u8, slot: usize) {
        let gone = self.sess[slot];
        let depth = usize::from(self.depth);
        let Some(pos) = self.order[..depth].iter().position(|&s| usize::from(s) == slot) else {
            self.sess[slot] = Sess::NONE;
            return;
        };
        if pos == 0 {
            // Корень: обрыв всего стека.
            let reason = if gone.violated { control::PROTOCOL } else { control::CLOSED };
            return self.hangup(io, t, reason);
        }
        io.close(Ep::Session(t, slot as u8));
        if self.out.free() >= ECHO_ROOM {
            let Terminal { term, out, sess, .. } = self;
            sess[slot].stream.close(term, out);
        }
        // Потомков по `CHILD_INTR` ведёт ближайший живой уровень ниже.
        for s in self.sess.iter_mut().filter(|s| s.live && s.has_parent && usize::from(s.parent) == slot) {
            s.has_parent = gone.has_parent;
            s.parent = gone.parent;
        }
        if pos == depth - 1 {
            self.change_reader();
        }
        self.order.copy_within(pos + 1..depth, pos);
        self.depth -= 1;
        self.sess[slot] = Sess::NONE;
        if pos == depth - 1 {
            // Был верхним: ввод возвращается уровню ниже.
            self.retop(true);
            if let Some(top) = self.top() {
                self.sess[top].wait.popped = true;
                self.sess[top].wait.popped_id = gone.id;
                self.drain(io, t, top);
            }
        }
    }

    /// Оборвать стек терминала; `reason` — что сказать init (0 — ничего, `u8::MAX` — `SAK`).
    fn hangup(&mut self, io: &mut impl Io, t: u8, reason: u8) {
        for (slot, sess) in self.sess.iter_mut().enumerate() {
            if sess.live {
                io.close(Ep::Session(t, slot as u8));
                *sess = Sess::NONE;
            }
        }
        self.depth = 0;
        self.line.clear();
        self.typed.clear();
        self.keys.reset();
        self.esc_at = 0;
        self.close_line();
        if self.out.free() >= ECHO_ROOM {
            // Следующему сеансу — видимый курсор и начало строки.
            self.term.show(true, &mut self.out);
            if !self.term.at_line_start() {
                self.term.crlf(&mut self.out);
            }
        }
        match reason {
            0 => {}
            u8::MAX => self.sak = true,
            r => self.hung = r,
        }
    }

    /// Устройство ушло (канал закрыт или нарушен протокол): сеансы живы, вывод ждёт.
    fn undevice(&mut self, io: &mut impl Io, t: u8) {
        io.close(Ep::Device(t));
        self.reset_input(true);
        self.dev = false;
        self.info = false;
        self.barrier_sent = false;
        self.hung = control::DEVICE_GONE;
        // Строку ввода нарисует новый экран: в невыданное она не попадает.
        if self.shown.open {
            self.shown.lifted = true;
            self.shown.redraw = Redraw::Fresh;
        }
    }

    /// Законченные сообщения — в канал устройства, пока берёт; затем барьер, если его ждут.
    fn flush(&mut self, io: &mut impl Io, t: u8) {
        if !self.dev || !self.info {
            return;
        }
        while let Some(data) = self.out.first() {
            let mut msg = [0u8; DATA_MAX];
            let Some(n) = ToDriver::Output(data).encode(&mut msg) else {
                self.out.pop();
                continue;
            };
            match io.send(Ep::Device(t), &msg[..n]) {
                Sent::Ok => self.out.pop(),
                Sent::Full => return,
                Sent::Gone => return self.undevice(io, t),
            }
        }
        let sent = self.out.sent;
        if !self.barrier_sent && self.sess.iter().any(|s| s.live && s.barriers != 0 && s.barrier_at <= sent) {
            let mut msg = [0u8; 8];
            let n = ToDriver::Barrier.encode(&mut msg).unwrap_or(0);
            match io.send(Ep::Device(t), &msg[..n]) {
                Sent::Ok => {
                    self.barrier_sent = true;
                    self.barrier_pos = sent;
                }
                Sent::Full => {}
                Sent::Gone => self.undevice(io, t),
            }
        }
    }

    /// Устройство отдало всё, что было до `BARRIER`.
    fn barrier_done(&mut self, io: &mut impl Io, t: u8) {
        self.barrier_sent = false;
        for slot in 0..STACK_MAX {
            let s = &mut self.sess[slot];
            if s.live && s.barriers != 0 && s.barrier_at <= self.barrier_pos {
                s.wait.barriers = s.wait.barriers.saturating_add(s.barriers);
                s.barriers = 0;
                self.drain(io, t, slot);
            }
        }
    }

    /// `INFO`: первый после подключения или со сменой вида, свойств или куска — модель экрана
    /// заново; со сменой ширины — тоже; со сменой только числа строк — `RESIZE` клиентам; тот же
    /// размер — ничего.
    fn configure(&mut self, io: &mut impl Io, t: u8, i: device::Info, scratch: &mut [u8; OUT_CAP]) {
        let replaced = !self.info && self.seen;
        let first = !self.info || (i.kind, i.flags, i.chunk) != (self.kind, self.dflags, self.out.chunk);
        let resized = (self.cols, self.rows) != (i.cols, i.rows);
        if !first && !resized {
            return;
        }
        let rebuild = first || ansi::width_of(i.cols) != self.term.cols();
        let (ansi, guarded) = (i.flags & device::ANSI != 0, i.flags & device::GUARDED != 0);
        (self.kind, self.dflags, self.cols, self.rows) = (i.kind, i.flags, i.cols, i.rows);
        self.info = true;
        if rebuild {
            // Невыданное рассчитано на прежний экран (а отданное прежнему драйверу могло и не
            // дойти): новая модель, невыданное — через неё заново (`replay`) — так и `@`, который
            // при новой ширине встал бы в столбец 0, получит свой `\`.
            let len = self.out.take(scratch);
            self.out.chunk = i.chunk;
            self.term = Term::new(ansi, guarded, i.cols);
            // Прежний драйвер мог оставить курсор спрятанным.
            self.term.forget_cursor();
            // Где курсор, модель не знает (`Term::lose`): после прежнего драйвера или прежней
            // ширины, а на первом устройстве — если начало строки не обещает щит порта
            // (`GUARDED`: `port::Shield::start`). Перед первым выводом — перевод строки.
            if core::mem::replace(&mut self.seen, true) || !guarded {
                self.term.lose();
            }
            let mut at = 0;
            while at + 2 <= len {
                let n = usize::from(u16::from_le_bytes([scratch[at], scratch[at + 1]]));
                let end = (at + 2 + n).min(len);
                self.term.replay(&scratch[at + 2..end], &mut self.out);
                at = end;
            }
            // Барьеры ждут всего, что теперь в буфере.
            let queued = self.out.queued;
            for s in self.sess.iter_mut().filter(|s| s.live && s.barriers != 0) {
                s.barrier_at = queued;
            }
            if self.shown.open {
                self.shown.lifted = true;
                self.shown.redraw = if first { Redraw::Fresh } else { Redraw::Lost };
            }
        }
        for slot in 0..STACK_MAX {
            if self.sess[slot].live {
                let ready = !self.sess[slot].wait.hello;
                self.sess[slot].wait.resize |= ready && resized;
                self.sess[slot].wait.redraw |= ready && replaced && self.top() == Some(slot) && self.sess[slot].keys;
                self.drain(io, t, slot);
            }
        }
    }

    /// Ядро напечатало свои строки (`KLINES`).
    fn kernel_lines(&mut self) {
        self.term.kernel_line();
        if let Some(top) = self.top().filter(|&s| self.sess[s].keys) {
            self.sess[top].wait.redraw = true;
        }
        if self.shown.open {
            // Строка была на экране — её копия осталась выше; была снята — курсор неизвестно где.
            self.shown.redraw = if self.shown.lifted { Redraw::Lost } else { Redraw::Kernel };
            self.shown.lifted = true;
        }
    }

    /// Вывод сеанса `slot`.
    fn write(&mut self, slot: usize, data: &[u8]) {
        if let Some(top) = self.top().filter(|&s| s != slot && self.sess[s].keys) {
            // Чужой вывод разорвал экран читателя клавиш.
            self.sess[top].wait.redraw = true;
        }
        self.lift();
        let Terminal { term, out, sess, .. } = self;
        let stream = &mut sess[slot].stream;
        stream.begin(term, out);
        stream.feed(term, data, out);
        stream.end(term, out);
    }

    /// Байт ввода устройства.
    fn typed(&mut self, io: &mut impl Io, t: u8, b: u8) {
        let Some(top) = self.top() else { return };
        if self.sess[top].keys {
            let as_key = self.sess[top].flags & session::INTR_AS_KEY != 0;
            let mut events = [None; 3];
            let mut n = 0;
            self.keys.feed(b, as_key, |e| {
                if let Some(slot) = events.get_mut(n) {
                    *slot = Some(e);
                    n += 1;
                }
            });
            for e in events.into_iter().flatten() {
                self.key(io, t, e);
            }
        } else {
            self.rekey();
            for e in self.line.feed(b, &self.hist[top]) {
                self.edit(io, t, e);
            }
        }
    }

    fn key(&mut self, io: &mut impl Io, t: u8, e: Event) {
        match e {
            Event::Key(k) => self.deliver_key(io, t, k),
            Event::Intr => self.interrupt(io, t),
        }
    }

    fn edit(&mut self, io: &mut impl Io, t: u8, e: Edit) {
        if matches!(e, Edit::Insert(_) | Edit::Erase | Edit::Change(_) | Edit::Find | Edit::FindEnd) {
            // Правленая строка — уже не запись истории: листание — снова с новейшей.
            self.browse = None;
        }
        if e != Edit::Tab {
            // Строка или курсор — другие: ответ на прежний `TAB` устарел.
            self.rev = self.rev.wrapping_add(1);
        }
        match e {
            Edit::Find | Edit::FindEnd => self.restyle(),
            Edit::Tab => self.complete(io, t),
            Edit::Insert(_) => self.echo_insert(),
            Edit::Erase | Edit::Change(_) | Edit::Move => self.sync(),
            Edit::Older => self.recall(true),
            Edit::Newer => self.recall(false),
            Edit::Enter => {
                self.echo_end("");
                let mut text = [0u8; LINE_MAX];
                let len = self.line.text().len();
                text[..len].copy_from_slice(self.line.text().as_bytes());
                // Отданное — уже не набранное: с новым приглашением оно не рисуется.
                self.line.take();
                let line = core::str::from_utf8(&text[..len]).unwrap_or("");
                self.submit(io, t, &Ahead::Line(line));
            }
            Edit::Intr => {
                self.echo_end("^C");
                self.interrupt(io, t);
            }
            Edit::Eof => self.submit(io, t, &Ahead::Eof),
        }
    }

    /// Срок одиночного ESC вышел.
    fn late(&mut self, io: &mut impl Io, t: u8) {
        self.esc_at = 0;
        let Some(top) = self.top() else { return };
        if self.sess[top].keys {
            let mut events = [None; 2];
            let mut n = 0;
            self.keys.timeout(|e| {
                if let Some(slot) = events.get_mut(n) {
                    *slot = Some(e);
                    n += 1;
                }
            });
            for e in events.into_iter().flatten() {
                self.key(io, t, e);
            }
        } else {
            for e in self.line.timeout(&self.hist[top]) {
                self.edit(io, t, e);
            }
        }
    }

    /// Событие клавиатуры принадлежит только верхнему сеансу.
    fn keyboard(&mut self, io: &mut impl Io, t: u8, k: session::Key) {
        use aid_abi::term::key;
        let Some(top) = self.top() else { return };
        self.show();
        if self.sess[top].keys {
            let intr = k.code == key::CHAR && k.mods & key::CTRL != 0
                && char::from_u32(k.ch).is_some_and(|c| c.eq_ignore_ascii_case(&'c'))
                && self.sess[top].flags & session::INTR_AS_KEY == 0;
            self.key(io, t, if intr { Event::Intr } else { Event::Key(k) });
        } else {
            self.rekey();
            for e in self.line.feed_key(k, &self.hist[top]) {
                self.edit(io, t, e);
            }
        }
    }

    /// Ввод устройства (`INPUT`).
    fn input(&mut self, io: &mut impl Io, t: u8, bytes: &[u8], now: u64) {
        if self.depth == 0 {
            // Сеанса нет (до первого `SESSION`, после SAK): ввод некому.
            return;
        }
        // Эхо — к строке, которая на экране.
        self.show();
        for &b in bytes {
            self.typed(io, t, b);
        }
        // Срок различает ESC и начало управляющей последовательности.
        // Граница INPUT и задержка в очереди не обрывают символ UTF-8.
        let pending = if self.line_mode() { self.line.escape_pending() } else { self.keys.escape_pending() };
        self.esc_at = if pending && self.depth != 0 { now.saturating_add(ESC_NS).max(1) } else { 0 };
    }

    /// Сообщение сеанса.
    fn client(&mut self, io: &mut impl Io, t: u8, slot: usize, msg: &[u8], caps: usize, id: u32) -> bool {
        let parsed = match session::parse_from_client(msg, caps) {
            Ok(m) => m,
            Err(v) => {
                io.note(Note::Violation(Ep::Session(t, slot as u8), v));
                self.sess[slot].dead = true;
                self.sess[slot].violated = true;
                self.reap(io, t);
                return false;
            }
        };
        let top = self.top() == Some(slot);
        let mut used = false;
        match parsed {
            FromClient::Write(data) => self.write(slot, data),
            FromClient::Barrier => {
                let s = &mut self.sess[slot];
                s.barriers = s.barriers.saturating_add(1);
                s.barrier_at = self.out.queued;
            }
            FromClient::Mode { mode, flags } => {
                let keys = mode == session::MODE_KEYS;
                let changed = self.sess[slot].keys != keys;
                let echo = self.echo();
                self.sess[slot].keys = keys;
                self.sess[slot].flags = flags;
                self.sess[slot].reads = true;
                if top && changed {
                    // Экран теперь ведёт программа: строку ввода не трогать и не переводить.
                    self.retop(false);
                } else if top && echo != self.echo() {
                    self.redo();
                }
                if top && !keys {
                    // Без истории поиск кончается, без дополнения ответ на `TAB` не действует.
                    self.rekey();
                    self.rev = self.rev.wrapping_add(1);
                }
            }
            FromClient::Edit { rev, cursor, text } => {
                // Ответ на устаревший `TAB`, не верхнего или без `COMPLETE` — гонка, не нарушение.
                let s = self.sess[slot];
                if top && !s.keys && s.flags & session::COMPLETE != 0 && rev == self.rev && self.line.search().is_none() {
                    self.apply_edit(text, usize::from(cursor));
                }
            }
            FromClient::Prompt(text) if top && !self.sess[slot].keys => {
                self.sess[slot].reads = true;
                self.lift();
                self.shown.prompt[..text.len()].copy_from_slice(text.as_bytes());
                self.shown.prompt_len = text.len() as u8;
                self.shown.open = true;
                self.shown.lifted = true;
                self.shown.redraw = Redraw::Fresh;
            }
            // Не верхний или читатель клавиш: приглашение — обычный вывод (читателем строк сеанс
            // себя всё равно объявил).
            FromClient::Prompt(text) => {
                self.sess[slot].reads = true;
                self.write(slot, text.as_bytes());
            }
            FromClient::Push => {
                let free = (0..STACK_MAX).find(|&i| !self.sess[i].live);
                let status = match free {
                    _ if !top => Error::BadState.status(),
                    None => Error::NoResources.status(),
                    Some(new) if io.adopt(Source::Pushed, Ep::Session(t, new as u8)) => {
                        self.change_reader();
                        self.sess[new] = Sess { live: true, id, has_parent: true, parent: slot as u8, ..Sess::NONE };
                        self.hist[new].clear();
                        self.sess[new].wait.hello = true;
                        self.order[usize::from(self.depth)] = new as u8;
                        self.depth += 1;
                        self.retop(true);
                        self.drain(io, t, new);
                        used = true;
                        0
                    }
                    Some(_) => Error::InvalidArgs.status(),
                };
                let w = &mut self.sess[slot].wait;
                w.pushed = true;
                w.pushed_id = if used { id } else { 0 };
                w.pushed_status = status as i32;
                self.drain(io, t, slot);
            }
        }
        self.reap(io, t);
        used
    }
}

/// Сервер терминалов.
pub struct Server {
    terms: [Terminal; TERMINALS_MAX],
    /// Выдано номеров сеансов (номер не переиспользуется).
    ids: u32,
    /// Не отвечать на `PING` (проверка надзора init).
    stall: bool,
    /// Не отправленное init.
    ready: bool,
    pong: bool,
    pong_seq: u32,
    /// Канал управления закрыт: работа кончена.
    gone: bool,
    /// Выставленный срок (0 — нет).
    armed: u64,
    /// Невыданное терминала на время смены устройства.
    scratch: [u8; OUT_CAP],
}

impl Default for Server {
    fn default() -> Server {
        Server::new()
    }
}

impl Server {
    pub const fn new() -> Server {
        Server {
            terms: [const { Terminal::new() }; TERMINALS_MAX],
            ids: 0,
            stall: false,
            ready: false,
            pong: false,
            pong_seq: 0,
            gone: false,
            armed: 0,
            scratch: [0; OUT_CAP],
        }
    }

    /// Начало работы: `READY` init. `stall` — не отвечать на `PING`.
    pub fn start(&mut self, io: &mut impl Io, stall: bool) {
        self.stall = stall;
        self.ready = true;
        self.report(io);
    }

    /// Сообщение сеанса можно читать: в буфере терминала есть место под худший случай.
    /// Устройство и управление читаются всегда.
    pub fn accepts(&self, ep: Ep) -> bool {
        match ep {
            Ep::Session(t, _) => self.terms.get(usize::from(t)).is_some_and(|x| x.out.free() >= WRITE_ROOM),
            _ => true,
        }
    }

    /// Сколько ввода отброшено у терминала (очередь читателя была полна).
    pub fn dropped(&self, t: u8) -> u32 {
        self.terms.get(usize::from(t)).map_or(0, |x| x.dropped)
    }

    fn send_control(&mut self, io: &mut impl Io, msg: FromTty) -> bool {
        let mut buf = [0u8; 16];
        let n = msg.encode(&mut buf).unwrap_or(0);
        match io.send(Ep::Control, &buf[..n]) {
            Sent::Ok => true,
            Sent::Full => false,
            Sent::Gone => {
                self.gone = true;
                false
            }
        }
    }

    /// Отложенное init — пока очередь берёт.
    fn report(&mut self, io: &mut impl Io) {
        if self.gone {
            return;
        }
        if self.ready {
            if !self.send_control(io, FromTty::Ready { terminals: TERMINALS_MAX as u8 }) {
                return;
            }
            self.ready = false;
        }
        for t in 0..TERMINALS_MAX {
            let terminal = t as u8;
            if self.terms[t].opened {
                if !self.send_control(io, FromTty::Opened { terminal, id: self.terms[t].opened_id }) {
                    return;
                }
                self.terms[t].opened = false;
            }
            if self.terms[t].sak {
                if !self.send_control(io, FromTty::Sak(terminal)) {
                    return;
                }
                self.terms[t].sak = false;
            }
            if self.terms[t].hung != 0 {
                if !self.send_control(io, FromTty::HungUp { terminal, reason: self.terms[t].hung }) {
                    return;
                }
                self.terms[t].hung = 0;
            }
        }
        if self.pong && self.send_control(io, FromTty::Pong(self.pong_seq)) {
            self.pong = false;
        }
    }

    /// Сообщение init. `false` — работа кончена (нарушение протокола или канал закрыт).
    pub fn control(&mut self, io: &mut impl Io, msg: &[u8], caps: usize) -> bool {
        let parsed = match control::parse_to_tty(msg, caps) {
            Ok(m) => m,
            Err(v) => {
                io.note(Note::Violation(Ep::Control, v));
                self.gone = true;
                return false;
            }
        };
        match parsed {
            ToTty::Device { terminal, handle } => {
                let x = &mut self.terms[usize::from(terminal)];
                if x.dev {
                    io.close(Ep::Device(terminal));
                }
                (x.dev, x.info, x.barrier_sent) = (false, false, false);
                x.reset_input(true);
                if io.adopt(Source::Given(handle), Ep::Device(terminal)) {
                    x.dev = true;
                } else {
                    io.note(Note::BadHandle(Ep::Device(terminal)));
                    x.hung = control::DEVICE_GONE;
                }
            }
            ToTty::Session { terminal, handle } => {
                let x = &mut self.terms[usize::from(terminal)];
                if x.depth != 0 {
                    x.hangup(io, terminal, 0);
                }
                if io.adopt(Source::Given(handle), Ep::Session(terminal, 0)) {
                    self.ids = self.ids.wrapping_add(1);
                    x.sess[0] = Sess { live: true, id: self.ids, ..Sess::NONE };
                    x.hist[0].clear();
                    x.sess[0].wait.hello = true;
                    x.order[0] = 0;
                    x.depth = 1;
                    x.opened = true;
                    x.opened_id = self.ids;
                    x.drain(io, terminal, 0);
                    x.reap(io, terminal);
                } else {
                    io.note(Note::BadHandle(Ep::Session(terminal, 0)));
                    x.hung = control::PROTOCOL;
                }
            }
            ToTty::Hangup(terminal) => self.terms[usize::from(terminal)].hangup(io, terminal, 0),
            ToTty::Ping(seq) => {
                if !self.stall {
                    self.pong = true;
                    self.pong_seq = seq;
                }
            }
        }
        self.report(io);
        !self.gone
    }

    /// Сообщение драйвера терминала `t`; `now` — монотонное время (срок одиночного ESC).
    pub fn device(&mut self, io: &mut impl Io, t: u8, msg: &[u8], caps: usize, now: u64) {
        let Some(x) = self.terms.get_mut(usize::from(t)).filter(|x| x.dev) else {
            return;
        };
        let parsed = match device::parse_from_driver(msg, caps) {
            // Первым драйвер называет себя.
            Ok(m) if x.info || matches!(m, FromDriver::Info(_)) => m,
            Ok(_) => return Self::device_violation(io, x, t, Violation::Op),
            Err(v) => return Self::device_violation(io, x, t, v),
        };
        match parsed {
            FromDriver::Info(i) => {
                if x.info && x.kind != i.kind {
                    x.reset_input(true);
                }
                x.configure(io, t, i, &mut self.scratch);
            }
            FromDriver::Keys(k) if x.kind == device::SCREEN => x.keyboard(io, t, k),
            FromDriver::Input(bytes) if x.kind != device::SCREEN => x.input(io, t, bytes, now),
            FromDriver::Input(_) | FromDriver::Keys(_) => return Self::device_violation(io, x, t, Violation::Op),
            FromDriver::Break => {
                // SAK: при любом режиме читателя. Без сеанса обрывать нечего — повторы молчат.
                if x.depth != 0 {
                    x.hangup(io, t, u8::MAX);
                }
            }
            FromDriver::Klines(_) => x.kernel_lines(),
            FromDriver::Barrier if x.barrier_sent => x.barrier_done(io, t),
            FromDriver::Barrier => return Self::device_violation(io, x, t, Violation::Op),
        }
        x.reap(io, t);
    }

    fn device_violation(io: &mut impl Io, x: &mut Terminal, t: u8, v: Violation) {
        io.note(Note::Violation(Ep::Device(t), v));
        x.undevice(io, t);
    }

    /// Сообщение сеанса; `caps` — сколько capability пришло с ним (принятую берёт `Io::adopt`,
    /// остальные закрывает обвязка).
    pub fn session(&mut self, io: &mut impl Io, t: u8, slot: u8, msg: &[u8], caps: usize) {
        let Some(x) = self.terms.get_mut(usize::from(t)) else { return };
        let slot = usize::from(slot);
        if !x.sess.get(slot).is_some_and(|s| s.live && !s.dead) {
            return;
        }
        if x.client(io, t, slot, msg, caps, self.ids.wrapping_add(1)) {
            self.ids = self.ids.wrapping_add(1);
        }
    }

    /// Собеседник закрыл канал. `false` — закрыт канал управления: работа кончена.
    pub fn closed(&mut self, io: &mut impl Io, ep: Ep) -> bool {
        match ep {
            Ep::Control => self.gone = true,
            Ep::Device(t) => {
                if let Some(x) = self.terms.get_mut(usize::from(t)).filter(|x| x.dev) {
                    x.undevice(io, t);
                }
            }
            Ep::Session(t, slot) => {
                if let Some(x) = self.terms.get_mut(usize::from(t)) {
                    if let Some(s) = x.sess.get_mut(usize::from(slot)).filter(|s| s.live) {
                        s.dead = true;
                    }
                    x.reap(io, t);
                }
            }
        }
        !self.gone
    }

    /// В очереди конечной точки появилось место.
    pub fn writable(&mut self, io: &mut impl Io, ep: Ep) {
        match ep {
            Ep::Control => self.report(io),
            Ep::Device(t) => {
                if let Some(x) = self.terms.get_mut(usize::from(t)) {
                    x.flush(io, t);
                }
            }
            Ep::Session(t, slot) => {
                if let Some(x) = self.terms.get_mut(usize::from(t)) {
                    if usize::from(slot) < STACK_MAX {
                        x.drain(io, t, usize::from(slot));
                    }
                    x.pump(io, t);
                    x.reap(io, t);
                }
            }
        }
    }

    /// Срок вышел.
    pub fn timeout(&mut self, io: &mut impl Io, now: u64) {
        for (t, x) in self.terms.iter_mut().enumerate() {
            if x.esc_at != 0 && x.esc_at <= now {
                x.late(io, t as u8);
                x.reap(io, t as u8);
            }
        }
    }

    /// Конец обработки событий: строки ввода — на экран, вывод — устройствам, отложенное —
    /// клиентам и init, срок — по ближайшему одиночному ESC. `false` — работа кончена.
    pub fn settle(&mut self, io: &mut impl Io) -> bool {
        for (t, x) in self.terms.iter_mut().enumerate() {
            let id = t as u8;
            x.show();
            x.term.end_chunk(&mut x.out);
            x.flush(io, id);
            for slot in 0..STACK_MAX {
                x.drain(io, id, slot);
            }
            // Набранное заранее — читателю строк, ставшему верхним (снятие, смена режима).
            x.pump(io, id);
            x.reap(io, id);
        }
        self.report(io);
        let next = self.terms.iter().map(|x| x.esc_at).filter(|&d| d != 0).min().unwrap_or(0);
        if next != self.armed {
            self.armed = next;
            io.timer((next != 0).then_some(next));
        }
        !self.gone
    }
}

#[cfg(test)]
mod tests;
