// SPDX-License-Identifier: Apache-2.0
//! Протоколы терминала v0 (Э3, ADR 062; концепт TTY 6.2–6.3): `aid.term.Device` — драйвер
//! консоли ↔ сервер терминалов `tty`, `aid.term.Session` — `tty` ↔ клиент (оболочка, программа),
//! `aid.term.Control` — init ↔ `tty`. Протоколы пространства пользователя: ядро их не знает.
//!
//! Одно сообщение протокола — одно сообщение канала: заголовок `op: u8, flags: u8, reserved: u16`
//! (в v0 флаги и резерв — нули), за ним поля (little-endian) и данные. Старший бит `op` — направление:
//! `0x80` — «от `tty` клиенту», «от драйвера к `tty`», «от `tty` к init». Разбор строгий (19.4):
//! неизвестная операция или чужое направление, не та длина, ненулевой резерв, неизвестный флаг или
//! значение, текст не UTF-8 или с управляющими знаками, capability не там — нарушение
//! (`Violation`), получатель закрывает канал. Первое сообщение несёт версию (`INFO`, `HELLO`,
//! `READY`); чужая — нарушение.
//!
//! Поток вывода к устройству ограничивает очередь канала: `tty` пишет, пока канал принимает, и
//! ждёт `port::WRITABLE` (ADR 062) — ввод от устройства он читает всегда, иначе Ctrl+C и BREAK
//! застряли бы за чужим выводом.
//!
//! Разбор и сборка — только здесь: `no_std`, без `unsafe` и кучи; что разобрано — собирается обратно
//! в те же байты (фаззер `term-proto` с независимым оракулом).

use crate::channel::DATA_MAX;

/// Версия протоколов (до первого выпуска меняется вместе с программами пакета).
pub const VERSION: u16 = 0;
/// Заголовок: `op`, `flags`, резерв.
pub const HEADER: usize = 4;
/// Направление «от сервера» (от `tty` клиенту, от драйвера к `tty`, от `tty` к init).
pub const FROM_SERVER: u8 = 0x80;
/// Строка ввода (`LINE`), байт.
pub const LINE_MAX: usize = 1024;
/// Приглашение (`PROMPT`), байт.
pub const PROMPT_MAX: usize = 128;
/// Вывод клиента (`WRITE`) и устройству (`OUTPUT`) за сообщение.
pub const WRITE_MAX: usize = DATA_MAX - HEADER;
pub const OUTPUT_MAX: usize = WRITE_MAX;
/// Ввод от устройства (`INPUT`) за сообщение.
pub const INPUT_MAX: usize = 256;
/// Глубина стека читателей терминала (В11).
pub const STACK_MAX: usize = 8;
/// Терминалов у `tty`: наблюдателей порта 1 + T + 8·T не больше `port::OBSERVERS` (32).
pub const TERMINALS_MAX: usize = 3;
/// Срок после Ctrl+C: потомок не вышел — родитель завершает его (В11).
pub const INTR_GRACE_NS: u64 = 2_000_000_000;
/// Одиночный ESC в режиме `KEYS` — по истечении этого срока без продолжения.
pub const ESC_NS: u64 = 50_000_000;

const _: () = assert!(1 + TERMINALS_MAX + STACK_MAX * TERMINALS_MAX <= crate::port::OBSERVERS);

/// Нарушение протокола: получатель закрывает канал.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// Короче заголовка или полей операции.
    Short,
    /// Длиннее предела сообщения или поля.
    Long,
    /// Ненулевой резерв или флаги заголовка.
    Reserved,
    /// Неизвестная операция или операция чужого направления.
    Op,
    /// Текст — не UTF-8 или с управляющими знаками (C0, DEL, C1).
    Text,
    /// Capability не там (лишняя или недостающая).
    Caps,
    /// Недопустимое значение поля: версия, вид, режим, флаг, код клавиши, номер терминала.
    Value,
}

/// Заголовок: операция и тело (флаги и резерв в v0 — нули).
fn split(msg: &[u8]) -> Result<(u8, &[u8]), Violation> {
    if msg.len() < HEADER {
        return Err(Violation::Short);
    }
    if msg.len() > DATA_MAX {
        return Err(Violation::Long);
    }
    if msg[1] != 0 || msg[2] != 0 || msg[3] != 0 {
        return Err(Violation::Reserved);
    }
    Ok((msg[0], &msg[HEADER..]))
}

/// Тело ровно `n` байт.
fn exact(body: &[u8], n: usize) -> Result<(), Violation> {
    match body.len() {
        l if l < n => Err(Violation::Short),
        l if l > n => Err(Violation::Long),
        _ => Ok(()),
    }
}

/// Данные `1..=max` байт.
fn data(body: &[u8], max: usize) -> Result<&[u8], Violation> {
    match body.len() {
        0 => Err(Violation::Short),
        l if l > max => Err(Violation::Long),
        _ => Ok(body),
    }
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Знак, который протокол не пропускает в тексте: C0, DEL, C1.
pub const fn is_control(c: char) -> bool {
    (c as u32) < 0x20 || (c as u32 >= 0x7f && c as u32 <= 0x9f)
}

/// Текст протокола (`LINE`, `PROMPT`): UTF-8 без управляющих знаков, не длиннее `max`.
pub fn text(b: &[u8], max: usize) -> Result<&str, Violation> {
    if b.len() > max {
        return Err(Violation::Long);
    }
    let s = core::str::from_utf8(b).map_err(|_| Violation::Text)?;
    if s.chars().any(is_control) {
        return Err(Violation::Text);
    }
    Ok(s)
}

/// Собрать сообщение: заголовок `op`, поля и данные — в `out`. Не влезло в `out` или в сообщение
/// канала — `None`.
pub fn encode(out: &mut [u8], op: u8, fields: &[u8], data: &[u8]) -> Option<usize> {
    let len = HEADER + fields.len() + data.len();
    if len > DATA_MAX || len > out.len() {
        return None;
    }
    out[..HEADER].copy_from_slice(&[op, 0, 0, 0]);
    out[HEADER..HEADER + fields.len()].copy_from_slice(fields);
    out[HEADER + fields.len()..len].copy_from_slice(data);
    Some(len)
}

/// Коды клавиш `session::KEY` (режим `KEYS`): Ctrl+буква и Alt+знак — `CHAR` с модификатором.
pub mod key {
    pub const CHAR: u16 = 0;
    pub const ENTER: u16 = 1;
    pub const TAB: u16 = 2;
    pub const BACKSPACE: u16 = 3;
    pub const ESC: u16 = 4;
    pub const UP: u16 = 5;
    pub const DOWN: u16 = 6;
    pub const RIGHT: u16 = 7;
    pub const LEFT: u16 = 8;
    pub const HOME: u16 = 9;
    pub const END: u16 = 10;
    pub const INSERT: u16 = 11;
    pub const DELETE: u16 = 12;
    pub const PAGE_UP: u16 = 13;
    pub const PAGE_DOWN: u16 = 14;
    /// `F1` … `F12` — `F1 + n − 1`.
    pub const F1: u16 = 0x101;
    pub const F12: u16 = 0x10c;

    /// Модификаторы.
    pub const SHIFT: u8 = 1;
    pub const ALT: u8 = 2;
    pub const CTRL: u8 = 4;
    pub const MODS: u8 = SHIFT | ALT | CTRL;

    /// Код из v0.
    pub const fn known(code: u16) -> bool {
        code <= PAGE_DOWN || (code >= F1 && code <= F12)
    }
}

/// `aid.term.Device` — драйвер консоли ↔ `tty`.
pub mod device {
    use super::{Violation, data, encode, exact, le16, le32, split};

    /// Байты устройству как есть (уже отфильтрованы `tty`, переводы строк — `\r\n`).
    pub const OUTPUT: u8 = 0x01;
    /// Ответить `BARRIER_DONE`, когда всё прежнее отдано устройству.
    pub const BARRIER: u8 = 0x02;
    /// Первым сообщением драйвера (повтор — смена параметров).
    pub const INFO: u8 = 0x81;
    /// Принятые байты, без разбора.
    pub const INPUT: u8 = 0x82;
    /// Линия в состоянии BREAK (PL011 `DR.BE`) — SAK.
    pub const BREAK: u8 = 0x83;
    /// Ядро печатало в порт между кусками вывода (x2 `CONSOLE_WRITE`): строку ввода перерисовать.
    pub const KLINES: u8 = 0x84;
    /// Ответ на `BARRIER`.
    pub const BARRIER_DONE: u8 = 0x85;
    /// Одна клавиша экрана. Формат тела совпадает с `session::KEY`.
    pub const KEYS: u8 = 0x86;

    /// Вид устройства.
    pub const UART: u8 = 1;
    pub const VIRTIO: u8 = 2;
    pub const SCREEN: u8 = 3;
    /// Свойства (`INFO`): ANSI-терминал, эхо делает сам терминал, бывает BREAK.
    pub const ANSI: u8 = 1;
    pub const LOCAL_ECHO: u8 = 2;
    pub const HAS_BREAK: u8 = 4;
    /// Вывод идёт в порт, который пишет и ядро (`CONSOLE_WRITE`), через защиту строк журнала
    /// (`aid_fbcon::Guard`, ADR 059): `tty` учитывает её вставки в своей модели колонки, а
    /// сообщение `OUTPUT` драйвер отдаёт порту одним куском (В-Э3-5).
    pub const GUARDED: u8 = 8;
    const FLAGS: u8 = ANSI | LOCAL_ECHO | HAS_BREAK | GUARDED;
    /// Наименьший кусок (`INFO.chunk`): единица вывода, восстановление стиля и сброс входят с
    /// запасом.
    pub const CHUNK_MIN: u16 = 256;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Info {
        pub kind: u8,
        pub flags: u8,
        /// Размер экрана (0 — неизвестен).
        pub cols: u16,
        pub rows: u16,
        /// Данных в одном `OUTPUT` не больше (0 — `OUTPUT_MAX`): столько драйвер отдаёт
        /// устройству разом; `tty` кончает сообщение на границе единицы вывода.
        pub chunk: u16,
    }

    /// `tty` → драйвер.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ToDriver<'a> {
        Output(&'a [u8]),
        Barrier,
    }

    /// Драйвер → `tty`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FromDriver<'a> {
        Info(Info),
        Input(&'a [u8]),
        Keys(super::session::Key),
        Break,
        Klines(u32),
        Barrier,
    }

    /// Сообщение `tty` драйверу; capabilities в протоколе нет.
    pub fn parse_to_driver(msg: &[u8], caps: usize) -> Result<ToDriver<'_>, Violation> {
        if caps != 0 {
            return Err(Violation::Caps);
        }
        let (op, body) = split(msg)?;
        match op {
            OUTPUT => data(body, super::OUTPUT_MAX).map(ToDriver::Output),
            BARRIER => exact(body, 0).map(|()| ToDriver::Barrier),
            _ => Err(Violation::Op),
        }
    }

    /// Сообщение драйвера `tty`.
    pub fn parse_from_driver(msg: &[u8], caps: usize) -> Result<FromDriver<'_>, Violation> {
        if caps != 0 {
            return Err(Violation::Caps);
        }
        let (op, body) = split(msg)?;
        match op {
            INFO => {
                exact(body, 12)?;
                let (version, kind, flags, chunk) = (le16(body, 0), body[2], body[3], le16(body, 8));
                let chunk_ok = chunk == 0 || (CHUNK_MIN..=super::OUTPUT_MAX as u16).contains(&chunk);
                if version != super::VERSION || !matches!(kind, UART | VIRTIO | SCREEN) || flags & !FLAGS != 0 || !chunk_ok {
                    return Err(Violation::Value);
                }
                if body[10] != 0 || body[11] != 0 {
                    return Err(Violation::Reserved);
                }
                Ok(FromDriver::Info(Info { kind, flags, cols: le16(body, 4), rows: le16(body, 6), chunk }))
            }
            INPUT => data(body, super::INPUT_MAX).map(FromDriver::Input),
            KEYS => super::session::Key::parse(body).map(FromDriver::Keys),
            BREAK => exact(body, 0).map(|()| FromDriver::Break),
            KLINES => {
                exact(body, 4)?;
                match le32(body, 0) {
                    0 => Err(Violation::Value),
                    n => Ok(FromDriver::Klines(n)),
                }
            }
            BARRIER_DONE => exact(body, 0).map(|()| FromDriver::Barrier),
            _ => Err(Violation::Op),
        }
    }

    impl ToDriver<'_> {
        pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
            match *self {
                ToDriver::Output(d) => encode(out, OUTPUT, &[], d),
                ToDriver::Barrier => encode(out, BARRIER, &[], &[]),
            }
        }
    }

    impl FromDriver<'_> {
        pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
            match *self {
                FromDriver::Info(i) => {
                    let mut f = [0u8; 12];
                    f[0..2].copy_from_slice(&super::VERSION.to_le_bytes());
                    f[2] = i.kind;
                    f[3] = i.flags;
                    f[4..6].copy_from_slice(&i.cols.to_le_bytes());
                    f[6..8].copy_from_slice(&i.rows.to_le_bytes());
                    f[8..10].copy_from_slice(&i.chunk.to_le_bytes());
                    encode(out, INFO, &f, &[])
                }
                FromDriver::Input(d) => encode(out, INPUT, &[], d),
                FromDriver::Keys(k) => k.encode(out, KEYS),
                FromDriver::Break => encode(out, BREAK, &[], &[]),
                FromDriver::Klines(n) => encode(out, KLINES, &n.to_le_bytes(), &[]),
                FromDriver::Barrier => encode(out, BARRIER_DONE, &[], &[]),
            }
        }
    }
}

/// `aid.term.Session` — `tty` ↔ клиент.
///
/// Ввод получает только верхний сеанс терминала. `INTR` (Ctrl+C) — всегда; клавиши (`KEY`) — в
/// режиме `MODE_KEYS`; строки (`LINE`) и `EOF` — только объявившему себя читателем строк
/// (`MODE`/`PROMPT`). Программе, которая ввод не читает, объявлять ничего не нужно: набранное
/// при ней ждёт в `tty` и достаётся следующему читателю строк (оболочке после неё); Ctrl+C его
/// сбрасывает.
///
/// Дополнение (Э4, ADR 063): верхнему в `LINE` с флагом `COMPLETE` Tab приходит `TAB` — строка
/// ввода, курсор и номер её состояния `rev`. Ответ `EDIT` с тем же `rev` ставит строку и курсор
/// (кандидатов клиент выводит обычным `WRITE` — строка ввода вернётся под ними); строка с тех пор
/// менялась (`rev` другой), сеанс уже не верхний или флага нет — `EDIT` молча не действует: ответ
/// на устаревший `TAB` — обычная гонка с оператором, не нарушение.
pub mod session {
    use super::{Violation, data, encode, exact, key, le16, le32, split, text};

    /// Вывод (UTF-8, ANSI по списку; давление — очередь канала).
    pub const WRITE: u8 = 0x01;
    /// Ответ `BARRIER_DONE` придёт, когда весь прежний вывод сеанса отдан устройству.
    pub const BARRIER: u8 = 0x02;
    /// Режим: `mode u8`, `flags u8`, резерв `u16`. Объявляет сеанс читателем ввода.
    pub const MODE: u8 = 0x03;
    /// Приглашение (верхний в `LINE`: напечатать и помнить до конца строки). Объявляет сеанс
    /// читателем строк.
    pub const PROMPT: u8 = 0x04;
    /// Одна capability — конец канала (READ|WRITE): новый верхний читатель.
    pub const PUSH: u8 = 0x05;
    /// Ответ на `TAB`: `rev u32`, `cursor u16` (байт строки, граница знака, не дальше её конца),
    /// резерв `u16`; данные — новая строка (текст до `LINE_MAX`).
    pub const EDIT: u8 = 0x06;
    /// Первое сообщение сеанса.
    pub const HELLO: u8 = 0x81;
    pub const LINE: u8 = 0x82;
    pub const KEY: u8 = 0x83;
    /// Ctrl+D на пустой строке (`LINE`).
    pub const EOF: u8 = 0x84;
    /// Ctrl+C.
    pub const INTR: u8 = 0x85;
    /// Подсеанс `id`, поставленный этим сеансом, получил `INTR`.
    pub const CHILD_INTR: u8 = 0x86;
    /// Ответ на `PUSH`: `id u32`, `status i32`.
    pub const PUSHED: u8 = 0x87;
    /// Подсеанс `id` закрылся, ввод вернулся сюда.
    pub const POPPED: u8 = 0x88;
    pub const RESIZE: u8 = 0x89;
    /// (`KEYS`) строку разорвал чужой вывод — перерисовать.
    pub const REDRAW: u8 = 0x8a;
    pub const BARRIER_DONE: u8 = 0x8b;
    /// Tab (`COMPLETE`): `rev u32`, `cursor u16`, резерв `u16`; данные — строка ввода.
    pub const TAB: u8 = 0x8c;

    /// Режимы и их флаги.
    pub const MODE_LINE: u8 = 0;
    pub const MODE_KEYS: u8 = 1;
    /// Только `LINE`: не отражать ввод.
    pub const ECHO_OFF: u8 = 1;
    /// Только `LINE` (Э4, ADR 063): `tty` ведёт историю отданных сеансу строк, ↑/↓ ставят их в
    /// строку ввода.
    pub const HISTORY: u8 = 2;
    /// Только `LINE` (Э4, ADR 063): Tab — сообщением `TAB`, ответ — `EDIT`.
    pub const COMPLETE: u8 = 4;
    /// Только `KEYS`: Ctrl+C — клавиша, а не `INTR`.
    pub const INTR_AS_KEY: u8 = 2;
    /// Свойства терминала (`HELLO`).
    pub const CAP_ANSI: u8 = 1;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Hello {
        pub kind: u8,
        pub caps: u8,
        pub cols: u16,
        pub rows: u16,
        pub id: u32,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Key {
        pub code: u16,
        pub mods: u8,
        /// Знак (`CHAR`): скалярное значение Unicode, не управляющее; у прочих кодов — 0.
        pub ch: u32,
    }

    impl Key {
        pub(super) fn parse(body: &[u8]) -> Result<Self, Violation> {
            exact(body, 8)?;
            let (code, mods, ch) = (le16(body, 0), body[2], le32(body, 4));
            if body[3] != 0 {
                return Err(Violation::Reserved);
            }
            if !key::known(code) || mods & !key::MODS != 0 {
                return Err(Violation::Value);
            }
            let valid = if code == key::CHAR {
                char::from_u32(ch).is_some_and(|c| !super::is_control(c))
            } else {
                ch == 0
            };
            if !valid {
                return Err(Violation::Value);
            }
            Ok(Self { code, mods, ch })
        }

        pub(super) fn encode(self, out: &mut [u8], op: u8) -> Option<usize> {
            let mut f = [0u8; 8];
            f[0..2].copy_from_slice(&self.code.to_le_bytes());
            f[2] = self.mods;
            f[4..8].copy_from_slice(&self.ch.to_le_bytes());
            encode(out, op, &f, &[])
        }
    }

    /// Клиент → `tty`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FromClient<'a> {
        Write(&'a [u8]),
        Barrier,
        Mode { mode: u8, flags: u8 },
        Prompt(&'a str),
        /// Capability (конец канала) — в сообщении канала.
        Push,
        Edit { rev: u32, cursor: u16, text: &'a str },
    }

    /// `tty` → клиент.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FromServer<'a> {
        Hello(Hello),
        Line(&'a str),
        Key(Key),
        Eof,
        Intr,
        ChildIntr(u32),
        Pushed { id: u32, status: i32 },
        Popped(u32),
        Resize { cols: u16, rows: u16 },
        Redraw,
        Barrier,
        Tab { rev: u32, cursor: u16, text: &'a str },
    }

    /// Поля `TAB` и `EDIT`: курсор — граница знака в строке, не дальше конца; резерв — нуль.
    fn edit_fields(body: &[u8]) -> Result<(u32, u16, &str), Violation> {
        if body.len() < 8 {
            return Err(Violation::Short);
        }
        if le16(body, 6) != 0 {
            return Err(Violation::Reserved);
        }
        let s = text(&body[8..], super::LINE_MAX)?;
        let cursor = le16(body, 4);
        if !s.is_char_boundary(usize::from(cursor)) {
            return Err(Violation::Value);
        }
        Ok((le32(body, 0), cursor, s))
    }

    fn encode_edit(out: &mut [u8], op: u8, rev: u32, cursor: u16, text: &str) -> Option<usize> {
        let mut f = [0u8; 8];
        f[0..4].copy_from_slice(&rev.to_le_bytes());
        f[4..6].copy_from_slice(&cursor.to_le_bytes());
        encode(out, op, &f, text.as_bytes())
    }

    pub fn parse_from_client(msg: &[u8], caps: usize) -> Result<FromClient<'_>, Violation> {
        let (op, body) = split(msg)?;
        if (op == PUSH) != (caps == 1) || caps > 1 {
            return Err(Violation::Caps);
        }
        match op {
            WRITE => data(body, super::WRITE_MAX).map(FromClient::Write),
            BARRIER => exact(body, 0).map(|()| FromClient::Barrier),
            MODE => {
                exact(body, 4)?;
                let (mode, flags) = (body[0], body[1]);
                let allowed = match mode {
                    MODE_LINE => ECHO_OFF | HISTORY | COMPLETE,
                    MODE_KEYS => INTR_AS_KEY,
                    _ => return Err(Violation::Value),
                };
                if flags & !allowed != 0 {
                    return Err(Violation::Value);
                }
                if body[2] != 0 || body[3] != 0 {
                    return Err(Violation::Reserved);
                }
                Ok(FromClient::Mode { mode, flags })
            }
            PROMPT => text(body, super::PROMPT_MAX).map(FromClient::Prompt),
            PUSH => exact(body, 0).map(|()| FromClient::Push),
            EDIT => edit_fields(body).map(|(rev, cursor, text)| FromClient::Edit { rev, cursor, text }),
            _ => Err(Violation::Op),
        }
    }

    pub fn parse_from_server(msg: &[u8], caps: usize) -> Result<FromServer<'_>, Violation> {
        if caps != 0 {
            return Err(Violation::Caps);
        }
        let (op, body) = split(msg)?;
        match op {
            HELLO => {
                exact(body, 12)?;
                let (version, kind, caps) = (le16(body, 0), body[2], body[3]);
                if version != super::VERSION
                    || !matches!(kind, super::device::UART | super::device::VIRTIO | super::device::SCREEN)
                    || caps & !CAP_ANSI != 0
                {
                    return Err(Violation::Value);
                }
                Ok(FromServer::Hello(Hello {
                    kind,
                    caps,
                    cols: le16(body, 4),
                    rows: le16(body, 6),
                    id: le32(body, 8),
                }))
            }
            LINE => text(body, super::LINE_MAX).map(FromServer::Line),
            KEY => Key::parse(body).map(FromServer::Key),
            EOF => exact(body, 0).map(|()| FromServer::Eof),
            INTR => exact(body, 0).map(|()| FromServer::Intr),
            CHILD_INTR => exact(body, 4).map(|()| FromServer::ChildIntr(le32(body, 0))),
            PUSHED => exact(body, 8).map(|()| FromServer::Pushed { id: le32(body, 0), status: le32(body, 4) as i32 }),
            POPPED => exact(body, 4).map(|()| FromServer::Popped(le32(body, 0))),
            RESIZE => exact(body, 4).map(|()| FromServer::Resize { cols: le16(body, 0), rows: le16(body, 2) }),
            REDRAW => exact(body, 0).map(|()| FromServer::Redraw),
            BARRIER_DONE => exact(body, 0).map(|()| FromServer::Barrier),
            TAB => edit_fields(body).map(|(rev, cursor, text)| FromServer::Tab { rev, cursor, text }),
            _ => Err(Violation::Op),
        }
    }

    impl FromClient<'_> {
        pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
            match *self {
                FromClient::Write(d) => encode(out, WRITE, &[], d),
                FromClient::Barrier => encode(out, BARRIER, &[], &[]),
                FromClient::Mode { mode, flags } => encode(out, MODE, &[mode, flags, 0, 0], &[]),
                FromClient::Prompt(t) => encode(out, PROMPT, &[], t.as_bytes()),
                FromClient::Push => encode(out, PUSH, &[], &[]),
                FromClient::Edit { rev, cursor, text } => encode_edit(out, EDIT, rev, cursor, text),
            }
        }
    }

    impl FromServer<'_> {
        pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
            match *self {
                FromServer::Hello(h) => {
                    let mut f = [0u8; 12];
                    f[0..2].copy_from_slice(&super::VERSION.to_le_bytes());
                    f[2] = h.kind;
                    f[3] = h.caps;
                    f[4..6].copy_from_slice(&h.cols.to_le_bytes());
                    f[6..8].copy_from_slice(&h.rows.to_le_bytes());
                    f[8..12].copy_from_slice(&h.id.to_le_bytes());
                    encode(out, HELLO, &f, &[])
                }
                FromServer::Line(t) => encode(out, LINE, &[], t.as_bytes()),
                FromServer::Key(k) => k.encode(out, KEY),
                FromServer::Eof => encode(out, EOF, &[], &[]),
                FromServer::Intr => encode(out, INTR, &[], &[]),
                FromServer::ChildIntr(id) => encode(out, CHILD_INTR, &id.to_le_bytes(), &[]),
                FromServer::Pushed { id, status } => {
                    let mut f = [0u8; 8];
                    f[0..4].copy_from_slice(&id.to_le_bytes());
                    f[4..8].copy_from_slice(&status.to_le_bytes());
                    encode(out, PUSHED, &f, &[])
                }
                FromServer::Popped(id) => encode(out, POPPED, &id.to_le_bytes(), &[]),
                FromServer::Resize { cols, rows } => {
                    let mut f = [0u8; 4];
                    f[0..2].copy_from_slice(&cols.to_le_bytes());
                    f[2..4].copy_from_slice(&rows.to_le_bytes());
                    encode(out, RESIZE, &f, &[])
                }
                FromServer::Redraw => encode(out, REDRAW, &[], &[]),
                FromServer::Barrier => encode(out, BARRIER_DONE, &[], &[]),
                FromServer::Tab { rev, cursor, text } => encode_edit(out, TAB, rev, cursor, text),
            }
        }
    }
}

/// `aid.stream` v0 (ADR 063; концепт TTY 9.3) — поток байт по каналу в одну сторону, от писателя
/// к читателю (`a | b`: вывод одной программы — ввод другой). Сообщение — `WRITE` протокола
/// Session, те же байты: программа пишет в поток так же, как в терминал. Данные — от 1 до
/// `WRITE_MAX` байт, capabilities нет; конец потока — писатель закрыл свой конец. Читатель не пишет
/// ничего: сообщение от него — нарушение (писатель закрывает канал). Строки собирает читатель
/// (`aid_sys::io`). Чей конец какой — роль записи стартового сообщения (`aid_abi::role`).
pub mod stream {
    use super::{Violation, session};

    /// Данные `data` (1..`WRITE_MAX` байт) — сообщением в `out`; ответ — его длина.
    pub fn encode(data: &[u8], out: &mut [u8]) -> Option<usize> {
        if data.is_empty() || data.len() > super::WRITE_MAX {
            return None;
        }
        session::FromClient::Write(data).encode(out)
    }

    /// Сообщение потока с `caps` capabilities — его данные.
    pub fn parse(msg: &[u8], caps: usize) -> Result<&[u8], Violation> {
        match session::parse_from_client(msg, caps)? {
            session::FromClient::Write(d) => Ok(d),
            _ => Err(if caps != 0 { Violation::Caps } else { Violation::Op }),
        }
    }

    /// Строки из данных потока, без кучи: строка — до `\n` (сам он и `\r` перед ним не входят),
    /// не длиннее `LINE_MAX` (длиннее — частями по `LINE_MAX`), неверный UTF-8 — «?» на каждый
    /// байт ошибки. Остаток без `\n` в конце потока — последняя строка (`finish`).
    #[derive(Clone, Debug)]
    pub struct Lines {
        buf: [u8; super::LINE_MAX],
        len: usize,
        /// Строка готова: `line()`, потом `take()`.
        ready: bool,
    }

    impl Default for Lines {
        fn default() -> Lines {
            Lines::new()
        }
    }

    impl Lines {
        pub const fn new() -> Lines {
            Lines { buf: [0; super::LINE_MAX], len: 0, ready: false }
        }

        /// Взять из `data` байты до конца строки; ответ — сколько взято. Строка готова — дальше
        /// не берётся ничего, пока её не заберут (`take`).
        pub fn feed(&mut self, data: &[u8]) -> usize {
            if self.ready {
                return 0;
            }
            for (i, &b) in data.iter().enumerate() {
                if b == b'\n' {
                    self.close();
                    return i + 1;
                }
                if self.len == self.buf.len() {
                    // Строка длиннее предела: готовая часть, байт — уже в следующую.
                    self.close();
                    return i;
                }
                self.buf[self.len] = b;
                self.len += 1;
            }
            data.len()
        }

        /// Поток кончился: есть начатая строка — она готова (ответ `true`).
        pub fn finish(&mut self) -> bool {
            if !self.ready && self.len != 0 {
                self.close();
            }
            self.ready
        }

        /// Готовая строка.
        pub fn line(&self) -> Option<&str> {
            if self.ready { core::str::from_utf8(&self.buf[..self.len]).ok() } else { None }
        }

        /// Готовая строка забрана.
        pub fn take(&mut self) {
            self.len = 0;
            self.ready = false;
        }

        /// Строка готова: без `\r` в конце, неверный UTF-8 — «?» (на месте: замена не длиннее).
        fn close(&mut self) {
            if self.len > 0 && self.buf[self.len - 1] == b'\r' {
                self.len -= 1;
            }
            let (mut read, mut wrote) = (0, 0);
            while read < self.len {
                match core::str::from_utf8(&self.buf[read..self.len]) {
                    Ok(_) => {
                        self.buf.copy_within(read..self.len, wrote);
                        wrote += self.len - read;
                        read = self.len;
                    }
                    Err(e) => {
                        let good = e.valid_up_to();
                        self.buf.copy_within(read..read + good, wrote);
                        wrote += good;
                        read += good;
                        // Неполный знак в конце строки — тоже ошибка: строка закончена.
                        let bad = e.error_len().unwrap_or(self.len - read);
                        for _ in 0..bad {
                            self.buf[wrote] = b'?';
                            wrote += 1;
                        }
                        read += bad;
                    }
                }
            }
            self.len = wrote;
            self.ready = true;
        }
    }
}

/// `aid.term.Control` — init ↔ `tty`. Концы `Device` и корневых сеансов init отдаёт `tty` через
/// `HANDLE_GIVE` с печатью (`seal::GIVE`: у `tty` они без TRANSFER), а в сообщении — их номера.
pub mod control {
    use super::{TERMINALS_MAX, Violation, exact, le16, le32, split};

    /// Устройство терминала: `terminal u8`, резерв `u8 + u16`, `handle u32`.
    pub const DEVICE: u8 = 0x01;
    /// Корневой сеанс терминала (передаётся так же).
    pub const SESSION: u8 = 0x02;
    /// Оборвать стек терминала (без SAK): `terminal u8`, резерв.
    pub const HANGUP: u8 = 0x03;
    /// Проверка живости: `seq u32`.
    pub const PING: u8 = 0x04;
    /// `tty` запущен: `version u16`, `terminals u8`, резерв.
    pub const READY: u8 = 0x81;
    /// Пришёл BREAK, стек терминала оборван.
    pub const SAK: u8 = 0x82;
    /// Терминал без сеанса: `terminal u8`, `reason u8`, резерв.
    pub const HUNG_UP: u8 = 0x83;
    pub const PONG: u8 = 0x84;
    /// Корневой сеанс открыт: `terminal u8`, резерв, `id u32`.
    pub const OPENED: u8 = 0x85;

    /// Причины `HUNG_UP`.
    pub const CLOSED: u8 = 1;
    pub const DEVICE_GONE: u8 = 2;
    pub const PROTOCOL: u8 = 3;

    /// init → `tty`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ToTty {
        Device { terminal: u8, handle: u32 },
        Session { terminal: u8, handle: u32 },
        Hangup(u8),
        Ping(u32),
    }

    /// `tty` → init.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FromTty {
        Ready { terminals: u8 },
        Sak(u8),
        HungUp { terminal: u8, reason: u8 },
        Pong(u32),
        Opened { terminal: u8, id: u32 },
    }

    /// Номер терминала и три байта резерва.
    fn terminal(body: &[u8]) -> Result<u8, Violation> {
        if body[1] != 0 || body[2] != 0 || body[3] != 0 {
            return Err(Violation::Reserved);
        }
        if usize::from(body[0]) >= TERMINALS_MAX {
            return Err(Violation::Value);
        }
        Ok(body[0])
    }

    pub fn parse_to_tty(msg: &[u8], caps: usize) -> Result<ToTty, Violation> {
        if caps != 0 {
            return Err(Violation::Caps);
        }
        let (op, body) = split(msg)?;
        match op {
            DEVICE | SESSION => {
                exact(body, 8)?;
                let t = terminal(body)?;
                let handle = le32(body, 4);
                if handle == 0 {
                    return Err(Violation::Value);
                }
                Ok(if op == DEVICE {
                    ToTty::Device { terminal: t, handle }
                } else {
                    ToTty::Session { terminal: t, handle }
                })
            }
            HANGUP => exact(body, 4).and_then(|()| terminal(body)).map(ToTty::Hangup),
            PING => exact(body, 4).map(|()| ToTty::Ping(le32(body, 0))),
            _ => Err(Violation::Op),
        }
    }

    pub fn parse_from_tty(msg: &[u8], caps: usize) -> Result<FromTty, Violation> {
        if caps != 0 {
            return Err(Violation::Caps);
        }
        let (op, body) = split(msg)?;
        match op {
            READY => {
                exact(body, 4)?;
                if le16(body, 0) != super::VERSION || usize::from(body[2]) > TERMINALS_MAX || body[2] == 0 {
                    return Err(Violation::Value);
                }
                if body[3] != 0 {
                    return Err(Violation::Reserved);
                }
                Ok(FromTty::Ready { terminals: body[2] })
            }
            SAK => exact(body, 4).and_then(|()| terminal(body)).map(FromTty::Sak),
            HUNG_UP => {
                exact(body, 4)?;
                if body[2] != 0 || body[3] != 0 {
                    return Err(Violation::Reserved);
                }
                if usize::from(body[0]) >= TERMINALS_MAX || !matches!(body[1], CLOSED | DEVICE_GONE | PROTOCOL) {
                    return Err(Violation::Value);
                }
                Ok(FromTty::HungUp { terminal: body[0], reason: body[1] })
            }
            PONG => exact(body, 4).map(|()| FromTty::Pong(le32(body, 0))),
            OPENED => {
                exact(body, 8)?;
                let t = terminal(body)?;
                Ok(FromTty::Opened { terminal: t, id: le32(body, 4) })
            }
            _ => Err(Violation::Op),
        }
    }

    impl ToTty {
        pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
            let mut f = [0u8; 8];
            let (op, n) = match *self {
                ToTty::Device { terminal, handle } | ToTty::Session { terminal, handle } => {
                    f[0] = terminal;
                    f[4..8].copy_from_slice(&handle.to_le_bytes());
                    (if matches!(self, ToTty::Device { .. }) { DEVICE } else { SESSION }, 8)
                }
                ToTty::Hangup(t) => {
                    f[0] = t;
                    (HANGUP, 4)
                }
                ToTty::Ping(seq) => {
                    f[0..4].copy_from_slice(&seq.to_le_bytes());
                    (PING, 4)
                }
            };
            super::encode(out, op, &f[..n], &[])
        }
    }

    impl FromTty {
        pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
            let mut f = [0u8; 8];
            let (op, n) = match *self {
                FromTty::Ready { terminals } => {
                    f[0..2].copy_from_slice(&super::VERSION.to_le_bytes());
                    f[2] = terminals;
                    (READY, 4)
                }
                FromTty::Sak(t) => {
                    f[0] = t;
                    (SAK, 4)
                }
                FromTty::HungUp { terminal, reason } => {
                    f[0] = terminal;
                    f[1] = reason;
                    (HUNG_UP, 4)
                }
                FromTty::Pong(seq) => {
                    f[0..4].copy_from_slice(&seq.to_le_bytes());
                    (PONG, 4)
                }
                FromTty::Opened { terminal, id } => {
                    f[0] = terminal;
                    f[4..8].copy_from_slice(&id.to_le_bytes());
                    (OPENED, 8)
                }
            };
            super::encode(out, op, &f[..n], &[])
        }
    }
}

#[cfg(test)]
mod tests;
