// SPDX-License-Identifier: Apache-2.0
//! Ввод-вывод программы (Э4, ADR 063; концепт TTY 9.3): строки ввода и вывод — с терминала
//! (сеанс `aid.term.Session`, `crate::session`) или из потоков `aid.stream` (`a | b` у
//! оболочки) — один код для обоих.
//!
//! Что у программы есть, говорят записи стартового сообщения: канал без роли — сеанс (первым
//! сообщением `tty` пришлёт `HELLO`), каналы с ролями `role::IN`, `OUT`, `ERR` — потоки. Ввод —
//! поток `in`, иначе сеанс (программа объявляет себя читателем строк, `MODE LINE`); вывод —
//! поток `out`, иначе сеанс; ошибки — поток `err`, иначе сеанс. Ctrl+C (`INTR`) приходит только
//! от сеанса: в конвейере его получает последнее звено, прочие завершает оболочка.
//!
//! С сеансом все источники — на одном порту, каждый со своим ключом; без сеанса (звено конвейера
//! перед последним) — на уведомлении (`CHANNEL_BIND`, свой бит у потока): порт ему не нужен, а
//! портов в системе мало. Пакет или бит лишь будит, а данные всегда сначала читаются (пишутся) без
//! ожидания — пробуждение, забранное другим ожиданием, не теряется. События сеанса, пришедшие,
//! пока программа ждала места в потоке вывода или опрашивала его (`poll`), отдаются следующему
//! чтению. Срок без сеанса — таймеры на том же уведомлении, два по очереди: бит таймера,
//! сработавшего уже после пробуждения по потоку, остаётся в уведомлении — он принадлежит прошлому
//! ожиданию и в следующем (у него другой таймер) сроком не считается.
//!
//! Буферы (сообщение потока, строка, сообщение сеанса) — в самом `Io`, который строится на месте
//! (`new`, затем `open`): стек программы — 64 КиБ, а отладочная сборка держит каждую копию
//! большого значения в своём слоте.

use aid_abi::channel::{CAPS_MAX, DATA_MAX};
use aid_abi::term::LINE_MAX;
use aid_abi::term::session::{self as term, FromServer};
use aid_abi::term::stream::{self, Lines};
use aid_abi::{Error, StartInfo, obj, rights, role, sys};

use crate::session::{MSG_MAX, Next, Session};
use crate::{call1, new_handle, syscall, syscall8};

/// Ключи порта (биты уведомления — `1 << ключ`): сеанс и потоки.
const KEY_SESSION: u64 = 0;
const KEY_IN: u64 = 1;
const KEY_OUT: u64 = 2;
const KEY_ERR: u64 = 3;
/// Биты таймеров срока (без сеанса): `1 << (KEY_TIMER + i)`.
const KEY_TIMER: u64 = 4;

/// Что дало чтение ввода.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input<'a> {
    /// Строка: верный UTF-8 без `\n`, не длиннее `LINE_MAX`.
    Line(&'a str),
    /// Ввод кончился: поток закрыт писателем или Ctrl+D в терминале.
    Eof,
    /// Ctrl+C.
    Intr,
    /// Сеанс оборван (`tty` закрыл канал или нарушил протокол).
    Closed,
    /// За срок — ничего.
    Timeout,
}

/// Итог ожидания: ничего для ввода, строка сеанса (в `Io::line`) или готовый ответ.
enum Waited {
    Nothing,
    Line,
    Done(Input<'static>),
}

/// Итог чтения потока ввода.
enum Pulled {
    Line,
    Eof,
}

pub struct Io {
    sess: Option<Session>,
    /// Без сеанса — уведомление, к которому привязаны потоки, таймеры срока на нём и чей черёд.
    note: u64,
    timers: [u64; 2],
    turn: usize,
    /// Поток ввода: конец (0 — нет), писатель закрыл свой конец, сборка строк, принятое
    /// сообщение и сколько из него уже отдано строкам.
    in_end: u64,
    in_ended: bool,
    lines: Lines,
    msg: [u8; DATA_MAX],
    at: usize,
    len: usize,
    /// Потоки вывода и ошибок (0 — нет) и «читатель ушёл».
    out: u64,
    out_broken: bool,
    err: u64,
    err_broken: bool,
    /// Ввод из сеанса объявлен (`MODE LINE`).
    reading: bool,
    /// Пришло от сеанса, пока программа ждала места в потоке или опрашивала (`poll`), — отдать
    /// следующему чтению: Ctrl+C, строка (в `line`), конец ввода; сеанс оборван.
    intr: bool,
    line_ready: bool,
    eof: bool,
    closed: bool,
    /// Принятое сообщение сеанса.
    buf: [u8; MSG_MAX],
    /// Строка сеанса (`LINE`) — до следующего чтения.
    line: [u8; LINE_MAX],
    line_len: usize,
}

impl Default for Io {
    fn default() -> Io {
        Io::new()
    }
}

/// Привязать конец канала: к порту с ключом `key` или к уведомлению битом `1 << key`.
fn bind(port: u64, note: u64, end: u64, key: u64) -> bool {
    let r = if port != 0 {
        syscall(sys::PORT_BIND, [port, end, key, 0])
    } else {
        syscall(sys::CHANNEL_BIND, [end, note, 1 << key, 0])
    };
    r[0] == 0
}

impl Io {
    /// Пустой: ни сеанса, ни потоков (`open` заполняет).
    pub const fn new() -> Io {
        Io {
            sess: None,
            note: 0,
            timers: [0; 2],
            turn: 0,
            in_end: 0,
            in_ended: false,
            lines: Lines::new(),
            msg: [0; DATA_MAX],
            at: 0,
            len: 0,
            out: 0,
            out_broken: false,
            err: 0,
            err_broken: false,
            reading: false,
            intr: false,
            line_ready: false,
            eof: false,
            closed: false,
            buf: [0; MSG_MAX],
            line: [0; LINE_MAX],
            line_len: 0,
        }
    }

    /// Ввод-вывод по стартовому сообщению: сеанс — канал без роли (ждать `HELLO` не дольше
    /// `hello_ns`; 0 — без срока), потоки — по ролям. `false` — нет порта или уведомления, сеанс
    /// не начат или нет ни сеанса, ни потока вывода.
    pub fn open(&mut self, info: &StartInfo, hello_ns: u64) -> bool {
        let session = info.find(obj::CHANNEL);
        // Свой порт или уведомление — только с нужными правами: передать их дальше нельзя.
        let narrow = |h: u64, mask: u32| {
            let d = if h != 0 { new_handle(syscall(sys::HANDLE_DUP, [h, u64::from(mask), 0, 0])) } else { 0 };
            call1(sys::HANDLE_CLOSE, h);
            d
        };
        let (port, note) = match session {
            Some(_) => (narrow(new_handle(call1(sys::PORT_CREATE, 0)), rights::WAIT | rights::MANAGE), 0),
            None => (0, narrow(new_handle(call1(sys::NOTIFY_CREATE, 0)), rights::SIGNAL | rights::WAIT)),
        };
        if port == 0 && note == 0 {
            return false;
        }
        self.note = note;
        if note != 0 {
            for (i, t) in self.timers.iter_mut().enumerate() {
                *t = new_handle(syscall(sys::TIMER_CREATE, [note, 1 << (KEY_TIMER + i as u64), 0, 0]));
            }
        }
        if let Some(end) = session {
            self.sess = Session::open(u64::from(end), port, KEY_SESSION, hello_ns);
            if self.sess.is_none() {
                return false;
            }
        }
        let stream_end = |r: u16, key: u64| match info.find_role(r) {
            Some(c) if c.kind == obj::CHANNEL && bind(port, note, u64::from(c.handle), key) => u64::from(c.handle),
            _ => 0,
        };
        self.in_end = stream_end(role::IN, KEY_IN);
        self.out = stream_end(role::OUT, KEY_OUT);
        self.err = stream_end(role::ERR, KEY_ERR);
        self.sess.is_some() || self.out != 0
    }

    /// Сеанс терминала, если он есть (режим клавиш, приглашение, барьер).
    pub fn session(&mut self) -> Option<&mut Session> {
        self.sess.as_mut()
    }

    /// Есть сеанс терминала (Ctrl+C приходит).
    pub fn has_session(&self) -> bool {
        self.sess.is_some()
    }

    /// Вывод идёт в терминал (а не в поток).
    pub fn out_is_terminal(&self) -> bool {
        self.out == 0 && self.sess.is_some()
    }

    /// Ширина терминала для вывода (0 — неизвестна или вывод в поток).
    pub fn cols(&self) -> u16 {
        match &self.sess {
            Some(s) if self.out == 0 => s.hello().cols,
            _ => 0,
        }
    }

    /// Ждать не дольше `ns` (0 — без срока): сеанса (его пакеты он разбирает сам) или
    /// уведомления потоков.
    fn wait(&mut self, ns: u64) -> Waited {
        let Some(sess) = self.sess.as_mut() else {
            // Без сеанса — до события потока или срока (свой таймер на этот раз).
            let timer = self.timers[self.turn];
            let armed = ns != 0 && timer != 0 && syscall(sys::TIMER_SET, [timer, ns, 0, 0])[0] == 0;
            let [st, bits, _, _] = call1(sys::NOTIFY_WAIT, self.note);
            if armed {
                syscall(sys::TIMER_SET, [timer, 0, 0, 0]);
            }
            let mine = bits & (1 << (KEY_TIMER + self.turn as u64)) != 0;
            self.turn ^= 1;
            return if st != 0 {
                Waited::Done(Input::Closed)
            } else if armed && mine {
                Waited::Done(Input::Timeout)
            } else {
                Waited::Nothing
            };
        };
        let from_session = self.in_end == 0 && !self.in_ended;
        match sess.wait(&mut self.buf, ns) {
            Next::Event(FromServer::Intr) => Waited::Done(Input::Intr),
            Next::Event(FromServer::Eof) if from_session => Waited::Done(Input::Eof),
            Next::Event(FromServer::Line(text)) if from_session => {
                let n = text.len().min(LINE_MAX);
                self.line[..n].copy_from_slice(&text.as_bytes()[..n]);
                self.line_len = n;
                Waited::Line
            }
            Next::Closed => {
                self.closed = true;
                Waited::Done(Input::Closed)
            }
            Next::Timeout => Waited::Done(Input::Timeout),
            _ => Waited::Nothing,
        }
    }

    /// Событие сеанса, пришедшее не тогда, когда его ждали, — следующему чтению.
    fn keep(&mut self, w: Waited) {
        match w {
            Waited::Line => self.line_ready = true,
            Waited::Done(Input::Intr) => self.intr = true,
            Waited::Done(Input::Eof) => self.eof = true,
            _ => {}
        }
    }

    /// Следующая строка ввода — не дольше `ns` тишины (0 — без срока).
    pub fn next_line(&mut self, ns: u64) -> Input<'_> {
        if core::mem::take(&mut self.intr) {
            return Input::Intr;
        }
        if self.closed {
            return Input::Closed;
        }
        if core::mem::take(&mut self.line_ready) {
            return Input::Line(core::str::from_utf8(&self.line[..self.line_len]).unwrap_or(""));
        }
        if core::mem::take(&mut self.eof) {
            return Input::Eof;
        }
        let stream = self.in_end != 0 || self.in_ended;
        if !stream && !self.reading {
            if let Some(s) = self.sess.as_mut() {
                s.mode(term::MODE_LINE, 0);
            }
            self.reading = true;
        }
        loop {
            if stream {
                if self.lines.line().is_some() {
                    self.lines.take();
                }
                match self.pull() {
                    Some(Pulled::Line) => return Input::Line(self.lines.line().unwrap_or("")),
                    Some(Pulled::Eof) => return Input::Eof,
                    None => {}
                }
            } else if self.sess.is_none() {
                return Input::Eof;
            }
            match self.wait(ns) {
                Waited::Nothing => {}
                Waited::Line => {
                    return Input::Line(core::str::from_utf8(&self.line[..self.line_len]).unwrap_or(""));
                }
                Waited::Done(input) => return input,
            }
        }
    }

    /// Строка из уже принятого или из потока без ожидания; `None` — данных пока нет.
    fn pull(&mut self) -> Option<Pulled> {
        loop {
            if self.at < self.len {
                self.at += self.lines.feed(&self.msg[self.at..self.len]);
                if self.lines.line().is_some() {
                    return Some(Pulled::Line);
                }
                continue;
            }
            if self.in_ended {
                return Some(if self.lines.finish() { Pulled::Line } else { Pulled::Eof });
            }
            let mut caps = [0u32; CAPS_MAX];
            let r = syscall8(
                sys::CHANNEL_READ,
                [self.in_end, self.msg.as_mut_ptr() as u64, DATA_MAX as u64, caps.as_mut_ptr() as u64, CAPS_MAX as u64, 0, 0, 0],
            );
            if r[0] as i64 == Error::WouldBlock.status() {
                return None;
            }
            let mut data = None;
            if r[0] == 0 {
                let n = (r[2] as usize).min(CAPS_MAX);
                for &h in &caps[..n] {
                    call1(sys::HANDLE_CLOSE, u64::from(h));
                }
                let len = (r[1] as usize).min(DATA_MAX);
                data = stream::parse(&self.msg[..len], n).ok().map(|d| (d.as_ptr() as usize - self.msg.as_ptr() as usize, d.len()));
            }
            match data {
                // Данные — в начало буфера (заголовок отброшен).
                Some((from, n)) => {
                    self.msg.copy_within(from..from + n, 0);
                    (self.at, self.len) = (0, n);
                }
                // Писатель закрыл свой конец или нарушил протокол: остаток — последняя строка.
                None => {
                    call1(sys::HANDLE_CLOSE, self.in_end);
                    (self.in_end, self.in_ended) = (0, true);
                }
            }
        }
    }

    /// Не ждать: Ctrl+C или обрыв сеанса (между кусками долгой работы). Строка и конец ввода,
    /// пришедшие сейчас, ждут следующего `next_line`.
    pub fn poll(&mut self) -> Option<Input<'static>> {
        if core::mem::take(&mut self.intr) {
            return Some(Input::Intr);
        }
        if self.closed {
            return Some(Input::Closed);
        }
        self.sess.as_ref()?;
        match self.wait(1) {
            Waited::Done(i @ (Input::Intr | Input::Closed)) => Some(i),
            other => {
                self.keep(other);
                None
            }
        }
    }

    /// Ждать событий сеанса не дольше `ns` (без сеанса — сразу): Ctrl+C или обрыв — ответ,
    /// строка и конец ввода — следующему `next_line`. `None` — срок вышел.
    pub fn idle(&mut self, ns: u64) -> Option<Input<'static>> {
        if core::mem::take(&mut self.intr) {
            return Some(Input::Intr);
        }
        if self.closed {
            return Some(Input::Closed);
        }
        self.sess.as_ref()?;
        loop {
            match self.wait(ns) {
                Waited::Done(i @ (Input::Intr | Input::Closed)) => return Some(i),
                Waited::Done(Input::Timeout) => return None,
                other => self.keep(other),
            }
        }
    }

    /// Вывод (поток `out`, иначе сеанс): не теряется — очередь полна, ждать места. `false` —
    /// писать некуда: читатель потока ушёл или сеанс оборван.
    pub fn write(&mut self, bytes: &[u8]) -> bool {
        self.put(false, bytes)
    }

    /// Ошибки (поток `err`, иначе сеанс).
    pub fn error(&mut self, bytes: &[u8]) -> bool {
        self.put(true, bytes)
    }

    fn put(&mut self, err: bool, bytes: &[u8]) -> bool {
        let end = if err { self.err } else { self.out };
        if end == 0 {
            return match self.sess.as_mut() {
                Some(s) => s.write(bytes),
                None => false,
            };
        }
        let mut msg = [0u8; DATA_MAX];
        for part in bytes.chunks(aid_abi::term::WRITE_MAX) {
            let Some(n) = stream::encode(part, &mut msg) else { continue };
            loop {
                if if err { self.err_broken } else { self.out_broken } {
                    return false;
                }
                let st = syscall8(sys::CHANNEL_WRITE, [end, msg.as_ptr() as u64, n as u64, 0, 0, 0, 0, 0])[0] as i64;
                if st == 0 {
                    break;
                }
                if st != Error::WouldBlock.status() {
                    *(if err { &mut self.err_broken } else { &mut self.out_broken }) = true;
                    return false;
                }
                // Ждать места: события сеанса за это время — следующему чтению.
                let w = self.wait(0);
                self.keep(w);
            }
        }
        true
    }

    /// Конец работы: потоки вывода закрыты (читатель увидит конец), сеанс — барьер вывода не
    /// дольше `ns` (всё написанное дошло до устройства).
    pub fn finish(&mut self, ns: u64) {
        for end in [core::mem::take(&mut self.out), core::mem::take(&mut self.err)] {
            if end != 0 {
                call1(sys::HANDLE_CLOSE, end);
            }
        }
        if let Some(s) = self.sess.as_mut() {
            s.barrier(ns);
        }
    }
}
