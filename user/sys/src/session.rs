// SPDX-License-Identifier: Apache-2.0
//! Клиент сеанса терминала (`aid.term.Session`; Э3, ADR 062): программа ↔ сервер терминалов
//! `tty`. Сеанс — конец канала: владеть им — владеть сеансом.
//!
//! Конец привязан к порту программы со своим ключом: сообщения `tty`, закрытие и место в его
//! очереди приходят пакетами. `wait` отдаёт события сеанса и пакеты прочих источников того же
//! порта (выход потомка, его канал) — одного ожидания хватает на всё. Вывод (`write`) не
//! теряется: очередь `tty` полна — сеанс ждёт места (`port::WRITABLE`), а чужие пакеты, пришедшие
//! за это время, придерживает и отдаёт следующему `wait`.
//!
//! Разбор — `aid_abi::term`, строгий: сообщение не по протоколу, длиннее предела или с
//! capability значит «сеанс оборван» (`Next::Closed`), как и закрытый канал.

use aid_abi::channel::{CAPS_MAX, DATA_MAX};
use aid_abi::term::session::{FromClient, FromServer, Hello, parse_from_server};
use aid_abi::term::{HEADER, LINE_MAX, PROMPT_MAX, WRITE_MAX};
use aid_abi::{Error, port, sys};

use crate::{call1, pause, syscall, syscall8};

/// Сообщение `tty` клиенту не длиннее: заголовок и строка ввода.
pub const MSG_MAX: usize = HEADER + LINE_MAX;
/// Чужих источников на порту сеанса, чьи пакеты он придержит, пока ждёт места в очереди `tty`.
/// Источников больше — ожидание места идёт короткими паузами: пакеты не теряются всё равно.
pub const HELD_MAX: usize = 8;

/// Что дало ожидание.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next<'a> {
    /// Сообщение `tty` (кроме `HELLO`: его забирает `open`).
    Event(FromServer<'a>),
    /// Пакет другого источника на том же порту: ключ и слово пакета (`port::signals`,
    /// `port::value`).
    Other { key: u64, info: u64 },
    /// За срок — ничего.
    Timeout,
    /// Сеанс оборван: `tty` закрыл канал или нарушил протокол.
    Closed,
}

/// Итог чтения канала.
enum Got {
    Msg(usize),
    Other(u64, u64),
    Timeout,
    Closed,
}

pub struct Session {
    end: u64,
    port: u64,
    key: u64,
    hello: Hello,
    closed: bool,
    /// Чужие пакеты порта, пришедшие, пока сеанс ждал места: (ключ, слово пакета).
    held: [(u64, u64); HELD_MAX],
    held_len: usize,
}

impl Session {
    /// Сеанс на конце канала `end`: конец привязывается к порту `port` с ключом `key`, первое
    /// сообщение `tty` — `HELLO` (ждать не дольше `timeout_ns`; 0 — без срока). `None` — не
    /// привязался, канал закрыт, срок вышел или первым пришло не `HELLO` (чужая версия — тоже).
    pub fn open(end: u64, port: u64, key: u64, timeout_ns: u64) -> Option<Session> {
        if syscall(sys::PORT_BIND, [port, end, key, 0])[0] != 0 {
            return None;
        }
        let mut s = Session {
            end,
            port,
            key,
            hello: Hello { kind: 0, caps: 0, cols: 0, rows: 0, id: 0 },
            closed: false,
            held: [(0, 0); HELD_MAX],
            held_len: 0,
        };
        let mut buf = [0u8; MSG_MAX];
        let Got::Msg(len) = s.pull(&mut buf, timeout_ns, false) else {
            return None;
        };
        match parse_from_server(&buf[..len], 0) {
            Ok(FromServer::Hello(h)) => {
                s.hello = h;
                Some(s)
            }
            _ => None,
        }
    }

    /// Терминал сеанса: вид устройства, ANSI, размер (0 — неизвестен), номер сеанса.
    pub fn hello(&self) -> Hello {
        self.hello
    }

    /// Порт сеанса: к нему программа привязывает прочие источники (со своими ключами).
    pub fn port(&self) -> u64 {
        self.port
    }

    /// Чужой пакет — придержать: события одного источника сливаются, как в порту (сигналы — по
    /// OR, счётчик — суммой, значение — последнее). `false` — места нет.
    fn hold(&mut self, key: u64, info: u64) -> bool {
        if let Some(slot) = self.held[..self.held_len].iter_mut().find(|h| h.0 == key) {
            let count = port::count(slot.1).saturating_add(port::count(info));
            slot.1 = port::info(port::signals(slot.1) | port::signals(info), count, port::value(info));
            return true;
        }
        let Some(slot) = self.held.get_mut(self.held_len) else {
            return false;
        };
        *slot = (key, info);
        self.held_len += 1;
        true
    }

    /// Прочитать сообщение, не ожидая.
    fn read(&mut self, buf: &mut [u8; MSG_MAX]) -> Got {
        if self.closed {
            return Got::Closed;
        }
        let mut caps = [0u32; CAPS_MAX];
        let r = syscall8(
            sys::CHANNEL_READ,
            [self.end, buf.as_mut_ptr() as u64, MSG_MAX as u64, caps.as_mut_ptr() as u64, CAPS_MAX as u64, 0, 0, 0],
        );
        if r[0] == 0 {
            // Capability от `tty` в сеансе нет: закрыть, сеанс оборван.
            let n = (r[2] as usize).min(CAPS_MAX);
            for &h in &caps[..n] {
                call1(sys::HANDLE_CLOSE, u64::from(h));
            }
            if n == 0 {
                return Got::Msg((r[1] as usize).min(MSG_MAX));
            }
        } else if r[0] as i64 == Error::WouldBlock.status() {
            return Got::Timeout;
        }
        // Канал закрыт, сообщение длиннее предела или с capability.
        self.closed = true;
        Got::Closed
    }

    /// Сообщение сеанса или то, что случилось вместо него. `others` — отдавать пакеты чужих
    /// источников (иначе придерживать их и ждать дальше; некуда — как срок).
    fn pull(&mut self, buf: &mut [u8; MSG_MAX], timeout_ns: u64, others: bool) -> Got {
        loop {
            if others && self.held_len != 0 {
                let first = self.held[0];
                self.held.copy_within(1..self.held_len, 0);
                self.held_len -= 1;
                return Got::Other(first.0, first.1);
            }
            match self.read(buf) {
                Got::Timeout => {}
                got => return got,
            }
            let [st, key, info, _] = syscall(sys::PORT_WAIT, [self.port, timeout_ns, 0, 0]);
            if st != 0 {
                return Got::Timeout;
            }
            // Свой ключ — сообщение, закрытие или место в очереди: покажет чтение.
            if key != self.key {
                if others {
                    return Got::Other(key, info);
                }
                if !self.hold(key, info) {
                    return Got::Timeout;
                }
            }
        }
    }

    /// Следующее событие: сообщение `tty` или пакет другого источника порта; ждать не дольше
    /// `timeout_ns` тишины (0 — без срока).
    pub fn wait<'a>(&mut self, buf: &'a mut [u8; MSG_MAX], timeout_ns: u64) -> Next<'a> {
        match self.pull(buf, timeout_ns, true) {
            Got::Msg(len) => match parse_from_server(&buf[..len], 0) {
                // Второго `HELLO` в сеансе нет.
                Ok(FromServer::Hello(_)) | Err(_) => {
                    self.closed = true;
                    Next::Closed
                }
                Ok(event) => Next::Event(event),
            },
            Got::Other(key, info) => Next::Other { key, info },
            Got::Timeout => Next::Timeout,
            Got::Closed => Next::Closed,
        }
    }

    /// Сообщение `tty` (с capability — `PUSH`). Очередь полна — ждать места: чужие пакеты порта
    /// придерживаются. `false` — не ушло: сеанс оборван или capability не годится.
    fn send(&mut self, msg: &[u8], caps: &[u32]) -> bool {
        loop {
            if self.closed {
                return false;
            }
            let st = syscall8(
                sys::CHANNEL_WRITE,
                [self.end, msg.as_ptr() as u64, msg.len() as u64, caps.as_ptr() as u64, caps.len() as u64, 0, 0, 0],
            )[0] as i64;
            if st == 0 {
                return true;
            }
            if st != Error::WouldBlock.status() {
                self.closed |= st == Error::PeerClosed.status();
                return false;
            }
            if self.held_len == HELD_MAX {
                // Придержать пакет некуда: ждать места паузами, пакетов порта не забирая.
                pause(1_000_000);
                continue;
            }
            let [st, key, info, _] = syscall(sys::PORT_WAIT, [self.port, 0, 0, 0]);
            if st == 0 && key != self.key {
                self.hold(key, info);
            }
        }
    }

    fn tell(&mut self, m: FromClient<'_>, caps: &[u32]) -> bool {
        let mut msg = [0u8; DATA_MAX];
        m.encode(&mut msg).is_some_and(|n| self.send(&msg[..n], caps))
    }

    /// Вывод в терминал (UTF-8 и ANSI по списку — остальное отбросит фильтр `tty`): сообщениями
    /// до `WRITE_MAX`. Очередь `tty` полна — ждать места: вывод не теряется. `false` — сеанс
    /// оборван.
    pub fn write(&mut self, bytes: &[u8]) -> bool {
        bytes.chunks(WRITE_MAX).all(|part| self.tell(FromClient::Write(part), &[]))
    }

    /// Приглашение строки ввода (режим `LINE`): `tty` печатает его и помнит до конца строки —
    /// перерисует вместе с набранным после чужого вывода и строк ядра. Текст — без управляющих
    /// знаков и не длиннее `PROMPT_MAX`; иначе не отправляется (`false`).
    pub fn prompt(&mut self, text: &str) -> bool {
        aid_abi::term::text(text.as_bytes(), PROMPT_MAX).is_ok() && self.tell(FromClient::Prompt(text), &[])
    }

    /// Режим ввода: `session::MODE_LINE` или `MODE_KEYS` и его флаги.
    pub fn mode(&mut self, mode: u8, flags: u8) -> bool {
        self.tell(FromClient::Mode { mode, flags }, &[])
    }

    /// Ответ на `TAB` (флаг `COMPLETE`): строка ввода `text` и курсор `cursor` (байт, граница
    /// знака) — с номером `rev` из `TAB`; строка с тех пор менялась — `tty` ответ не применит.
    /// Текст не тот или курсор не на границе — не отправляется (`false`).
    pub fn edit(&mut self, rev: u32, cursor: usize, text: &str) -> bool {
        aid_abi::term::text(text.as_bytes(), aid_abi::term::LINE_MAX).is_ok()
            && text.is_char_boundary(cursor)
            && self.tell(FromClient::Edit { rev, cursor: cursor as u16, text }, &[])
    }

    /// Подсеанс: конец канала `end` (READ, WRITE, TRANSFER) уходит `tty` и становится верхним
    /// читателем терминала; ответ придёт событием `Pushed`. `false` — не ушло: конец остался у
    /// программы.
    pub fn push(&mut self, end: u64) -> bool {
        self.tell(FromClient::Push, &[end as u32])
    }

    /// Барьер вывода: дождаться, пока всё написанное в сеанс раньше отдано устройству, — не
    /// дольше `timeout_ns` тишины (0 — без срока). Прочие события сеанса за это время
    /// отбрасываются (барьер ставят перед выходом или выключением), пакеты чужих источников
    /// придерживаются. `false` — подтверждения нет.
    pub fn barrier(&mut self, timeout_ns: u64) -> bool {
        if !self.tell(FromClient::Barrier, &[]) {
            return false;
        }
        let mut buf = [0u8; MSG_MAX];
        loop {
            match self.pull(&mut buf, timeout_ns, false) {
                Got::Msg(len) => match parse_from_server(&buf[..len], 0) {
                    Ok(FromServer::Barrier) => return true,
                    Ok(FromServer::Hello(_)) | Err(_) => {
                        self.closed = true;
                        return false;
                    }
                    Ok(_) => {}
                },
                _ => return false,
            }
        }
    }
}
