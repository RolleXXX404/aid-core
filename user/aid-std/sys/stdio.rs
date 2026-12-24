// SPDX-License-Identifier: Apache-2.0
//! Потоки AID сохраняют байты, включая нули. Сеанс терминала даёт
//! строку без LF. Если выход не назначен, используем текстовый журнал.
#![forbid(unsafe_code)]
use crate::io::{self, ErrorKind};
use crate::sync::{Mutex, OnceLock};
use crate::sys::aid;
use aid_abi::term::{
    LINE_MAX, WRITE_MAX,
    session::{self, FromServer},
    stream,
};
use aid_abi::{Error, channel, obj, role, sys};
use aid_sys::message::{Message, send};
use aid_sys::session::{MSG_MAX, Next, Session};
use aid_sys::{call1, new_handle, ok, syscall};

static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static TERMINAL: OnceLock<u64> = OnceLock::new();
const TIMEOUT: u64 = 2_000_000_000;

pub(crate) fn open(terminal: Option<u64>) -> bool {
    if let Some(end) = terminal {
        let port = new_handle(call1(sys::PORT_CREATE, 0));
        if port == 0 {
            return false;
        }
        let Some(s) = Session::open(end, port, 0, TIMEOUT) else {
            call1(sys::HANDLE_CLOSE, port);
            return false;
        };
        *SESSION.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
    }
    TERMINAL.set(terminal.unwrap_or(0)).is_ok()
}

pub(crate) fn finish() {
    if let Ok(mut guard) = SESSION.try_lock()
        && let Some(s) = guard.as_mut()
    {
        s.barrier(TIMEOUT);
    }
}

pub(crate) fn is_tty(r: u16) -> bool {
    TERMINAL.get().is_some_and(|&h| h != 0) && aid::stream(r).is_none()
}

pub const STDIN_BUF_SIZE: usize = channel::DATA_MAX;
const _: () = assert!(STDIN_BUF_SIZE > LINE_MAX);

struct Pending {
    bytes: [u8; STDIN_BUF_SIZE],
    pos: usize,
    len: usize,
    reading: bool,
    ended: bool,
}
static INPUT: Mutex<Pending> = Mutex::new(Pending {
    bytes: [0; STDIN_BUF_SIZE],
    pos: 0,
    len: 0,
    reading: false,
    ended: false,
});

impl Pending {
    fn stream(&mut self, h: u64) -> io::Result<usize> {
        let mut m = Message::new();
        match m.read(h, true) {
            Ok(()) => {}
            Err(Error::PeerClosed) => return Ok(0),
            Err(_) => return Err(ErrorKind::BrokenPipe.into()),
        }
        let part = stream::parse(m.data(), m.caps().len()).map_err(|_| ErrorKind::InvalidData)?;
        self.bytes[..part.len()].copy_from_slice(part);
        Ok(part.len())
    }

    fn line(&mut self) -> io::Result<usize> {
        let mut msg = [0; MSG_MAX];
        loop {
            let mut guard = SESSION.lock().unwrap_or_else(|e| e.into_inner());
            let Some(s) = guard.as_mut() else {
                return Ok(0);
            };
            if !self.reading {
                if !s.mode(session::MODE_LINE, 0) {
                    return Err(ErrorKind::BrokenPipe.into());
                }
                self.reading = true;
            }
            // Сеанс и его порт нужны только читателю. Писатели передают
            // WRITE прямо в канал, не конкурируя за этот мьютекс.
            match s.wait(&mut msg, 0) {
                Next::Event(FromServer::Line(line)) => {
                    let n = line.len();
                    self.bytes[..n].copy_from_slice(line.as_bytes());
                    self.bytes[n] = b'\n';
                    return Ok(n + 1);
                }
                Next::Event(FromServer::Eof) => return Ok(0),
                Next::Event(FromServer::Intr) => return Err(ErrorKind::Interrupted.into()),
                Next::Closed => return Err(ErrorKind::BrokenPipe.into()),
                _ => {}
            }
        }
    }
}

pub struct Stdin;
impl Stdin {
    pub const fn new() -> Self {
        Self
    }
}
impl io::Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut p = INPUT.lock().unwrap_or_else(|e| e.into_inner());
        if p.ended {
            return Ok(0);
        }
        if p.pos == p.len {
            p.len = match aid::stream(role::IN) {
                Some(h) => p.stream(h)?,
                None => p.line()?,
            };
            p.pos = 0;
            p.ended = p.len == 0;
        }
        let n = buf.len().min(p.len - p.pos);
        buf[..n].copy_from_slice(&p.bytes[p.pos..p.pos + n]);
        p.pos += n;
        Ok(n)
    }
}

// Для каждого выхода своё уведомление. Ожидание места в stdout не
// забирает сигнал stderr и не удерживает блокировку сеанса.
static OUT: OnceLock<u64> = OnceLock::new();
static ERR: OnceLock<u64> = OnceLock::new();
fn bind(end: u64) -> u64 {
    let h = new_handle(call1(sys::NOTIFY_CREATE, 0));
    if h != 0 && !ok(syscall(sys::CHANNEL_BIND, [end, h, 1, 0])) {
        call1(sys::HANDLE_CLOSE, h);
        return 0;
    }
    h
}
fn put(r: u16, bytes: &[u8]) -> io::Result<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let pipe = aid::stream(r);
    if let Some(end) = pipe.or_else(|| TERMINAL.get().copied().filter(|&h| h != 0)) {
        let note = if r == role::OUT { &OUT } else { &ERR };
        let mut msg = [0; channel::DATA_MAX];
        let len = bytes.len().min(WRITE_MAX);
        // WRITE имеет одно представление у Session и aid.stream.
        let n = stream::encode(&bytes[..len], &mut msg).ok_or(ErrorKind::InvalidInput)?;
        loop {
            match send(end, &msg[..n], &[]) {
                Ok(()) => return Ok(len),
                Err(Error::WouldBlock) => {
                    if pipe.is_none() {
                        // Сеанс уже привязан к порту чтения. Не меняем
                        // эту привязку и не забираем пакеты читателя.
                        backoff();
                        continue;
                    }
                    // После первой привязки повторяем запись. Место могло
                    // освободиться между отказом и установкой уведомления.
                    let Some(&h) = note.get() else {
                        note.get_or_init(|| bind(end));
                        continue;
                    };
                    if h == 0 {
                        // Если выдано только WRITE, CHANNEL_BIND недоступен.
                        backoff();
                    } else if !ok(call1(sys::NOTIFY_WAIT, h)) {
                        return Err(ErrorKind::BrokenPipe.into());
                    }
                }
                Err(_) => return Err(ErrorKind::BrokenPipe.into()),
            }
        }
    }
    aid::write(bytes)
}

fn backoff() {
    let clock = aid::handle(obj::CLOCK);
    if clock == 0 || !ok(aid_sys::sleep(clock, 1_000_000)) {
        call1(sys::THREAD_YIELD, 0);
    }
}

macro_rules! output {
    ($name:ident, $role:expr) => {
        pub struct $name;
        impl $name {
            pub const fn new() -> Self {
                Self
            }
        }
        impl io::Write for $name {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                put($role, buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
    };
}
output!(Stdout, role::OUT);
output!(Stderr, role::ERR);
pub fn is_ebadf(_: &io::Error) -> bool {
    false
}

// В панике текущий поток уже может держать блокировку терминала.
pub struct PanicLog;
impl io::Write for PanicLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        aid::write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub fn panic_output() -> Option<PanicLog> {
    (aid::handle(obj::LOG) != 0).then_some(PanicLog)
}
