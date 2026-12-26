// SPDX-License-Identifier: Apache-2.0
//! Родительский конец потоков и тестовый собеседник Session v0.
use super::{close, dup, new_handle, rights, sys};
use aid_abi::term::{
    device,
    session::{self, FromClient, FromServer, Hello},
    stream,
};
use aid_abi::{Error, channel, role};
use aid_supervisor::runtime::{now, sleep_ns};
use aid_sys::{
    call1,
    message::{Message, send},
};

#[derive(Default)]
pub(super) struct Peer {
    ends: [u64; 3],
    child: [u32; 3],
    count: usize,
}

impl Drop for Peer {
    fn drop(&mut self) {
        for h in self.ends.into_iter().chain(self.child.map(u64::from)) {
            if h != 0 {
                close(h);
            }
        }
    }
}

impl Peer {
    pub(super) fn open(mode: &str) -> Option<Self> {
        let count = match mode {
            "streams" => 3,
            "terminal" => 1,
            _ => 0,
        };
        let mut p = Self {
            count,
            ..Self::default()
        };
        for i in 0..count {
            let [0, end, child, _] = call1(sys::CHANNEL_CREATE, 0) else {
                return None;
            };
            p.ends[i] = end;
            let mask = if count == 3 && i == 0 {
                rights::READ
            } else {
                rights::READ | rights::WRITE
            };
            p.child[i] = new_handle(dup(child, mask | rights::TRANSFER)) as u32;
            close(child);
            if p.child[i] == 0 {
                return None;
            }
        }
        Some(p)
    }
    pub(super) fn gifts(&self) -> &[u32] {
        &self.child[..self.count]
    }
    pub(super) fn roles(&self, first: usize) -> u32 {
        if self.count != 3 {
            return 0;
        }
        let a = role::with(0, first, role::IN);
        let b = role::with(a, first + 1, role::OUT);
        role::with(b, first + 2, role::ERR)
    }
    pub(super) fn moved(&mut self) {
        self.child.fill(0);
    }
    /// Два процесса Wasm должны объявить готовность прежде, чем
    /// родитель откроет обоим ввод. Ошибка протокола не считается EOF.
    pub(super) fn ready(&self, clock: u64) -> bool {
        let mut m = Message::new();
        next(clock, self.ends[1], &mut m)
            && stream::parse(m.data(), m.caps().len()) == Ok(b"WASI ready\n")
    }

    pub(super) fn go(&mut self) -> bool {
        let mut buf = [0; 32];
        let Some(n) = stream::encode(b"go\n", &mut buf) else { return false };
        let ok = send(self.ends[0], &buf[..n], &[]).is_ok();
        close(core::mem::take(&mut self.ends[0]));
        ok
    }
    pub(super) fn check(&mut self, clock: u64) -> bool {
        match self.count {
            1 => self.terminal(clock),
            3 => self.streams(clock),
            _ => true,
        }
    }

    fn streams(&mut self, clock: u64) -> bool {
        let [input, stdout, stderr] = self.ends;
        let mut buf = [0; channel::DATA_MAX];
        for bytes in [&b"\x00\xffA"[..], b"\r\n\x80B"] {
            let Some(n) = stream::encode(bytes, &mut buf) else {
                return false;
            };
            if send(input, &buf[..n], &[]).is_err() {
                return false;
            }
        }
        close(core::mem::take(&mut self.ends[0]));
        // Программа ждёт EOF и пишет больше ёмкости канала.
        // Сначала получить подтверждение по stderr, пока stdout заполнен.
        let mut m = Message::new();
        if !next(clock, stderr, &mut m) || stream::parse(m.data(), m.caps().len()) != Ok(b"ready") {
            return false;
        }
        let mut done = 0;
        const FIRST: &[u8] = b"\x00\xffA\r\n\x80B";
        let total = FIRST.len() + 100_000;
        while done < total {
            if !next(clock, stdout, &mut m) {
                return false;
            }
            let Ok(bytes) = stream::parse(m.data(), m.caps().len()) else {
                return false;
            };
            if bytes.is_empty() || done + bytes.len() > total {
                return false;
            }
            for &b in bytes {
                let want = if done < FIRST.len() {
                    FIRST[done]
                } else {
                    ((done - FIRST.len()) % 251) as u8
                };
                if b != want {
                    return false;
                }
                done += 1;
            }
        }
        next(clock, stderr, &mut m) && stream::parse(m.data(), m.caps().len()) == Ok(b"complete")
    }

    fn terminal(&self, clock: u64) -> bool {
        let end = self.ends[0];
        let transmit = |message: FromServer<'_>| {
            let mut buf = [0; channel::DATA_MAX];
            message
                .encode(&mut buf)
                .is_some_and(|n| send(end, &buf[..n], &[]).is_ok())
        };
        let hello = Hello {
            kind: device::VIRTIO,
            caps: 0,
            cols: 80,
            rows: 24,
            id: 2,
        };
        if !transmit(FromServer::Hello(hello)) {
            return false;
        }
        let (mut reading, mut ready, mut replied) = (false, false, false);
        let mut buf = [0u8; 64];
        let mut used = 0;
        let mut m = Message::new();
        for _ in 0..16 {
            if !next(clock, end, &mut m) {
                return false;
            }
            match session::parse_from_client(m.data(), m.caps().len()) {
                Ok(FromClient::Mode {
                    mode: session::MODE_LINE,
                    flags: 0,
                }) if !reading => {
                    reading = true;
                }
                Ok(FromClient::Write(bytes)) if used + bytes.len() <= buf.len() => {
                    buf[used..used + bytes.len()].copy_from_slice(bytes);
                    used += bytes.len();
                    ready = buf[..used].starts_with(b"reader\n");
                }
                Ok(FromClient::Barrier)
                    if replied && &buf[..used] == "reader\nответ\n".as_bytes() =>
                {
                    return transmit(FromServer::Barrier);
                }
                _ => return false,
            }
            if reading && ready && !replied {
                replied = transmit(FromServer::Line("ответ")) && transmit(FromServer::Eof);
                if !replied {
                    return false;
                }
            }
        }
        false
    }
}

fn next(clock: u64, end: u64, m: &mut Message) -> bool {
    let start = now(clock);
    loop {
        match m.read(end, false) {
            Ok(()) => return true,
            Err(Error::WouldBlock) if now(clock).saturating_sub(start) < 5_000_000_000 => {
                sleep_ns(clock, 250_000)
            }
            _ => return false,
        }
    }
}
