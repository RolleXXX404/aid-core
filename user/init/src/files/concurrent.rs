// SPDX-License-Identifier: Apache-2.0
//! Два клиента на одном томе FAT. Данные проверяет третий клиент
//! после завершения файлового сервиса и нового монтирования без записи.
#![forbid(unsafe_code)]

use super::{
    APP_QUOTA, CHILD_LIMIT, Kind, Reference, SEAL_ALL, close, dup, file, new_handle, ok,
    process_code, rights, spawn_with_args, sys, syscall, write,
};
use crate::now;
use aid_supervisor::{
    runtime::ch_write,
    tty::{Got, TT_WAIT_NS, tt_recv},
};
use aid_sys::{call1, decimal, write_parts};

const FILES: [&str; 2] = ["CLIENT-A.BIN", "CLIENT-B.BIN"];

struct Client {
    process: u64,
    thread: u64,
    gate: u64,
}

impl Client {
    fn start(pkg: u64, file: &Reference) -> Option<Self> {
        let [0, gate, peer, _] = call1(sys::CHANNEL_CREATE, 0) else {
            return None;
        };
        let target = new_handle(dup(file.handle(), rights::WRITE | rights::TRANSFER));
        if target != 0
            && let [0, process, thread, _] = spawn_with_args(
                pkg,
                "fscheck",
                &[target as u32, peer as u32],
                0,
                0,
                CHILD_LIMIT,
                &APP_QUOTA,
                0,
                SEAL_ALL,
            )
        {
            return Some(Self {
                process,
                thread,
                gate,
            });
        }
        for h in [gate, peer, target] {
            if h != 0 {
                close(h);
            }
        }
        None
    }

    fn receive(&self, clock: u64, want: &[u8]) -> bool {
        let mut bytes = [0; 16];
        matches!(tt_recv(clock, self.gate, &mut bytes, &mut [], TT_WAIT_NS),
            Got::Msg(n) if bytes.get(..n) == Some(want))
    }

    fn finish(self, clock: u64, cancel: bool) -> bool {
        let expected = if cancel { 137 } else { 0 };
        let sent = if cancel {
            ok(syscall(sys::PROCESS_TERMINATE, [self.process, 137, 0, 0]))
        } else {
            ok(ch_write(self.gate, b"close", &[]))
        };
        close(self.gate);
        let result = process_code(clock, self.process, self.thread);
        close(self.thread);
        close(self.process);
        sent && result == Some(expected)
    }
}

pub(super) fn write_pair(log: u64, clock: u64, pkg: u64, root: &Reference) -> bool {
    let Ok(mut dir) = root.open() else {
        return false;
    };
    let [Ok(a), Ok(b)] = FILES.map(|name| dir.create(name, Kind::File, file::WRITE)) else {
        return false;
    };
    if dir.sync().is_err() {
        return false;
    }
    drop(dir);
    let Some(left) = Client::start(pkg, &a) else {
        return false;
    };
    let Some(right) = Client::start(pkg, &b) else {
        left.finish(clock, true);
        return false;
    };
    let ready = left.receive(clock, b"ready") && right.receive(clock, b"ready");
    let start = now(clock);
    let synced = ready
        && ok(ch_write(left.gate, b"A", &[]))
        && ok(ch_write(right.gate, b"B", &[]))
        && left.receive(clock, b"synced")
        && right.receive(clock, b"synced");
    if synced {
        let elapsed = now(clock).saturating_sub(start);
        write_parts(
            log,
            &[
                "@file-synced writes=16 bytes=8192 elapsed_ns=",
                decimal(elapsed, &mut [0; 20]),
            ],
        );
    }
    let killed = left.finish(clock, true);
    let closed = right.finish(clock, !synced);
    if synced && killed && closed {
        write(
            log,
            "@file-clients clients=2 synced=2 cancelled=1 bytes=8192",
        );
        return true;
    }
    false
}

pub(super) fn verify_pair(log: u64, clock: u64, root: &Reference) -> bool {
    let start = now(clock);
    for (index, name) in FILES.into_iter().enumerate() {
        let Ok(mut f) = root
            .resolve(name, file::READ | file::META_READ)
            .and_then(|r| r.open())
        else {
            return false;
        };
        if !f.info().is_ok_and(|info| info.size == 4096) {
            return false;
        }
        let mut bytes = [0; 512];
        for i in 0..8 {
            if f.read_at((i * bytes.len()) as u64, &mut bytes) != Ok(bytes.len())
                || !bytes.iter().enumerate().all(|(offset, &byte)| {
                    byte == (b'A' + index as u8).wrapping_add((i * 13 + offset) as u8)
                })
            {
                return false;
            }
        }
    }
    let elapsed = now(clock).saturating_sub(start);
    write_parts(
        log,
        &[
            "@file-remount clients=2 verified=8192 elapsed_ns=",
            decimal(elapsed, &mut [0; 20]),
        ],
    );
    true
}
