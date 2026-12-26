// SPDX-License-Identifier: Apache-2.0
//! Сквозная проверка внешнего гостя WASI. Управляет процессами только init.
#![forbid(unsafe_code)]

use super::{
    Checks, Kind, Mount, Reference, SEAL_ALL, close, dup, file, new_handle, process_code, rights,
    spawn_with_args, stdio::Peer, write,
};
use aid_abi::args::{Builder, SpawnBlock};
use aid_supervisor::runtime::{pool, wait_dead_bounded};
use aid_sys::wasm::{ENTROPY, source};

const LIMIT: u64 = 4 << 20;
const QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0];
const ACCESS: u32 = file::CREATE | file::LOOKUP | file::READ | file::WRITE | file::META_READ;

struct App {
    process: u64,
    thread: u64,
    io: Peer,
}

impl App {
    fn start(
        log: u64,
        clock: u64,
        pkg: u64,
        mode: &str,
        work: Option<(&Reference, &[u8; ENTROPY])>,
    ) -> Option<Self> {
        let mut args = Builder::new();
        if !args.push(mode) {
            return None;
        }
        let mut io = Peer::open(if work.is_some() { "streams" } else { "" })?;
        // Пул — позиция 0. У клиентов ФС позиции 1–3 заняты журналом,
        // часами и каталогом. Код всегда передаётся последним.
        let block = SpawnBlock::with_roles(args.as_bytes(), io.roles(4))?;
        let code = source(pkg, work.map(|(_, bytes)| bytes))?;
        let mut handles = [0u32; 7];
        handles[0] = new_handle(dup(log, rights::WRITE | rights::TRANSFER)) as u32;
        handles[1] = new_handle(dup(clock, rights::READ | rights::TRANSFER)) as u32;
        let n = match work {
            Some((dir, _)) => {
                handles[2] = new_handle(dup(dir.handle(), rights::WRITE | rights::TRANSFER)) as u32;
                3
            }
            None => 2,
        };
        let end = n + io.gifts().len();
        handles[n..end].copy_from_slice(io.gifts());
        handles[end] = code as u32;
        if !handles[..=end].contains(&0)
            && let [0, process, thread, _] = spawn_with_args(
                pkg,
                "wasm",
                &handles[..=end],
                0,
                0,
                LIMIT,
                &QUOTA,
                block.addr(),
                SEAL_ALL,
            )
        {
            io.moved();
            return Some(Self {
                process,
                thread,
                io,
            });
        }
        for &h in &handles[..n] {
            if h != 0 {
                close(h.into());
            }
        }
        close(code);
        None
    }

    fn finish(self, clock: u64) -> Option<i64> {
        let result = if wait_dead_bounded(clock, &[self.thread], 20_000_000_000) {
            process_code(clock, self.process, self.thread)
        } else {
            aid_sys::syscall(aid_abi::sys::PROCESS_TERMINATE, [self.process, 137, 0, 0]);
            process_code(clock, self.process, self.thread);
            None
        };
        close(self.thread);
        close(self.process);
        result
    }
}

fn data(dir: &Reference, tag: u8) -> bool {
    let Ok(mut f) = dir
        .resolve("data", file::READ | file::META_READ)
        .and_then(|r| r.open())
    else {
        return false;
    };
    let mut buf = [0; 512];
    f.info().is_ok_and(|info| info.size == 8192)
        && (0..16).all(|i| {
            f.read_at(i * 512, &mut buf) == Ok(buf.len())
                && buf
                    .iter()
                    .enumerate()
                    .all(|(at, &b)| b == tag + (at % 7) as u8)
        })
}

fn writers(log: u64, clock: u64, pkg: u64, root: &Reference, random: &[[u8; ENTROPY]; 2]) -> bool {
    let Ok(mut parent) = root.open() else {
        return false;
    };
    let Ok(a) = parent.create("left", Kind::Directory, ACCESS) else {
        return false;
    };
    let Ok(b) = parent.create("right", Kind::Directory, ACCESS) else {
        return false;
    };
    drop(parent);
    let Some(mut left) = App::start(log, clock, pkg, "writer-a", Some((&a, &random[0]))) else {
        return false;
    };
    let Some(mut right) = App::start(log, clock, pkg, "writer-b", Some((&b, &random[1]))) else {
        left.io.go();
        left.finish(clock);
        return false;
    };
    let ready = left.io.ready(clock) && right.io.ready(clock);
    let sent = left.io.go() & right.io.go();
    let first = left.finish(clock);
    let second = right.finish(clock);
    ready && sent && first == Some(0) && second == Some(0) && data(&a, b'A') && data(&b, b'K')
}

pub(crate) fn check(t: &mut Checks, log: u64, clock: u64, pkg: u64, random: &[[u8; ENTROPY]; 2]) {
    let before = crate::pool_used(pool());
    let Some(mount) = Mount::start(log, clock, pkg, b"ram1", &[]) else {
        t.check("WASI: том RAM-ФС запущен", false);
        return;
    };
    let files = mount
        .root(clock)
        .is_some_and(|root| writers(log, clock, pkg, &root, random));
    t.check(
        "WASI: два клиента, разные каталоги, 2 × 8192 байт и проверка прав",
        files,
    );
    let stopped = mount.stop(clock) == Some(0);
    t.check("WASI: файловый сервис завершён", stopped);
    let mut limits = true;
    for (mode, code) in [("memory", 0), ("cpu", 124), ("trap", 125), ("exit", 37)] {
        let got = App::start(log, clock, pkg, mode, None).and_then(|a| a.finish(clock));
        t.check(mode, got == Some(code));
        limits &= got == Some(code);
    }
    let returned = crate::pool_used(pool()) == before;
    t.check("WASI: память всех приложений возвращена", returned);
    if files && stopped && limits && returned {
        write(
            log,
            "@wasi files=2 bytes=16384 random=64 limited=1 trapped=1 returned=1",
        );
    }
}
