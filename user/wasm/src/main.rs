// SPDX-License-Identifier: Apache-2.0
//! Интерпретатор исполняется на AArch64 в EL0. Получает запечатанный
//! источник кода и только те сервисы, которые выдал родитель.
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;
mod arena;

use aid_abi::{StartInfo, args, file, obj, rights, role, sys};
use aid_sys::{
    call1, exit,
    io::{Input, Io},
    start_info, wasm, write,
};
use aid_wasm::{Errno, Host, Rights};
use aidfs_client::{Failure, Open, Reference};

const _: () = assert!(wasm::MAX_CODE == aid_wasm::MAX_CODE);
const _: () = assert!(file::INLINE >= 4000);
const TIMEOUT: u64 = 10_000_000_000;

struct Services<'a> {
    io: Option<&'a mut Io>,
    input: [u8; aid_abi::term::LINE_MAX + 1],
    pending: core::ops::Range<usize>,
    directory: Option<Reference>,
    log: u64,
    clock: u64,
    entropy: [u8; wasm::ENTROPY],
    left: usize,
}

fn errno(f: Failure) -> Errno {
    use file::Status;
    match f {
        Failure::Service(Status::Denied) => Errno::Denied,
        Failure::Service(Status::Missing) => Errno::Missing,
        Failure::Service(Status::Exists) => Errno::Exist,
        Failure::Service(Status::Invalid) => Errno::Invalid,
        Failure::Service(Status::IsDirectory) => Errno::IsDir,
        Failure::Service(Status::NotDirectory) => Errno::NotDir,
        Failure::Service(Status::Limit) => Errno::Limit,
        Failure::Service(Status::Busy) => Errno::Again,
        _ => Errno::Io,
    }
}

impl Host for Services<'_> {
    type Open = Open;

    fn directory(&self) -> bool {
        self.directory.is_some()
    }

    fn open(&mut self, name: &str, r: Rights) -> Result<Open, Errno> {
        let mut dir = self
            .directory
            .as_ref()
            .ok_or(Errno::BadFd)?
            .open()
            .map_err(errno)?;
        let mut mask = file::META_READ;
        if r.write {
            mask |= file::WRITE;
        }
        if r.read {
            mask |= file::READ;
        }
        if r.truncate {
            mask |= file::RESIZE;
        }
        let reference = if r.create {
            match dir.create(name, file::Kind::File, mask) {
                Err(Failure::Service(file::Status::Exists)) if !r.exclusive => {
                    dir.lookup(name, mask)
                }
                other => other,
            }
        } else {
            dir.lookup(name, mask)
        }
        .map_err(errno)?;
        drop(dir);
        if reference.info().map_err(errno)?.kind != file::Kind::File {
            return Err(Errno::IsDir);
        }
        let mut file = reference.open().map_err(errno)?;
        if r.truncate {
            file.resize(0).map_err(errno)?;
        }
        Ok(file)
    }

    fn read(&mut self, f: &mut Open, at: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        f.read_at(at, dst).map_err(errno)
    }

    fn write(&mut self, f: &mut Open, at: u64, src: &[u8]) -> Result<(), Errno> {
        f.write_at(at, src).map_err(errno)
    }

    fn size(&mut self, f: &mut Open) -> Result<u64, Errno> {
        Ok(f.info().map_err(errno)?.size)
    }

    fn input(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if self.pending.is_empty() {
            let Some(io) = self.io.as_mut() else {
                return Ok(0);
            };
            match io.next_line(TIMEOUT) {
                Input::Line(s) => {
                    self.input[..s.len()].copy_from_slice(s.as_bytes());
                    self.input[s.len()] = b'\n';
                    self.pending = 0..s.len() + 1;
                }
                Input::Intr => return Err(Errno::Intr),
                Input::Closed | Input::Eof => return Ok(0),
                Input::Timeout => return Err(Errno::Again),
            }
        }
        let n = dst.len().min(self.pending.len());
        let at = self.pending.start;
        dst[..n].copy_from_slice(&self.input[at..at + n]);
        self.pending.start += n;
        Ok(n)
    }

    fn output(&mut self, err: bool, bytes: &[u8]) -> Result<(), Errno> {
        let ok = match &mut self.io {
            Some(io) if err => io.error(bytes),
            Some(io) => io.write(bytes),
            None => {
                let text = core::str::from_utf8(bytes).map_err(|_| Errno::Invalid)?;
                write(self.log, text)[0] == 0
            }
        };
        if ok { Ok(()) } else { Err(Errno::Pipe) }
    }

    fn monotonic_ns(&self) -> Result<u64, Errno> {
        match call1(sys::CLOCK_READ, self.clock) {
            [0, ns, ..] => Ok(ns),
            _ => Err(Errno::Denied),
        }
    }

    fn random(&mut self, dst: &mut [u8]) -> Result<(), Errno> {
        let from = self.left.checked_sub(dst.len()).ok_or(Errno::Again)?;
        dst.copy_from_slice(&self.entropy[from..self.left]);
        self.entropy[from..self.left].fill(0);
        self.left = from;
        Ok(())
    }

    fn interrupted(&mut self) -> bool {
        self.io
            .as_deref_mut()
            .is_some_and(|io| matches!(Io::poll(io), Some(Input::Intr | Input::Closed)))
    }
}

fn run(mut info: StartInfo, io: &mut Io) -> Option<u8> {
    let log = u64::from(info.find(obj::LOG)?);
    let clock = u64::from(info.find(obj::CLOCK)?);
    let source = *info.caps[..info.count].last()?;
    if source.kind != obj::CHANNEL || source.role != role::NONE {
        return None;
    }
    for cap in &info.caps[..info.count] {
        let [0, kind, mask, _] = call1(sys::HANDLE_INSPECT, u64::from(cap.handle)) else {
            return None;
        };
        let allowed = match cap.kind {
            obj::CLOCK => rights::READ,
            obj::LOG | obj::ENDPOINT => rights::WRITE,
            obj::CHANNEL if cap.handle == source.handle => rights::READ,
            obj::CHANNEL => rights::READ | rights::WRITE,
            obj::POOL => rights::WRITE | rights::INSPECT | rights::DUPLICATE | rights::MANAGE,
            _ => return None,
        };
        if kind != u64::from(cap.kind) || mask & !u64::from(allowed) != 0 {
            return None;
        }
    }
    info.count -= 1;
    let mut code = alloc::vec![0; wasm::MAX_CODE];
    let mut entropy = [0; wasm::ENTROPY];
    let end = u64::from(source.handle);
    let (len, left) = wasm::receive(end, &mut code, &mut entropy)?;
    call1(sys::HANDLE_CLOSE, end);
    let terminal = info.caps[..info.count]
        .iter()
        .any(|c| c.kind == obj::CHANNEL);
    if terminal && !io.open(&info, TIMEOUT) {
        return None;
    }
    let mut services = Services {
        io: terminal.then_some(io),
        log,
        clock,
        entropy,
        left,
        directory: info
            .find(obj::ENDPOINT)
            .map(|h| Reference::from_handle(h.into())),
        input: [0; aid_abi::term::LINE_MAX + 1],
        pending: 0..0,
    };
    let mut argv: [&[u8]; 32] = [&[]; 32];
    argv[0] = wasm::MODULE.as_bytes();
    let mut n = 1;
    for arg in args::split(info.args()) {
        *argv.get_mut(n)? = arg;
        n += 1;
    }
    let result = aid_wasm::run(&mut services, &code[..len], &argv[..n]);
    if let Some(io) = services.io {
        io.finish(1_000_000_000);
    }
    Some(result)
}

/// # Safety
/// Единственный вход основного потока. x0 — адрес `StartInfo` ядра.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    static mut IO: Io = Io::new();
    // SAFETY: StartInfo помещён ядром на стек до входа; поток один.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let ptr = &raw mut IO;
    // SAFETY: адрес IO берём ровно один раз, создание потоков и
    // повторный вход из импорта для гостя недоступны.
    let io = unsafe { &mut *ptr };
    exit(u64::from(run(info, io).unwrap_or(91)))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(111)
}
