// SPDX-License-Identifier: Apache-2.0
//! WASI Preview 1, wasm32 little-endian. Смещения проверяются в памяти
//! текущего Store. До первого эффекта проверены все iovec и место ответа.
#![forbid(unsafe_code)]

use core::ops::Range;
use wasmi::{Caller, Error, Linker};

use super::{EXHAUSTED, Host, INTERRUPTED, State};

const NS: &str = "wasi_snapshot_preview1";
const DIR: i32 = 3;
const FIRST: i32 = DIR + 1;
const MAX_IOV: usize = 16;
const READ: u64 = 1 << 1;
const SEEK: u64 = 1 << 2;
const TELL: u64 = 1 << 5;
const WRITE: u64 = 1 << 6;
const FILESTAT: u64 = 1 << 21;
const FILE_RIGHTS: u64 = READ | SEEK | TELL | WRITE | FILESTAT;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(i32)]
pub enum Errno {
    Again = 6,
    BadFd = 8,
    Exist = 20,
    Fault = 21,
    Intr = 27,
    Invalid = 28,
    Io = 29,
    IsDir = 31,
    Limit = 33,
    Missing = 44,
    NotDir = 54,
    Unsupported = 58,
    Overflow = 61,
    Pipe = 64,
    Denied = 76,
}

type Result<T = ()> = core::result::Result<T, Errno>;

#[derive(Clone, Copy, Debug)]
pub struct Rights {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub exclusive: bool,
    pub truncate: bool,
}

pub(super) struct File<F> {
    inner: F,
    cursor: u64,
    rights: u64,
}

fn range(len: usize, ptr: i32, n: usize) -> Result<Range<usize>> {
    let start = ptr as u32 as usize;
    let end = start
        .checked_add(n)
        .filter(|&end| end <= len)
        .ok_or(Errno::Fault)?;
    Ok(start..end)
}

fn word(mem: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([mem[at], mem[at + 1], mem[at + 2], mem[at + 3]])
}

fn put(mem: &mut [u8], at: i32, value: &[u8]) -> Result {
    let slot = range(mem.len(), at, value.len())?;
    mem[slot].copy_from_slice(value);
    Ok(())
}

fn pair(mem: &mut [u8], a: i32, b: i32, x: u32, y: u32) -> Result {
    range(mem.len(), b, 4)?;
    put(mem, a, &x.to_le_bytes())?;
    put(mem, b, &y.to_le_bytes())
}

fn leaf(bytes: &[u8]) -> Result<&str> {
    let name = core::str::from_utf8(bytes).map_err(|_| Errno::Invalid)?;
    if matches!(name, "" | "." | "..") || name.len() > 255 || name.contains(['/', '\\', '\0']) {
        return Err(Errno::Denied);
    }
    Ok(name)
}

impl<H: Host> State<'_, H> {
    fn index(&self, fd: i32) -> Result<usize> {
        let i = fd.checked_sub(FIRST).ok_or(Errno::BadFd)? as usize;
        self.files
            .get(i)
            .and_then(Option::as_ref)
            .map(|_| i)
            .ok_or(Errno::BadFd)
    }

    fn preopen(&self, fd: i32) -> Result {
        if fd == DIR && self.host.directory() && self.closed & (1 << DIR) == 0 {
            Ok(())
        } else {
            Err(Errno::BadFd)
        }
    }

    fn budget(&mut self, bytes: usize) -> Result {
        self.remaining_io = self.remaining_io.checked_sub(bytes).ok_or(Errno::Limit)?;
        Ok(())
    }

    fn check_fd(&self, fd: i32, need: u64) -> Result {
        let mask = match fd {
            0..=2 if self.closed & (1 << fd) != 0 => return Err(Errno::BadFd),
            0 => READ,
            1 | 2 => WRITE,
            DIR => return self.preopen(fd).and(Err(Errno::IsDir)),
            _ => {
                self.files[self.index(fd)?]
                    .as_ref()
                    .ok_or(Errno::BadFd)?
                    .rights
            }
        };
        if mask & need == need {
            Ok(())
        } else {
            Err(Errno::Denied)
        }
    }

    fn close(&mut self, fd: i32) -> Result {
        match fd {
            DIR => self.preopen(fd)?,
            0..=2 => self.check_fd(fd, 0)?,
            _ => {
                let i = self.index(fd)?;
                self.files[i] = None;
                return Ok(());
            }
        }
        self.closed |= 1 << fd;
        Ok(())
    }

    fn args_get(&self, mem: &mut [u8], argv: i32, buf: i32) -> Result {
        let pointers = range(mem.len(), argv, 4 * self.args.len())?;
        let bytes = range(mem.len(), buf, self.args.iter().map(|a| a.len() + 1).sum())?;
        let mut cursor = bytes.start;
        for (i, arg) in self.args.iter().enumerate() {
            let slot = pointers.start + 4 * i;
            mem[slot..slot + 4].copy_from_slice(&(cursor as u32).to_le_bytes());
            mem[cursor..cursor + arg.len()].copy_from_slice(arg);
            cursor += arg.len();
            mem[cursor] = 0;
            cursor += 1;
        }
        Ok(())
    }

    fn transfer(
        &mut self,
        mem: &mut [u8],
        fd: i32,
        vec: i32,
        count: i32,
        out: i32,
        write: bool,
    ) -> Result {
        self.check_fd(fd, if write { WRITE } else { READ })?;
        let count = count as u32 as usize;
        if count > MAX_IOV {
            return Err(Errno::Invalid);
        }
        let table = range(mem.len(), vec, 8 * count)?;
        range(mem.len(), out, 4)?;
        let mut segments = [(0, 0); MAX_IOV];
        let mut total = 0usize;
        for (i, segment) in segments[..count].iter_mut().enumerate() {
            let p = table.start + 8 * i;
            let n = word(mem, p + 4) as u32 as usize;
            let r = range(mem.len(), word(mem, p), n)?;
            total = total.checked_add(n).ok_or(Errno::Overflow)?;
            *segment = (r.start, r.end);
        }
        self.budget(total)?;
        let mut transferred = 0u32;
        for &(start, end) in &segments[..count] {
            // Протокол AID передаёт до 4072 байт inline. Разрешаем
            // короткое чтение или запись на границе сообщения.
            let n = (end - start).min(4000);
            if n == 0 {
                continue;
            }
            let bytes = &mut mem[start..start + n];
            let result = match fd {
                0 => self.host.input(bytes),
                1 | 2 => self.host.output(fd == 2, bytes).map(|_| n),
                _ => {
                    let i = self.index(fd)?;
                    let f = self.files[i].as_mut().ok_or(Errno::BadFd)?;
                    f.cursor.checked_add(n as u64).ok_or(Errno::Overflow)?;
                    let r = if write {
                        self.host.write(&mut f.inner, f.cursor, bytes).map(|_| n)
                    } else {
                        self.host.read(&mut f.inner, f.cursor, bytes)
                    };
                    if let Ok(got) = r {
                        if got > n {
                            return Err(Errno::Io);
                        }
                        f.cursor += got as u64;
                    }
                    r
                }
            };
            match result {
                Ok(got) if got <= n => {
                    transferred += got as u32;
                    if got < end - start || fd == 0 {
                        break;
                    }
                }
                Ok(_) => return Err(Errno::Io),
                Err(_) if transferred != 0 => break,
                Err(e) => return Err(e),
            }
        }
        put(mem, out, &transferred.to_le_bytes())
    }

    fn seek(&mut self, mem: &mut [u8], fd: i32, delta: i64, whence: i32, result: i32) -> Result {
        range(mem.len(), result, 8)?;
        self.check_fd(
            fd,
            if delta == 0 && whence == 1 {
                TELL
            } else {
                SEEK
            },
        )?;
        let i = self.index(fd)?;
        let f = self.files[i].as_mut().ok_or(Errno::BadFd)?;
        let base = match whence {
            0 => 0,
            1 => f.cursor,
            2 => self.host.size(&mut f.inner)?,
            _ => return Err(Errno::Invalid),
        };
        f.cursor = base.checked_add_signed(delta).ok_or(Errno::Invalid)?;
        put(mem, result, &f.cursor.to_le_bytes())
    }

    fn stat(&mut self, mem: &mut [u8], fd: i32, at: i32) -> Result {
        let mut stat = [0u8; 24];
        let (kind, base, inheriting) = match fd {
            0..=2 => {
                self.check_fd(fd, 0)?;
                (2, if fd == 0 { READ } else { WRITE }, 0)
            }
            DIR => {
                self.preopen(fd)?;
                (3, (1 << 10) | (1 << 13), FILE_RIGHTS)
            }
            _ => (
                4,
                self.files[self.index(fd)?]
                    .as_ref()
                    .ok_or(Errno::BadFd)?
                    .rights,
                0,
            ),
        };
        stat[0] = kind;
        stat[8..16].copy_from_slice(&base.to_le_bytes());
        stat[16..].copy_from_slice(&inheriting.to_le_bytes());
        put(mem, at, &stat)
    }

    fn open(
        &mut self,
        mem: &mut [u8],
        path: Range<usize>,
        flags: i32,
        mask: u64,
        result: i32,
    ) -> Result {
        range(mem.len(), result, 4)?;
        let name = leaf(&mem[path])?;
        let rights = Rights {
            read: mask & READ != 0,
            write: mask & WRITE != 0,
            create: flags & 1 != 0,
            exclusive: flags & 4 != 0,
            truncate: flags & 8 != 0,
        };
        if flags & !13 != 0 || (rights.exclusive && !rights.create) {
            return Err(Errno::Invalid);
        }
        if mask & !FILE_RIGHTS != 0 || (rights.truncate || rights.create) && !rights.write {
            return Err(Errno::Denied);
        }
        let i = self
            .files
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Limit)?;
        let inner = self.host.open(name, rights)?;
        self.files[i] = Some(File {
            inner,
            cursor: 0,
            rights: mask,
        });
        put(mem, result, &(FIRST + i as i32).to_le_bytes())
    }
}

type Context<'a, 'b, H> = Caller<'a, State<'b, H>>;

fn invoke<H: Host>(
    mut c: Context<'_, '_, H>,
    f: impl FnOnce(&mut State<'_, H>, &mut [u8]) -> Result,
) -> core::result::Result<i32, Error> {
    let Some(memory) = c.get_export("memory").and_then(|e| e.into_memory()) else {
        return Ok(Errno::Fault as i32);
    };
    let (mem, state) = memory.data_and_store_mut(&mut c);
    state.calls = state
        .calls
        .checked_sub(1)
        .ok_or_else(|| Error::i32_exit(EXHAUSTED.into()))?;
    if state.calls.is_multiple_of(16) && state.host.interrupted() {
        return Err(Error::i32_exit(INTERRUPTED.into()));
    }
    match f(state, mem) {
        Ok(()) => Ok(0),
        Err(Errno::Intr) => Err(Error::i32_exit(INTERRUPTED.into())),
        Err(e) => Ok(e as i32),
    }
}

pub(super) fn link<H: Host>(l: &mut Linker<State<'_, H>>) -> core::result::Result<(), Error> {
    l.func_wrap(
        NS,
        "proc_exit",
        |status: i32| -> core::result::Result<(), Error> { Err(Error::i32_exit(status)) },
    )?;
    l.func_wrap(NS, "args_sizes_get", |c: Context<H>, a: i32, b: i32| {
        invoke(c, |s, m| {
            pair(
                m,
                a,
                b,
                s.args.len() as u32,
                s.args.iter().map(|a| a.len() as u32 + 1).sum(),
            )
        })
    })?;
    l.func_wrap(NS, "args_get", |c: Context<H>, a: i32, b: i32| {
        invoke(c, |s, m| s.args_get(m, a, b))
    })?;
    l.func_wrap(NS, "environ_sizes_get", |c: Context<H>, a: i32, b: i32| {
        invoke(c, |_, m| pair(m, a, b, 0, 0))
    })?;
    l.func_wrap(NS, "environ_get", |c: Context<H>, _: i32, _: i32| {
        invoke(c, |_, _| Ok(()))
    })?;
    l.func_wrap(
        NS,
        "clock_time_get",
        |c: Context<H>, id: i32, _: i64, dst: i32| {
            invoke(c, |s, m| {
                if id != 1 {
                    return Err(Errno::Unsupported);
                }
                put(m, dst, &s.host.monotonic_ns()?.to_le_bytes())
            })
        },
    )?;
    l.func_wrap(NS, "random_get", |c: Context<H>, dst: i32, n: i32| {
        invoke(c, |s, m| {
            let r = range(m.len(), dst, n as u32 as usize)?;
            s.budget(r.len())?;
            s.host.random(&mut m[r])
        })
    })?;
    l.func_wrap(NS, "fd_prestat_get", |c: Context<H>, fd: i32, dst: i32| {
        invoke(c, |s, m| {
            s.preopen(fd)?;
            put(m, dst, &[0, 0, 0, 0, 1, 0, 0, 0])
        })
    })?;
    l.func_wrap(
        NS,
        "fd_prestat_dir_name",
        |c: Context<H>, fd: i32, dst: i32, n: i32| {
            invoke(c, |s, m| {
                s.preopen(fd)?;
                if n < 1 {
                    return Err(Errno::Invalid);
                }
                put(m, dst, b".")
            })
        },
    )?;
    l.func_wrap(
        NS,
        "path_open",
        |c: Context<H>,
         fd: i32,
         lookup: i32,
         p: i32,
         len: i32,
         flags: i32,
         rights: i64,
         inherit: i64,
         fdflags: i32,
         dst: i32| {
            invoke(c, |s, m| {
                s.preopen(fd)?;
                if lookup & !1 != 0 || inherit != 0 || fdflags != 0 {
                    return Err(Errno::Unsupported);
                }
                let path = range(m.len(), p, len as u32 as usize)?;
                s.open(m, path, flags, rights as u64, dst)
            })
        },
    )?;
    for (name, write) in [("fd_write", true), ("fd_read", false)] {
        l.func_wrap(
            NS,
            name,
            move |c: Context<H>, fd: i32, p: i32, count: i32, dst: i32| {
                invoke(c, |s, m| s.transfer(m, fd, p, count, dst, write))
            },
        )?;
    }
    l.func_wrap(
        NS,
        "fd_seek",
        |c: Context<H>, fd: i32, delta: i64, whence: i32, dst: i32| {
            invoke(c, |s, m| s.seek(m, fd, delta, whence, dst))
        },
    )?;
    l.func_wrap(NS, "fd_tell", |c: Context<H>, fd: i32, dst: i32| {
        invoke(c, |s, m| s.seek(m, fd, 0, 1, dst))
    })?;
    l.func_wrap(NS, "fd_close", |c: Context<H>, fd: i32| {
        invoke(c, |s, _| s.close(fd))
    })?;
    l.func_wrap(NS, "fd_fdstat_get", |c: Context<H>, fd: i32, dst: i32| {
        invoke(c, |s, m| s.stat(m, fd, dst))
    })?;
    l.func_wrap(NS, "fd_filestat_get", |c: Context<H>, fd: i32, dst: i32| {
        invoke(c, |s, m| {
            s.check_fd(fd, FILESTAT)?;
            let i = s.index(fd)?;
            let file = s.files[i].as_mut().ok_or(Errno::BadFd)?;
            let mut info = [0; 64];
            info[16] = 4;
            info[24] = 1;
            info[32..40].copy_from_slice(&s.host.size(&mut file.inner)?.to_le_bytes());
            put(m, dst, &info)
        })
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn name_and_pointer_boundaries() {
        assert_eq!(range(64, 64, 0), Ok(64..64));
        assert_eq!(range(64, 64, 1), Err(Errno::Fault));
        assert_eq!(range(64, -1, 0), Err(Errno::Fault));
        assert_eq!(range(64, 1, usize::MAX), Err(Errno::Fault));
        for name in ["", ".", "..", "/file", "../file", "a/b", "a\\b", "a\0b"] {
            assert_eq!(leaf(name.as_bytes()), Err(Errno::Denied));
        }
        assert_eq!(leaf("данные".as_bytes()), Ok("данные"));
        let mut output = [0; 8];
        assert_eq!(pair(&mut output, 0, 5, 1, 2), Err(Errno::Fault));
        assert_eq!(output, [0; 8]);
    }

    #[test]
    fn mutation_never_yields_an_unchecked_name_or_slice() {
        let seeds = [
            vec![0, 0, 0, 0, 4, 0, 0, 0],
            vec![255; 8],
            b"../path\0".to_vec(),
            "снимок".as_bytes().to_vec(),
        ];
        aid_mutfuzz::run("wasi-memory", &seeds, 5000, aid_mutfuzz::as_is, |b| {
            if let Ok(name) = leaf(b) {
                assert!((1..=255).contains(&name.len()));
                assert!(!name.contains(['\\', '/', '\0']) && !matches!(name, "." | ".."));
            }
            if b.len() >= 8 {
                let p = word(b, 0);
                let n = word(b, 4) as u32 as usize;
                if let Ok(r) = range(b.len(), p, n) {
                    assert_eq!(r.start, p as u32 as usize);
                    assert_eq!(b[r].len(), n);
                }
            }
        });
    }
}
