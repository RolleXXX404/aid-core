// SPDX-License-Identifier: Apache-2.0
//! Первая версия протокола каталогов и файлов (ADR 067). Ссылка — бэдж
//! на точке входа, открытый объект — канал. Числа little-endian.
//! Один запрос в полёте на канал. Статусы ФС независимы от ошибок IPC.

pub const INFO: u32 = 1;
pub const RESTRICT: u32 = 2;
pub const OPEN: u32 = 3;
pub const RESPONSE: u32 = 4;
pub const ROOT: u64 = 1;

pub const LOOKUP: u32 = 1;
pub const ENUMERATE: u32 = 1 << 1;
pub const CREATE: u32 = 1 << 2;
pub const REMOVE: u32 = 1 << 3;
pub const RENAME: u32 = 1 << 4;
pub const READ: u32 = 1 << 5;
pub const WRITE: u32 = 1 << 6;
pub const RESIZE: u32 = 1 << 7;
pub const APPEND: u32 = 1 << 8;
pub const META_READ: u32 = 1 << 9;
pub const ALL: u32 = (1 << 10) - 1;
pub const READ_ONLY: u32 = LOOKUP | ENUMERATE | READ | META_READ;

pub const HEADER: usize = 24;
pub const INLINE: usize = crate::channel::DATA_MAX - HEADER;
pub const WINDOW: usize = crate::vm::ALIGN as usize;
pub const NAME: usize = 255;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    File = 1,
    Directory = 2,
}

impl Kind {
    pub fn from_code(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::File),
            2 => Some(Self::Directory),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Status {
    Invalid = 1,
    Denied,
    Missing,
    Exists,
    Limit,
    Range,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    Closed,
    Io,
    Corrupt,
    Busy,
    Unsupported,
}

impl Status {
    pub fn decode(n: u64) -> Result<(), Self> {
        use Status::*;
        Err(match n {
            0 => return Ok(()),
            1 => Invalid,
            2 => Denied,
            3 => Missing,
            4 => Exists,
            5 => Limit,
            6 => Range,
            7 => NotDirectory,
            8 => IsDirectory,
            9 => NotEmpty,
            10 => Closed,
            11 => Io,
            12 => Corrupt,
            13 => Busy,
            14 => Unsupported,
            _ => Invalid,
        })
    }
}

/// Ровно одна компонента пути. Обходить родителя с выданной ссылкой нельзя.
pub fn name(b: &[u8]) -> Result<&str, Status> {
    if b.is_empty()
        || b.len() > NAME
        || b == b"."
        || b == b".."
        || b.contains(&0)
        || b.contains(&b'/')
    {
        return Err(Status::Invalid);
    }
    core::str::from_utf8(b).map_err(|_| Status::Invalid)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Command<'a> {
    Lookup(&'a str, u32),
    Create(&'a str, Kind, u32),
    Remove(&'a str),
    Rename(&'a str, &'a str),
    Next(u64),
    Stat,
    Read(u64, usize),
    Write(u64, &'a [u8]),
    Append(&'a [u8]),
    Resize(u64),
    Window,
    ReadWindow(u64, usize, usize),
    WriteWindow(u64, usize, usize),
    Sync,
    /// Окно только для чтения. После изменения файла затронутые
    /// страницы при следующем доступе запрашиваются заново.
    View(u64),
}

fn number(bytes: &[u8], start: usize) -> u64 {
    let mut v = [0; 8];
    v.copy_from_slice(&bytes[start..start + 8]);
    u64::from_le_bytes(v)
}

fn header(b: &mut [u8], op: u32, arg: u32, a: u64, x: u64) {
    b[..4].copy_from_slice(&op.to_le_bytes());
    b[4..8].copy_from_slice(&arg.to_le_bytes());
    b[8..16].copy_from_slice(&a.to_le_bytes());
    b[16..24].copy_from_slice(&x.to_le_bytes());
}

impl<'a> Command<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self, Status> {
        use Command::*;
        if !(HEADER..=crate::channel::DATA_MAX).contains(&b.len()) {
            return Err(Status::Invalid);
        }
        let first = number(b, 0);
        let (op, arg) = (first as u32, (first >> 32) as u32);
        let (a, x) = (number(b, 8), number(b, 16));
        let data = &b[HEADER..];
        let n = arg as usize;
        let empty = data.is_empty();
        let rights = arg & !ALL == 0;
        Ok(match (op, a, x) {
            (1, 0, 0) if rights => Lookup(name(data)?, arg),
            (2, 0, 0) if rights => Create(name(data)?, Kind::File, arg),
            (3, 0, 0) if rights => Create(name(data)?, Kind::Directory, arg),
            (4, 0, 0) if arg == 0 => Remove(name(data)?),
            (5, 0, 0) if arg == 0 => {
                let i = data.iter().position(|&b| b == 0).ok_or(Status::Invalid)?;
                Rename(name(&data[..i])?, name(&data[i + 1..])?)
            }
            (6, cursor, 0) if empty && arg == 0 => Next(cursor),
            (7, 0, 0) if empty && arg == 0 => Stat,
            (8, at, 0) if empty && n <= INLINE => Read(at, n),
            (9, at, 0) if n == data.len() => Write(at, data),
            (10, 0, 0) if n == data.len() => Append(data),
            (11, size, 0) if empty && arg == 0 => Resize(size),
            (12, 0, 0) if empty && arg == 0 => Window,
            (13 | 14, at, pos) if empty => {
                let pos = usize::try_from(pos).map_err(|_| Status::Range)?;
                if pos > WINDOW || n > WINDOW - pos {
                    return Err(Status::Range);
                }
                if op == 13 {
                    ReadWindow(at, pos, n)
                } else {
                    WriteWindow(at, pos, n)
                }
            }
            (15, 0, 0) if empty && arg == 0 => Sync,
            (16, at, 0)
                if empty
                    && arg == 0
                    && at.is_multiple_of(WINDOW as u64)
                    && at.checked_add(WINDOW as u64).is_some() =>
            {
                View(at)
            }
            _ => return Err(Status::Invalid),
        })
    }

    /// Проверка представления на обеих сторонах одна и та же.
    pub fn encode(self, b: &mut [u8]) -> Result<usize, Status> {
        use Command::*;
        let mut data: &[u8] = &[];
        let mut next = None;
        let n32 = |v| u32::try_from(v).map_err(|_| Status::Range);
        let (op, arg, a, x) = match self {
            Lookup(s, m) => {
                data = s.as_bytes();
                (1, m, 0, 0)
            }
            Create(s, k, m) => {
                data = s.as_bytes();
                (if k == Kind::Directory { 3 } else { 2 }, m, 0, 0)
            }
            Remove(s) => {
                data = s.as_bytes();
                (4, 0, 0, 0)
            }
            Rename(s, t) => {
                data = s.as_bytes();
                next = Some(t.as_bytes());
                (5, 0, 0, 0)
            }
            Next(cursor) => (6, 0, cursor, 0),
            Stat => (7, 0, 0, 0),
            Read(at, n) => (8, n32(n)?, at, 0),
            Write(at, s) => {
                data = s;
                (9, n32(s.len())?, at, 0)
            }
            Append(s) => {
                data = s;
                (10, n32(s.len())?, 0, 0)
            }
            Resize(size) => (11, 0, size, 0),
            Window => (12, 0, 0, 0),
            ReadWindow(at, p, n) => (13, n32(n)?, at, p as u64),
            WriteWindow(at, p, n) => (14, n32(n)?, at, p as u64),
            Sync => (15, 0, 0, 0),
            View(at) => (16, 0, at, 0),
        };
        let mut end = HEADER + data.len();
        b.get_mut(HEADER..end)
            .ok_or(Status::Range)?
            .copy_from_slice(data);
        if let Some(t) = next {
            *b.get_mut(end).ok_or(Status::Range)? = 0;
            end += 1;
            b.get_mut(end..end + t.len())
                .ok_or(Status::Range)?
                .copy_from_slice(t);
            end += t.len();
        }
        header(b, op, arg, a, x);
        Command::parse(&b[..end])?;
        Ok(end)
    }
}

/// Статус, тип объекта (0, если неприменим), два аргумента, затем данные.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Response<'a> {
    pub kind: Option<Kind>,
    pub a: u64,
    pub b: u64,
    pub data: &'a [u8],
}

impl<'a> Response<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self, Status> {
        if !(HEADER..=crate::channel::DATA_MAX).contains(&b.len()) {
            return Err(Status::Invalid);
        }
        let first = number(b, 0);
        Status::decode(first & 0xffff_ffff)?;
        let kind = match first >> 32 {
            0 => None,
            code => Some(Kind::from_code(code).ok_or(Status::Invalid)?),
        };
        Ok(Self {
            kind,
            a: number(b, 8),
            b: number(b, 16),
            data: &b[HEADER..],
        })
    }
}

/// Данные к этому моменту уже записаны сервисом после заголовка.
pub fn success(buf: &mut [u8; crate::channel::DATA_MAX], kind: Option<Kind>, a: u64, b: u64) {
    header(buf, 0, kind.map_or(0, |k| k as u32), a, b);
}

pub fn failure(status: Status) -> [u8; HEADER] {
    let mut b = [0; HEADER];
    header(&mut b, status as u32, 0, 0, 0);
    b
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{vec, vec::Vec};

    fn samples() -> Vec<Vec<u8>> {
        use Command::*;
        let mut b = [0; crate::channel::DATA_MAX];
        let mut seeds = Vec::new();
        for cmd in [
            Lookup("пример", ALL),
            Create("a", Kind::File, WRITE),
            Create("文", Kind::Directory, READ_ONLY),
            Rename("a", "b"),
            Remove("c"),
            Next(5),
            Stat,
            Read(7, INLINE),
            Write(9, b"\0ab"),
            Append(b"xyz"),
            Resize(u64::MAX),
            Window,
            ReadWindow(0, 1, WINDOW - 1),
            WriteWindow(7, 0, WINDOW),
            Sync,
            View(WINDOW as u64),
        ] {
            let n = cmd.encode(&mut b).unwrap();
            assert_eq!(Command::parse(&b[..n]), Ok(cmd));
            seeds.push(b[..n].to_vec());
        }
        seeds
    }

    #[test]
    fn only_a_single_path_component() {
        let _ = samples();
        for bad in ["", ".", "..", "a/b", "/aa", "a\0b"] {
            assert!(name(bad.as_bytes()).is_err());
        }
        assert!(name(&[0xff]).is_err());
        assert!(name(&[b'a'; NAME]).is_ok());
        assert!(name(&[b'a'; NAME + 1]).is_err());
        let mut b = [0; crate::channel::DATA_MAX];
        for cmd in [
            Command::Rename("a", ".."),
            Command::ReadWindow(0, usize::MAX, 1),
            Command::ReadWindow(0, WINDOW, 1),
            Command::WriteWindow(0, WINDOW - 1, 2),
            Command::Read(0, INLINE + 1),
            Command::View(7),
            Command::View(u64::MAX - WINDOW as u64 + 1),
            Command::Lookup("x", ALL + 1),
        ] {
            assert!(cmd.encode(&mut b).is_err());
        }
        assert_eq!(Response::parse(&failure(Status::Limit)), Err(Status::Limit));
    }

    #[test]
    fn fuzz_file_messages() {
        let mut seeds = samples();
        seeds.push(failure(Status::Invalid).to_vec());
        seeds.push(vec![0; HEADER]);
        aid_mutfuzz::run("fs-messages", &seeds, 4000, aid_mutfuzz::as_is, |b| {
            let mut buf = [0; crate::channel::DATA_MAX];
            if let Ok(cmd) = Command::parse(b) {
                if let Command::ReadWindow(_, p, n) | Command::WriteWindow(_, p, n) = cmd {
                    assert!(p <= WINDOW && n <= WINDOW - p);
                }
                let n = cmd.encode(&mut buf).unwrap();
                assert_eq!(&buf[..n], b);
            }
            if let Ok(reply) = Response::parse(b) {
                success(&mut buf, reply.kind, reply.a, reply.b);
                assert_eq!(&buf[..HEADER], &b[..HEADER]);
                assert_eq!(reply.data, &b[HEADER..]);
            }
        });
    }
}
