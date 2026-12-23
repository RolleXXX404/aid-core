// SPDX-License-Identifier: Apache-2.0
//! Встроенные команды работают только со ссылкой из StartInfo.
//! У запускаемых через run процессов этого каталога нет.
#![forbid(unsafe_code)]

use aid_abi::file::{self, Kind, Status};
use aid_abi::term::LINE_MAX;
use aid_sys::{decimal, session::Session};
use aid_term::cmdline::Words;
use aidfs_client::{Failure, Open, Reference, Result};

pub(super) const NAMES: &[&str] = &["ls", "cat", "stat", "mkdir", "write", "append", "mv", "rm"];
pub(super) const HELP: &str = "RAM-ФС сеанса (до выхода): fs ls [каталог], fs cat|stat|mkdir|rm <путь>\n\
     fs write|append <путь> <текст>, fs mv <путь> <новый путь в том же каталоге>\n";

pub(super) fn explain(error: Failure) -> &'static str {
    match error {
        Failure::Service(s) => match s {
            Status::Missing => "нет такого файла или каталога",
            Status::Exists => "имя занято",
            Status::NotDirectory => "нужен каталог",
            Status::IsDirectory => "нужен файл",
            Status::NotEmpty => "каталог не пуст",
            Status::Busy => "объект занят",
            Status::Limit => "лимит ресурсов тома",
            Status::Denied => "нет права",
            Status::Unsupported => "перенос между каталогами не поддержан",
            Status::Invalid | Status::Range => "проверьте путь и аргументы (fs help)",
            Status::Io | Status::Corrupt | Status::Closed => "ошибка тома",
        },
        Failure::BadReply => "неверный ответ сервиса",
        Failure::Transport(_) => "ошибка связи с томом",
    }
}

fn output(session: &mut Session, text: &[u8]) -> Result<()> {
    session
        .write(text)
        .then_some(())
        .ok_or(aid_abi::Error::PeerClosed.into())
}

// Компоненты проверяются до первого запроса, включая новое имя в mv.
fn path(input: &str) -> Result<&str> {
    if matches!(input, "/" | ".") {
        return Ok("");
    }
    let raw = input.strip_prefix('/').unwrap_or(input);
    for (depth, part) in raw.split('/').enumerate() {
        if depth >= 64 {
            return Err(Status::Invalid.into());
        }
        file::name(part.as_bytes())?;
    }
    Ok(raw)
}

fn split(name: &str) -> Result<(&str, &str)> {
    if name.is_empty() {
        return Err(Status::Denied.into());
    }
    Ok(name.rsplit_once('/').unwrap_or(("", name)))
}

fn reference(root: &Reference, path: &str, mask: u32) -> Result<Reference> {
    if path.is_empty() {
        root.restrict(mask)
    } else {
        root.resolve(path, mask)
    }
}

fn parent<'a>(root: &Reference, path: &'a str, mask: u32) -> Result<(Open, &'a str)> {
    let (base, leaf) = split(path)?;
    Ok((reference(root, base, mask)?.open()?, leaf))
}

// tty перерисовывает набираемую команду между сообщениями. Имя
// с признаком каталога и число с единицей выводим одним сообщением.
fn line(session: &mut Session, text: &str, suffix: &str) -> Result<()> {
    let mut buf = [0; file::NAME + 8];
    let len = text.len() + suffix.len() + 1;
    let bytes = buf.get_mut(..len).ok_or(Failure::BadReply)?;
    bytes[..text.len()].copy_from_slice(text.as_bytes());
    bytes[text.len()..len - 1].copy_from_slice(suffix.as_bytes());
    bytes[len - 1] = b'\n';
    output(session, bytes)
}

fn list(session: &mut Session, root: &Reference, name: &str) -> Result<()> {
    let mut dir = reference(root, name, file::ENUMERATE)?.open()?;
    let mut buf = [0; file::NAME];
    let mut after = 0;
    while let Some((next, kind, entry)) = dir.enumerate(after, &mut buf)? {
        line(
            session,
            entry,
            if kind == Kind::Directory { "/" } else { "" },
        )?;
        after = next;
    }
    Ok(())
}

fn cat(session: &mut Session, root: &Reference, name: &str) -> Result<()> {
    const _: () = assert!(file::INLINE < aid_abi::term::WRITE_MAX);
    let r = reference(root, name, file::READ | file::META_READ)?;
    let info = r.info()?;
    if info.kind != Kind::File {
        return Err(Status::IsDirectory.into());
    }
    let mut f = r.open()?;
    let mut bytes = [0; file::INLINE + 1];
    let mut at = 0;
    while at < info.size {
        let n = f.read_at(at, &mut bytes[..file::INLINE])?;
        // Если граница канала прошла внутри UTF-8, неполный знак
        // прочитаем заново в начале следующей порции.
        let take = match core::str::from_utf8(&bytes[..n]) {
            Err(e) if e.error_len().is_none() && (n as u64) < info.size - at => e.valid_up_to(),
            _ => n,
        };
        if take == 0 || take as u64 > info.size - at {
            return Err(Failure::BadReply);
        }
        at += take as u64;
        let mut len = take;
        if at == info.size && bytes[take - 1] != b'\n' {
            bytes[take] = b'\n';
            len += 1;
        }
        output(session, &bytes[..len])?;
    }
    Ok(())
}

fn store(root: &Reference, name: &str, data: &[u8], append: bool) -> Result<()> {
    let mask = if append {
        file::APPEND
    } else {
        file::WRITE | file::RESIZE | file::META_READ
    };
    let (mut dir, leaf) = parent(root, name, file::CREATE | file::LOOKUP | mask)?;
    let target = match dir.lookup(leaf, mask) {
        Err(Failure::Service(Status::Missing)) => dir.create(leaf, Kind::File, mask)?,
        result => result?,
    };
    drop(dir);
    let mut f = target.open()?;
    if append {
        f.append(data)?;
    } else {
        // Пока не прошла запись, старый хвост остаётся на месте.
        let old = f.info()?.size;
        f.write_at(0, data)?;
        if old > data.len() as u64 {
            f.resize(data.len() as u64)?;
        }
    }
    Ok(())
}

fn text<'a>(words: &Words, buf: &'a mut [u8]) -> Result<&'a [u8]> {
    let mut len = 0;
    for i in 3..words.len() {
        if i != 3 {
            *buf.get_mut(len).ok_or(Status::Range)? = b' ';
            len += 1;
        }
        let bytes = words.get(i).0.as_bytes();
        let end = len + bytes.len();
        buf.get_mut(len..end)
            .ok_or(Status::Range)?
            .copy_from_slice(bytes);
        len = end;
    }
    Ok(&buf[..len])
}

#[inline(never)]
pub(super) fn command(session: &mut Session, root: &Reference, words: &Words) -> Result<()> {
    let n = words.len();
    if n == 1 || (n == 2 && words.get(1).0 == "help") {
        return output(session, HELP.as_bytes());
    }
    let name = if n >= 3 { path(words.get(2).0)? } else { "" };
    match (words.get(1).0, n) {
        ("ls", 2 | 3) => list(session, root, name),
        ("cat", 3) => cat(session, root, name),
        ("stat", 3) => {
            let info = reference(root, name, file::META_READ)?.info()?;
            if info.kind == Kind::Directory {
                output(session, "каталог\n".as_bytes())
            } else {
                let mut buf = [0; 20];
                line(session, decimal(info.size, &mut buf), " Б")
            }
        }
        ("mkdir", 3) => {
            let (mut dir, leaf) = parent(root, name, file::CREATE | file::META_READ)?;
            dir.create(leaf, Kind::Directory, file::META_READ).map(drop)
        }
        (verb @ ("write" | "append"), 4..) => {
            let mut buf = [0; LINE_MAX];
            store(root, name, text(words, &mut buf)?, verb == "append")
        }
        ("rm", 3) => {
            let (mut dir, leaf) = parent(root, name, file::REMOVE)?;
            dir.remove(leaf)
        }
        ("mv", 4) => {
            let (dir, old) = split(name)?;
            let (other, new) = split(path(words.get(3).0)?)?;
            if other != dir {
                return Err(Status::Unsupported.into());
            }
            reference(root, dir, file::RENAME)?.open()?.rename(old, new)
        }
        _ => Err(Status::Invalid.into()),
    }
}
