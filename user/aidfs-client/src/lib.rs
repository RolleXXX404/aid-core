// SPDX-License-Identifier: Apache-2.0
//! Клиент каталогов и файлов. Ссылка не удерживает удалённый файл, открытый
//! объект удерживает. Методы канала требуют &mut self, один запрос за раз.

#![no_std]
#![forbid(unsafe_code)]

use aid_abi::{
    Error, channel,
    file::{self, Command, Kind, Response, Status},
    sys,
};
use aid_sys::{
    call1, ipc,
    message::{Message, send},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Transport(Error),
    Service(Status),
    BadReply,
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Transport(e)
    }
}
impl From<Status> for Failure {
    fn from(s: Status) -> Self {
        Self::Service(s)
    }
}
pub type Result<T> = core::result::Result<T, Failure>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub kind: Kind,
    pub size: u64,
}

struct Cap(u64);

impl Drop for Cap {
    fn drop(&mut self) {
        call1(sys::HANDLE_CLOSE, self.0);
    }
}

pub struct Reference(Cap);
pub struct Open(Cap);
pub struct Window(Cap);

/// Удерживает открытую аренду, пока пейджер обслуживает отображение.
pub struct ReadView<'a> {
    _lease: &'a Open,
    cap: Cap,
    pub bytes: u64,
}

impl ReadView<'_> {
    pub fn handle(&self) -> u64 {
        self.cap.0
    }
}

impl Reference {
    /// Принимает владение дескриптором ссылки.
    pub fn from_handle(h: u64) -> Self {
        Self(Cap(h))
    }

    pub fn handle(&self) -> u64 {
        self.0.0
    }

    fn call(&self, label: u32, rights: u32) -> Result<(Info, Option<Cap>)> {
        let w = [u64::from(rights), 0, 0, 0, 0, 0, 0];
        let r = ipc(
            sys::IPC_CALL,
            self.handle(),
            label,
            u8::from(label == file::RESTRICT),
            w,
        );
        if r.status != 0 {
            return Err(Error::from_status(r.status)
                .unwrap_or(Error::Internal)
                .into());
        }
        let mut cap = None;
        for i in 0..r.caps() {
            cap = Some(Cap(r.w[usize::from(r.words() + i)]));
        }
        if r.label() != file::RESPONSE || r.words() != 3 || r.caps() > 1 {
            return Err(Failure::BadReply);
        }
        Status::decode(r.w[0])?;
        if cap.is_some() != (label != file::INFO) {
            return Err(Failure::BadReply);
        }
        let kind = Kind::from_code(r.w[1]).ok_or(Failure::BadReply)?;
        Ok((Info { kind, size: r.w[2] }, cap))
    }

    pub fn info(&self) -> Result<Info> {
        Ok(self.call(file::INFO, 0)?.0)
    }

    pub fn restrict(&self, rights: u32) -> Result<Self> {
        Ok(Self(
            self.call(file::RESTRICT, rights)?
                .1
                .ok_or(Failure::BadReply)?,
        ))
    }

    pub fn open(&self) -> Result<Open> {
        Ok(Open(self.call(file::OPEN, 0)?.1.ok_or(Failure::BadReply)?))
    }

    /// Обход относительно выданной ссылки, без абсолютных путей и .. .
    pub fn resolve(&self, path: &str, rights: u32) -> Result<Self> {
        let mut parts = path.split('/').peekable();
        let mut child = None;
        let mut dir = self;
        for _ in 0..64 {
            let name = parts.next().ok_or(Status::Invalid)?;
            file::name(name.as_bytes())?;
            let mask = if parts.peek().is_some() {
                rights | file::LOOKUP
            } else {
                rights
            };
            let next = dir.open()?.lookup(name, mask)?;
            if parts.peek().is_none() {
                return Ok(next);
            }
            dir = child.insert(next);
        }
        Err(Status::Limit.into())
    }
}

impl Window {
    /// Объект памяти окна. Копия права позволяет отобразить окно, без MANAGE.
    pub fn handle(&self) -> u64 {
        self.0.0
    }
}

impl Open {
    pub fn handle(&self) -> u64 {
        self.0.0
    }

    fn request<T>(
        &mut self,
        cmd: Command<'_>,
        cap: bool,
        f: impl FnOnce(Response<'_>, Option<Cap>) -> Result<T>,
    ) -> Result<T> {
        let mut b = [0; channel::DATA_MAX];
        let n = cmd.encode(&mut b)?;
        send(self.handle(), &b[..n], &[])?;
        let mut m = Message::new();
        m.read(self.handle(), true)?;
        if m.caps().len() > 1 {
            return Err(Failure::BadReply);
        }
        let h = m.take_one().map(Cap);
        let reply = Response::parse(m.data())?;
        if h.is_some() != cap {
            return Err(Failure::BadReply);
        }
        f(reply, h)
    }

    fn cap(&mut self, cmd: Command<'_>) -> Result<Cap> {
        self.request(cmd, true, |_, h| h.ok_or(Failure::BadReply))
    }

    fn simple(&mut self, cmd: Command<'_>) -> Result<u64> {
        self.request(cmd, false, |r, _| {
            if !r.data.is_empty() {
                return Err(Failure::BadReply);
            }
            Ok(r.a)
        })
    }

    pub fn lookup(&mut self, name: &str, rights: u32) -> Result<Reference> {
        Ok(Reference(self.cap(Command::Lookup(name, rights))?))
    }

    pub fn create(&mut self, name: &str, kind: Kind, rights: u32) -> Result<Reference> {
        Ok(Reference(self.cap(Command::Create(name, kind, rights))?))
    }

    pub fn remove(&mut self, name: &str) -> Result<()> {
        self.simple(Command::Remove(name)).map(|_| ())
    }

    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        self.simple(Command::Rename(old, new)).map(|_| ())
    }

    pub fn enumerate<'a>(
        &mut self,
        cursor: u64,
        buf: &'a mut [u8],
    ) -> Result<Option<(u64, Kind, &'a str)>> {
        self.request(Command::Next(cursor), false, |r, _| {
            if r.a == 0 && r.data.is_empty() {
                return Ok(None);
            }
            if r.a <= cursor {
                return Err(Failure::BadReply);
            }
            let kind = r.kind.ok_or(Failure::BadReply)?;
            let name = buf.get_mut(..r.data.len()).ok_or(Status::Range)?;
            name.copy_from_slice(r.data);
            Ok(Some((r.a, kind, file::name(name)?)))
        })
    }

    pub fn info(&mut self) -> Result<Info> {
        self.request(Command::Stat, false, |r, _| {
            Ok(Info {
                kind: r.kind.ok_or(Failure::BadReply)?,
                size: r.a,
            })
        })
    }

    pub fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        self.request(Command::Read(offset, dst.len()), false, |r, _| {
            let n = r.data.len();
            if n > dst.len() || r.a != n as u64 {
                return Err(Failure::BadReply);
            }
            dst[..n].copy_from_slice(r.data);
            Ok(n)
        })
    }

    pub fn write_at(&mut self, offset: u64, src: &[u8]) -> Result<()> {
        self.simple(Command::Write(offset, src)).map(|_| ())
    }

    pub fn append(&mut self, src: &[u8]) -> Result<u64> {
        self.simple(Command::Append(src))
    }
    pub fn resize(&mut self, n: u64) -> Result<()> {
        self.simple(Command::Resize(n)).map(|_| ())
    }
    pub fn sync(&mut self) -> Result<()> {
        self.simple(Command::Sync).map(|_| ())
    }
    pub fn window(&mut self) -> Result<Window> {
        Ok(Window(self.cap(Command::Window)?))
    }

    /// Одна область по выровненному смещению на открытый объект. Права
    /// только на чтение. Отобразить file::WINDOW байт, за концом — нули.
    /// bytes показывает длину при выдаче. После записи через другую
    /// аренду данные обновляются. Чтение при параллельной записи требует
    /// согласования между клиентами, как при обычном чтении по частям.
    pub fn view(&mut self, at: u64) -> Result<ReadView<'_>> {
        let (cap, bytes) = self.request(Command::View(at), true, |r, h| {
            if !r.data.is_empty() || r.a == 0 || r.a > file::WINDOW as u64 {
                return Err(Failure::BadReply);
            }
            Ok((h.ok_or(Failure::BadReply)?, r.a))
        })?;
        Ok(ReadView {
            _lease: self,
            cap,
            bytes,
        })
    }
    pub fn read_window(&mut self, at: u64, pos: usize, n: usize) -> Result<usize> {
        let got = self.simple(Command::ReadWindow(at, pos, n))?;
        if got > n as u64 {
            return Err(Failure::BadReply);
        }
        Ok(got as usize)
    }
    pub fn write_window(&mut self, at: u64, pos: usize, n: usize) -> Result<()> {
        self.simple(Command::WriteWindow(at, pos, n)).map(|_| ())
    }
}
