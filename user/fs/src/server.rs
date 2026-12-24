// SPDX-License-Identifier: Apache-2.0
//! Общий цикл тома в EL0. В кольце ожидаются вызов по ссылке и событие
//! порта каналов. Один владелец таблиц, у клиентов нет прямого доступа к ним.

#![forbid(unsafe_code)]

use crate::platform::{self, Call, Events, Memory, Window, bind, close, handle};
use aid_abi::{
    Error, channel,
    file::{self, Command, Kind, Status},
    rights, sys,
};
use aid_storage::fs::{Aliases, Grant, Info, Result, Volume};
use aid_sys::{
    call1,
    message::{Message, send},
    ok, syscall,
};

const ADMIN: u64 = 0;
pub(super) const LEASES: usize = 16;
// С управляющим каналом и пейджером нужно 1 + 16 + 16 наблюдателей.
// Отдельный порт позволяет занять одновременно все 16 мест.
const _: () = assert!(LEASES < aid_abi::port::OBSERVERS);

struct Lease {
    grant: Grant,
    channel: u64,
    window: Option<Window>,
    view: Option<crate::pages::Mapping>,
}

struct Server<'a, V, const N: usize> {
    volume: &'a mut V,
    scratch: &'a mut [u8; file::WINDOW],
    memory: Memory,
    ep: u64,
    revoker: u64,
    port: u64,
    pages: u64,
    aliases: &'a mut Aliases<N>,
    leases: [Option<Lease>; LEASES],
}

#[derive(Default)]
struct Answer {
    kind: Option<Kind>,
    a: u64,
    b: u64,
    len: usize,
    cap: u64,
}

impl<V: Volume, const N: usize> Server<'_, V, N> {
    fn reference(&mut self, g: Grant) -> Result<u64> {
        let badge = self.aliases.insert(g)?;
        let mask = rights::WRITE | rights::INSPECT | rights::DUPLICATE | rights::TRANSFER;
        handle(syscall(
            sys::HANDLE_MINT,
            [self.ep, u64::from(mask), badge, self.revoker],
        ))
    }

    fn open(&mut self, grant: Grant) -> Result<u64> {
        let index = self
            .leases
            .iter()
            .position(Option::is_none)
            .ok_or(Status::Limit)?;
        self.volume.retain(grant.node)?;
        let [st, server, client, _] = call1(sys::CHANNEL_CREATE, 0);
        if st != 0 {
            self.volume.release(grant.node);
            return Err(Status::Limit);
        }
        if let Err(e) = bind(self.port, server, 1 + index as u64) {
            self.volume.release(grant.node);
            close(server);
            close(client);
            return Err(e);
        }
        self.leases[index] = Some(Lease {
            grant,
            channel: server,
            window: None,
            view: None,
        });
        Ok(client)
    }

    fn finish(&mut self, index: usize) {
        if let Some(lease) = self.leases[index].take() {
            close(lease.channel);
            self.volume.release(lease.grant.node);
        }
    }

    fn call(&mut self, c: &Call) -> Result<(Info, u64)> {
        let mut grant = self.aliases.find(c.badge)?;
        if c.meta.caps != 0 {
            return Err(Status::Invalid);
        }
        match (c.meta.label, c.meta.words) {
            (file::INFO, 0) => grant.require(file::META_READ)?,
            (file::RESTRICT, 1) => {
                let mask = u32::try_from(c.words[0]).map_err(|_| Status::Invalid)?;
                grant = grant.restrict(mask)?;
            }
            (file::OPEN, 0) => {}
            _ => return Err(Status::Invalid),
        }
        let mut info = self.volume.info(grant.node)?;
        if grant.rights & file::META_READ == 0 {
            info.size = 0;
        }
        let h = match c.meta.label {
            file::RESTRICT => self.reference(grant)?,
            file::OPEN => self.open(grant)?,
            _ => 0,
        };
        Ok((info, h))
    }

    /// Все ссылки на один узел видят одно содержимое. Сравнение по
    /// номеру объекта сохраняется при переименовании и смене бэджа.
    fn invalidate(&self, node: u64, at: u64, len: u64) -> Result<()> {
        let end = at.checked_add(len).ok_or(Status::Range)?;
        for lease in self.leases.iter().flatten() {
            if lease.grant.node == node
                && let Some(view) = &lease.view
            {
                view.invalidate(at, end)?;
            }
        }
        Ok(())
    }

    fn command(&mut self, index: usize, cmd: Command<'_>, out: &mut [u8]) -> Result<Answer> {
        use Command::*;
        let g = self.leases[index].as_ref().ok_or(Status::Closed)?.grant;
        let mut r = Answer::default();
        match cmd {
            Lookup(name, mask) => {
                g.require(file::LOOKUP | mask)?;
                let node = self.volume.lookup(g.node, name)?;
                r.cap = self.reference(Grant { node, rights: mask })?;
            }
            Create(name, kind, mask) => {
                g.require(file::CREATE | mask)?;
                let node = self.volume.create(g.node, name, kind)?;
                match self.reference(Grant { node, rights: mask }) {
                    Ok(h) => r.cap = h,
                    Err(e) => {
                        self.aliases.forget(node);
                        self.volume.remove(g.node, name)?;
                        return Err(e);
                    }
                }
            }
            Remove(name) => {
                g.require(file::REMOVE)?;
                let removed = self.volume.remove(g.node, name)?;
                self.aliases.forget(removed);
            }
            Rename(old, new) => {
                g.require(file::RENAME)?;
                self.volume.rename(g.node, old, new)?;
            }
            Next(cursor) => {
                g.require(file::ENUMERATE)?;
                if let Some(e) = self.volume.enumerate(g.node, cursor, out)? {
                    r.kind = Some(e.kind);
                    r.a = e.cursor;
                    r.len = e.len;
                }
            }
            Stat => {
                g.require(file::META_READ)?;
                let info = self.volume.info(g.node)?;
                r.kind = Some(info.kind);
                r.a = info.size;
            }
            Read(at, n) => {
                g.require(file::READ)?;
                r.len = self
                    .volume
                    .read(g.node, at, out.get_mut(..n).ok_or(Status::Range)?)?;
                r.a = r.len as u64;
            }
            Write(at, b) => {
                g.require(file::WRITE)?;
                self.invalidate(g.node, at, b.len() as u64)?;
                self.volume.write(g.node, at, b)?;
            }
            Append(b) => {
                g.require(file::APPEND)?;
                r.a = self.volume.info(g.node)?.size;
                self.invalidate(g.node, r.a, b.len() as u64)?;
                self.volume.write(g.node, r.a, b)?;
            }
            Resize(n) => {
                g.require(file::RESIZE)?;
                let old = self.volume.info(g.node)?.size;
                self.invalidate(g.node, old.min(n), old.abs_diff(n))?;
                self.volume.resize(g.node, n)?;
            }
            Window => {
                if g.rights & (file::READ | file::WRITE) == 0 {
                    return Err(Status::Denied);
                }
                if self.volume.info(g.node)?.kind != Kind::File {
                    return Err(Status::IsDirectory);
                }
                let lease = self.leases[index].as_mut().ok_or(Status::Closed)?;
                if lease.window.is_none() {
                    lease.window = Some(self.memory.window(index)?);
                }
                r.cap = lease.window.as_ref().ok_or(Status::Limit)?.grant()?;
                r.a = file::WINDOW as u64;
            }
            ReadWindow(at, pos, len) | WriteWindow(at, pos, len) => {
                let slot = self.leases[index].as_ref().ok_or(Status::Closed)?;
                let window = slot.window.as_ref().ok_or(Status::Invalid)?;
                if matches!(cmd, WriteWindow(..)) {
                    g.require(file::WRITE)?;
                    self.invalidate(g.node, at, len as u64)?;
                }
                let b = self.scratch.get_mut(..len).ok_or(Status::Range)?;
                if matches!(cmd, ReadWindow(..)) {
                    g.require(file::READ)?;
                    let n = self.volume.read(g.node, at, b)?;
                    window.store(pos, &b[..n])?;
                    r.a = n as u64;
                } else {
                    window.load(pos, b)?;
                    self.volume.write(g.node, at, b)?;
                }
            }
            Sync => {
                g.require(file::WRITE)?;
                self.volume.sync(g.node)?;
            }
            View(at) => {
                g.require(file::READ | file::META_READ)?;
                let port = self.pages;
                let info = self.volume.info(g.node)?;
                if info.kind != Kind::File {
                    return Err(Status::IsDirectory);
                }
                if at >= info.size {
                    return Err(Status::Range);
                }
                let lease = self.leases[index].as_mut().ok_or(Status::Closed)?;
                if lease.view.is_none() {
                    lease.view = Some(crate::pages::Mapping::new(
                        self.memory,
                        port,
                        index as u64,
                        at,
                    )?);
                }
                let mapping = lease.view.as_ref().ok_or(Status::Limit)?;
                r.cap = mapping.grant(at)?;
                r.a = info.size.saturating_sub(at).min(file::WINDOW as u64);
            }
        }
        Ok(r)
    }

    fn service(&mut self, index: usize, m: &mut Message) {
        let Some(lease) = self.leases.get(index).and_then(Option::as_ref) else {
            return;
        };
        let end = lease.channel;
        let mut b = [0; channel::DATA_MAX];
        // Не дольше одного оборота очереди. Новая запись даёт новый пакет.
        for _ in 0..channel::QUEUE {
            match m.read(end, false) {
                Ok(()) => {}
                Err(Error::WouldBlock) => break,
                Err(_) => {
                    self.finish(index);
                    break;
                }
            }
            let answer = if m.caps().is_empty() {
                Command::parse(m.data())
                    .and_then(|cmd| self.command(index, cmd, &mut b[file::HEADER..]))
            } else {
                Err(Status::Invalid)
            };
            m.clear();
            let sent = match answer {
                Err(e) => send(end, &file::failure(e), &[]),
                Ok(r) => {
                    file::success(&mut b, r.kind, r.a, r.b);
                    let caps = [r.cap as u32];
                    let result = send(
                        end,
                        &b[..file::HEADER + r.len],
                        &caps[..usize::from(r.cap != 0)],
                    );
                    if result.is_err() {
                        close(r.cap);
                    }
                    result
                }
            };
            if sent.is_err() {
                self.finish(index);
                break;
            }
        }
    }

    fn listen(&mut self, admin: u64, root_rights: u32) -> Result<()> {
        let mut events = Events::new(self.memory)?;
        bind(self.port, admin, ADMIN)?;
        events.receive(self.ep)?;
        events.listen(self.port)?;
        events.pages(self.pages)?;
        let root = self.reference(Grant {
            node: file::ROOT,
            rights: root_rights,
        })?;
        send(admin, b"ready", &[root as u32]).map_err(|_| Status::Closed)?;
        let mut m = Message::new();
        let mut gift = 0;
        loop {
            let c = events.next()?;
            match c.user_data {
                platform::CALL => {
                    let req = events.request(&c)?;
                    let first = usize::from(req.meta.words);
                    for &h in &req.words[first..first + usize::from(req.meta.caps)] {
                        close(h);
                    }
                    if req.token == 0 {
                        events.receive(self.ep)?;
                        continue;
                    }
                    let (result, h) = match self.call(&req) {
                        Ok((info, cap)) => ([0, info.kind as u64, info.size], cap),
                        Err(e) => ([e as u64, 0, 0], 0),
                    };
                    gift = h;
                    events.answer(req.token, result, gift)?;
                }
                platform::REPLY => {
                    // При уходе клиента или переполнении его CSpace право
                    // осталось у сервиса (ADR 036). Закрыть только в этом случае.
                    if gift != 0 && ok(call1(sys::HANDLE_INSPECT, gift)) {
                        close(gift);
                    }
                    gift = 0;
                    events.receive(self.ep)?;
                }
                platform::PAGE if c.status == 0 => {
                    let index = c.values[0] as usize;
                    if let Some(lease) = self.leases.get(index).and_then(Option::as_ref)
                        && let Some(view) = lease.view.as_ref()
                    {
                        view.serve(self.volume, lease.grant.node, self.scratch, self.memory)?;
                    }
                    events.pages(self.pages)?;
                }
                platform::WAIT if c.status == 0 => {
                    if c.values[0] == ADMIN {
                        match m.read(admin, false) {
                            Err(Error::PeerClosed) => return Ok(()),
                            Err(Error::WouldBlock) => {}
                            Ok(()) if m.data() == b"stop" && m.caps().is_empty() => return Ok(()),
                            Ok(()) if m.data() == b"revoke" && m.caps().is_empty() => {
                                // Сначала убрать старые бэджи, включая запросы,
                                // уже принятые кольцом, затем закрыть аренды.
                                self.aliases.clear();
                                if !ok(call1(sys::REVOKE, self.revoker)) {
                                    return Err(Status::Io);
                                }
                                for i in 0..LEASES {
                                    self.finish(i);
                                }
                                let root = self.reference(Grant {
                                    node: file::ROOT,
                                    rights: root_rights,
                                })?;
                                send(admin, b"ready", &[root as u32])
                                    .map_err(|_| Status::Closed)?;
                            }
                            _ => return Err(Status::Invalid),
                        }
                    } else {
                        self.service((c.values[0] - 1) as usize, &mut m);
                    }
                    m.clear();
                    events.listen(self.port)?;
                }
                _ => return Err(Status::Io),
            }
        }
    }
}

pub fn run<V: Volume, const N: usize>(
    volume: &mut V,
    aliases: &mut Aliases<N>,
    scratch: &mut [u8; file::WINDOW],
    memory: Memory,
    admin: u64,
    root_rights: u32,
) -> Result<()> {
    let mut server = Server {
        volume,
        scratch,
        memory,
        ep: handle(call1(sys::ENDPOINT_CREATE, 0))?,
        revoker: handle(call1(sys::REVOKER_CREATE, 0))?,
        port: handle(call1(sys::PORT_CREATE, 0))?,
        pages: handle(call1(sys::PORT_CREATE, 0))?,
        aliases,
        leases: [const { None }; LEASES],
    };
    let result = server.listen(admin, root_rights);
    call1(sys::REVOKE, server.revoker);
    for i in 0..LEASES {
        server.finish(i);
    }
    result
}
