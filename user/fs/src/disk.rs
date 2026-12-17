// SPDX-License-Identifier: Apache-2.0
//! Чтение раздела через канал block. Драйверу передаётся окно сервиса,
//! права устройства и адреса DMA файловой системе не выдаются.

use aid_abi::{
    Error,
    blk::{self, Reply, Request},
    file::Status,
    sys, vm,
};
use aid_storage::{
    fat::{Disk, SECTOR},
    fs::Result,
};
use aid_sys::{
    call1,
    message::{Message, send},
    ok, syscall,
};

use super::platform::{Memory, Window, bind, close, handle};

pub struct Reader {
    end: u64,
    port: u64,
    window: Window,
    count: u64,
    next: u32,
}

impl Reader {
    pub fn new(end: u64, mem: Memory) -> Result<Self> {
        let port = handle(call1(sys::PORT_CREATE, 0))?;
        bind(port, end, 1)?;
        let mut disk = Self {
            end,
            port,
            window: mem.window(crate::server::LEASES)?,
            count: 0,
            next: 0,
        };
        let r = disk.call(
            Request {
                op: blk::INFO,
                ..Request::default()
            },
            &[],
        )?;
        if r.a == 0 || (r.b >> 32) & blk::F_RO == 0 {
            return Err(Status::Denied);
        }
        disk.count = r.a;
        let h = disk.window.grant()?;
        disk.call(
            Request {
                op: blk::ATTACH,
                offset: vm::ALIGN,
                ..Request::default()
            },
            &[h as u32],
        )?;
        Ok(disk)
    }

    fn call(&mut self, mut q: Request, caps: &[u32]) -> Result<Reply> {
        self.next = self.next.wrapping_add(1);
        q.tag = self.next;
        if send(self.end, &q.to_bytes(), caps).is_err() {
            for &h in caps {
                close(u64::from(h));
            }
            return Err(Status::Io);
        }
        let mut m = Message::new();
        // Один ответ, возможен также старый пакет порта после чтения
        // без ожидания. При зависании нижнего слоя завершаем операцию.
        for _ in 0..4 {
            match m.read(self.end, false) {
                Ok(()) => {
                    let r = Reply::from_bytes(m.data()).ok_or(Status::Corrupt)?;
                    if !m.caps().is_empty() || r.tag != q.tag || r.status != 0 {
                        return Err(Status::Io);
                    }
                    return Ok(r);
                }
                Err(Error::WouldBlock)
                    if ok(syscall(sys::PORT_WAIT, [self.port, 3_000_000_000, 0, 0])) => {}
                _ => return Err(Status::Io),
            }
        }
        Err(Status::Io)
    }
}

impl Disk for Reader {
    fn sectors(&self) -> u64 {
        self.count
    }

    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR]) -> Result<()> {
        if sector >= self.count {
            return Err(Status::Range);
        }
        self.call(
            Request {
                op: blk::READ,
                sector,
                count: 1,
                ..Request::default()
            },
            &[],
        )?;
        self.window.load(0, out)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        close(self.end);
        close(self.port);
    }
}
