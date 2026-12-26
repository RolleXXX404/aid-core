// SPDX-License-Identifier: Apache-2.0
//! Чтение и запись раздела через канал block. Драйверу передаётся окно сервиса,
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

pub struct Partition {
    log: u64,
    writable: bool,
    // С момента передачи запроса до достоверного ответа только
    // нижний слой может пользоваться общим окном.
    in_flight: bool,
    cache: core::ops::Range<u64>,
    end: u64,
    port: u64,
    window: Window,
    count: u64,
    next: u32,
}

impl Partition {
    pub fn new(log: u64, end: u64, mem: Memory, writable: bool) -> Result<Self> {
        let setup = || {
            let window = mem.window(crate::server::LEASES)?;
            let port = handle(call1(sys::PORT_CREATE, 0))?;
            if let Err(e) = bind(port, end, 1) {
                close(port);
                return Err(e);
            }
            Ok((port, window))
        };
        let (port, window) = setup().inspect_err(|_| close(end))?;
        let mut disk = Self {
            log,
            end,
            port,
            window,
            in_flight: false,
            count: 0,
            next: 0,
            writable,
            cache: 0..0,
        };
        let r = disk.call(
            Request {
                op: blk::INFO,
                ..Request::default()
            },
            &[],
        )?;
        let flags = r.b >> 32;
        // Не принимаем в службе чтения канал с лишним правом записи.
        // Для изменений нужен также подтверждаемый барьер носителя.
        if r.a == 0
            || (flags & blk::F_RO != 0) == writable
            || (writable && flags & blk::F_FLUSH == 0)
        {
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
        if self.in_flight || send(self.end, &q.to_bytes(), caps).is_err() {
            for &h in caps {
                close(u64::from(h));
            }
            return Err(Status::Io);
        }
        self.in_flight = true;
        let mut m = Message::new();
        // Один ответ, возможен также старый пакет порта после чтения
        // без ожидания. При зависании нижнего слоя завершаем операцию.
        for _ in 0..4 {
            match m.read(self.end, false) {
                Ok(()) => {
                    let r = Reply::from_bytes(m.data()).ok_or(Status::Corrupt)?;
                    if !m.caps().is_empty() || r.tag != q.tag {
                        return Err(Status::Corrupt);
                    }
                    // При таймауте или чужом ответе повторное использование
                    // окна опасно даже для отката. При обычном ответе с
                    // ошибкой запрос уже завершён и откат возможен.
                    self.in_flight = false;
                    return if r.status == 0 {
                        Ok(r)
                    } else {
                        Err(Status::Io)
                    };
                }
                Err(Error::WouldBlock) => {
                    let r = syscall(sys::PORT_WAIT, [self.port, 3_000_000_000, 0, 0]);
                    if !ok(r) {
                        // Запрос всё ещё владеет окном. Не повторять
                        // запись и не использовать окно для отката.
                        aid_sys::write_parts(self.log, &[
                            "@partition-wait op=", aid_sys::decimal(u64::from(q.op), &mut [0; 20]),
                            " tag=", aid_sys::decimal(u64::from(q.tag), &mut [0; 20]),
                            " error=", aid_sys::decimal((r[0] as i64).unsigned_abs(), &mut [0; 20]),
                        ]);
                        return Err(Status::Io);
                    }
                }
                _ => return Err(Status::Io),
            }
        }
        Err(Status::Io)
    }
}

impl Disk for Partition {
    fn sectors(&self) -> u64 {
        self.count
    }

    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR]) -> Result<()> {
        if self.in_flight {
            return Err(Status::Io);
        }
        if sector >= self.count {
            return Err(Status::Range);
        }
        if !self.cache.contains(&sector) {
            self.cache = 0..0;
            let max = blk::MAX_BYTES.min(vm::ALIGN) / blk::SECTOR;
            let count = (self.count - sector).min(max);
            self.call(
                Request {
                    op: blk::READ,
                    sector,
                    count: count as u32,
                    ..Request::default()
                },
                &[],
            )?;
            self.cache = sector..sector + count;
        }
        self.window
            .load((sector - self.cache.start) as usize * SECTOR, out)
    }

    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR]) -> Result<()> {
        if !self.writable {
            return Err(Status::Denied);
        }
        if self.in_flight {
            return Err(Status::Io);
        }
        if sector >= self.count {
            return Err(Status::Range);
        }
        self.cache = 0..0;
        self.window.store(0, data)?;
        self.call(
            Request {
                op: blk::WRITE,
                sector,
                count: 1,
                ..Request::default()
            },
            &[],
        )
        .map(|_| ())
    }

    fn flush(&mut self) -> Result<()> {
        if !self.writable {
            return Err(Status::Denied);
        }
        self.call(
            Request {
                op: blk::FLUSH,
                ..Request::default()
            },
            &[],
        )
        .map(|_| ())
    }
}

impl Drop for Partition {
    fn drop(&mut self) {
        close(self.end);
        close(self.port);
    }
}
