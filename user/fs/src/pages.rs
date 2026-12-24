// SPDX-License-Identifier: Apache-2.0
//! Окно чтения с поставкой кадров по запросу (ADR 068, 118).
//! Не отдаём ядру DMA-окно драйвера. Донор принадлежит только сервису.

#![forbid(unsafe_code)]

use crate::platform::{Memory, close, handle};
use aid_abi::{
    Error,
    file::{self, Status},
    pager::Request,
    rights, sys,
};
use aid_storage::fs::{Result, Volume};
use aid_sys::{call1, ok, syscall, syscall8};

pub struct Mapping {
    object: u64,
    base: u64,
}

impl Mapping {
    pub fn new(mem: Memory, port: u64, key: u64, base: u64) -> Result<Self> {
        let object = handle(syscall(
            sys::MEMOBJ_PAGED,
            [mem.pool, file::WINDOW as u64, port, key],
        ))?;
        Ok(Self { object, base })
    }

    pub fn grant(&self, base: u64) -> Result<u64> {
        if base != self.base {
            return Err(Status::Busy);
        }
        let mask = rights::READ | rights::MAP | rights::INSPECT | rights::TRANSFER;
        handle(syscall(
            sys::HANDLE_DUP,
            [self.object, u64::from(mask), 0, 0],
        ))
    }

    /// Сброс до записи. Сервис обрабатывает запросы последовательно
    /// и поставит новые страницы лишь по окончании этой команды.
    /// Если том откажет, клиент повторно прочтёт прежнее содержимое.
    pub fn invalidate(&self, start: u64, end: u64) -> Result<()> {
        if start >= end || end <= self.base || start >= self.base + file::WINDOW as u64 {
            return Ok(());
        }
        let r = syscall(sys::MEMOBJ_EVICT, [self.object, 0, file::WINDOW as u64, 0]);
        if ok(r) {
            Ok(())
        } else if r[0] as i64 == Error::Busy.status() {
            Err(Status::Busy)
        } else {
            Err(Status::Io)
        }
    }

    fn supply(
        &self,
        req: Request,
        volume: &mut impl Volume,
        node: u64,
        scratch: &mut [u8],
        mem: Memory,
    ) -> Result<()> {
        if req.dirty || req.write || req.offset + req.len > file::WINDOW as u64 {
            return Err(Status::Invalid);
        }
        let at = self.base.checked_add(req.offset).ok_or(Status::Range)?;
        // Конец файла мог сдвинуться после выдачи окна. Никогда не
        // поставляем прежние байты отрезанного хвоста.
        let n = volume.info(node)?.size.saturating_sub(at).min(req.len) as usize;
        let dst = scratch.get_mut(..req.len as usize).ok_or(Status::Range)?;
        dst[n..].fill(0);
        if n != 0 && volume.read(node, at, &mut dst[..n])? != n {
            return Err(Status::Io);
        }
        let donor = mem.window(crate::server::LEASES + 1)?;
        donor.store(0, dst)?;
        let r = syscall8(
            sys::MEMOBJ_SUPPLY,
            [
                self.object,
                req.offset,
                donor.object(),
                0,
                req.len,
                u64::from(req.ticket),
                0,
                0,
            ],
        );
        if !ok(r) {
            return Err(Status::Io);
        }
        Ok(())
    }

    /// Один диапазон на пакет. При непустой очереди ядро ставит следующий
    /// пакет после завершения запроса, оставляя место остальным клиентам.
    pub fn serve(
        &self,
        volume: &mut impl Volume,
        node: u64,
        scratch: &mut [u8],
        mem: Memory,
    ) -> Result<()> {
        let [status, a, b, _] = call1(sys::MEMOBJ_REQUEST, self.object);
        // Пакет прежней аренды мог быть в порту при смене клиента.
        if status as i64 == Error::WouldBlock.status() {
            return Ok(());
        }
        if status != 0 {
            return Err(Status::Io);
        }
        let req = Request::decode([a, b]).ok_or(Status::Invalid)?;
        if self.supply(req, volume, node, scratch, mem).is_err()
            && !ok(syscall(
                sys::MEMOBJ_FAIL,
                [self.object, req.offset, req.len, u64::from(req.ticket)],
            ))
        {
            return Err(Status::Io);
        }
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        call1(sys::MEMOBJ_DETACH, self.object);
        close(self.object);
    }
}
