// SPDX-License-Identifier: Apache-2.0
//! Буфер сервисов EL0 для полного сообщения канала. Принятые дескрипторы
//! принадлежат буферу до переноса или явного извлечения. Отказ разбора,
//! следующий приём и неуспешная передача не оставляют их в процессе.

#![forbid(unsafe_code)]

use crate::{call1, syscall8};
use aid_abi::{Error, channel, sys};

fn status(s: u64) -> Result<(), Error> {
    if s == 0 {
        Ok(())
    } else {
        Err(Error::from_status(s as i64).unwrap_or(Error::Internal))
    }
}

pub fn send(end: u64, data: &[u8], caps: &[u32]) -> Result<(), Error> {
    let r = syscall8(
        sys::CHANNEL_WRITE,
        [
            end,
            data.as_ptr() as u64,
            data.len() as u64,
            caps.as_ptr() as u64,
            caps.len() as u64,
            0,
            0,
            0,
        ],
    );
    status(r[0])
}

pub struct Message {
    buf: [u8; channel::DATA_MAX],
    len: usize,
    handles: [u32; channel::CAPS_MAX],
    count: usize,
}

impl Default for Message {
    fn default() -> Self {
        Self::new()
    }
}

impl Message {
    pub const fn new() -> Self {
        Self {
            buf: [0; channel::DATA_MAX],
            len: 0,
            handles: [0; channel::CAPS_MAX],
            count: 0,
        }
    }

    pub fn clear(&mut self) {
        for &h in &self.handles[..self.count] {
            call1(sys::HANDLE_CLOSE, u64::from(h));
        }
        self.count = 0;
        self.len = 0;
    }

    pub fn read(&mut self, end: u64, wait: bool) -> Result<(), Error> {
        self.clear();
        let r = syscall8(
            sys::CHANNEL_READ,
            [
                end,
                self.buf.as_mut_ptr() as u64,
                self.buf.len() as u64,
                self.handles.as_mut_ptr() as u64,
                self.handles.len() as u64,
                if wait { channel::WAIT } else { 0 },
                0,
                0,
            ],
        );
        status(r[0])?;
        self.len = r[1] as usize;
        self.count = r[2] as usize;
        Ok(())
    }

    pub fn data(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn caps(&self) -> &[u32] {
        &self.handles[..self.count]
    }

    /// Принять владение единственным дескриптором.
    pub fn take_one(&mut self) -> Option<u64> {
        if self.count != 1 {
            return None;
        }
        self.count = 0;
        Some(u64::from(self.handles[0]))
    }

    /// Забрать ровно N дескрипторов после проверки заголовка и видов.
    /// При несовпадении приёмник сохраняет владение всеми правами.
    pub fn take<const N: usize>(&mut self) -> Option<[u32; N]> {
        let handles = self.caps().try_into().ok()?;
        self.count = 0;
        Some(handles)
    }

    /// Перенос всех прав с новыми данными. При ошибке права остаются здесь.
    pub fn forward(&mut self, end: u64, data: &[u8]) -> Result<(), Error> {
        send(end, data, self.caps())?;
        self.count = 0;
        Ok(())
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        self.clear();
    }
}
