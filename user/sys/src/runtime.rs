// SPDX-License-Identifier: Apache-2.0
//! Родительский конец начальной настройки aid-std. Вызывать finish
//! только после успешного PROCESS_SPAWN с запечатанным приёмником.
#![forbid(unsafe_code)]
use crate::{call1, message, new_handle, syscall};
use aid_abi::{rights, runtime, seal, sys};

pub struct Setup(u64);

impl Drop for Setup {
    fn drop(&mut self) {
        call1(sys::HANDLE_CLOSE, self.0);
    }
}

impl Setup {
    /// Второй результат принадлежит вызывающему вместе с прочими
    /// передаваемыми дескрипторами. При отказе запуска его нужно закрыть.
    pub fn prepare() -> Option<(Self, u64)> {
        let [0, end, peer, _] = call1(sys::CHANNEL_CREATE, 0) else {
            return None;
        };
        let setup = Self(end);
        let mask = runtime::RECEIVE | rights::TRANSFER;
        let h = new_handle(syscall(sys::HANDLE_DUP, [peer, u64::from(mask), 0, 0]));
        call1(sys::HANDLE_CLOSE, peer);
        (h != 0).then_some((setup, h))
    }

    /// Отказ закрывает отправителя. Ожидающий ребёнок получит PEER_CLOSED
    /// и завершится до вызова main.
    pub fn finish(self, process: u64, online: u64, limit: u32) -> bool {
        let parallelism = online.min(u64::from(limit)) as u32;
        if parallelism == 0 {
            return false;
        }
        let mask = runtime::PROCESS | rights::TRANSFER;
        let [0, own, _, _] = syscall(sys::HANDLE_DUP, [process, u64::from(mask), 0, 0]) else {
            return false;
        };
        let [0, h, _, _] = syscall(sys::HANDLE_GIVE, [process, own, seal::GIVE, 0]) else {
            call1(sys::HANDLE_CLOSE, own);
            return false;
        };
        let info = runtime::Start {
            owner: h as u32,
            parallelism,
        };
        message::send(self.0, &info.encode(), &[]).is_ok()
    }
}
