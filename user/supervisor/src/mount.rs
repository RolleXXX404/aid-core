// SPDX-License-Identifier: Apache-2.0
//! Запуск тома fs с собственным пулом и каналом управления.

use crate::runtime::*;
use crate::tty::{Got, TT_WAIT_NS, tt_recv};
use aid_abi::{rights, sys};
use aid_sys::{call1, new_handle, ok, syscall};
use aidfs_client::Reference;

// Два объекта кольца, 16 окон и 16 отображений клиентов, окно block
// и временный донор страниц. Для индексируемого тома ещё один MemObj.
// Порты событий клиентов, запросов страниц и ответов раздела.
const FS_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 37, 1, 0, 16, 0, 1, 3, 0, 1, 0];

// У отдельного сеанса один клиент. Два канала позволяют открыть
// следующий объект до обработки закрытия предыдущего. Два MemObj
// на кольцо, по окну данных и окну чтения на аренду, один донор.
// У запросов страниц отдельный порт.
const SESSION_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 7, 1, 0, 2, 0, 1, 2, 0, 1, 0];

/// По команде загрузки разрешён ровно один именованный терминал.
pub fn ram_terminal() -> Option<&'static str> {
    match arg_value("aid.ramfs", &mut [0; 1024])? {
        "uart" => Some("uart"),
        "vcon" => Some("vcon"),
        "screen" => Some("screen"),
        _ => None,
    }
}

/// Владелец тома. Закрытие управляющего канала останавливает сервис.
#[must_use]
pub struct Mount {
    process: u64,
    thread: u64,
    control: u64,
}

impl Mount {
    /// Запуск тома с полным набором аренды и окон.
    pub fn start(log: u64, clock: u64, pkg: u64, mode: &[u8; 4], disk: &[u32]) -> Option<Self> {
        Self::launch(log, clock, pkg, mode, disk, CHILD_LIMIT, &FS_QUOTA)
    }
    /// Пустая RAM-ФС, живущая до выхода одной оболочки.
    pub(super) fn session(log: u64, clock: u64, pkg: u64) -> Option<Self> {
        Self::launch(log, clock, pkg, b"ram1", &[], DAEMON_LIMIT, &SESSION_QUOTA)
    }
    /// Административный канал доступен только владельцу.
    pub fn control(&self) -> u64 {
        self.control
    }
    pub(super) fn process(&self) -> u64 {
        self.process
    }

    fn launch(
        log: u64,
        clock: u64,
        pkg: u64,
        mode: &[u8; 4],
        disk: &[u32],
        limit: u64,
        quota: &[u32],
    ) -> Option<Self> {
        let [st, control, peer, _] = call1(sys::CHANNEL_CREATE, 0);
        if st != 0 {
            return None;
        }
        let lg = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
        let r = spawn_with_args(
            pkg,
            "fs",
            &[lg as u32, peer as u32],
            0,
            0,
            limit,
            quota,
            0,
            SEAL_ALL,
        );
        if !ok(r) {
            for h in [control, peer, lg] {
                close(h);
            }
            return None;
        }
        let own = new_handle(dup(
            r[1],
            rights::MANAGE | rights::INSPECT | rights::TRANSFER,
        ));
        let given = syscall(sys::HANDLE_GIVE, [r[1], own, aid_abi::seal::GIVE, 0]);
        let mut cfg = [0; 8];
        cfg[..4].copy_from_slice(mode);
        cfg[4..].copy_from_slice(&(given[1] as u32).to_le_bytes());
        if !ok(given) || !ok(ch_write(control, &cfg, disk)) {
            if !ok(given) {
                close(own);
            }
            close(control);
            process_code(clock, r[1], r[2]);
            close(r[1]);
            close(r[2]);
            return None;
        }
        Some(Self {
            process: r[1],
            thread: r[2],
            control,
        })
    }

    /// Получить корневую ссылку после запуска или полного отзыва.
    pub fn root(&self, clock: u64) -> Option<Reference> {
        let mut b = [0; 16];
        let mut cap = [0];
        let r = tt_recv(clock, self.control, &mut b, &mut cap, TT_WAIT_NS);
        if matches!(r, Got::Msg(5)) && &b[..5] == b"ready" && cap[0] != 0 {
            return Some(Reference::from_handle(cap[0].into()));
        }
        if cap[0] != 0 {
            close(cap[0].into());
        }
        None
    }

    /// При зависании RAM-ФС не оставляем потерянный процесс и пул.
    /// У этого профиля нет DMA и записи на физический носитель.
    pub(super) fn stop_session(self, clock: u64) -> Option<i64> {
        close(self.control);
        if !wait_dead_bounded(clock, &[self.thread], 1_000_000_000) {
            syscall(
                sys::PROCESS_TERMINATE,
                [self.process, aid_abi::exit::HANGUP as u64, 0, 0],
            );
        }
        self.reap(clock)
    }

    /// Завершить том и дождаться освобождения его объектов.
    pub fn stop(self, clock: u64) -> Option<i64> {
        close(self.control);
        self.reap(clock)
    }

    fn reap(self, clock: u64) -> Option<i64> {
        let code = process_code(clock, self.process, self.thread);
        close(self.process);
        close(self.thread);
        code
    }
}
