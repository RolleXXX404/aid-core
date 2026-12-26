// SPDX-License-Identifier: Apache-2.0
//! Поэтапное снятие регионов и передача права на освобождение дерева TTBR0.
#![forbid(unsafe_code)]

use super::{MAX_REGIONS, OP_ABANDONED, OP_IDLE, OP_UNMAP, abi, pager, process, regions, work};

/// Право разобрать дерево TTBR0 после снятия всех регионов. Кадры
/// объектов уже недоступны через дерево, освобождаются их владельцами.
pub struct Unmapped(process::Quiescent);

impl Unmapped {
    pub fn pid(&self) -> u32 {
        self.0.pid()
    }
}

/// Состояние снятия регионов одного процесса. Между шагами нет ссылок
/// на таблицы, только право разбора и позиция в подтаблице процесса.
pub struct Reclaim {
    owner: process::Quiescent,
    pending: u32,
    current: Option<work::Job>,
    long: bool,
}

impl Reclaim {
    pub fn begin(owner: process::Quiescent) -> Self {
        const _: () = assert!(MAX_REGIONS <= u32::BITS as usize);
        // Поколение создателя уже сменилось, в том числе если копию порта
        // по-прежнему держит другой процесс.
        pager::disconnect_orphans();
        let pid = owner.pid();
        let mut pending = 0u32;
        let mut bytes = 0u64;
        let mut rs = regions(pid).expect("регион процесса").lock();
        for (i, r) in rs.iter_mut().enumerate().filter(|(_, r)| r.used) {
            assert!(
                matches!(r.op, OP_IDLE | OP_ABANDONED),
                "процесс {pid}: операция над регионом при разборе"
            );
            r.op = OP_UNMAP;
            bytes = bytes.saturating_add(r.len);
            pending |= 1 << i;
        }
        Self {
            owner,
            pending,
            current: None,
            long: bytes > abi::ALIGN,
        }
    }

    pub fn pid(&self) -> u32 {
        self.owner.pid()
    }

    pub fn is_long(&self) -> bool {
        self.long
    }

    /// Один шаг с обязательным сбросом TLB до возврата таблиц.
    /// Возврат true означает готовность разобрать дерево TTBR0.
    pub fn advance(&mut self) -> bool {
        if self.pending == 0 {
            return true;
        }
        if self.current.is_none() {
            let pid = self.pid();
            let slot = self.pending.trailing_zeros() as usize;
            let version = regions(pid).expect("регион процесса").lock()[slot].version;
            self.current = Some(work::Job::teardown(pid, slot, version));
        }
        if self
            .current
            .as_mut()
            .expect("задание разбора")
            .teardown_step()
        {
            self.current = None;
            self.pending &= self.pending - 1;
        }
        self.pending == 0
    }

    /// Для короткого разбора и процесса без своей ссылки шаги идут
    /// подряд. Для отложенного разбора к этому моменту все они пройдены.
    pub fn finish(mut self) -> Unmapped {
        while !self.advance() {}
        Unmapped(self.owner)
    }
}
