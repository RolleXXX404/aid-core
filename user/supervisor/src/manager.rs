// SPDX-License-Identifier: Apache-2.0
//! По одному запросу на канал. При смене менеджера закрывается прежний
//! канал вместе с его ответами. Ожидание ограничено и обслуживает сторож.
use core::cell::Cell;

use aid_abi::{
    Error,
    manager::{Class, Request},
    obj, rights, sys,
};
use aid_devmgr::Grant;
use aid_sys::{
    call1, exit,
    message::{self, Message},
    new_handle, write,
};

use crate::{Service, driver::DriverDma, runtime::*};

pub(super) struct Manager {
    /// Приватный канал к init. Ноль есть только у самого init
    /// в режиме непосредственной проверки ABI.
    pub parent: u64,
    peer: Cell<u64>,
    serial: Cell<u32>,
}

impl Manager {
    pub fn new(parent: u64) -> Self {
        Self {
            parent,
            peer: Cell::new(0),
            serial: Cell::new(0),
        }
    }

    fn disconnect(&self) {
        let old = self.peer.replace(0);
        if old != 0 {
            close(old);
        }
        self.serial.set(0);
    }
}

fn receive(end: u64, clock: u64, packet: &mut Message) -> Result<(), Error> {
    let deadline = now(clock).saturating_add(5_000_000_000);
    loop {
        match packet.read(end, false) {
            Err(Error::WouldBlock) if now(clock) < deadline => sleep_ns(clock, 1_000_000),
            Err(Error::WouldBlock) => return Err(Error::TimedOut),
            result => return result,
        }
    }
}

/// Внешний Result описывает жизненный цикл соединения, внутренний
/// возвращает штатный ответ devmgr, включая отказ при поиске устройства.
fn exchange(peer: u64, clock: u64, q: Request) -> Result<Result<Grant, Error>, Error> {
    let mut reply = Message::new();
    message::send(peer, &q.encode(), &[])?;
    receive(peer, clock, &mut reply)?;
    let result = q
        .response(reply.data(), reply.caps().len())
        .ok_or(Error::BadState)?;
    match result {
        Err(why) => Ok(Err(why)),
        Ok(slot) => Ok(Ok(
            Grant::from_message(q, slot, &mut reply).ok_or(Error::BadState)?
        )),
    }
}

/// Проверка дерева устройств на машине с двумя сетевыми интерфейсами.
/// После каждой выдачи транспорт снова должен быть доступен. Последний
/// запрос с повторным номером закрывает соединение даже с верным классом.
pub fn inventory(peer: u64, log: u64, clock: u64, pkg: u64, dma: u64) -> Result<(), Error> {
    use crate::driver::{finish_driver, mmio_read, start_driver};
    use aid_abi::manager::SLOTS;
    let mut serial = 0;
    let mut ask = |class: Class, first, end| {
        serial += 1;
        exchange(
            peer,
            clock,
            Request {
                class,
                first,
                end,
                serial,
            },
        )?
    };
    for class in [Class::Block, Class::Entropy, Class::Net, Class::Display] {
        let mut grant = ask(class, 0, SLOTS)?;
        let slot = grant.slot;
        let wanted = class.virtio().ok_or(Error::Internal)?;
        if mmio_read(grant.mmio(), 8) != wanted {
            return Err(Error::WrongType);
        }
        if class == Class::Net {
            let other = ask(class, slot + 1, SLOTS)?;
            if other.slot == slot || mmio_read(other.mmio(), 8) != wanted {
                return Err(Error::BadState);
            }
        }
        let driver = start_driver(
            log,
            clock,
            dma,
            pkg,
            class.program(),
            (grant.take(0), grant.take(1)),
            0,
        )
        .ok_or(Error::BadState)?;
        // У vblk свой тест со сбросом и отдельным окном клиента.
        #[cfg(debug_assertions)]
        let held = if class != Class::Block && has_arg("aid.devmgr.stall=1") {
            Some(crate::driver::stalled_queue(clock, driver)?)
        } else {
            if !finish_driver(clock, driver) {
                return Err(Error::BadState);
            }
            None
        };
        #[cfg(not(debug_assertions))]
        if !finish_driver(clock, driver) {
            return Err(Error::BadState);
        }
        let again = ask(class, slot, slot + 1)?;
        if again.slot != slot || mmio_read(again.mmio(), 8) != wanted {
            return Err(Error::BadState);
        }
        #[cfg(debug_assertions)]
        if let Some(memory) = held {
            if !matches!(
                aid_sys::syscall(sys::MMIO_READ, [again.mmio(), 0x70, 4, 0]),
                [0, 0, _, _]
            ) || !aid_sys::ok(close(memory))
                || !aid_sys::failed_with(call1(sys::HANDLE_INSPECT, memory), Error::InvalidHandle)
            {
                return Err(Error::BadState);
            }
            aid_sys::write_parts(log, &["@trusted-dma returned=", class.program()]);
        }
    }
    let repeat = Request {
        class: Class::Uart,
        first: 0,
        end: SLOTS,
        serial,
    };
    if !matches!(exchange(peer, clock, repeat), Err(Error::PeerClosed)) {
        return Err(Error::BadState);
    }
    Ok(())
}

impl Service {
    /// Обмен с init. При потере единственного управляющего канала
    /// следующий ответ нельзя отнести к новому запросу. Возвращаем
    /// управление корню, который завершает и пересоздаёт дерево.
    fn request_root(&self, command: [u8; 4], gift: u64, expected: u16) -> Result<u64, Error> {
        let h = self.manager.parent;
        let one = [gift as u32];
        let caps = if gift == 0 { &[][..] } else { &one[..] };
        if message::send(h, &command, caps).is_err() {
            if gift != 0 {
                close(gift);
            }
            exit(93);
        }
        let mut reply = Message::new();
        if receive(h, self.clock, &mut reply).is_err()
            || reply.data().len() != 5
            || reply.data()[..4] != command
        {
            exit(93);
        }
        let code = reply.data()[4];
        if code != 0 && reply.caps().is_empty() {
            return Err(Error::from_status(-i64::from(code)).unwrap_or(Error::Internal));
        }
        if code == 0
            && let Some(cap) = reply.take_one()
            && matches!(call1(sys::HANDLE_INSPECT,cap), [0,kind,_,_] if kind==u64::from(expected))
        {
            return Ok(cap);
        }
        exit(93);
    }

    fn connect(&self) -> Result<u64, Error> {
        let m = &self.manager;
        if m.serial.get() == u32::MAX {
            m.disconnect();
        }
        if m.peer.get() == 0 {
            m.peer
                .set(self.request_root(crate::CONNECT, 0, obj::CHANNEL)?);
        }
        Ok(m.peer.get())
    }

    pub(super) fn grant(&self, class: Class, first: u8, end: u8) -> Result<Grant, Error> {
        let m = &self.manager;
        let mut q = Request {
            class,
            first,
            end,
            serial: 1,
        };
        if m.parent == 0 {
            return aid_devmgr::acquire(self.devs, q);
        }
        for attempt in 0..2 {
            let peer = self.connect()?;
            q.serial = m.serial.get() + 1;
            m.serial.set(q.serial);
            match exchange(peer, self.clock, q) {
                Ok(result) => return result,
                Err(e) => {
                    m.disconnect();
                    if attempt == 0 && matches!(e, Error::PeerClosed | Error::TimedOut) {
                        write(self.log, "@supervisor reconnect=devmgr");
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Err(Error::BadState)
    }

    /// Очереди без SMMU сохраняет init в своём пуле. Менеджер уже
    /// подтвердил сброс. Корень перепроверяет регистры по копии Mmio
    /// только для чтения, до передачи оригинала новому процессу.
    pub(super) fn transport(&self, grant: &Grant, class: Class) -> Result<DriverDma, Error> {
        if self.manager.parent == 0 {
            return Ok(DriverDma::Trusted(self.dma));
        }
        let mmio = new_handle(dup(
            grant.mmio(),
            rights::INSPECT | rights::READ | rights::TRANSFER,
        ));
        if mmio == 0 {
            return Err(Error::NoResources);
        }
        let memory = self.request_root(
            [crate::QUEUE, grant.slot, class as u8, 0],
            mmio,
            obj::MEMOBJ,
        )?;
        Ok(DriverDma::Pinned(self.dma, memory))
    }
}
