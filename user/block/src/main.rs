// SPDX-License-Identifier: Apache-2.0
//! Сервис разделов. Единственный клиент драйвера, без прав DMA и MMIO.
//! Владельцу диапазона выдаётся канал blk v0. Запросы к разным окнам
//! чередуются на одном устройстве. ADR 066.
#![no_std]
#![no_main]

use aid_abi::{
    Error,
    blk::{self, Reply, Request},
    obj, rights, sys,
    volume::{self, Open, Route, SESSIONS},
};
use aid_storage::block::{Flights, Partition, Queues, Ticket};
use aid_sys::{
    call1, exit,
    message::{Message, send},
    new_handle, ok, start_info, syscall, write,
};

const ADMIN: u64 = 1;
const DRIVER: u64 = 2;
const CLIENT: u64 = 3;

fn reply(end: u64, r: Reply) -> Result<(), Error> {
    send(end, &r.to_bytes(), &[])
}

fn rejection(tag: u32, e: Error) -> Reply {
    Reply {
        tag,
        status: e.status() as i32,
        a: 0,
        b: 0,
    }
}

fn bind(port: u64, end: u64, key: u64) -> Result<(), Error> {
    let [st, kind, mask, _] = call1(sys::HANDLE_INSPECT, end);
    if st != 0 || kind != u64::from(obj::CHANNEL) {
        return Err(Error::WrongType);
    }
    let rw = u64::from(rights::READ | rights::WRITE);
    if mask & rw != rw {
        return Err(Error::AccessDenied);
    }
    let r = syscall(sys::PORT_BIND, [port, end, key, 0]);
    if ok(r) {
        Ok(())
    } else {
        Err(Error::NoResources)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Closing,
    Detaching,
}

#[derive(Clone, Copy)]
struct Client {
    end: u64,
    partition: Partition,
    state: State,
}

struct Service {
    port: u64,
    admin: u64,
    driver: u64,
    capacity: u64,
    block_flags: u64,
    clients: [Option<Client>; SESSIONS],
    queues: Queues,
    flights: Flights,
}

impl Service {
    fn open(&mut self, o: Open, m: &mut Message) -> Result<Reply, Error> {
        let partition = Partition::new(o, self.capacity, self.block_flags)?;
        // В том числе пока у закрывшегося клиента есть запросы в устройстве.
        if self
            .clients
            .iter()
            .flatten()
            .any(|c| c.partition.overlaps(partition))
        {
            return Err(Error::Busy);
        }
        let slot = self
            .clients
            .iter()
            .position(Option::is_none)
            .ok_or(Error::NoResources)?;
        let &[h] = m.caps() else {
            return Err(Error::InvalidArgs);
        };
        let end = u64::from(h);
        bind(self.port, end, CLIENT + slot as u64)?;
        m.take_one();
        self.clients[slot] = Some(Client {
            end,
            partition,
            state: State::Open,
        });
        Ok(partition.info(o.tag))
    }

    fn shutdown(&mut self) {
        for c in self.clients.iter_mut().flatten() {
            if c.state == State::Open {
                c.state = State::Closing;
            }
        }
        if self.admin != 0 {
            call1(sys::HANDLE_CLOSE, self.admin);
            self.admin = 0;
        }
    }

    fn control(&mut self, m: &mut Message) -> Result<bool, Error> {
        if self.admin == 0 {
            return Ok(false);
        }
        match m.read(self.admin, false) {
            Ok(()) => {}
            Err(Error::WouldBlock) => return Ok(false),
            Err(Error::PeerClosed) => {
                self.shutdown();
                return Ok(true);
            }
            Err(e) => return Err(e),
        }
        let r = match Open::parse(m.data()) {
            Some(o) => self.open(o, m).unwrap_or_else(|e| rejection(o.tag, e)),
            None => rejection(0, Error::InvalidArgs),
        };
        m.clear();
        if reply(self.admin, r).is_err() {
            self.shutdown();
        }
        Ok(true)
    }

    fn answer(&mut self, index: usize, r: Reply) -> Result<(), Error> {
        let c = self.clients[index].as_mut().ok_or(Error::Internal)?;
        if c.state == State::Open && reply(c.end, r).is_err() {
            // Отказавшийся от чтения клиент не задерживает другие разделы.
            c.state = State::Closing;
        }
        Ok(())
    }

    fn complete(&mut self, m: &mut Message) -> Result<bool, Error> {
        match m.read(self.driver, false) {
            Err(Error::WouldBlock) => return Ok(false),
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        if !m.caps().is_empty() {
            return Err(Error::Internal);
        }
        let mut r = Reply::from_bytes(m.data()).ok_or(Error::Internal)?;
        let t = self.flights.done(r.tag).ok_or(Error::Internal)?;
        let c = self.clients[t.client].ok_or(Error::Internal)?;
        if t.op == volume::DETACH {
            // Канал и номер нельзя отдать следующему клиенту до барьера.
            if r.status != 0 || c.state != State::Detaching {
                return Err(Error::BadState);
            }
            self.queues.remove(c.partition, t.client);
            call1(sys::HANDLE_CLOSE, c.end);
            self.clients[t.client] = None;
        } else {
            r.tag = t.original;
            if t.op == blk::INFO && r.status == 0 {
                r = c.partition.info(t.original);
            }
            self.answer(t.client, r)?;
        }
        Ok(true)
    }

    fn issue(&mut self, slot: usize, mut q: Request, m: &mut Message) -> Result<(), Error> {
        let ticket = Ticket {
            client: slot,
            original: q.tag,
            op: q.op,
        };
        q.tag = self.flights.issue(ticket).ok_or(Error::Internal)?;
        let wire = Route { slot, request: q }
            .to_bytes()
            .ok_or(Error::Internal)?;
        // В канале не больше MAX_INFLIGHT, один запрос на метку, один ответ
        // на запрос. Право объекта окна уходит к драйверу без дублирования.
        if let Err(e) = m.forward(self.driver, &wire) {
            self.flights.done(q.tag);
            if q.op == blk::ATTACH
                && matches!(
                    e,
                    Error::InvalidArgs | Error::AccessDenied | Error::BadState
                )
            {
                self.answer(slot, rejection(ticket.original, e))?;
            } else {
                return Err(e);
            }
        }
        Ok(())
    }

    fn dispatch(&mut self, slot: usize, m: &mut Message) -> Result<bool, Error> {
        let c = self.clients[slot].as_mut().ok_or(Error::Internal)?;
        m.clear();
        if c.state == State::Open {
            match m.read(c.end, false) {
                Err(Error::WouldBlock) => return Ok(false),
                Err(Error::PeerClosed) => c.state = State::Closing,
                Err(e) => return Err(e),
                Ok(()) => {
                    let Some(q) = Request::from_bytes(m.data()) else {
                        self.answer(slot, rejection(0, Error::InvalidArgs))?;
                        return Ok(true);
                    };
                    let request = c.partition.translate(q, m.caps().len());
                    match request {
                        Ok(q) => self.issue(slot, q, m)?,
                        Err(e) => self.answer(slot, rejection(q.tag, e))?,
                    }
                    return Ok(true);
                }
            }
        }
        if c.state == State::Closing {
            c.state = State::Detaching;
            self.issue(
                slot,
                Request {
                    op: volume::DETACH,
                    ..Request::default()
                },
                m,
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    fn serve(&mut self, m: &mut Message) -> Result<(), Error> {
        loop {
            let mut work = self.control(m)?;
            for _ in 0..blk::MAX_INFLIGHT {
                if !self.complete(m)? {
                    break;
                }
                work = true;
            }
            if self.admin == 0 && self.clients.iter().all(Option::is_none) {
                return Ok(());
            }
            // Пакеты порта могут объединять несколько записей. Данные всегда
            // берём из каналов и при заполнении таблицы оставляем их там.
            for (slot, c) in self.clients.iter().enumerate() {
                if let Some(c) = c
                    && c.state != State::Detaching
                {
                    self.queues.set(c.partition, slot);
                }
            }
            while !self.flights.full() {
                let Some(slot) = self.queues.take() else {
                    break;
                };
                work |= self.dispatch(slot, m)?;
            }
            m.clear();
            if !work && !ok(syscall(sys::PORT_WAIT, [self.port, 0, 0, 0])) {
                return Err(Error::BadState);
            }
        }
    }
}

fn run(admin: u64) -> Result<(), Error> {
    let mut m = Message::new();
    m.read(admin, true)?;
    if m.data() != b"vblk" {
        return Err(Error::InvalidArgs);
    }
    let driver = m.take_one().ok_or(Error::InvalidArgs)?;
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    if port == 0 {
        return Err(Error::NoResources);
    }
    bind(port, driver, DRIVER)?;
    let q = Request {
        op: blk::INFO,
        ..Request::default()
    };
    send(driver, &q.to_bytes(), &[])?;
    if !ok(syscall(sys::PORT_WAIT, [port, 3_000_000_000, 0, 0])) {
        return Err(Error::TimedOut);
    }
    m.read(driver, false)?;
    let info = Reply::from_bytes(m.data()).ok_or(Error::BadState)?;
    if info.status != 0 || info.tag != 0 || info.a == 0 || !m.caps().is_empty() {
        return Err(Error::BadState);
    }
    bind(port, admin, ADMIN)?;
    reply(admin, info)?;
    Service {
        port,
        admin,
        driver,
        capacity: info.a,
        block_flags: info.b,
        clients: [None; SESSIONS],
        queues: Queues::default(),
        flights: Flights::default(),
    }
    .serve(&mut m)
}

/// # Safety
/// x0 указывает на стартовое сообщение программы от ядра.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт точки входа совпадает с контрактом start_info.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(admin), Some(log)) = (info.find(obj::CHANNEL), info.find(obj::LOG)) else {
        exit(91)
    };
    if let Err(e) = run(admin.into()) {
        write(log.into(), e.name());
        exit(92);
    }
    exit(0)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(101)
}
